"""Runs the roles in order and writes the case files. Nothing is applied to the original repository, pushed or opened as a PR."""

from __future__ import annotations

import json
import math
import shutil
import tempfile
import time
from collections import defaultdict
from pathlib import Path
from typing import Callable, Dict, List, Optional

from codeghost_core.agents.investigator import Investigator
from codeghost_core.agents.reviewer import review
from codeghost_core.agents.verifier import verify_patch
from codeghost_core.analysis.codegraph import build_graph, severity_weight
from codeghost_core.healing.findings_fix import FIX_HINTS, MANUAL_RULES, guidance_for
from codeghost_core.pipeline import PipelineError, normalize_target, prepare_workdir, run_fix

STATUS_TEXT = {
    "fixed": "fixed, checked and approved by the reviewer",
    "rejected": "a fix was found but the reviewer rejected it",
    "needs_review": "a fix was found but the reviewer wants a person to look at it first",
    "manual": "needs a person's decision (no safe automatic edit exists)",
    "unfixed": "no fix could be verified",
}


def _assign(findings: List[dict], records: Dict[tuple, List[dict]]) -> Dict[int, dict]:
    """One-to-one: each recorded fix/review goes to the finding nearest to its line (a fix shifts later lines a little), never twice."""
    out: Dict[int, dict] = {}
    groups: Dict[tuple, List[int]] = defaultdict(list)
    for i, f in enumerate(findings):
        groups[(f["file_path"], f["rule_id"])].append(i)
    for key, idxs in groups.items():
        recs = records.get(key, [])
        pairs = sorted(((abs(r["line"] - findings[i]["line"]), i, j) for i in idxs for j, r in enumerate(recs)))
        used_f, used_r = set(), set()
        for _, i, j in pairs:
            if i not in used_f and j not in used_r:
                used_f.add(i); used_r.add(j)
                out[i] = recs[j]
    return out


def run_agents(target: str, out_dir: str, *, max_cases: int = 30, use_model: bool = True, token: Optional[str] = None, ref: Optional[str] = None,
               candidates: int = 3, log: Callable[[str], None] = lambda m: None) -> Dict:
    started = time.time()
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="codeghost-agents-") as tmp:
        work = Path(tmp) / "repo"
        log("Cloning / copying the repository")
        prepare_workdir(normalize_target(target), work, token=token, ref=ref)
        run = run_fix(str(work), str(out), use_model=use_model, candidates=candidates, write_tree=False, reviewer=review, log=log)
        findings = json.loads((out / "findings.json").read_text(encoding="utf-8")) if (out / "findings.json").is_file() else []
        findings = [f for f in findings if f.get("severity") in ("error", "warning")]

        log("Predict: building the code graph")
        graph = build_graph(work)
        sources: Dict[str, List[str]] = {}
        for p in graph.files:
            try:
                sources[p] = (work / p).read_text(encoding="utf-8", errors="replace").split("\n")
            except OSError:
                pass
        dependents = {p: len(graph.dependents(p)) for p in {f["file_path"] for f in findings} if p in graph.files}
        for f in findings:
            n = dependents.get(f["file_path"], 0)
            f["_priority"] = round(severity_weight(f["severity"]) * (1 + math.log2(1 + n)), 3)
        findings.sort(key=lambda f: (-f["_priority"], f["file_path"], f["line"]))

        log("Investigate: collecting evidence")
        inv = Investigator(work, graph, sources)
        fixed_idx: Dict[tuple, List[dict]] = defaultdict(list)
        for fx in run.fixes:
            fixed_idx[(fx["file_path"], fx["rule_id"])].append(fx)
        review_idx: Dict[tuple, List[dict]] = defaultdict(list)
        for rv in run.reviews:
            review_idx[(rv["file_path"], rv["rule_id"])].append(rv)
        cases: List[Dict] = []
        counts = {k: 0 for k in STATUS_TEXT}
        left_idx: Dict[tuple, List[dict]] = defaultdict(list)
        for row in run.manual_review + run.unfixed:
            left_idx[(row["file_path"], row["rule_id"])].append(row)
        fix_of, review_of, left_of = _assign(findings, fixed_idx), _assign(findings, review_idx), _assign(findings, left_idx)
        for n, f in enumerate(findings):
            fx, rv, left = fix_of.get(n), review_of.get(n), left_of.get(n)
            if left is None:
                status = "fixed"                      # no longer found after the fixes (the fixer's own count; includes side effects)
            elif left["why"] == "manual_review":
                status = "manual"
            elif left["why"] == "rejected" and rv is not None:
                status = "rejected" if rv["verdict"] == "reject" else "needs_review"
            else:
                status = "unfixed"
            counts[status] += 1
            if n < max_cases:
                ev = inv.investigate(f, with_history=n < 10)
                cases.append({"rank": n + 1, "file": f["file_path"], "line": f["line"], "rule": f["rule_id"], "severity": f["severity"],
                              "message": f["message"], "priority": f["_priority"], "evidence": ev.to_dict(), "status": status,
                              "status_text": STATUS_TEXT[status], "advice": FIX_HINTS.get(f["rule_id"]) or guidance_for(f["rule_id"]),
                              "fix": ({"source": fx["source"], "confidence": fx["confidence"], "explanation": fx["explanation"]} if fx and status == "fixed" else None),
                              "review": ({"verdict": rv["verdict"], "reasons": rv["reasons"], "diff": rv["diff"]} if rv else None)})

        log("Verify: applying the patch to a fresh copy and checking it")
        patch = out / "codeghost-fixes.patch"
        verification = verify_patch(work, patch)
        if patch.is_file():
            shutil.copyfile(patch, out / "agent-approved.patch")

    summary = {"target": normalize_target(target), "commit": run.commit, "findings": len(findings), "by_status": counts, "model": run.model,
               "verification": verification, "seconds": round(time.time() - started, 1), "graph": graph.summary(), "cases": cases,
               "approval": "nothing has been applied, pushed or opened as a pull request; agent-approved.patch is for you to review and apply"}
    (out / "cases.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    (out / "agent-report.md").write_text(render(summary), encoding="utf-8")
    return summary


def render(s: Dict) -> str:
    c = s["by_status"]
    v = s["verification"]
    L = ["# CodeGhost agent report", "",
         f"Repository: {s['target']} at {s['commit'][:10]}. {s['findings']} errors and warnings, ranked by severity x how many files depend on the file.", "",
         "| outcome | findings |", "|---|---|"]
    L += [f"| {STATUS_TEXT[k]} | {c[k]} |" for k in STATUS_TEXT]
    L += ["", "## Verification of the patch", ""]
    if not v.get("applied"):
        L.append(f"The patch did NOT apply to a fresh copy: {v.get('error', '')}")
    else:
        L.append(f"Applied to a fresh copy. Findings in the changed files: {v['findings_before']} before, {v['findings_after']} after."
                 + (f" New kinds of finding that appeared: {', '.join(v['new_findings'])}." if v["new_findings"] else " No new kind of finding appeared."))
        for f in v["files"]:
            L.append(f"- `{f['file']}`: syntax {f['syntax']} ({f['checked_with']})")
    L += ["", f"{s['approval']}.", "", "## Cases (most important first)", ""]
    for k in s["cases"]:
        e = k["evidence"]
        L += [f"### {k['rank']}. {k['rule']} in `{k['file']}` line {k['line']} ({k['severity']})", "", k["message"], "",
              f"- **Where:** {('function `' + e['function'] + '` (lines %d-%d)' % tuple(e['function_lines'])) if e['function'] else 'outside any function'}; "
              f"{e['direct_callers']} direct callers, {e['transitive_callers']} callers within 3 steps, {e['file_dependents']} files depend on this file.",
              f"- **Reachable:** {e['reachable']}.",
              f"- **Tests:** {'a test file refers to this file' if e['has_tests'] else 'no test refers to this file'}."
              + (f" **Last changed:** {e['last_change']}." if e["last_change"] else ""),
              f"- **Exposure (a guess from the above):** {e['exposure']}.",
              f"- **Outcome:** {k['status_text']}."]
        if k["fix"]:
            L.append(f"- **Repair:** {k['fix']['explanation']} (source {k['fix']['source']}, confidence {k['fix']['confidence']}; a heuristic, not a probability).")
        if k["review"]:
            L.append(f"- **Reviewer:** {k['review']['verdict']}: " + "; ".join(k["review"]["reasons"]) + ".")
        if k["status"] != "fixed":
            L.append(f"- **What to do:** {k['advice']}")
        L.append("")
    return "\n".join(L)
