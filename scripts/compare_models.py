#!/usr/bin/env python3
"""Compare local repair models on the SAME repository snapshot and the SAME findings.

    python scripts/compare_models.py <repo-link|folder> --models models/a-1.5b.gguf models/b-3b.gguf --out compare-out

What it does
  1. Takes one snapshot of the repository (a folder is copied; a link is cloned with depth 1) and scans it once.
     Every model is given exactly that snapshot and exactly that list of findings.
  2. Runs a "rules-only" baseline (no model), then each model in its own process (clean memory, fair timing).
  3. Writes compare.md / compare.json / review-sheet.csv and one <label>.diff per run.

What the numbers mean (read this before quoting them)
  * "findings fixed"  : findings that disappeared from the files the run changed (rules + model together).
  * "verified"        : a patch that passed every CodeGhost check (the finding is gone, nothing new appeared, Python still
                        parses and uses only defined names, Java still compiles). VERIFIED IS NOT THE SAME AS CORRECT:
                        review-sheet.csv puts each model's diff side by side so a person can mark correct / wrong.
  * "model fix rate"  : among findings where the model produced an answer, how many became verified patches.
  * regressions       : "caught" = candidate patches CodeGhost rejected because they made things worse (no harm done);
                        "escaped" = fixes that passed the checks but broke the project's own tests. Escaped regressions are
                        only measured with --verify-tests, which RUNS THE REPOSITORY'S TESTS (its own code) on this machine.
  * Timing is wall-clock seconds per finding where the model was asked, on whatever machine this runs on.

Nothing here modifies the original repository. No network call is made except the optional git clone.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


# ------------------------------------------------------------------------------------------------ resumable model calls
class BudgetExceeded(BaseException):
    """Raised (not an Exception subclass, so the fixer cannot swallow it) when the time budget for this invocation is used up."""


class CachingModel:
    """Wraps a model so every answer is stored on disk with the seconds it took.

    A run that is stopped (by --budget-seconds, a crash, or a tool with a time limit) is resumed by running the same command again:
    the fixer is deterministic, so it replays the stored answers instantly and continues with the first call it has not made yet.
    Reported model time is the sum of the stored generation times, never the replay time.
    """

    def __init__(self, inner, cache_path: Path, deadline: Optional[float]) -> None:
        self.inner, self.path, self.deadline = inner, cache_path, deadline
        self.name = getattr(inner, "name", "local")
        self.spent = 0.0                         # model-seconds of every answer returned so far (stored or fresh)
        self.cache: Dict[str, Dict] = {}
        if cache_path.exists():
            for line in cache_path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    rec = json.loads(line)
                    self.cache[rec["k"]] = rec

    def generate(self, prompt: str, max_tokens: int = 768, temperature: float = 0.2) -> str:
        import hashlib
        key = hashlib.sha256(json.dumps([prompt, max_tokens, temperature]).encode()).hexdigest()
        rec = self.cache.get(key)
        if rec is None:
            if self.deadline is not None and time.time() > self.deadline:
                raise BudgetExceeded()
            t = time.time()
            out = self.inner.generate(prompt, max_tokens=max_tokens, temperature=temperature)
            rec = {"k": key, "out": out, "s": time.time() - t}
            self.cache[key] = rec
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec) + "\n")
        self.spent += rec["s"]
        return rec["out"]


# ------------------------------------------------------------------------------------------------ worker (one model, one process)
def worker(args: argparse.Namespace) -> int:
    from codeghost_core.healing.findings_fix import FindingsFixer

    findings = json.loads(Path(args.findings).read_text(encoding="utf-8"))
    model = None
    load_seconds = 0.0
    note = ""
    if args.model:
        os.environ["CODEGHOST_MODEL_PATH"] = str(Path(args.model).resolve())
        t = time.time()
        try:
            from codeghost_core.healing.local_model import load_shared_model
            model = load_shared_model()
            load_seconds = time.time() - t
        except Exception as exc:                      # a missing llama-cpp or file is a result, not a crash
            note = f"model could not be loaded: {exc}"
    cached = None
    if model is not None:
        budget = getattr(args, "budget_seconds", 0)
        deadline = time.time() + budget if budget else None
        cached = CachingModel(model, Path(args.out).with_suffix(".calls.jsonl"), deadline)
        model = cached
    fixer = FindingsFixer(model, candidates=args.candidates, max_findings=args.max_findings)
    original_try = fixer._try

    def timed(*a, **k):
        t = time.time()
        before = cached.spent if cached else 0.0
        res = original_try(*a, **k)
        # model runs: model-seconds (generation only); rules-only: wall time of the attempt
        res[0].__dict__["seconds"] = round((cached.spent - before) if cached else (time.time() - t), 3)
        return res

    fixer._try = timed                                # measure each finding without touching the fixer's code
    started = time.time()
    try:
        result = fixer.fix(Path(args.snapshot), findings)
    except BudgetExceeded:
        print(f"[{args.label}] time budget used; run the same command again to continue", file=sys.stderr)
        return 75
    out = {
        "label": args.label, "model": getattr(model, "name", None), "model_file": args.model or None, "note": note,
        "load_seconds": round(load_seconds, 1),
        "total_seconds": round(cached.spent if cached else time.time() - started, 1),     # model runs: generation seconds only
        "findings_total": result.total, "findings_fixed": result.fixed, "files_changed": len(result.changed_files),
        "attempts": [{
            "file_path": a.file_path, "line": a.line, "rule_id": a.rule_id, "source": a.source, "outcome": a.outcome,
            "seconds": a.__dict__.get("seconds", 0.0), "candidates": a.candidates, "verified": a.verified,
            "confidence": a.confidence, "diff": a.diff,
        } for a in result.attempts],
        "changed_files": result.changed_files,
    }
    Path(args.out).write_text(json.dumps(out), encoding="utf-8")
    return 0


# ------------------------------------------------------------------------------------------------ orchestrator
def take_snapshot(target: str, dest: Path, ref: Optional[str]) -> str:
    from codeghost_core.healing.findings_fix import IGNORE
    p = Path(target)
    if p.is_dir():
        shutil.copytree(p, dest, ignore=IGNORE)
        return "local-folder"
    url = target if "://" in target else f"https://github.com/{target}"
    cmd = ["git", "clone", "--depth", "1"] + (["--branch", ref] if ref else []) + [url, str(dest)]
    subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=900)
    sha = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    shutil.rmtree(dest / ".git", ignore_errors=True)
    return sha


def label_for(path: str) -> str:
    return Path(path).stem


def summarize(run: Dict, baseline: Optional[Dict]) -> Dict:
    attempts = run["attempts"]
    model_att = [a for a in attempts if a["source"].startswith("model:")]
    model_ok = [a for a in model_att if a["outcome"] == "accepted"]
    rule_ok = [a for a in attempts if a["source"].startswith("rule:") and a["outcome"] == "accepted"]
    outcomes = Counter(a["outcome"] for a in model_att)
    secs = [a["seconds"] for a in model_att]
    total = run["findings_total"]
    return {
        "label": run["label"], "model": run["model"], "note": run["note"],
        "findings_before": total,
        "findings_fixed": run["findings_fixed"],
        "fix_rate_pct": round(100 * run["findings_fixed"] / total, 1) if total else 0.0,
        "fixed_by_rules": len(rule_ok),
        "model_asked": len(model_att),
        "verified_model_fixes": len(model_ok),
        "model_fix_rate_pct": round(100 * len(model_ok) / len(model_att), 1) if model_att else None,
        "failed_model_attempts": len(model_att) - len(model_ok),
        "failure_breakdown": {k: v for k, v in outcomes.items() if k != "accepted"},
        "regressions_caught": outcomes.get("regression", 0),
        "invalid_or_incomplete": outcomes.get("invalid_answer", 0) + outcomes.get("too_large", 0) + outcomes.get("model_error", 0)
                                 + outcomes.get("compile_error", 0),
        "avg_model_seconds_per_finding": round(sum(secs) / len(secs), 1) if secs else None,
        "load_seconds": run["load_seconds"], "total_seconds": run["total_seconds"],
        "files_changed": run["files_changed"],
        "extra_fixed_vs_rules_only": (run["findings_fixed"] - baseline["findings_fixed"]) if baseline and run is not baseline else None,
    }


def write_outputs(out: Path, meta: Dict, runs: List[Dict], summaries: List[Dict], gates: Dict[str, Dict]) -> None:
    (out / "compare.json").write_text(json.dumps({"meta": meta, "summaries": summaries, "test_gate": gates}, indent=1), encoding="utf-8")
    cols = [("Run", "label"), ("Findings before", "findings_before"), ("Findings fixed", "findings_fixed"), ("Fix rate %", "fix_rate_pct"),
            ("Fixed by rules", "fixed_by_rules"), ("Model asked", "model_asked"), ("Verified model fixes", "verified_model_fixes"),
            ("Model fix rate %", "model_fix_rate_pct"), ("Failed attempts", "failed_model_attempts"),
            ("Invalid/incomplete", "invalid_or_incomplete"), ("Regressions caught", "regressions_caught"),
            ("Avg s/finding (model)", "avg_model_seconds_per_finding"), ("Total s", "total_seconds")]
    lines = [f"# Model comparison: {meta['target']}", "",
             f"Snapshot `{meta['snapshot']}`; {meta['findings']} findings (errors + warnings) handed to every run; candidates per finding {meta['candidates']}; "
             f"max findings per run {meta['max_findings']}; {time.strftime('%Y-%m-%d %H:%M')} on {meta['machine']}.", "",
             "| " + " | ".join(c for c, _ in cols) + " |", "|" + "---|" * len(cols)]
    for s in summaries:
        lines.append("| " + " | ".join("-" if s.get(k) is None else str(s[k]) for _, k in cols) + " |")
    lines += ["", "Failure breakdown of the model's failed attempts:", ""]
    for s in summaries:
        if s["model_asked"]:
            lines.append(f"- **{s['label']}**: " + (", ".join(f"{k} {v}" for k, v in sorted(s["failure_breakdown"].items())) or "none"))
    if gates:
        lines += ["", "## Project tests (--verify-tests)", "", "| Run | suite | tests passing before | result | fixes reverted because they broke tests |", "|---|---|---|---|---|"]
        for label, g in gates.items():
            lines.append(f"| {label} | {g.get('suite') or '-'} | {g.get('baseline_passed', '-')} | {g.get('status')} | {len(g.get('reverted', []))} |")
            if g.get("note"):
                lines.append(f"|  | note: {g['note']} | | | |")
    else:
        lines += ["", "Project tests were **not** run (no `--verify-tests`), so *escaped* regressions are unknown: a verified patch is "
                      "one that passed CodeGhost's own checks, not necessarily a correct one."]
    lines += ["", "## How to read this", "",
              "- Fix rate = findings fixed / findings before x 100 (rules and model together; one patch can clear several findings).",
              "- Model fix rate = verified model patches / findings where the model was asked. Compare it only between runs with the same findings.",
              "- `review-sheet.csv` lists every finding where a model produced a verified patch, with each model's diff, so a person can mark it correct or wrong. "
              "Until that is done, 'verified' is the claim, not 'correct'.",
              "- One repository and one run per model is an anecdote. Repeat on several repositories before choosing a default model."]
    (out / "compare.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # side-by-side sheet for a human to judge correctness
    model_runs = [r for r in runs if r["model"] or r["label"] != "rules-only"]
    key = lambda a: (a["file_path"], a["rule_id"], a["line"])
    table: Dict[tuple, Dict[str, Dict]] = {}
    for r in model_runs:
        for a in r["attempts"]:
            if a["source"].startswith("model:"):
                table.setdefault(key(a), {})[r["label"]] = a
    with open(out / "review-sheet.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["file", "line", "rule"] + [f"{r['label']} outcome" for r in model_runs] + [f"{r['label']} diff" for r in model_runs]
                   + [f"{r['label']} correct? (y/n)" for r in model_runs])
        for (f, rule, line), per in sorted(table.items()):
            w.writerow([f, line, rule] + [per.get(r["label"], {}).get("outcome", "not asked") for r in model_runs]
                       + [per.get(r["label"], {}).get("diff", "") for r in model_runs] + ["" for _ in model_runs])
    for r in runs:
        (out / f"{r['label']}.diff").write_text("".join(a["diff"] for a in r["attempts"] if a["outcome"] == "accepted"), encoding="utf-8")


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", nargs="?", help="repository link, owner/repo, or a folder")
    ap.add_argument("--models", nargs="*", default=[], help=".gguf files to compare (a rules-only baseline always runs first)")
    ap.add_argument("--out", default="compare-out")
    ap.add_argument("--ref", help="branch or tag to clone")
    ap.add_argument("--candidates", type=int, default=3)
    ap.add_argument("--max-findings", type=int, default=200, help="same cap for every run, so they see the same findings")
    ap.add_argument("--verify-tests", action="store_true", help="RUNS THE REPOSITORY'S TESTS to find fixes that break them")
    ap.add_argument("--timeout", type=int, default=3600, help="seconds allowed per model run")
    ap.add_argument("--budget-seconds", type=int, default=0, help="stop starting new model calls after this many seconds per invocation and exit 75; "
                    "run the same command again to resume (stored answers are replayed, not regenerated)")
    ap.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--snapshot", help=argparse.SUPPRESS)
    ap.add_argument("--findings", help=argparse.SUPPRESS)
    ap.add_argument("--model", help=argparse.SUPPRESS)
    ap.add_argument("--label", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    if a.worker:
        return worker(a)
    if not a.target:
        ap.error("a repository link or folder is required")
    for m in a.models:
        if not Path(m).is_file():
            print(f"model file not found: {m}", file=sys.stderr)
            return 2
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    snap = out / "snapshot"
    meta_file = out / "snapshot.meta.json"
    if snap.exists() and meta_file.exists():                      # resuming: the SAME snapshot and findings as the first invocation
        sha = json.loads(meta_file.read_text())["snapshot"]
        findings = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    else:
        if snap.exists():
            shutil.rmtree(snap)
        sha = take_snapshot(a.target, snap, a.ref)
        from codeghost_core.analysis.universal_scanner import scan_repository_all_files
        scan = scan_repository_all_files(snap)
        findings = [e.__dict__ for e in scan.errors if e.severity in ("error", "warning")]
        (out / "findings.json").write_text(json.dumps(findings), encoding="utf-8")
        meta_file.write_text(json.dumps({"snapshot": sha, "target": a.target}), encoding="utf-8")
    print(f"snapshot {sha}: {len(findings)} findings given to every run", file=sys.stderr)

    plan = [("rules-only", "")] + [(label_for(m), m) for m in a.models]
    labels = [l for l, _ in plan]
    if len(set(labels)) != len(labels):
        print("two models have the same file name; rename one so the runs can be told apart", file=sys.stderr)
        return 2
    runs: List[Dict] = []
    for label, model in plan:
        res = out / f"{label}.run.json"
        if res.exists():
            print(f"{label}: finished earlier, reusing", file=sys.stderr)
            runs.append(json.loads(res.read_text(encoding="utf-8")))
            continue
        cmd = [sys.executable, str(Path(__file__).resolve()), "--worker", "--snapshot", str(snap), "--findings", str(out / "findings.json"),
               "--label", label, "--model", model, "--out", str(res), "--candidates", str(a.candidates), "--max-findings", str(a.max_findings),
               "--budget-seconds", str(a.budget_seconds)]
        print(f"running {label} ...", file=sys.stderr)
        try:
            subprocess.run(cmd, check=True, timeout=a.timeout)
        except subprocess.CalledProcessError as exc:
            if exc.returncode == 75:
                print(f"{label} not finished yet: run the same command again to continue.", file=sys.stderr)
                return 75
            print(f"{label} failed: {exc}", file=sys.stderr)
            return 1
        except subprocess.TimeoutExpired as exc:
            print(f"{label} failed: {exc}", file=sys.stderr)
            return 1
        runs.append(json.loads(res.read_text(encoding="utf-8")))

    gates: Dict[str, Dict] = {}
    if a.verify_tests:
        print("WARNING: --verify-tests runs the repository's own test suite on this machine.", file=sys.stderr)
        from codeghost_core.healing.test_gate import gate_changes
        for r in runs:
            _, gate = gate_changes(snap, dict(r["changed_files"]))
            gates[r["label"]] = gate.to_dict()
    for r in runs:
        r["changed_files"] = {}                                   # keep the saved JSON small; the .diff files hold the changes
    baseline = runs[0]
    summaries = [summarize(r, baseline) for r in runs]
    meta = {"target": a.target, "snapshot": sha, "findings": len(findings), "candidates": a.candidates, "max_findings": a.max_findings,
            "machine": f"{sys.platform}, {os.cpu_count()} CPUs"}
    write_outputs(out, meta, runs, summaries, gates)
    print((out / "compare.md").read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
