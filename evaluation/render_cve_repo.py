"""Render a repository-level CVEfixes result (evaluation/cve_repo.py JSON) as Markdown. Reads the JSON only.

    python -m evaluation.render_cve_repo reports/validation/cve-repo-c.json > reports/validation/cve-repo-c.md
"""
from __future__ import annotations

import json
import statistics
import sys
from collections import Counter
from pathlib import Path


GAP = {"changed_function_called_in_modified_files": "interprocedural (the flaw spans the call into the changed function)",
       "no_security_finding_in_modified_files": "no rule or source/sink model for this flaw",
       "no_caller_in_modified_files": "library boundary (API parameters are not treated as untrusted)",
       "no_changed_function_on_both_sides": "fix outside a function (macro, table, header)"}


def pct(x):
    return "n/a" if x is None else f"{100 * x:.1f}%"


def render(d: dict) -> str:
    out = [f"# {d['dataset']}: {d['split']} split", ""]
    m = d.get("meta", {})
    out += [f"- CodeGhost commit: `{m.get('codeghost_commit')}`; mode: {m.get('mode')}",
            f"- Split list sha256: `{m.get('split_list_sha256')}`; advisories sha256: `{m.get('advisories_sha256')}`",
            f"- Command: `{m.get('command')}`",
            f"- Selected {d['selected']} CVEs; scored {d['cves_scored']}; status counts: {d['status']}; "
            f"reconstruction failures: {d['reconstruction_failed']}", ""]
    out += ["## Detection by level", "",
            "A CVE counts as detected at a level when the vulnerable snapshot has a security finding there (repository: anywhere; "
            "file: in a file the fix changed; function: in a function the fix changed; call path: in such a function or in "
            "the call that reaches it). Each CVE also gives a negative case: the fixed snapshot at the same level. A finding "
            "that stays after the fix is a false positive for that case (pair P-B).", "",
            "| Level | TP | FN | FP | TN | Recall | Specificity | Precision | F1 | Pairs |", "|---|---|---|---|---|---|---|---|---|---|"]
    for lvl, r in d["levels"].items():
        out.append(f"| {lvl} | {r['tp']} | {r['fn']} | {r['fp']} | {r['tn']} | {pct(r['recall'])} | {pct(r['specificity'])} | "
                   f"{pct(r['precision'])} | {r.get('f1') if r.get('f1') is not None else 'n/a'} | {r.get('pairs')} |")
    out += ["", "Pair codes: P-C detected only before the fix (the ideal), P-V flagged on both sides, P-B not flagged before "
            "the fix (missed), P-R flagged only after the fix.", ""]
    out += ["## Per CWE (function level)", "", "| CWE | CVEs | Recall | Specificity |", "|---|---|---|---|"]
    for cwe, r in sorted(d["per_cwe"].items(), key=lambda kv: -(kv[1]["tp"] + kv[1]["fn"])):
        out.append(f"| {cwe} | {r['tp'] + r['fn']} | {pct(r['recall'])} | {pct(r['specificity'])} |")
    out += ["", "## Why CVEs were missed (function level)", "",
            "A CVE can have more than one reason, so the counts add up to more than the misses.", "",
            "| Reason | Gap it points to | CVEs |", "|---|---|---|"]
    for k, v in sorted(d["miss_reasons"].items(), key=lambda kv: -kv[1]):
        out.append(f"| {k} | {GAP.get(k.split(' ')[0], 'other')} | {v} |")
    out += ["", "## Fix verification", "", f"{d['fix_verification']}", ""]
    rows = d.get("cves", [])
    zero = [r for r in rows if r.get("status") == "scored" and not r["repository"]["vulnerable_flagged"]]
    out += ["## Alarm load per repository", "",
            "Security findings on the fixed snapshot. Not every one is a false alarm, but none of them is the CVE that was "
            "fixed, so this is the review load a maintainer would see.", ""]
    per = d.get("per_repository", {})
    loads = [max(v.get("security_findings_fixed_snapshot") or [0]) for v in per.values()]
    if loads:
        out.append(f"{len(per)} repositories: median {statistics.median(loads)}, max {max(loads)}, "
                   f"{sum(1 for x in loads if x == 0)} with none.")
        out += ["", "| Repository | CVEs | Findings on fixed snapshot | C/C++ MB |", "|---|---|---|---|"]
        for repo, v in sorted(per.items(), key=lambda kv: -max(kv[1].get("security_findings_fixed_snapshot") or [0])):
            out.append(f"| {repo} | {v['cves']} | {', '.join(map(str, v.get('security_findings_fixed_snapshot') or []))} | "
                       f"{', '.join(map(str, v.get('c_mb') or []))} |")
    out += ["", f"## CVEs with no security finding anywhere in the vulnerable snapshot ({len(zero)})", "",
            "Kept in every denominator above.", ""]
    for r in zero:
        out.append(f"- {r['key']} {r['commit']} CWE {r.get('cwes')}: {', '.join(r.get('miss_reasons') or [])}")
    other = Counter(r.get("status") for r in rows if r.get("status") != "scored")
    if other:
        out += ["", "## Not scored", ""] + [f"- {k}: {v}" for k, v in other.items()]
        for r in rows:
            if r.get("status") != "scored":
                out.append(f"  - {r['key']} {r.get('commit')}: {r.get('status')}")
    if d.get("out_of_scope_repositories"):
        out += ["", "Out-of-scope repositories (pre-registered size limit): " +
                ", ".join(f"{k} ({v['c_bytes'] / 1e6:.0f} MB)" for k, v in d["out_of_scope_repositories"].items())]
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    print(render(json.loads(Path(sys.argv[1]).read_text())), end="")
