"""Render reports/validation/real_world/README.md from the per-repository results and the hand labels.

    python -m evaluation.real_world_report --out reports/validation/real_world

Labels (labels.json, written by hand after `real_world.py sample`): each sampled finding gets one of
    tp         a real defect or weakness the rule is meant to find
    fp         the code does not have the problem the finding states
    by_design  the pattern is there but deliberate and harmless in context (a test key, a CLI tool reading its argv)
    unclear    could not be decided from the code alone
The observed false-positive rate is fp / (tp + fp + by_design) over the decided sample, with the sample size beside it:
it is an estimate from a small sample, not a measured precision.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path


def _fmt(x, nd=1):
    return "-" if x is None else f"{x:.{nd}f}"


def render(out: Path) -> str:
    results = sorted((json.loads(p.read_text()) for p in out.glob("*.json")
                      if p.name not in ("labels.json", "labels-sample.json")), key=lambda r: (r.get("language", ""), r["name"]))
    labels = json.loads((out / "labels.json").read_text()) if (out / "labels.json").exists() else {"rows": []}
    by_repo = {}
    for row in labels.get("rows", []):
        if row.get("label"):
            by_repo.setdefault(row["repo"], Counter())[row["label"]] += 1
    commits = sorted({r.get("codeghost_commit", "")[:7] for r in results})
    lines = ["# Real-world repositories", "",
             "Public projects at pinned commits, scanned with rules only (no model). No ground truth exists for these, so "
             "accuracy is estimated by hand-labelling a sample of the error and warning findings. "
             f"CodeGhost commit(s): {', '.join(commits)}. Manifest: `evaluation/real_world_manifest.json`.", "",
             "Times are wall-clock seconds on a shared 4-core container (other benchmarks ran at the same time, so they are "
             "upper bounds). Warm = second run with `--cache-dir`; incremental = warm run after a comment was appended to one "
             "source file. Memory is the peak resident size of the process tree (upper bound).", "",
             "| Repository | Language | Commit | Files | Cold s | Warm s | Incr. s | Peak MB | Findings | error / warning / info | "
             "Parse limits | Sample | TP | FP | by design | unclear | Observed FP rate |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in results:
        s = r.get("summary", {})
        sev = s.get("by_severity", {})
        c = by_repo.get(r["name"], Counter())
        decided = c["tp"] + c["fp"] + c["by_design"]
        rate = f"{c['fp'] / decided:.0%} (n={decided})" if decided else "-"
        files = sum(r.get("files_by_extension", {}).values())
        lines.append(
            f"| {r['name']} | {r.get('language', '')} | `{r.get('sha', '')[:7]}` | {files} | {_fmt(r.get('cold', {}).get('wall_s'))} | "
            f"{_fmt(r.get('warm', {}).get('wall_s'))} | {_fmt(r.get('incremental', {}).get('wall_s'))} | "
            f"{_fmt(r.get('cold', {}).get('max_rss_mb_upper_bound'), 0)} | {s.get('findings', '-') if r.get('status') == 'scanned' else r.get('status')} | "
            f"{sev.get('error', 0)} / {sev.get('warning', 0)} / {sev.get('info', 0)} | {s.get('parse_or_limitation', 0)} | "
            f"{sum(c.values())} | {c['tp']} | {c['fp']} | {c['by_design']} | {c['unclear']} | {rate} |")
    tot = Counter()
    for c in by_repo.values():
        tot.update(c)
    decided = tot["tp"] + tot["fp"] + tot["by_design"]
    lines += ["", f"Across all labelled samples: {sum(tot.values())} findings, {tot['tp']} true, {tot['fp']} false, "
              f"{tot['by_design']} by design, {tot['unclear']} unclear"
              + (f"; observed false-positive rate {tot['fp'] / decided:.0%} of {decided} decided." if decided else "."), ""]
    notes = labels.get("notes")
    if notes:
        lines += ["## Notes per repository", ""] + [f"- **{k}**: {v}" for k, v in sorted(notes.items())] + [""]
    lines += ["Findings: `findings/<repo>.json`. Labels with a reason for each: `labels.json`. Each false-positive class found "
              "here was fixed and has a regression test in `tests/test_real_world_regressions.py`.", ""]
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    (a.out / "README.md").write_text(render(a.out))
    print(f"wrote {a.out / 'README.md'}")


if __name__ == "__main__":
    main()
