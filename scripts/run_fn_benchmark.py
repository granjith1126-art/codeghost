#!/usr/bin/env python
"""False-negative benchmark: seeded vulnerable and safe snippets, scanned by the real scanner.

  python scripts/run_fn_benchmark.py [--out reports/validation/fn-results.json]

Each case is written into its own temporary repository and scanned with scan_repository_all_files (so dependency and CI rules run
too).  Positive case: detected when a finding whose rule id belongs to the case's class (benchmarks/false_negatives/classes.py,
written before the first run) is reported.  Also recorded: "any error/warning" (some finding at error/warning level, whatever the rule),
so a wrong-class hit is visible instead of being counted as a miss or a hit.  Negative case: passes when no error/warning finding is reported.
Recall and specificity come with 95% Wilson intervals.  The ground truth was written by the tool's author from CWE-style patterns;
it is NOT an independent benchmark and is probably optimistic.
"""
from __future__ import annotations

import argparse
import json
import math
import shutil
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "benchmarks" / "false_negatives"))

from codeghost_core.analysis.universal_scanner import scan_repository_all_files  # noqa: E402
import cases_python  # noqa: E402
import cases_other  # noqa: E402
import cases_heldout  # noqa: E402
from classes import CLASSES  # noqa: E402

LANG_BY_EXT = {".py": "python", ".js": "javascript", ".jsx": "javascript", ".ts": "typescript", ".java": "java", ".go": "go", ".php": "php",
               ".c": "c", ".rs": "rust", ".tf": "terraform", ".sh": "shell"}


def language(name: str, case_id: str) -> str:
    case_id = case_id[2:] if case_id.startswith("h-") else case_id
    if case_id.startswith("java-h"):
        return "java"
    if case_id.startswith(("docker", "k8s", "gha", "dep", "conf", "tf", "sh")):
        return {"docker": "dockerfile", "k8s": "kubernetes", "gha": "github-actions", "dep": "dependencies", "conf": "config-files",
                "tf": "terraform", "sh": "shell"}[case_id.split("-")[0]]
    return LANG_BY_EXT.get(Path(name).suffix.lower(), "other")


def place(name: str, case_id: str) -> str:
    if case_id.startswith(("gha", "h-gha")):
        return f".github/workflows/{name}"
    return name


def wilson(k: int, n: int):
    if n == 0:
        return (0.0, 0.0)
    z = 1.96
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (round(100 * (c - m) / d, 1), round(100 * (c + m) / d, 1))


def run_case(case):
    cid, cls, cwe, exp, name, code, why = case
    d = Path(tempfile.mkdtemp(prefix="fn-"))
    try:
        target = d / place(name, cid)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(code, encoding="utf-8")
        scan = scan_repository_all_files(d)
        found = [(e.rule_id, e.severity) for e in scan.errors]
    finally:
        shutil.rmtree(d, ignore_errors=True)
    wanted = CLASSES.get(cls, set())
    hit_class = [r for r, s in found if r in wanted]
    loud = [(r, s) for r, s in found if s in ("error", "warning")]
    return {"id": cid, "class": cls, "cwe": cwe, "expected": exp, "language": language(name, cid), "file": name, "why": why,
            "found": found, "detected_class": bool(hit_class), "class_rules": sorted(set(hit_class)), "any_error_or_warning": bool(loud)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "reports" / "validation" / "fn-results.json"))
    ap.add_argument("--set", choices=["main", "heldout"], default="main")
    a = ap.parse_args(argv)
    cases = list(cases_heldout.H) if a.set == "heldout" else list(cases_python.P) + list(cases_other.O)
    results = [run_case(c) for c in cases]
    pos = [r for r in results if r["expected"] == "pos"]
    neg = [r for r in results if r["expected"] == "neg"]

    def rate(rows, key):
        k = sum(1 for r in rows if r[key])
        return {"k": k, "n": len(rows), "pct": round(100 * k / len(rows), 1) if rows else None, "ci95": wilson(k, len(rows))}

    summary = {"cases": len(results), "positives": len(pos), "negatives": len(neg),
               "recall_strict": rate(pos, "detected_class"), "recall_any_error_or_warning": rate(pos, "any_error_or_warning"),
               "specificity": {"k": sum(1 for r in neg if not r["any_error_or_warning"]), "n": len(neg)}}
    summary["specificity"]["pct"] = round(100 * summary["specificity"]["k"] / max(1, len(neg)), 1)
    summary["specificity"]["ci95"] = wilson(summary["specificity"]["k"], len(neg))
    by_lang, by_class = defaultdict(list), defaultdict(list)
    for r in pos:
        by_lang[r["language"]].append(r)
        by_class[r["class"]].append(r)
    summary["recall_by_language"] = {k: rate(v, "detected_class") for k, v in sorted(by_lang.items())}
    summary["recall_by_class"] = {k: rate(v, "detected_class") for k, v in sorted(by_class.items())}
    neg_by_lang = defaultdict(list)
    for r in neg:
        neg_by_lang[r["language"]].append(r)
    summary["specificity_by_language"] = {k: {"k": sum(1 for r in v if not r["any_error_or_warning"]), "n": len(v)} for k, v in sorted(neg_by_lang.items())}
    rule_hits = defaultdict(int)
    for r in pos:
        for rule in r["class_rules"]:
            rule_hits[rule] += 1
    summary["true_positive_rules"] = dict(sorted(rule_hits.items(), key=lambda kv: -kv[1]))
    summary["missed"] = [{"id": r["id"], "class": r["class"], "language": r["language"], "why": r["why"], "reported": r["found"]} for r in pos if not r["detected_class"]]
    summary["false_alarms"] = [{"id": r["id"], "class": r["class"], "language": r["language"], "why": r["why"],
                                "reported": [f for f in r["found"] if f[1] in ("error", "warning")]} for r in neg if r["any_error_or_warning"]]
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps({"summary": summary, "results": results}, indent=1), encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k not in ("missed", "false_alarms", "true_positive_rules")}, indent=1))
    print("missed:", len(summary["missed"]), "false alarms:", len(summary["false_alarms"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
