"""Score CodeGhost on the OWASP BenchmarkJava (2740 test cases, each marked vulnerable or not).

    git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava
    python -m evaluation.owasp_benchmark BenchmarkJava            # scan + score, writes evaluation/results/owasp_benchmark.{json,md}

Method (the Benchmark's own): a test case counts as *flagged* when CodeGhost reports a finding of the matching category
in that file. TPR = flagged vulnerable cases / vulnerable cases, FPR = flagged safe cases / safe cases, and the
Benchmark score is TPR - FPR (0 = no better than guessing, 1 = perfect). Findings of other categories in a file are
ignored, so a rule cannot earn credit for the wrong class of bug.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Set

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Benchmark category -> CodeGhost rules that are a claim about that kind of bug.
CATEGORY_RULES: Dict[str, Set[str]] = {
    "sqli": {"JAVA_SQL_INJECTION"},
    "cmdi": {"JAVA_COMMAND_EXEC"},
    "crypto": {"JAVA_WEAK_CIPHER"},
    "hash": {"JAVA_WEAK_CRYPTO", "JAVA_WEAK_HASH"},
    "weakrand": {"JAVA_INSECURE_RANDOMNESS", "JAVA_PREDICTABLE_TOKEN"},
    "pathtraver": {"JAVA_PATH_TRAVERSAL"},
    "xss": {"JAVA_XSS_RAW_HTML"},
    "securecookie": {"JAVA_INSECURE_COOKIE"},
    "ldapi": {"JAVA_LDAP_INJECTION"},
    "xpathi": {"JAVA_XPATH_INJECTION"},
    "trustbound": {"JAVA_TRUST_BOUNDARY"},
}


def load_expected(benchmark: Path) -> Dict[str, Dict]:
    files = sorted(benchmark.glob("expectedresults-*.csv"))
    if not files:
        raise SystemExit(f"no expectedresults-*.csv in {benchmark}")
    out: Dict[str, Dict] = {}
    for row in csv.reader(files[-1].read_text(encoding="utf-8").splitlines()):
        if not row or row[0].startswith("#"):
            continue
        out[row[0]] = {"category": row[1], "vulnerable": row[2].strip().lower() == "true", "cwe": row[3]}
    return out


def scan(testcode: Path, out: Path) -> List[dict]:
    from codeghost_core.pipeline import run_fix
    run_fix(str(testcode), str(out), scan_only=True, write_tree=False, use_model=False)
    data = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    return data["findings"] if isinstance(data, dict) else data


def score(expected: Dict[str, Dict], findings: List[dict]) -> Dict:
    rules_by_case: Dict[str, Set[str]] = defaultdict(set)
    for f in findings:
        m = re.search(r"(BenchmarkTest\d+)\.java$", f["file_path"])
        if m:
            rules_by_case[m.group(1)].add(f["rule_id"])
    cats: Dict[str, Dict[str, int]] = defaultdict(lambda: {"tp": 0, "fn": 0, "fp": 0, "tn": 0})
    for case, info in expected.items():
        wanted = CATEGORY_RULES.get(info["category"], set())
        flagged = bool(rules_by_case.get(case, set()) & wanted)
        key = ("tp" if flagged else "fn") if info["vulnerable"] else ("fp" if flagged else "tn")
        cats[info["category"]][key] += 1
    rows = {}
    total = {"tp": 0, "fn": 0, "fp": 0, "tn": 0}
    for cat, c in sorted(cats.items()):
        for k in total:
            total[k] += c[k]
        rows[cat] = _rates(c)
    return {"categories": rows, "overall": _rates(total), "cases": len(expected)}


def _rates(c: Dict[str, int]) -> Dict:
    pos, neg = c["tp"] + c["fn"], c["fp"] + c["tn"]
    tpr = c["tp"] / pos if pos else 0.0
    fpr = c["fp"] / neg if neg else 0.0
    return {**c, "vulnerable": pos, "safe": neg, "tpr": round(tpr, 4), "fpr": round(fpr, 4), "score": round(tpr - fpr, 4)}


def markdown(result: Dict, meta: Dict) -> str:
    lines = [f"# OWASP BenchmarkJava results", "",
             f"CodeGhost {meta['version']} (rules only, no model), {result['cases']} test cases, scanned in {meta['seconds']:.0f} s.",
             "", "| Category | Vulnerable | Safe | TPR | FPR | Score |", "|---|---:|---:|---:|---:|---:|"]
    for cat, r in result["categories"].items():
        lines.append(f"| {cat} | {r['vulnerable']} | {r['safe']} | {r['tpr']:.1%} | {r['fpr']:.1%} | {r['score']:+.2f} |")
    o = result["overall"]
    lines.append(f"| **all** | {o['vulnerable']} | {o['safe']} | {o['tpr']:.1%} | {o['fpr']:.1%} | **{o['score']:+.2f}** |")
    lines += ["", "Score = TPR - FPR (0 is guessing, 1 is perfect). A case is flagged only by a finding of its own category.", ""]
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("benchmark", type=Path, help="folder with a clone of OWASP-Benchmark/BenchmarkJava")
    ap.add_argument("--out", type=Path, default=ROOT / "evaluation" / "results")
    ap.add_argument("--findings", type=Path, help="score an existing findings.json instead of scanning")
    args = ap.parse_args(argv)
    import time
    expected = load_expected(args.benchmark)
    started = time.time()
    if args.findings:
        data = json.loads(args.findings.read_text(encoding="utf-8"))
        findings = data["findings"] if isinstance(data, dict) else data
    else:
        with tempfile.TemporaryDirectory() as tmp:
            findings = scan(args.benchmark, Path(tmp))
    result = score(expected, findings)
    from codeghost_core.cli import _version
    sha = subprocess.run(["git", "-C", str(args.benchmark), "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
    meta = {"version": _version(), "seconds": time.time() - started, "benchmark_commit": sha}
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "owasp_benchmark.json").write_text(json.dumps({**result, "meta": meta}, indent=2), encoding="utf-8")
    md = markdown(result, meta)
    (args.out / "owasp_benchmark.md").write_text(md, encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
