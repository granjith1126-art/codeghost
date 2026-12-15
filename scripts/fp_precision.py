"""Precision table (with 95% Wilson intervals) from reports/validation/fp-labels.json.

    python scripts/fp_precision.py            # prints markdown tables
"""
import json, math, sys
from collections import defaultdict
from pathlib import Path

def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))

def row(name, n, c, a):
    lo, hi = wilson(c, n); alo, ahi = wilson(a, n)
    return f"| {name} | {n} | {c} | {100*c/n:.0f}% ({100*lo:.0f}-{100*hi:.0f}) | {a} | {100*a/n:.0f}% ({100*alo:.0f}-{100*ahi:.0f}) |"

def main(path=None):
    path = Path(path or Path(__file__).resolve().parent.parent / "reports/validation/fp-labels.json")
    data = json.loads(path.read_text())["labels"]
    head = "| {} | sampled | condition true | precision (95% CI) | actionable | actionable precision (95% CI) |\n|---|---|---|---|---|---|"
    out = [head.format("rule")]
    for r in sorted(data, key=lambda r: (r["language"], r["rule"])):
        out.append(row(f'{r["rule"]} ({r["language"]})', r["sampled"], r["condition_true"], r["actionable"]))
    by = defaultdict(lambda: [0, 0, 0])
    for r in data:
        for i, k in enumerate(("sampled", "condition_true", "actionable")):
            by[r["language"]][i] += r[k]
    out += ["", head.format("language")]
    for lang, (n, c, a) in sorted(by.items()):
        out.append(row(lang, n, c, a))
    n = sum(v[0] for v in by.values()); c = sum(v[1] for v in by.values()); a = sum(v[2] for v in by.values())
    out.append(row("**all rules (sample)**", n, c, a))
    print("\n".join(out))

if __name__ == "__main__":
    main(*sys.argv[1:2])
