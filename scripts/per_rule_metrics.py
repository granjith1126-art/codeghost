#!/usr/bin/env python3
"""Per-class and per-rule precision, recall and specificity from the self-authored false-negative benchmark results.

    python scripts/per_rule_metrics.py reports/validation/fn-results.json [more result files] --out reports/validation/per-rule-self-authored.json

Reads the stored results (no scan is run). Self-authored cases: see reports/validation/false-negatives.md. For a rule: tp = positive cases of its class where the
rule fired, fp = negative cases of its class where it fired as error or warning; precision = tp / (tp + fp) on these cases only, so it describes
the benchmark, not real code. Recall and specificity are per class (a class can have several rules).
"""
import argparse
import json
from collections import Counter, defaultdict


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("results", nargs="+")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    cls = defaultdict(Counter)
    rule = defaultdict(Counter)
    for path in a.results:
        for r in json.load(open(path))["results"]:
            c = r["class"]
            if r["expected"] == "pos":
                cls[c]["TP" if r["detected_class"] else "FN"] += 1
                for rid, sev in r["found"]:
                    if rid in r["class_rules"]:
                        rule[(c, rid)]["tp"] += 1
            else:
                bad = [rid for rid, sev in r["found"] if sev in ("error", "warning") and rid in r["class_rules"]]
                cls[c]["FP" if bad else "TN"] += 1
                for rid in set(bad):
                    rule[(c, rid)]["fp"] += 1
    out = {"per_class": {}, "per_rule": {}}
    for c, v in sorted(cls.items()):
        d = dict(v)
        if v["TP"] + v["FN"]:
            d["recall"] = round(v["TP"] / (v["TP"] + v["FN"]), 3)
        if v["FP"] + v["TN"]:
            d["specificity"] = round(v["TN"] / (v["FP"] + v["TN"]), 3)
        out["per_class"][c] = d
    for (c, rid), v in sorted(rule.items()):
        d = {"tp": v["tp"], "fp": v["fp"]}
        if v["tp"] + v["fp"]:
            d["precision"] = round(v["tp"] / (v["tp"] + v["fp"]), 3)
        out["per_rule"][f"{c}:{rid}"] = d
    json.dump(out, open(a.out, "w"), indent=1)
    print(len(out["per_class"]), "classes,", len(out["per_rule"]), "rules ->", a.out)


if __name__ == "__main__":
    main()
