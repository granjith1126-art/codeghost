#!/usr/bin/env python3
"""Second independent evaluation: CodeQL's labelled query tests. RUN ONCE after rule development; never tune against it.

    python scripts/run_external_codeql.py <codeql checkout> --out reports/validation/external-codeql.json

Mapping and labelling rules: benchmarks/external/mapping_codeql.py (written before the rules). Reads files only.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from benchmarks.external.mapping_codeql import LANG_DIR, LANG_EXT, WINDOW, cwe_class, label   # noqa: E402
from benchmarks.false_negatives.classes import CLASSES                                          # noqa: E402
from run_external_benchmark import commit, rates, scan_all                                      # noqa: E402


def collect(root: Path):
    sites = []
    for lang, rel_dir in LANG_DIR.items():
        base = root / rel_dir
        for dp, _, fs in os.walk(base):
            for f in sorted(fs):
                if not f.endswith(LANG_EXT[lang]):
                    continue
                path = Path(dp) / f
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                lines = text.split("\n")
                marks = []
                for i, ln in enumerate(lines):
                    kind = label(ln)
                    if kind is None:
                        continue
                    target = i + 1
                    if ln.lstrip().startswith(("//", "#", "/*", "*")):          # a comment on its own line labels the next code line
                        j = i + 1
                        while j < len(lines) and (not lines[j].strip() or lines[j].lstrip().startswith(("//", "#", "/*", "*"))):
                            j += 1
                        target = j + 1
                    marks.append((target, kind))
                if marks:
                    rel = path.relative_to(root)
                    cls, cwe = cwe_class(rel.parts)
                    sites.append((lang, str(rel), text, marks, cls, cwe))
    return sites


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    root = Path(a.root)
    sites = collect(root)
    found_all = scan_all([(Path(rel).suffix, text) for _, rel, text, _, _, _ in sites])
    per_cls = defaultdict(Counter)
    per_lang = defaultdict(Counter)
    per_rule = defaultdict(Counter)
    per_cwe = defaultdict(Counter)
    unmapped = Counter()
    missed = defaultdict(list)
    for n, (lang, rel, text, marks, cls, cwe) in enumerate(sites):
        found = found_all.get(n, [])
        for line, kind in marks:
            if kind == "skip":
                continue
            if cls is None:
                if kind == "pos":
                    unmapped[(lang, f"CWE-{cwe}")] += 1
                    per_lang[lang]["unmapped_pos"] += 1
                continue
            accepted = CLASSES[cls]
            hits = [(r, s) for r, s, l in found if r in accepted and line + WINDOW[0] <= l <= line + WINDOW[1]]
            if kind == "pos":
                key = "TP" if hits else "FN"
                for c in (per_cls[cls], per_lang[lang], per_cwe[f"CWE-{cwe} {cls}"]):
                    c[key] += 1
                    if any(r in accepted for r, _, _ in found):
                        c["file_level_hit"] += 1
                for r, _ in set(hits):
                    per_rule[(cls, r)]["tp"] += 1
                if not hits and len(missed[cls]) < 6:
                    missed[cls].append(f"{rel}:{line}")
            elif kind == "neg":
                bad = [(r, s) for r, s, l in found if r in accepted and s in ("error", "warning") and line + WINDOW[0] <= l <= line + WINDOW[1]]
                key = "FP" if bad else "TN"
                for c in (per_cls[cls], per_lang[lang], per_cwe[f"CWE-{cwe} {cls}"]):
                    c[key] += 1
                for r, _ in set(bad):
                    per_rule[(cls, r)]["fp"] += 1
    total = Counter()
    for c in per_cls.values():
        total.update(c)
    unm = sum(unmapped.values())
    res = {"dataset": "CodeQL query tests (javascript, python, java, go; security directories)", "commit": commit(root),
           "overall_mapped": rates(total), "positives_without_a_codeghost_class": unm,
           "overall_recall_including_unmapped": round(total["TP"] / (total["TP"] + total["FN"] + unm), 3) if total["TP"] + total["FN"] + unm else None,
           "per_class": {k: rates(v) for k, v in sorted(per_cls.items())},
           "per_language": {k: {**rates(v), "unmapped_positives": v["unmapped_pos"]} for k, v in sorted(per_lang.items())},
           "per_cwe": {k: rates(v) for k, v in sorted(per_cwe.items())},
           "per_rule": {f"{k[0]}:{k[1]}": {**dict(v), "precision_on_labelled_sites": round(v["tp"] / (v["tp"] + v["fp"]), 3) if v["tp"] + v["fp"] else None}
                        for k, v in sorted(per_rule.items())},
           "top_unmapped_cwes": [[f"{k[0]}/{k[1]}", n] for k, n in unmapped.most_common(20)],
           "example_missed": dict(missed)}
    Path(a.out).write_text(json.dumps(res, indent=1), encoding="utf-8")
    print(json.dumps({k: v for k, v in res.items() if k.startswith("overall")}, indent=1))


if __name__ == "__main__":
    main()
