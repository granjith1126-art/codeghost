#!/usr/bin/env python3
"""Measure CodeGhost against an independently labelled dataset (Semgrep's rule tests).

OWASP BenchmarkJava is NOT run here: it was used while the analyzer was written, so it is a development set (evaluation/owasp_benchmark.py).

    python scripts/run_external_benchmark.py semgrep <semgrep-rules dir> --out reports/validation/external-semgrep.json

Neither dataset is copied into this repository. Mappings: benchmarks/external/mapping.py (pre-registered). Reads files only.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from benchmarks.external.mapping import LANG_EXT, SEMGREP_CLASS, WINDOW, partition, semgrep_class    # noqa: E402
from benchmarks.false_negatives.classes import CLASSES                              # noqa: E402


def commit(path: Path) -> str:
    try:
        return subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    except Exception:
        return "unknown"


def wilson(k: int, n: int, z: float = 1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / d
    return (round(max(0, c - h), 3), round(min(1, c + h), 3))


def scan_all(files):
    """Run the whole scan pipeline (line rules, taint analysis, language rules) on neutral copies, one file per case."""
    import shutil
    import tempfile
    from codeghost_core.pipeline import run_fix
    work = Path(tempfile.mkdtemp(prefix="cg_ext_"))
    src, out = work / "src", work / "out"
    src.mkdir()
    for n, (ext, text) in enumerate(files):
        (src / f"case{n}{ext}").write_text(text, encoding="utf-8")
    run_fix(str(src), str(out), scan_only=True, write_tree=False, use_model=False)
    data = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    data = data["findings"] if isinstance(data, dict) else data
    by_case = defaultdict(list)
    for f in data:
        m = re.match(r"case(\d+)\.", Path(f["file_path"]).name)
        if m:
            by_case[int(m.group(1))].append((f["rule_id"], f["severity"], int(f.get("line") or 0)))
    shutil.rmtree(work, ignore_errors=True)
    return by_case


def semgrep(root: Path):
    rx = re.compile(r"(?:#|//|/\*|<!--)\s*(ruleid|ok):\s*([\w.\-]+)")
    sites = []
    for lang, exts in LANG_EXT.items():
        for dp, _, fs in os.walk(root / lang):
            for f in sorted(fs):
                if not f.endswith(exts):
                    continue
                path = Path(dp) / f
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                lines = text.split("\n")
                marks = []
                for i, ln in enumerate(lines):
                    m = rx.search(ln)
                    if m:
                        marks.append((i + 2, m.group(1), m.group(2).split(".")[-1]))      # the labelled code is the next line (1-based)
                if marks:
                    sites.append((lang, str(path.relative_to(root)), text, marks))
    per_cls = defaultdict(lambda: Counter())
    per_rule = defaultdict(lambda: Counter())
    per_lang = defaultdict(lambda: Counter())
    unmapped = Counter()
    by_semgrep_rule = defaultdict(lambda: Counter())
    per_part = defaultdict(lambda: Counter())
    missed = defaultdict(list)
    all_found = scan_all([(Path(rel).suffix, text) for _, rel, text, _ in sites])
    for n, (lang, rel, text, marks) in enumerate(sites):
        found = all_found.get(n, [])
        for line, kind, rid in marks:
            cls = semgrep_class(rid)
            if cls is None:
                if kind == "ruleid":
                    unmapped[(lang, rid)] += 1
                    per_lang[lang]["unmapped_pos"] += 1
                continue
            accepted = CLASSES[cls]
            hits = [(r, s) for r, s, l in found if r in accepted and line + WINDOW[0] <= l <= line + WINDOW[1]]
            if kind == "ruleid":
                by_semgrep_rule[(lang, rid)]["TP" if hits else "FN"] += 1
                per_part[partition(lang, rid)]["TP" if hits else "FN"] += 1
                per_cls[cls]["TP" if hits else "FN"] += 1
                per_lang[lang]["TP" if hits else "FN"] += 1
                if any(r in accepted for r, _, _ in found):             # sensitivity only: the class was reported somewhere in the file
                    per_cls[cls]["file_level_hit"] += 1
                    per_lang[lang]["file_level_hit"] += 1
                for r, _ in set(hits):
                    per_rule[(cls, r)]["tp"] += 1
                if not hits and len(missed[cls]) < 6:
                    missed[cls].append(f"{rel}:{line}")
            else:
                near_positive = {l2 for l2, k2, r2 in marks if k2 == "ruleid" and semgrep_class(r2) == cls}      # pre-registered: a finding that
                bad = [(r, s) for r, s, l in found if r in accepted and s in ("error", "warning")                  # belongs to a labelled positive
                       and line + WINDOW[0] <= l <= line + WINDOW[1]                                                 # does not count against a
                       and not any(p + WINDOW[0] <= l <= p + WINDOW[1] for p in near_positive)]                     # neighbouring `ok` line
                per_cls[cls]["FP" if bad else "TN"] += 1
                by_semgrep_rule[(lang, rid)]["FP" if bad else "TN"] += 1
                per_part[partition(lang, rid)]["FP" if bad else "TN"] += 1
                per_lang[lang]["FP" if bad else "TN"] += 1
                for r, _ in set(bad):
                    per_rule[(cls, r)]["fp"] += 1
    return per_cls, per_rule, per_lang, unmapped, missed, by_semgrep_rule, per_part


def rates(c):
    tp, fn, fp, tn = c["TP"], c["FN"], c["FP"], c["TN"]
    out = {"TP": tp, "FN": fn, "FP": fp, "TN": tn}
    if c["file_level_hit"] or tp + fn:
        out["file_level_recall_upper_bound"] = round((c["file_level_hit"]) / (tp + fn), 3) if tp + fn else None
    if tp + fn:
        out["recall"] = round(tp / (tp + fn), 3)
        out["recall_ci95"] = wilson(tp, tp + fn)
    if fp + tn:
        out["specificity"] = round(tn / (fp + tn), 3)
    if tp + fp:
        out["precision_on_labelled_sites"] = round(tp / (tp + fp), 3)
    if tp + fn and fp + tn:
        out["youden"] = round(tp / (tp + fn) - fp / (fp + tn), 3)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset", choices=["semgrep"])
    ap.add_argument("root")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    root = Path(a.root)
    if True:
        per_cls, per_rule, per_lang, unmapped, missed, by_semgrep_rule, per_part = semgrep(root)
        total = Counter()
        for c in per_cls.values():
            total.update(c)
        unm = sum(unmapped.values())
        res = {"dataset": "Semgrep rule tests (python, javascript, typescript, java, go, php, c)", "commit": commit(root),
               "overall_mapped": rates(total), "positives_without_a_codeghost_class": unm,
               "overall_recall_including_unmapped": round(total["TP"] / (total["TP"] + total["FN"] + unm), 3),
               "per_class": {k: rates(v) for k, v in sorted(per_cls.items())},
               "per_language": {k: {**rates(v), "unmapped_positives": v["unmapped_pos"]} for k, v in sorted(per_lang.items())},
               "per_rule": {f"{k[0]}:{k[1]}": {**dict(v), "precision_on_labelled_sites": round(v["tp"] / (v["tp"] + v["fp"]), 3) if v["tp"] + v["fp"] else None}
                            for k, v in sorted(per_rule.items())},
               "top_unmapped_semgrep_rules": [[f"{k[0]}/{k[1]}", n] for k, n in unmapped.most_common(25)],
               "per_semgrep_rule": {f"{k[0]}/{k[1]}": dict(v) for k, v in sorted(by_semgrep_rule.items())},
               "per_partition": {k: rates(v) for k, v in sorted(per_part.items())},
               "example_missed": dict(missed)}
    Path(a.out).write_text(json.dumps(res, indent=1), encoding="utf-8")
    print(json.dumps({k: v for k, v in res.items() if k.startswith("overall")}, indent=1))


if __name__ == "__main__":
    main()
