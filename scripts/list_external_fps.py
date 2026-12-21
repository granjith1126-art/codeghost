#!/usr/bin/env python3
"""List every false-positive site of the Semgrep external benchmark in the DEV partition, one JSON object per line.

    python scripts/list_external_fps.py <semgrep-rules dir> > fps.jsonl

Held-out sites are never listed (only counted), so the held-out partition stays unseen while false positives are
investigated. Same matching rules as scripts/run_external_benchmark.py (WINDOW, near-positive exclusion).
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from benchmarks.external.mapping import WINDOW, partition, semgrep_class  # noqa: E402
from benchmarks.false_negatives.classes import CLASSES  # noqa: E402
from scripts.run_external_benchmark import scan_all  # noqa: E402


def main() -> int:
    root = Path(sys.argv[1])
    import scripts.run_external_benchmark as reb
    rx = re.compile(r"(?:#|//|/\*|<!--)\s*(ruleid|ok):\s*([\w.\-]+)")
    sites = []
    import os
    for lang, exts in reb.LANG_EXT.items():
        for dp, _, fs in os.walk(root / lang):
            for f in sorted(fs):
                if not f.endswith(exts):
                    continue
                path = Path(dp) / f
                text = path.read_text(encoding="utf-8", errors="replace")
                lines = text.split("\n")
                marks = [(i + 2, m.group(1), m.group(2).split(".")[-1]) for i, ln in enumerate(lines) if (m := rx.search(ln))]
                if marks:
                    sites.append((lang, str(path.relative_to(root)), text, marks))
    found_all = scan_all([(Path(rel).suffix, text) for _, rel, text, _ in sites])
    heldout_fp = 0
    for n, (lang, rel, text, marks) in enumerate(sites):
        found = found_all.get(n, [])
        lines = text.split("\n")
        for line, kind, rid in marks:
            cls = semgrep_class(rid)
            if cls is None or kind != "ok":
                continue
            near = {l2 for l2, k2, r2 in marks if k2 == "ruleid" and semgrep_class(r2) == cls}
            bad = sorted({r for r, s, l in found if r in CLASSES[cls] and s in ("error", "warning")
                          and line + WINDOW[0] <= l <= line + WINDOW[1]
                          and not any(p + WINDOW[0] <= l <= p + WINDOW[1] for p in near)})
            if not bad:
                continue
            if partition(lang, rid) != "dev":
                heldout_fp += 1
                continue
            print(json.dumps({"file": rel, "line": line, "class": cls, "semgrep_rule": rid, "codeghost_rules": bad,
                              "code": lines[line - 1].strip()[:160] if line - 1 < len(lines) else ""}))
    print(json.dumps({"heldout_fp_count_only": heldout_fp}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
