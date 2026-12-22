"""Development check of the C/C++ data-flow analysis on the *dev* part of Juliet C/C++ 1.3.

This script refuses the held-out part: it only reads cases listed in ``juliet-c-cpp/dev.txt`` and skips any case named in
``heldout.txt``. Juliet is synthetic (generated from templates), so these numbers show that the analysis handles the
templates; they are not an independent result and must not be reported as one.

Each case is analysed on its own, with its own headers and the shared ``testcasesupport/io.c`` (Juliet's global
constants live there). A case is a true positive when a mapped finding falls inside a bad function, a false positive when
one falls inside a good function (regions from the ``OMITBAD`` / ``OMITGOOD`` blocks).

    python -m evaluation.juliet_c_dev --data datasets/raw --splits datasets/splits [--cwe 121 --cwe 78] [--max-per-cwe 200]
"""
from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Set

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from codeghost_core.analysis.c_taint import analyze_c_files  # noqa: E402
from evaluation.independent_benchmark import _case_id, _cwe_of, c_regions  # noqa: E402

_MEM = {"C_BUFFER_OVERFLOW", "C_BUFFER_UNDERWRITE", "C_BUFFER_OVERREAD", "C_BUFFER_UNDERREAD", "C_TAINT_BUFFER_ACCESS",
        "C_ALLOC_SIZE"}
# CWE -> rule ids of the C/C++ data-flow analysis (the draft that mapping v2 of the independent benchmark will freeze).
DEV_CWE_RULES: Dict[int, Set[str]] = {
    78: {"C_TAINT_COMMAND_INJECTION"}, 134: {"C_TAINT_FORMAT_STRING"}, 23: {"C_TAINT_PATH_TRAVERSAL"},
    36: {"C_TAINT_PATH_TRAVERSAL"}, 90: {"C_TAINT_LDAP_INJECTION"}, 415: {"C_FLOW_DOUBLE_FREE"},
    416: {"C_FLOW_USE_AFTER_FREE"}, 369: {"C_DIVIDE_BY_ZERO"},
    **{c: _MEM for c in (121, 122, 124, 126, 127, 680, 789)},
}
# The CWEs of the rules added after the CVEfixes held-out run (memory lifetime, NULL, integers). Reported on their own
# (--set new), so the numbers of the earlier rule set stay comparable.
NEW_CWE_RULES: Dict[int, Set[str]] = {
    476: {"C_NULL_DEREFERENCE"}, 690: {"C_NULL_DEREFERENCE"},
    190: {"C_INT_OVERFLOW"}, 191: {"C_INT_UNDERFLOW"},
    **{c: {"C_INT_TRUNCATION"} for c in (194, 195, 196, 197, 681)},
    590: {"C_FLOW_INVALID_FREE"}, 761: {"C_FLOW_INVALID_FREE"}, 762: {"C_FLOW_ALLOC_MISMATCH"},
    562: {"C_FLOW_RETURN_LOCAL"}, 675: {"C_FLOW_RESOURCE_LIFETIME"},
}


ALL_RULES = {**DEV_CWE_RULES, **NEW_CWE_RULES}


def _rates(c: Dict[str, int]) -> Dict:
    v, s = c["tp"] + c["fn"], c["fp"] + c["tn"]
    tpr, fpr = (c["tp"] / v if v else 0.0), (c["fp"] / s if s else 0.0)
    prec = c["tp"] / (c["tp"] + c["fp"]) if c["tp"] + c["fp"] else 0.0
    f1 = 2 * prec * tpr / (prec + tpr) if prec + tpr else 0.0
    return {**c, "tpr": round(tpr, 4), "fpr": round(fpr, 4), "precision": round(prec, 4), "f1": round(f1, 4)}


def run(data: Path, splits: Path, cwes: List[int], max_per_cwe: Optional[int], seed: int = 1) -> Dict:
    base = data / "arichardson_juliet-test-suite-c"
    dev = set((splits / "juliet-c-cpp" / "dev.txt").read_text().split())
    held = set((splits / "juliet-c-cpp" / "heldout.txt").read_text().split())
    io = (base / "testcasesupport" / "io.c").read_text(errors="replace")
    by_case: Dict[str, List[Path]] = defaultdict(list)
    for cwe in cwes:
        for d in (base / "testcases").glob(f"CWE{cwe}_*"):
            for p in d.rglob("*"):
                if p.suffix in (".c", ".cpp", ".h") and p.name.startswith("CWE"):
                    cid = _case_id(p.stem)
                    if cid in dev and cid not in held:
                        by_case[cid].append(p)
    rng = random.Random(seed)
    per_cwe: Dict[str, Dict] = {}
    started = time.time()
    for cwe in cwes:
        cids = sorted(c for c in by_case if _cwe_of(c) == cwe)
        if max_per_cwe and len(cids) > max_per_cwe:
            cids = sorted(rng.sample(cids, max_per_cwe))
        c = {"tp": 0, "fn": 0, "fp": 0, "tn": 0}
        for cid in cids:
            files = {p.name: p.read_text(errors="replace") for p in by_case[cid]}
            reg = {k: c_regions(v) for k, v in files.items() if not k.endswith(".h")}
            files["io.c"] = io
            hit = set()
            for f in analyze_c_files(files):
                if f.rule in ALL_RULES[cwe] and f.file in reg and reg[f.file].get(f.line):
                    hit.add(reg[f.file][f.line])
            c["tp" if "bad" in hit else "fn"] += 1
            c["fp" if "good" in hit else "tn"] += 1
        per_cwe[f"CWE-{cwe}"] = _rates(c)
        print(f"[juliet-c dev] CWE-{cwe}: {per_cwe[f'CWE-{cwe}']}", file=sys.stderr, flush=True)
    total = {k: sum(r[k] for r in per_cwe.values()) for k in ("tp", "fn", "fp", "tn")}
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    return {"dataset": "NIST Juliet C/C++ 1.3 (dev split only; synthetic, not an independent result)",
            "per_cwe": per_cwe, "overall": _rates(total), "max_per_cwe": max_per_cwe, "seed": seed,
            "meta": {"commit": commit, "seconds": round(time.time() - started, 1), "command": " ".join(sys.argv)}}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", type=Path, required=True)
    ap.add_argument("--splits", type=Path, required=True)
    ap.add_argument("--cwe", type=int, action="append", help="CWE number (repeat); default: every mapped CWE")
    ap.add_argument("--max-per-cwe", type=int, help="sample at most N cases per CWE (seeded)")
    ap.add_argument("--set", choices=["v2", "new"], default="v2", help="v2: the CWEs of the earlier rules (default); new: the "
                    "CWEs of the lifetime, NULL and integer rules")
    ap.add_argument("--out", type=Path)
    args = ap.parse_args(argv)
    res = run(args.data, args.splits, args.cwe or sorted(DEV_CWE_RULES if args.set == "v2" else NEW_CWE_RULES), args.max_per_cwe)
    res["set"] = args.set
    text = json.dumps(res, indent=1)
    if args.out:
        args.out.write_text(text, encoding="utf-8")
    print(json.dumps(res["overall"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
