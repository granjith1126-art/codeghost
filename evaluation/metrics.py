"""Confusion-matrix metrics shared by the benchmark harnesses.

``python -m evaluation.metrics <result.json> ...`` adds MCC next to every tp/fp/fn/tn block of stored results, from
the stored counts only: no case is rescored, so held-out results stay scored once.
"""
from __future__ import annotations

import json
import math
import sys
from typing import Any, Optional


def mcc(tp: int, fp: int, fn: int, tn: int) -> Optional[float]:
    """Matthews correlation coefficient, or None when a row or column of the matrix is empty (undefined)."""
    den = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    if den == 0:
        return None
    return round((tp * tn - fp * fn) / math.sqrt(den), 4)


def annotate(obj: Any) -> int:
    """Add "mcc" to every dict that holds tp/fp/fn/tn counts; returns how many were annotated."""
    n = 0
    if isinstance(obj, dict):
        if all(isinstance(obj.get(k), int) for k in ("tp", "fp", "fn", "tn")):
            obj["mcc"] = mcc(obj["tp"], obj["fp"], obj["fn"], obj["tn"])
            n += 1
        for v in obj.values():
            n += annotate(v)
    elif isinstance(obj, list):
        for v in obj:
            n += annotate(v)
    return n


def main(paths) -> None:
    for p in paths:
        data = json.load(open(p, encoding="utf-8"))
        n = annotate(data)
        json.dump(data, open(p, "w", encoding="utf-8"), indent=2)
        print(f"{p}: MCC added to {n} confusion matrices")


if __name__ == "__main__":
    main(sys.argv[1:])
