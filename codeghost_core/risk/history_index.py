"""Time-aware index of historical bug fixes.

Answers "how many bug fixes touched this function / file BEFORE time t?".
Every lookup is strictly bounded by ``before_epoch`` so a training example can
never see bug fixes that happened after it (no future leakage).
"""

from __future__ import annotations

import bisect
from collections import defaultdict
from typing import Dict, Iterable, List, Tuple

from codeghost_core.risk.schemas import RiskExample


class HistoricalBugIndex:
    """Sorted per-function and per-file timelines of bug-fix events."""

    def __init__(self) -> None:
        self._by_function: Dict[Tuple[str, str], List[float]] = defaultdict(list)
        self._by_file: Dict[str, List[float]] = defaultdict(list)
        self._sorted = True

    def add(self, file_path: str, function_name: str, epoch: float) -> None:
        self._by_function[(file_path, function_name)].append(float(epoch))
        self._by_file[file_path].append(float(epoch))
        self._sorted = False

    @classmethod
    def from_examples(cls, examples: Iterable[RiskExample]) -> "HistoricalBugIndex":
        """Build from positive (label=1) examples; each one is a bug-fix event."""
        index = cls()
        for ex in examples:
            if ex.label == 1:
                index.add(ex.file_path, ex.function_name, ex.timestamp_epoch)
        return index

    def _ensure_sorted(self) -> None:
        if not self._sorted:
            for times in self._by_function.values():
                times.sort()
            for times in self._by_file.values():
                times.sort()
            self._sorted = True

    def counts(self, file_path: str, function_name: str, before_epoch: float) -> Tuple[int, int]:
        """Return (function_bug_count, file_bug_count) strictly before ``before_epoch``."""
        self._ensure_sorted()
        fn_times = self._by_function.get((file_path, function_name), [])
        file_times = self._by_file.get(file_path, [])
        return (
            bisect.bisect_left(fn_times, before_epoch),
            bisect.bisect_left(file_times, before_epoch),
        )
