"""Snapshot-based defect-prediction dataset (risk model v2).

For a repository we take snapshots every ``step_days``. At each snapshot time
``t`` every product function present in the code becomes one row:

* **features**: computed ONLY from commits before ``t`` (process history) and
  from the function's code at ``t`` (static complexity);
* **label**: 1 if the function is touched by a bug-fix commit in
  ``(t, t + horizon_days]``, else 0.

This is the standard "will this function need a bug fix soon?" set-up from the
defect-prediction literature. Because features look only backwards and labels
only forwards from the same ``t``, rows are leakage-free by construction, and
a chronological split (with a ``horizon_days`` gap) gives an honest backtest.
"""

from __future__ import annotations

import bisect
import hashlib
import logging
import warnings
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

import pandas as pd

from codeghost_core.risk.features import CodeRiskFeatureExtractor
from codeghost_core.risk.history_miner import (
    ChangeEvent,
    GitBlobReader,
    commit_timeline,
    identity_path,
    snapshot_functions,
)

logger = logging.getLogger(__name__)

DAY = 86400.0

CODE_FEATURES = [
    "lines_of_code",
    "num_parameters",
    "max_nesting_depth",
    "num_branches",
    "num_loops",
    "has_exception_handling",
    "cyclomatic_complexity",
]
PROCESS_FEATURES = [
    "fn_changes_90d",
    "fn_changes_365d",
    "fn_changes_total",
    "fn_lines_changed_365d",
    "fn_authors_365d",
    "fn_authors_total",
    "fn_days_since_change",
    "file_changes_365d",
    "file_authors_365d",
    "file_function_count",
]
HISTORY_FEATURES = [
    "fn_fixes_365d",
    "fn_fixes_total",
    "file_fixes_365d",
]
ALL_FEATURES = CODE_FEATURES + PROCESS_FEATURES + HISTORY_FEATURES
RELATIVE_FEATURES = [f"pct_{f}" for f in ALL_FEATURES]
MODEL_FEATURES = ALL_FEATURES + RELATIVE_FEATURES


def add_relative_features(df: pd.DataFrame) -> pd.DataFrame:
    """Add each feature's percentile rank within its (repo, snapshot).

    Raw counts depend on project size and activity ("10 changes" is a lot in
    attrs, little in werkzeug). Percentiles make functions comparable across
    projects, which helps the model generalise to repositories it never saw.
    Uses only rows of the same snapshot, so it adds no future information.
    """
    if df.empty:
        return df
    grouped = df.groupby(["repo", "snapshot_epoch"])
    relative = {f"pct_{f}": grouped[f].rank(pct=True) for f in ALL_FEATURES}
    return pd.concat([df.drop(columns=[c for c in relative if c in df.columns]), pd.DataFrame(relative, index=df.index)], axis=1)
NEVER_CHANGED_DAYS = 3650.0


@dataclass
class _Timeline:
    """Sorted change history of one function or file, with prefix sums."""

    epochs: List[float] = field(default_factory=list)
    authors: List[str] = field(default_factory=list)
    lines_cum: List[int] = field(default_factory=lambda: [0])
    fix_epochs: List[float] = field(default_factory=list)

    def add(self, ev: ChangeEvent) -> None:
        self.epochs.append(ev.epoch)
        self.authors.append(ev.author)
        self.lines_cum.append(self.lines_cum[-1] + ev.lines)
        if ev.is_fix:
            self.fix_epochs.append(ev.epoch)

    def window(self, start: float, end: float) -> Tuple[int, int]:
        """Index range of events with start <= epoch < end."""
        return bisect.bisect_left(self.epochs, start), bisect.bisect_left(self.epochs, end)


def _index_events(events: Sequence[ChangeEvent]) -> Tuple[Dict[Tuple[str, str], _Timeline], Dict[str, _Timeline]]:
    by_fn: Dict[Tuple[str, str], _Timeline] = defaultdict(_Timeline)
    by_file: Dict[str, _Timeline] = defaultdict(_Timeline)
    for ev in sorted(events, key=lambda e: e.epoch):
        by_fn[(ev.file_path, ev.function)].add(ev)
        by_file[ev.file_path].add(ev)
    return by_fn, by_file


def snapshot_times(
    timeline: Sequence[Tuple[str, float]],
    step_days: float,
    horizon_days: float,
    min_history_days: float,
    until: Optional[float] = None,
) -> List[Tuple[str, float]]:
    """Pick (commit sha, snapshot time) every ``step_days``.

    Snapshots start after ``min_history_days`` of history and stop early enough
    that the full label horizon is observable.
    """
    if not timeline:
        return []
    epochs = [t for _, t in timeline]
    first, last = epochs[0], until if until is not None else epochs[-1]
    t = first + min_history_days * DAY
    stop = last - horizon_days * DAY
    picks: List[Tuple[str, float]] = []
    while t <= stop:
        i = bisect.bisect_right(epochs, t) - 1
        if i >= 0:
            picks.append((timeline[i][0], t))
        t += step_days * DAY
    return picks


def function_features(
    key: Tuple[str, str],
    t: float,
    by_fn: Dict[Tuple[str, str], _Timeline],
    by_file: Dict[str, _Timeline],
    file_function_count: int,
) -> Dict[str, float]:
    """Process and history features for one function, using only events before ``t``."""
    fn = by_fn.get(key) or _Timeline()
    fl = by_file.get(key[0]) or _Timeline()

    lo90, hi = fn.window(t - 90 * DAY, t)
    lo365, _ = fn.window(t - 365 * DAY, t)
    flo365, fhi = fl.window(t - 365 * DAY, t)

    last_change = fn.epochs[hi - 1] if hi > 0 else None
    return {
        "fn_changes_90d": float(hi - lo90),
        "fn_changes_365d": float(hi - lo365),
        "fn_changes_total": float(hi),
        "fn_lines_changed_365d": float(fn.lines_cum[hi] - fn.lines_cum[lo365]),
        "fn_authors_365d": float(len(set(fn.authors[lo365:hi]))),
        "fn_authors_total": float(len(set(fn.authors[:hi]))),
        "fn_days_since_change": (t - last_change) / DAY if last_change is not None else NEVER_CHANGED_DAYS,
        "file_changes_365d": float(fhi - flo365),
        "file_authors_365d": float(len(set(fl.authors[flo365:fhi]))),
        "file_function_count": float(file_function_count),
        "fn_fixes_365d": float(bisect.bisect_left(fn.fix_epochs, t) - bisect.bisect_left(fn.fix_epochs, t - 365 * DAY)),
        "fn_fixes_total": float(bisect.bisect_left(fn.fix_epochs, t)),
        "file_fixes_365d": float(bisect.bisect_left(fl.fix_epochs, t) - bisect.bisect_left(fl.fix_epochs, t - 365 * DAY)),
    }


def future_fix_label(key: Tuple[str, str], t: float, horizon_days: float, by_fn: Dict[Tuple[str, str], _Timeline]) -> int:
    """1 if a bug-fix commit touches the function in (t, t + horizon]."""
    fn = by_fn.get(key)
    if not fn:
        return 0
    lo = bisect.bisect_right(fn.fix_epochs, t)
    hi = bisect.bisect_right(fn.fix_epochs, t + horizon_days * DAY)
    return int(hi > lo)


class SnapshotDatasetBuilder:
    """Builds the v2 risk dataset for one repository."""

    def __init__(self, horizon_days: float = 180, step_days: float = 90, min_history_days: float = 365):
        self.horizon_days = horizon_days
        self.step_days = step_days
        self.min_history_days = min_history_days
        self._code = CodeRiskFeatureExtractor()
        self._code_cache: Dict[str, Dict[str, float]] = {}

    def _code_features(self, code: str) -> Dict[str, float]:
        h = hashlib.sha1(code.encode("utf-8", "replace")).hexdigest()
        feats = self._code_cache.get(h)
        if feats is None:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                all_feats = self._code._compute_code_features(code, "python")
            feats = {k: all_feats[k] for k in CODE_FEATURES}
            self._code_cache[h] = feats
        return feats

    def rows_at(
        self,
        repo: Path,
        repo_name: str,
        sha: str,
        t: float,
        by_fn: Dict[Tuple[str, str], _Timeline],
        by_file: Dict[str, _Timeline],
        blobs: GitBlobReader,
        with_labels: bool = True,
    ) -> List[Dict[str, object]]:
        funcs = snapshot_functions(repo, sha, blobs)
        per_file: Dict[str, int] = defaultdict(int)
        for path, _ in funcs:
            per_file[identity_path(path)] += 1
        rows: List[Dict[str, object]] = []
        for path, span in funcs:
            key = (identity_path(path), span.qualname)
            row: Dict[str, object] = {
                "repo": repo_name,
                "snapshot_sha": sha,
                "snapshot_epoch": t,
                "file_path": path,
                "function": span.qualname,
                "start_line": span.start,
                "end_line": span.end,
            }
            row.update(self._code_features(span.code))
            row.update(function_features(key, t, by_fn, by_file, per_file[key[0]]))
            if with_labels:
                row["label"] = future_fix_label(key, t, self.horizon_days, by_fn)
            rows.append(row)
        return rows

    def build(self, repo: Path, repo_name: str, events: Sequence[ChangeEvent]) -> pd.DataFrame:
        repo = Path(repo)
        by_fn, by_file = _index_events(events)
        picks = snapshot_times(commit_timeline(repo), self.step_days, self.horizon_days, self.min_history_days)
        rows: List[Dict[str, object]] = []
        with GitBlobReader(repo) as blobs:
            for sha, t in picks:
                rows.extend(self.rows_at(repo, repo_name, sha, t, by_fn, by_file, blobs))
        df = add_relative_features(pd.DataFrame(rows))
        logger.info(
            "%s: %d snapshots, %d rows, positive rate %.3f",
            repo_name, len(picks), len(df), float(df["label"].mean()) if len(df) else 0.0,
        )
        return df

    def build_head(self, repo: Path, repo_name: str, events: Sequence[ChangeEvent]) -> pd.DataFrame:
        """Unlabelled rows for the current HEAD, for scoring today's code."""
        repo = Path(repo)
        by_fn, by_file = _index_events(events)
        sha, t = commit_timeline(repo)[-1]
        with GitBlobReader(repo) as blobs:
            rows = self.rows_at(repo, repo_name, sha, t + 1.0, by_fn, by_file, blobs, with_labels=False)
        return add_relative_features(pd.DataFrame(rows))
