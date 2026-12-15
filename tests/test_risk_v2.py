"""Tests for risk model v2: history mining, snapshot labels/features, metrics, scoring."""

import os
import subprocess
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from codeghost_core.risk.history_miner import (
    extract_function_spans,
    functions_touching,
    is_product_python_file,
    mine_change_events,
)
from codeghost_core.risk.snapshot_dataset import DAY, SnapshotDatasetBuilder, add_relative_features, snapshot_times
from codeghost_core.risk.v2_model import RiskModelV2, recall_at_effort, temporal_split

T0 = 1_600_000_000  # 2020-09-13


def _commit(repo: Path, files: dict, message: str, epoch: int, author: str = "a@x.io") -> None:
    for name, text in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    env = {**os.environ, "GIT_AUTHOR_DATE": f"{epoch} +0000", "GIT_COMMITTER_DATE": f"{epoch} +0000",
           "GIT_AUTHOR_EMAIL": author, "GIT_COMMITTER_EMAIL": author,
           "GIT_AUTHOR_NAME": "t", "GIT_COMMITTER_NAME": "t"}
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, env=env)
    subprocess.run(["git", "-C", str(repo), "commit", "-qm", message], check=True, env=env)


V1 = "def parse(s):\n    return s.split(':')\n\n\ndef stable(x):\n    return x\n"
V2 = "def parse(s):\n    host, _, port = s.partition(':')\n    return host, port\n\n\ndef stable(x):\n    return x\n"
V3 = "def parse(s):\n    host, _, port = s.rpartition(':')\n    return host, port\n\n\ndef stable(x):\n    return x\n"


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "proj"
    r.mkdir()
    subprocess.run(["git", "init", "-q", str(r)], check=True)
    _commit(r, {"pkg/net.py": V1, "tests/test_net.py": "def test_x():\n    pass\n"}, "initial", T0)
    _commit(r, {"pkg/net.py": V2}, "feat: support ports", T0 + 200 * int(DAY), author="b@x.io")
    _commit(r, {"pkg/net.py": V3}, "Fix crash parsing IPv6 hosts (fixes #12)", T0 + 500 * int(DAY))
    _commit(r, {"pkg/other.py": "def z():\n    return 1\n"}, "add other", T0 + 800 * int(DAY))
    return r


def test_product_file_filter():
    assert is_product_python_file("src/pkg/net.py")
    assert not is_product_python_file("tests/test_net.py")
    assert not is_product_python_file("pkg/testsuite/helpers.py")
    assert not is_product_python_file("docs/conf.py")
    assert not is_product_python_file("README.md")


def test_function_spans_fold_nested_and_qualify_methods():
    src = "class A:\n    def m(self):\n        def inner():\n            pass\n        return 1\n\ndef f():\n    pass\n"
    spans = {s.qualname: (s.start, s.end) for s in extract_function_spans(src)}
    assert spans == {"A.m": (2, 5), "f": (7, 8)}
    assert extract_function_spans("print 'py2'") == []


def test_functions_touching_maps_line_ranges():
    spans = extract_function_spans(V2)
    assert functions_touching(spans, [(2, 2)]) == {"parse": 1}
    assert functions_touching(spans, [(1, 7)]) == {"parse": 3, "stable": 2}
    assert functions_touching(spans, [(4, 4)]) == {}  # blank line between functions


def test_mining_attributes_changes_and_fixes(repo):
    events = mine_change_events(repo)
    assert [(e.function, e.is_fix) for e in events] == [("parse", False), ("parse", True)]
    assert events[0].author == "b@x.io"
    assert all(e.file_path == "pkg/net.py" for e in events)  # tests/ excluded


def test_snapshot_labels_look_forward_and_features_look_back(repo):
    events = mine_change_events(repo)
    builder = SnapshotDatasetBuilder(horizon_days=180, step_days=100, min_history_days=100)
    df = builder.build(repo, "proj", events)
    parse = df[df["function"] == "parse"].set_index("snapshot_epoch").sort_index()

    fix_time = T0 + 500 * DAY
    for t, row in parse.iterrows():
        expected = int(t < fix_time <= t + 180 * DAY)
        assert row["label"] == expected, f"snapshot at day {(t - T0) / DAY:.0f}"
        assert row["fn_fixes_total"] == float(fix_time < t)
        assert row["fn_changes_total"] == float(T0 + 200 * DAY < t) + float(fix_time < t)
    assert parse["label"].sum() >= 1
    assert (df[df["function"] == "stable"]["label"] == 0).all()


def test_snapshot_times_leave_room_for_label_horizon():
    timeline = [("a", 0.0), ("b", 1000 * DAY)]
    picks = snapshot_times(timeline, step_days=100, horizon_days=180, min_history_days=365)
    assert picks[0][1] == 365 * DAY
    assert all(t + 180 * DAY <= 1000 * DAY for _, t in picks)


def test_relative_features_are_per_snapshot():
    df = pd.DataFrame({"repo": ["r"] * 4, "snapshot_epoch": [1, 1, 2, 2], "lines_of_code": [10, 20, 5, 1]})
    for col in ["num_parameters", "max_nesting_depth", "num_branches", "num_loops", "has_exception_handling",
                "cyclomatic_complexity", "fn_changes_90d", "fn_changes_365d", "fn_changes_total",
                "fn_lines_changed_365d", "fn_authors_365d", "fn_authors_total", "fn_days_since_change",
                "file_changes_365d", "file_authors_365d", "file_function_count", "fn_fixes_365d",
                "fn_fixes_total", "file_fixes_365d"]:
        df[col] = 0
    out = add_relative_features(df)
    assert out["pct_lines_of_code"].tolist() == [0.5, 1.0, 1.0, 0.5]


def test_temporal_split_keeps_horizon_gap():
    rows = [{"repo": "r", "snapshot_epoch": float(i * 90 * DAY), "label": 0} for i in range(12)]
    train, test = temporal_split(pd.DataFrame(rows), horizon_days=180)
    assert train["snapshot_epoch"].max() + 180 * DAY <= test["snapshot_epoch"].min()


def test_recall_at_effort_prefers_dense_risk():
    y = np.array([1, 0, 0, 1])
    loc = np.array([10.0, 70.0, 10.0, 10.0])
    score = np.array([0.5, 0.9, 0.1, 0.4])
    # per-line order: idx0 (0.05), idx3 (0.04), idx2 (0.01), idx1 (0.013)
    assert recall_at_effort(y, score, loc, effort=0.20) == 1.0


def test_model_trains_and_explains():
    rng = np.random.default_rng(0)
    n = 600
    df = pd.DataFrame({"repo": ["r"] * n, "snapshot_epoch": np.repeat(np.arange(6), 100).astype(float)})
    from codeghost_core.risk.snapshot_dataset import ALL_FEATURES
    for f in ALL_FEATURES:
        df[f] = rng.poisson(2, n).astype(float)
    df["fn_fixes_total"] = rng.poisson(1, n).astype(float)
    df["label"] = (df["fn_fixes_total"] + rng.normal(0, 0.5, n) > 2).astype(int)
    df = add_relative_features(df)
    model = RiskModelV2.train(df)
    p = model.predict_proba(df)
    assert p[df["label"] == 1].mean() > p[df["label"] == 0].mean()
    top = df.loc[p.argmax()]
    reasons = model.explain_row(top)
    assert reasons and reasons[0]["feature"] == "fn_fixes_total"


def test_pr_review_scores_only_changed_functions(repo):
    from codeghost_core.risk.pr_review import COMMENT_MARKER, changed_line_ranges, render_markdown, review_change

    base = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    _commit(repo, {"pkg/net.py": V3.replace("return x\n", "return x + 0\n")}, "tweak stable", T0 + 900 * int(DAY))
    assert changed_line_ranges(repo, base) == {"pkg/net.py": [(7, 7)]}

    results = review_change(repo, base)
    assert [r.risk.function for r in results] == ["stable"]
    md = render_markdown(results, "https://github.com/o/r", "abc123")
    assert md.startswith(COMMENT_MARKER)
    assert "[`stable`](https://github.com/o/r/blob/abc123/pkg/net.py#L6-L7)" in md
    assert "No product Python functions" in render_markdown([])


def test_constant_scores_rank_like_random():
    rng = np.random.default_rng(1)
    y = np.zeros(10_000, dtype=int)
    y[:500] = 1  # positives first in row order: a stable sort would "find" them all
    loc = rng.integers(1, 50, 10_000).astype(float)
    r = recall_at_effort(y, np.ones(10_000), loc, effort=0.20)
    # Constant risk per function = smallest functions first (~40% of functions fit
    # in 20% of the lines); without random tie-breaking row order would give ~100%.
    shuffled = recall_at_effort(rng.permutation(y), np.ones(10_000), loc, effort=0.20)
    assert r < 0.6 and abs(r - shuffled) < 0.1
