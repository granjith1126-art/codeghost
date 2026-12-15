"""Regression tests for the risk-dataset integrity bugs fixed in risk model v2.

1. Identical code must never appear with both labels.
2. Negatives must carry a real snapshot timestamp (no borrowed timestamps).
3. History features may only count bug fixes strictly in the past.
"""

import pytest

from codeghost_core.models.schemas import CodeUnit
from codeghost_core.risk.dataset_builder import RiskDatasetBuilder, find_label_conflicts
from codeghost_core.risk.features import CodeRiskFeatureExtractor
from codeghost_core.risk.history_index import HistoricalBugIndex
from codeghost_core.risk.schemas import RiskExample

BUGGY = "def parse(s):\n    host, _, port = s.partition(':')\n    return host, int(port)\n"


def _pos(epoch: float, fn: str = "parse", path: str = "net.py", code: str = BUGGY) -> RiskExample:
    return RiskExample(
        example_id=f"pos-{fn}-{epoch}",
        repository="repo",
        commit_sha=f"sha{int(epoch)}",
        function_name=fn,
        file_path=path,
        language="python",
        code=code,
        timestamp="2024-01-01T00:00:00+00:00",
        timestamp_epoch=epoch,
        label=1,
        label_rationale="test",
    )


def _write_units(path, units):
    with open(path, "w", encoding="utf-8") as f:
        for u in units:
            f.write(u.model_dump_json() + "\n")


def _unit(name: str, code: str, file_path: str = "other.py") -> CodeUnit:
    return CodeUnit(
        repository="repo",
        commit_hash="headsha",
        file_path=file_path,
        unit_type="function",
        name=name,
        start_line=1,
        end_line=4,
        source_code=code,
        language="python",
    )


def test_negatives_never_duplicate_buggy_code(tmp_path):
    positives = [_pos(100.0)]
    units = tmp_path / "units.jsonl"
    # Same code as the buggy positive but under another name: must be skipped.
    _write_units(units, [_unit("copy_of_parse", BUGGY), _unit("ok", "def ok(x):\n    y = x + 1\n    return y\n")])

    negatives = RiskDatasetBuilder().build_negative_examples(
        positives, units_path=units, target_count=5, snapshot_timestamp="2024-06-01T00:00:00+00:00"
    )
    assert [n.function_name for n in negatives] == ["ok"]
    assert find_label_conflicts(positives + negatives) == []


def test_no_padding_with_buggy_code_when_short_of_negatives():
    positives = [_pos(100.0), _pos(200.0, fn="other")]
    negatives = RiskDatasetBuilder().build_negative_examples(positives, units_path=None, target_count=2)
    assert negatives == []


def test_negatives_require_real_snapshot_timestamp(tmp_path):
    units = tmp_path / "units.jsonl"
    _write_units(units, [_unit("ok", "def ok(x):\n    y = x\n    return y\n")])
    with pytest.raises(ValueError):
        RiskDatasetBuilder().build_negative_examples([_pos(1.0)], units_path=units)

    negatives = RiskDatasetBuilder().build_negative_examples(
        [_pos(1.0)], units_path=units, snapshot_timestamp="2024-06-01T00:00:00+00:00"
    )
    assert negatives[0].timestamp == "2024-06-01T00:00:00+00:00"
    assert negatives[0].commit_sha == "headsha"


def test_find_label_conflicts_detects_whitespace_variants():
    a = _pos(1.0)
    b = _pos(2.0, code=BUGGY.replace("    ", "  "))
    b.label = 0
    assert len(find_label_conflicts([a, b])) == 1


def test_history_index_counts_only_strictly_earlier_fixes():
    idx = HistoricalBugIndex()
    idx.add("net.py", "parse", 100.0)
    idx.add("net.py", "parse", 200.0)
    idx.add("net.py", "connect", 150.0)

    assert idx.counts("net.py", "parse", 100.0) == (0, 0)  # own fix excluded
    assert idx.counts("net.py", "parse", 150.0) == (1, 1)
    assert idx.counts("net.py", "parse", 201.0) == (2, 3)
    assert idx.counts("other.py", "parse", 999.0) == (0, 0)


def test_features_use_time_aware_history():
    idx = HistoricalBugIndex.from_examples([_pos(100.0), _pos(300.0)])
    extractor = CodeRiskFeatureExtractor()
    early = extractor.extract_from_example(_pos(100.0), historical_index=idx)
    late = extractor.extract_from_example(_pos(300.0), historical_index=idx)
    assert early["hist_bug_count_function"] == 0.0
    assert late["hist_bug_count_function"] == 1.0
