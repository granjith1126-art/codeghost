"""Tests for Phase 4 autonomous repair pipeline: AST repairs, quality scoring, rollback, and verification."""

from __future__ import annotations

from pathlib import Path

from codeghost_core.analysis.universal_scanner import detect_file_errors
from codeghost_core.healing.repair_pipeline import AutonomousRepairPipeline


def test_phase4_ast_repairs_mutable_default_div_eval_yaml_subprocess(tmp_path: Path):
    repo = tmp_path / "phase4_repo"
    repo.mkdir()

    py_src = (
        "import subprocess\n"
        "import yaml\n\n"
        "def append_tag(tag, tags=[]):\n"
        "    tags.append(tag)\n"
        "    return tags\n\n"
        "def safe_ratio(total, count):\n"
        "    return total / count\n\n"
        "def parse_lit(raw):\n"
        "    return eval(raw)\n\n"
        "def parse_cfg(txt):\n"
        "    return yaml.load(txt, Loader=yaml.Loader)\n\n"
        "def list_dir(path):\n"
        "    return subprocess.run(f'ls {path}', shell=True, check=False)\n"
    )
    (repo / "mod.py").write_text(py_src, encoding="utf-8")
    _, _, errs = detect_file_errors("mod.py", py_src.encode("utf-8"))

    pipe = AutonomousRepairPipeline(use_local_model=False)
    expected = {"MUTABLE_DEFAULT_ARG", "UNGUARDED_DIVISION", "DANGEROUS_EVAL_EXEC", "UNSAFE_DESERIALIZATION", "SUBPROCESS_SHELL_TRUE"}
    seen_rules = set()
    for e in errs:
        if e.rule_id in expected and e.rule_id not in seen_rules:
            rep = pipe.repair_finding(repo, e)
            assert rep.status == "VERIFIED_FIX", f"{e.rule_id} failed: {rep.notes}"
            assert rep.winning_candidate is not None
            assert rep.winning_candidate.quality_score > 0.7
            assert rep.original_untouched is True
            seen_rules.add(e.rule_id)

    assert seen_rules == expected
    assert (repo / "mod.py").read_text(encoding="utf-8") == py_src


def test_phase4_sandboxed_test_rollback_rejects_behavior_breaking_patch(tmp_path: Path):
    repo = tmp_path / "rollback_repo"
    repo.mkdir()
    src = (
        "import pickle\n\n"
        "def decode_blob(data: bytes):\n"
        "    return pickle.loads(data)\n"
    )
    (repo / "blob.py").write_text(src, encoding="utf-8")
    (repo / "test_blob.py").write_text(
        "import pickle\nfrom blob import decode_blob\n\n"
        "def test_roundtrip():\n"
        "    payload = pickle.dumps({'k': 1})\n"
        "    assert decode_blob(payload) == {'k': 1}\n",
        encoding="utf-8",
    )
    _, _, errs = detect_file_errors("blob.py", src.encode("utf-8"))
    err = next(e for e in errs if e.rule_id == "UNSAFE_DESERIALIZATION")

    pipe = AutonomousRepairPipeline(use_local_model=False)
    # Converting pickle.loads -> json.loads passes syntax/rescan, MUST BE REJECTED when tests run!
    rep = pipe.repair_finding(repo, err, run_tests=True)
    assert rep.status == "REJECTED"
    assert rep.rejected_candidates
    assert rep.rejected_candidates[0].verification.verdict == "REJECTED_TEST_FAILURE"
    assert (repo / "blob.py").read_text(encoding="utf-8") == src
