"""Nothing is called verified unless the project's tests ran, passed, and could have noticed."""
import pytest

from codeghost_core.healing.model_download import LICENSES, MODELS, license_note
from codeghost_core.healing.repair_pipeline import AutonomousRepairPipeline

RISKY = {
    "eval": ("def f(src):\n    return eval(src)\n", 2, "DANGEROUS_EVAL_EXEC", "literal_eval"),
    "pickle": ("import pickle\n\ndef f(b):\n    return pickle.loads(b)\n", 4, "UNSAFE_DESERIALIZATION", "json.loads"),
    "mktemp": ("import tempfile\n\ndef f():\n    p = tempfile.mktemp('.txt')\n    open(p, 'w').close()\n    return p\n", 4, "TOCTOU_RACE_CONDITION", "NamedTemporaryFile"),
}


def _repair(tmp_path, case, test=None, **kw):
    src, line, rule, _ = RISKY[case]
    (tmp_path / "m.py").write_text(src)
    if test:
        (tmp_path / "test_m.py").write_text(test)
    return AutonomousRepairPipeline().repair_finding(tmp_path, {"file_path": "m.py", "line": line, "rule_id": rule, "severity": "error", "message": rule}, **kw)


@pytest.mark.parametrize("case", RISKY)
@pytest.mark.parametrize("run_tests", [False, True])
def test_without_a_test_a_rewrite_is_only_a_suggestion(tmp_path, case, run_tests):
    rep = _repair(tmp_path, case, run_tests=run_tests)
    assert rep.status == "SUGGESTION_ONLY" and rep.requires_human_approval and rep.verification_state == "partially_verified"
    assert RISKY[case][3] in rep.proposed_text and "can change what the code does" in rep.notes      # still offered to the person


def test_a_test_that_uses_the_code_rejects_the_breaking_rewrite(tmp_path):
    rep = _repair(tmp_path, "eval", "from m import f\ndef test_f():\n    assert f('1 + 1') == 2\n", run_tests=True)
    assert rep.status == "REJECTED"


def test_passing_tests_verify_it_but_a_person_still_agrees(tmp_path):
    rep = _repair(tmp_path, "eval", "from m import f\ndef test_f():\n    assert f('[1]') == [1]\n", run_tests=True)
    assert rep.status == "VERIFIED_FIX" and rep.verification_state == "verified" and rep.requires_human_approval


def test_mktemp_is_replaced_by_something_that_still_returns_a_path(tmp_path):
    rep = _repair(tmp_path, "mktemp", "import os\nfrom m import f\ndef test_f():\n    p = f()\n    assert p.endswith('.txt') and os.path.exists(p)\n", run_tests=True)
    assert rep.status == "VERIFIED_FIX", rep.notes


def test_tests_that_cannot_run_here_neither_verify_nor_reject(tmp_path):
    rep = _repair(tmp_path, "eval", "import package_that_is_not_here_xyz\nfrom m import f\ndef test_f():\n    assert f('1') == 1\n", run_tests=True)
    assert rep.status == "SUGGESTION_ONLY" and "package_that_is_not_here_xyz" in rep.notes


def test_the_3b_model_is_not_presented_as_apache():
    assert set(LICENSES) == set(MODELS)
    assert "Research" in license_note("3b") and "Qwen2.5-Coder-3B" in license_note("3b")
    assert license_note("1.5b") == license_note("7b") == ""
