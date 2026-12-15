"""Tests for the self-healing loop (scripted model; no weights needed)."""

from pathlib import Path

import pytest

from codeghost_core.healing.local_model import ScriptedModel
from codeghost_core.healing.loop import HealingLoop, _test_source
from codeghost_core.healing.patcher import extract_function, looks_like_cheating
from codeghost_core.healing.rules import _insert_import
from codeghost_core.healing.runner import run_tests

CALC = '''"""Tiny module with two bugs."""


def mean(xs):
    return sum(xs) / (len(xs) - 1)


def sqrt_floor(x):
    return int(math.sqrt(x))


class Scaler:
    def scale(self, x):
        return x * 3
'''

TESTS = '''from pkg.calc import Scaler, mean, sqrt_floor


def test_mean():
    assert mean([2, 4, 6]) == 4


def test_sqrt_floor():
    assert sqrt_floor(10) == 3


def test_scale_zero():
    assert Scaler().scale(0) == 0


def test_scale_two():
    assert Scaler().scale(2) == 4
'''


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "proj"
    (root / "pkg").mkdir(parents=True)
    (root / "tests").mkdir()
    (root / "pkg" / "__init__.py").write_text("")
    (root / "pkg" / "calc.py").write_text(CALC)
    (root / "tests" / "__init__.py").write_text("")
    (root / "tests" / "test_calc.py").write_text(TESTS)
    return root


def answer(code: str) -> str:
    return f"Here is the fix:\n```python\n{code}\n```"


def test_runner_parses_failures_and_frames(project):
    run = run_tests(project)
    assert set(run.failed_ids) == {"tests.test_calc::test_mean", "tests.test_calc::test_sqrt_floor", "tests.test_calc::test_scale_two"}
    nameerror = next(f for f in run.failed if f.test_id.endswith("test_sqrt_floor"))
    assert nameerror.error_type == "NameError"
    assert any(fr.file == "pkg/calc.py" and fr.function == "sqrt_floor" for fr in nameerror.frames)
    assert "tests.test_calc::test_scale_zero" in run.passed


def test_loop_heals_with_rule_and_model_and_learns_from_failure(project):
    model = ScriptedModel([
        answer("def mean(xs):\n    return sum(xs) / len(xs) + 1"),        # wrong
        answer("def mean(xs):\n    return sum(xs) / len(xs)"),            # right
        answer("def scale(self, x):\n    return x * 2"),                  # right
    ])
    result = HealingLoop(model, max_attempts=6).heal(project)

    assert result.status == "healed", result.attempts
    assert result.remaining_failures == []
    outcomes = [(a.source.split(":")[0], a.target_test.split("::")[1], a.outcome) for a in result.attempts]
    assert outcomes == [
        ("model", "test_mean", "still_failing"),
        ("model", "test_mean", "accepted"),
        ("rule", "test_sqrt_floor", "accepted"),
        ("model", "test_scale_two", "accepted"),
    ]
    assert "did NOT work" in model.prompts[1]  # feedback from the failed attempt
    assert "import math" in result.changed_files["pkg/calc.py"]
    assert "        return x * 2" in result.changed_files["pkg/calc.py"]  # method indentation kept
    # the original project is untouched unless in_place=True
    assert "len(xs) - 1" in (project / "pkg" / "calc.py").read_text()


def test_loop_rejects_patch_that_breaks_passing_test(project):
    (project / "tests" / "test_calc.py").write_text(TESTS.replace("== 4\n\n\ndef test_sqrt", "== 4\n\n\ndef _skip").replace(
        "def test_mean", "def _mean"))
    model = ScriptedModel([answer("def scale(self, x):\n    return 4")])  # fixes scale(2) but breaks scale(0)
    result = HealingLoop(model, max_attempts=1).heal(project)
    assert result.attempts[0].outcome == "regression"
    assert result.status == "not_healed"
    assert result.changed_files == {}


def test_loop_rejects_exception_swallowing(project):
    model = ScriptedModel([answer("def mean(xs):\n    try:\n        return sum(xs) / (len(xs) - 1)\n    except:\n        pass")])
    result = HealingLoop(model, max_attempts=1).heal(project)
    assert result.attempts[0].outcome == "rejected:swallows exceptions"


def test_in_place_writes_back(project):
    model = ScriptedModel([answer("def mean(xs):\n    return sum(xs) / len(xs)"),
                           answer("def scale(self, x):\n    return x * 2")])
    result = HealingLoop(model).heal(project, in_place=True)
    assert result.status == "healed"
    assert run_tests(project).ok


def test_already_passing(tmp_path):
    (tmp_path / "test_ok.py").write_text("def test_ok():\n    assert True\n")
    assert HealingLoop(ScriptedModel([])).heal(tmp_path).status == "already_passing"


def test_extract_function_tolerates_noise():
    noisy = "Sure!\n```python\n  12 | def mean(xs):\n  13 |     return sum(xs) / len(xs)\n```\nDone."
    assert extract_function(noisy, "mean") == "def mean(xs):\n    return sum(xs) / len(xs)"
    assert extract_function("no code here", "mean") is None
    assert extract_function(answer("def other():\n    pass"), "mean") is None


def test_cheating_detector():
    assert looks_like_cheating("def f():\n    if 'pytest' in sys.modules:\n        return 1", "def f():\n    return 0")
    assert looks_like_cheating("def f(x):\n    return x", "def f(x):\n    return -x") is None


def test_insert_import_after_docstring_and_imports():
    src = '"""Doc."""\nimport os\n\nX = 1\n'
    assert _insert_import(src, "import math") == '"""Doc."""\nimport os\nimport math\n\nX = 1\n'


def test_test_source_lookup(project):
    assert _test_source(project, "tests.test_calc::test_mean").startswith("def test_mean")
