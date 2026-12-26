"""The comparison in evaluation/model_study.py, with an invented bug and no model."""
import pytest

from codeghost_core.healing.local_model import ScriptedModel
from evaluation import model_study as study

ROW = {"task_id": "T/0", "entry_point": "double", "prompt": 'def double(x):\n    """Twice x."""\n', "canonical_solution": "    return x * 2\n", "buggy_solution": "    return x + 1\n",
       "test": "def check(candidate):\n    import math\n    assert True, 'always'\n    assert candidate(1) == 2\n    assert candidate(2) == 4\n    assert candidate(3) == 6\n    assert candidate(5) == 10\n"}


def fake(answer):
    return ScriptedModel([f"```python\n{answer}\n```"] * 9)


@pytest.fixture(autouse=True)
def here(monkeypatch):                               # invented code only: no container needed
    from codeghost_core.healing import loop, runner
    real = runner.run_tests
    for module in (loop, runner):
        monkeypatch.setattr(module, "run_tests", lambda *a, use_docker, **k: real(*a, **k))


def test_every_second_assertion_is_held_back():
    shown, held_back = study.split_tests(ROW)
    assert "from solution import double\n" in shown and "import math" in held_back and "always" not in shown
    assert "double(1)" in shown and "double(3)" in shown and "double(2)" in held_back and "double(5)" in held_back
    assert "double(2)" not in shown and "double(1)" not in held_back


def test_a_bug_is_usable_when_the_original_passes_and_the_broken_one_fails():
    assert study.check_one(ROW)["usable"]
    assert not study.check_one({**ROW, "buggy_solution": ROW["canonical_solution"]})["usable"]


def test_right_needs_the_held_back_assertions_too():
    right = study.run_one(ROW, fake("def double(x):\n    return 2 * x"), "with")
    assert right["plausible"] and right["right"]
    bent = study.run_one(ROW, fake("def double(x):\n    return x + x if x % 2 and x < 4 else x + 1"), "without")
    assert bent["plausible"] and not bent["right"]
    assert not study.run_one(ROW, fake("def double(x):\n    return x"), "with-3")["plausible"]


def test_the_report_counts_only_bugs_that_ran_in_every_way():
    rows = [{"way": w, "bug": b, "right": r, "plausible": True, "seconds": 1} for w, b, r in
            [("with", "a", True), ("with", "b", True), ("with", "c", True), ("without", "a", False), ("without", "b", True)]]
    out = study.report(rows)
    assert out["bugs"] == 2 and out["ways"]["with"]["right"] == 2 and out["pairs"][0]["only with"] == 1
    assert study.chance(10, 0) < 0.01 and study.chance(3, 2) == 1.0 and study.chance(0, 0) == 1.0
