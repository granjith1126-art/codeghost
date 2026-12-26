"""The local model on the repair benchmark: the glue between CodeGhost's repair loop and the benchmark's own test runs. No model, no benchmark."""
import sys
from pathlib import Path

from codeghost_core.healing.local_model import ScriptedModel
from evaluation import bench_model as bm
from evaluation.planted_patches import write_project

WRONG = "```python\ndef subtotal(lines):\n    return 0\n```"
RIGHT = '```python\ndef subtotal(lines):\n    total = 0\n    for price, quantity in lines:\n        if quantity < 0:\n            raise ValueError("negative quantity")\n        total += price * quantity\n    return total\n```'


def test_the_names_of_the_wanted_tests():
    assert bm.wanted_tests(["pytest tests/test_a.py::T::test_b", "python -m unittest -q test.test_c.TestC.test_d", "pytest tests/test_e.py::test_f[1-2]"]) == ["test_b", "test_d", "test_f"]
    assert bm.wanted_tests(["pytest tests/test_a.py"]) == [""]


def test_a_patch_is_tried_where_the_project_was_built_and_taken_out_again(tmp_path):
    repo = write_project(tmp_path / "repo", "python")
    before = (repo / "shop/cart.py").read_bytes()
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin/python").symlink_to(sys.executable)

    def run(cmd, cwd, env, offline, tail):
        import subprocess
        p = subprocess.run([sys.executable, *map(str, cmd[1:])], cwd=cwd, capture_output=True, text=True)
        return p.returncode, p.stdout
    tests = bm.python_tests(repo, {"VIRTUAL_ENV": str(tmp_path)}, ["pytest tests/test_cart.py::test_quantities_count"], ["tests/test_cart.py"], run, True)
    got = bm.repair_in_every_way(repo, tmp_path / "scratch", tests, "python", ["rules", "without", "with"], ScriptedModel([WRONG, RIGHT, RIGHT]))
    assert [got[w]["status"] for w in ("rules", "without", "with")] == ["not_healed", "healed", "healed"], got
    assert [a["outcome"] for a in got["without"]["attempts"]] == ["regression", "accepted"] and "price * quantity" in got["with"]["diff"]
    assert (repo / "shop/cart.py").read_bytes() == before and not list(repo.glob(".cg-junit*"))


def test_defects4j_files_become_test_results(tmp_path):
    more = set()

    def relevant():
        (tmp_path / "failing_tests").write_text("--- org.a.FooTest::testX\njava.lang.AssertionError: expected:<1> but was:<2>\n\tat org.a.Foo.bar(Foo.java:5)\n--- org.a.FooTest::testOld\njunit.X\n")
        (tmp_path / "all_tests").write_text("testX(org.a.FooTest)\ntestOld(org.a.FooTest)\ntestFine(org.a.FooTest)\n")
        return {"org.a.FooTest::testX", "org.a.FooTest::testOld", *more}

    def single(test):
        (tmp_path / "failing_tests").write_text(f"--- {test}\njava.lang.NullPointerException\n\tat org.a.Foo.baz(Foo.java:9)\n")
        (tmp_path / "all_tests").write_text("testY(org.a.FooTest)\n")
        return {test}
    again = bm.java_tests(tmp_path, ["org.a.FooTest::testX", "org.a.FooTest::testY"], relevant, ["org.a.FooTest::testY"], single)
    run = again()
    assert run.passed == ["org.a.FooTest::testFine"]                                                             # testOld failed before and is not this bug's
    assert [(f.test_id.split("::")[1], f.error_type, f.message) for f in run.failed] == [("testX", "AssertionError", "expected:<1> but was:<2>"), ("testY", "NullPointerException", "")]
    assert "Foo.java:5" in run.failed[0].traceback
    more.add("org.a.FooTest::testFine")                                                                          # a patch breaks another test
    now = again()
    assert not now.passed and "org.a.FooTest::testFine" in now.failed_ids and "org.a.FooTest::testOld" not in now.failed_ids
    assert [f.test_id for f in bm.java_tests(Path(tmp_path), ["t"], lambda: None, [], single)().failed] == ["<build>"]
