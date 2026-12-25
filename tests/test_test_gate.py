import json
from pathlib import Path

from codeghost_core import cli
from codeghost_core.healing.test_gate import (gate_changes, parse_go_json, parse_junit_files)

SAFE = "def total(xs):\n    try:\n        return sum(xs)\n    except:\n        return 0\n"
SAFE_FIXED = SAFE.replace("except:", "except Exception:")
RISKY = "import sys\n\ndef run():\n    try:\n        sys.exit(2)\n    except:\n        return 'caught'\n"
RISKY_FIXED = RISKY.replace("except:", "except Exception:")
TESTS = ("from safe import total\nfrom risky import run\n\n"
         "def test_total():\n    assert total([1, 2]) == 3\n\ndef test_run():\n    assert run() == 'caught'\n")


def _repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "safe.py").write_text(SAFE)
    (repo / "risky.py").write_text(RISKY)
    (repo / "test_app.py").write_text(TESTS)
    return repo


def test_gate_keeps_safe_fixes_and_undoes_the_one_that_breaks_a_test(tmp_path):
    repo = _repo(tmp_path)
    keep, gate = gate_changes(repo, {"safe.py": SAFE_FIXED, "risky.py": RISKY_FIXED})
    assert gate.suite == "pytest" and gate.status == "reverted"
    assert set(keep) == {"safe.py"}
    assert [r["file_path"] for r in gate.reverted] == ["risky.py"]
    assert any("test_run" in t for t in gate.reverted[0]["tests"])


def test_gate_passes_when_nothing_breaks(tmp_path):
    repo = _repo(tmp_path)
    keep, gate = gate_changes(repo, {"safe.py": SAFE_FIXED})
    assert gate.status == "passed" and keep == {"safe.py": SAFE_FIXED} and gate.baseline_passed == 2


def test_gate_skips_when_there_is_no_suite_or_the_baseline_cannot_run(tmp_path):
    empty = tmp_path / "e"
    empty.mkdir()
    (empty / "a.py").write_text("x = 1\n")
    keep, gate = gate_changes(empty, {"a.py": "x = 2\n"})
    assert gate.status == "skipped" and "No test suite" in gate.note and keep == {"a.py": "x = 2\n"}
    broken = tmp_path / "b"
    broken.mkdir()
    (broken / "test_x.py").write_text("import not_a_real_module_xyz\n\ndef test_a():\n    pass\n")
    keep, gate = gate_changes(broken, {"test_x.py": "pass\n"})
    assert gate.status == "skipped" and "original code" in gate.note


def test_only_tests_that_passed_before_count(tmp_path):
    repo = _repo(tmp_path)
    (repo / "test_app.py").write_text(TESTS + "\ndef test_already_broken():\n    assert False\n")
    keep, gate = gate_changes(repo, {"safe.py": SAFE_FIXED})
    assert gate.status == "passed" and "safe.py" in keep           # the pre-existing failure is not the fix's fault


def test_cli_verify_tests_reports_and_does_not_apply_the_bad_fix(tmp_path):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    assert cli.main(["fix", str(repo), "--out", str(out), "--no-model", "--quiet", "--verify-tests"]) == 0
    s = json.loads((out / "summary.json").read_text())
    assert s["tests_gate"]["status"] == "reverted" and s["files_changed"] == 1
    fixed = (out / "corrected-repo" / "risky.py").read_text()
    assert "except:" in fixed                                      # left as it was, because the fix broke test_run
    assert any(u["file_path"] == "risky.py" for u in s["unfixed"] + s["manual_review"])
    assert "except Exception" in (out / "corrected-repo" / "safe.py").read_text()


def test_parsers():
    xml = Path(__file__).parent / "_gate.xml"
    xml.write_text('<testsuite><testcase classname="a.B" name="ok"/><testcase classname="a.B" name="bad"><failure/></testcase>'
                   '<testcase classname="a.B" name="skip"><skipped/></testcase></testsuite>')
    try:
        passed, failed = parse_junit_files([xml])
    finally:
        xml.unlink()
    assert passed == {"a.B::ok"} and failed == {"a.B::bad"}
    p, f = parse_go_json('{"Action":"pass","Package":"p","Test":"TestA"}\n{"Action":"fail","Package":"p","Test":"TestB"}\nnoise\n')
    assert p == {"p::TestA"} and f == {"p::TestB"}


import pytest
import shutil


@pytest.mark.skipif(not shutil.which("go"), reason="Go is not installed")
def test_gate_works_for_go(tmp_path):
    repo = tmp_path / "g"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/g\n\ngo 1.21\n")
    (repo / "a.go").write_text("package g\n\nfunc Add(a, b int) int { return a + b }\n")
    (repo / "a_test.go").write_text('package g\n\nimport "testing"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(1, 2) != 3 {\n\t\tt.Fatal("bad")\n\t}\n}\n')
    keep, gate = gate_changes(repo, {"a.go": "package g\n\nfunc Add(a, b int) int { return a - b }\n"})
    assert gate.suite == "go" and gate.status == "reverted_all" or gate.status == "reverted"
    assert keep == {} and gate.reverted[0]["file_path"] == "a.go"


def test_npm_test_without_a_single_test_is_no_success(tmp_path):
    """uuid's `npm test` ends well without having built its test files. That must not count as "the tests pass"."""
    from types import SimpleNamespace
    from codeghost_core.healing import test_gate as tg
    (tmp_path / "package.json").write_text("{}")
    for said, ok in (("# tests 0\n# pass 0\n# fail 0\n", False), ("# tests 3\n# pass 3\n# fail 0\n", True), ("all good", True)):
        r = tg.run_suite(tmp_path, tg.Suite("npm", ["npm", "test"]), sandbox="none", runner=lambda *a: SimpleNamespace(returncode=0, stdout=said, stderr=""))
        assert r.ran and r.ok is ok and ("found no test" in r.note) is not ok


JUNIT = '<testsuite><testcase classname="A" name="a"/>{}</testsuite>'


def test_maven_that_stops_early_is_no_success(tmp_path):
    """javaparser: the process of its last module was killed. The tests before it had passed, and that looked like a full success."""
    from types import SimpleNamespace
    from codeghost_core.healing import test_gate as tg
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pom.xml").write_text("<project/>")
    (repo / "App.java").write_text("old")

    def maven(stops_when):
        def run(cmd, cwd, env, timeout):
            stops = stops_when((Path(cwd) / "App.java").read_text())
            reports = Path(cwd) / "target" / "surefire-reports"
            reports.mkdir(parents=True, exist_ok=True)
            (reports / "TEST-A.xml").write_text(JUNIT.format("" if stops else '<testcase classname="B" name="b"/>'))
            return SimpleNamespace(returncode=int(stops), stdout="[ERROR] The forked VM terminated without properly saying goodbye." if stops else "", stderr="")
        return run

    r = tg.run_suite(repo, tg.Suite("maven", ["mvn", "test"]), sandbox="none", runner=maven(lambda s: True))
    assert r.passed and not r.ok and r.incomplete and "forked VM terminated" in r.note
    with pytest.MonkeyPatch.context() as m:
        m.setattr(tg.shutil, "which", lambda t: t)
        kept, gate = tg.gate_changes(repo, {"App.java": "new"}, sandbox="none", runner=maven(lambda s: s == "new"))
        assert kept == {} and gate.reverted, gate                           # the fix stopped the build: undone
        kept, gate = tg.gate_changes(repo, {"App.java": "new"}, sandbox="none", runner=maven(lambda s: True))
        assert kept and "without the fixes too" in gate.note                # not the fix's fault, and said
