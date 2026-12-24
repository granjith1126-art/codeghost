"""A machine that is not set up for a project is not a bug in the project."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from codeghost_core import cli
from codeghost_core.healing import test_gate as gate_module
from codeghost_core.healing.environment import (MISSING_PACKAGE, MISSING_TOOL, UNREACHABLE, WRONG_VERSION, diagnose)
from codeghost_core.healing.java_runner import run_java_tests
from codeghost_core.healing.loop import HealingLoop
from codeghost_core.healing.runner import run_tests
from codeghost_core.healing.test_gate import gate_changes

BUGGY = "def total(xs):\n    try:\n        return sum(xs)\n    except:\n        return 0\n"
FIXED = BUGGY.replace("except:", "except Exception:")
ABSENT = "package_that_is_not_here_xyz"


def _write(root: Path, **files) -> Path:
    root.mkdir(exist_ok=True)
    for name, text in files.items():
        path = root / name.replace("__", "/").replace("_DOT_", ".")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


# ------------------------------------------------------------------------------------------------- repairing failing tests
def test_a_missing_package_is_not_a_failing_test(tmp_path):
    repo = _write(tmp_path / "r", **{"test_a_DOT_py": f"import {ABSENT}\ndef test_a():\n    assert True\n", "requirements_DOT_txt": f"{ABSENT}==1.0\n"})
    run = run_tests(repo)
    assert not run.failed and not run.ok and [p.kind for p in run.environment] == [MISSING_PACKAGE]
    assert run.environment[0].name == ABSENT and run.environment[0].declared is True and run.environment[0].tests
    res = HealingLoop().heal(repo)
    assert res.status == "environment_blocked" and not res.initial_failures and ABSENT in res.summary()


def test_an_undeclared_package_is_pointed_out_as_a_possible_typo(tmp_path):
    repo = _write(tmp_path / "r", **{"test_a_DOT_py": f"import {ABSENT}\n"})
    p = run_tests(repo).environment[0]
    assert p.declared is False and "typing mistake" in p.message


def test_real_failures_are_still_found_next_to_blocked_tests(tmp_path):
    repo = _write(tmp_path / "r", **{"test_env_DOT_py": f"import {ABSENT}\ndef test_e():\n    pass\n",
                                     "test_bug_DOT_py": "def test_ok():\n    pass\ndef test_bug():\n    assert 1 == 2\n"})
    run = run_tests(repo)
    assert run.failed_ids == ["test_bug::test_bug"] and run.passed == ["test_bug::test_ok"] and len(run.blocked) == 1


@pytest.mark.parametrize("body", ["from app import missing_name\n", "import app.nothing\n", "import app\napp.f(\n", "def test_a():\n    raise ValueError('No module named x')\n"])
def test_the_projects_own_import_errors_stay_failures(tmp_path, body):
    repo = _write(tmp_path / "r", **{"app____init___DOT_py": "", "test_a_DOT_py": body})
    (repo / "app").mkdir(exist_ok=True)
    (repo / "app" / "__init__.py").write_text("")
    run = run_tests(repo)
    assert run.failed and not run.environment


def test_a_patch_that_stops_the_tests_from_loading_is_a_regression(tmp_path):
    """Its tests vanish from the results instead of failing, which used to count as an improvement."""
    from codeghost_core.healing.local_model import ScriptedModel
    repo = _write(tmp_path / "r", **{"calc_DOT_py": "def add(a, b):\n    return a - b\n\ndef sub(a, b):\n    return a - b\n",
                                     "test_calc_DOT_py": "from calc import add, sub\ndef test_a():\n    assert add(1, 2) == 3\ndef test_b():\n    assert add(2, 2) == 4\ndef test_s():\n    assert sub(2, 1) == 1\n"})
    bad = "```python\ndef add(a, b=undefined_name):\n    return a + b\n```"
    res = HealingLoop(ScriptedModel([bad] * 6), max_attempts=2).heal(repo)
    assert not res.changed_files and all(a.outcome != "accepted" for a in res.attempts)


def test_command_line_reports_it_apart_from_failures(tmp_path, capsys):
    repo = _write(tmp_path / "r", **{"test_a_DOT_py": f"import {ABSENT}\n\n\ndef test_a():\n    assert True\n", "requirements_DOT_txt": f"{ABSENT}\n"})
    assert cli.main(["fix", str(repo), "--out", str(tmp_path / "o"), "--no-model", "--quiet", "--run-tests"]) == 0
    s = json.loads((tmp_path / "o" / "summary.json").read_text())
    assert s["tests_failing_before"] == 0 and s["status"] == "environment_blocked" and s["environment"][0]["name"] == ABSENT
    assert "not software failures" in capsys.readouterr().out


def test_missing_maven_is_named(tmp_path, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda *a, **k: None)
    run = run_java_tests(tmp_path)
    assert not run.failed and run.environment[0].kind == MISSING_TOOL and run.environment[0].name == "mvn"


# ------------------------------------------------------------------------------------------------- checking fixes with tests
@pytest.mark.parametrize("files, tool", [({"package_DOT_json": '{"scripts": {"test": "jest"}}'}, "npm"), ({"go_DOT_mod": "module m\n"}, "go"), ({"pom_DOT_xml": "<project/>"}, "mvn")])
def test_a_missing_program_is_not_reported_as_no_tests(tmp_path, monkeypatch, files, tool):
    repo = _write(tmp_path / "r", app_DOT_py=BUGGY, **files)
    monkeypatch.setattr(gate_module.shutil, "which", lambda *a, **k: None)
    keep, gate = gate_changes(repo, {"app.py": FIXED})
    assert keep and gate.status == "skipped" and gate.environment[0]["name"] == tool and "No test suite" not in gate.note


def test_an_unsupported_build_system_is_named(tmp_path):
    repo = _write(tmp_path / "r", Cargo_DOT_toml="[package]\n")
    assert "Rust" in gate_changes(repo, {"a.rs": "x"})[1].note


def test_gate_names_the_missing_package_and_still_uses_the_other_tests(tmp_path):
    repo = _write(tmp_path / "r", **{"app_DOT_py": BUGGY, "test_e_DOT_py": f"import {ABSENT}\n", "test_app_DOT_py": "from app import total\ndef test_t():\n    assert total([1]) == 1\n"})
    keep, gate = gate_changes(repo, {"app.py": FIXED})
    assert gate.status == "passed" and gate.baseline_passed == 1 and gate.environment[0]["name"] == ABSENT and "could not run here" in gate.note
    keep, gate = gate_changes(repo, {"app.py": "import nothing_like_this\n" + FIXED})             # the tests vanish: that is a break
    assert not keep and gate.status == "reverted"


# ------------------------------------------------------------------------------------------------- what the tools print
@pytest.mark.parametrize("kind, text, want", [
    ("pytest", "/usr/bin/python3: No module named pytest", (MISSING_PACKAGE, "pytest")),
    ("pytest", "E   ModuleNotFoundError: No module named 'yaml'", (MISSING_PACKAGE, "PyYAML")),
    ("pytest", "ImportError: libGL.so.1: cannot open shared object file: No such file", (MISSING_TOOL, "libGL.so.1")),
    ("pytest", "E  fixture 'mocker' not found", (MISSING_PACKAGE, "pytest-mock")),
    ("pytest", "error: unrecognized arguments: --cov=app", (MISSING_PACKAGE, "pytest-cov")),
    ("pytest", 'File "subprocess.py", line 1955, in _execute_child\n    raise\nFileNotFoundError: [Errno 2] No such file or directory: \'ffmpeg\'\nmore', (MISSING_TOOL, "ffmpeg")),
    ("pytest", "ERROR: No matching distribution found for pytest", (UNREACHABLE, "pytest")),
    ("npm", "sh: 1: jest: not found", (MISSING_PACKAGE, "jest")),
    ("npm", "Error: Cannot find module '@scope/pkg/sub'", (MISSING_PACKAGE, "@scope/pkg")),
    ("go", "go: example.com/x@v1: dial tcp: lookup proxy.golang.org: no such host", (UNREACHABLE, "Go modules")),
    ("go", "go: go.mod requires go >= 1.99 (running go 1.24)", (WRONG_VERSION, "Go")),
    ("maven", "Could not transfer artifact a.b:c:jar:1 from central: Unknown host: UnknownHostException", (UNREACHABLE, "a.b:c:jar:1")),
    ("maven", "Fatal error compiling: error: release version 99 not supported", (WRONG_VERSION, "JDK")),
])
def test_diagnosis(tmp_path, kind, text, want):
    p = diagnose(kind, tmp_path, text)
    assert (p.kind, p.name) == want


@pytest.mark.parametrize("kind, text", [("npm", "Error: Cannot find module './lib/x'"), ("npm", "AssertionError: user not found"), ("go", "./a.go:3:2: undefined: foo"),
                                        ("maven", "COMPILATION ERROR : cannot find symbol"), ("pytest", "AssertionError: assert 1 == 2"),
                                        ("pytest", "FileNotFoundError: [Errno 2] No such file or directory: 'data.csv'")])
def test_software_failures_are_not_blamed_on_the_machine(tmp_path, kind, text):
    assert diagnose(kind, tmp_path, text) is None


# ------------------------------------------------------------------------------------------------- the user's home folder
SPY = ("import os, pathlib, tempfile\ndef test_home():\n    home = pathlib.Path.home()\n    assert not (home / 'canary.txt').exists()\n"
       "    assert str(home) != {real!r} and not tempfile.gettempdir().startswith({real!r})\n    assert not pathlib.Path('leak').is_symlink()\n")


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path / "realhome"
    real.mkdir()
    (real / "canary.txt").write_text("private")
    for key in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA"):
        monkeypatch.setenv(key, str(real))
    return real


def _spy_repo(tmp_path, home):
    repo = _write(tmp_path / "r", **{"app_DOT_py": BUGGY, "test_spy_DOT_py": SPY.format(real=str(home))})
    if os.name != "nt":
        (repo / "leak").symlink_to(home / "canary.txt")
    return repo


def test_no_way_of_running_tests_exposes_the_home_folder(tmp_path, home):
    from codeghost_core.testing.flaky import rerun
    repo = _spy_repo(tmp_path, home)
    assert HealingLoop().heal(repo).status == "already_passing"
    assert gate_changes(repo, {"app.py": FIXED})[1].baseline_passed == 1
    assert rerun(repo, ["test_spy.py"], runs=2).stable_passing == 1
    assert sorted(p.name for p in home.iterdir()) == ["canary.txt"]                 # and nothing was written there


@pytest.mark.skipif(not shutil.which("npm"), reason="npm is not installed")
def test_npm_tests_get_a_throwaway_home(tmp_path, home):
    repo = _write(tmp_path / "r", **{"package_DOT_json": json.dumps({"name": "x", "scripts": {"test": "node t.js"}}),
                                     "t_DOT_js": "const fs=require('fs'),os=require('os');if(fs.existsSync(os.homedir()+'/canary.txt'))process.exit(1)\n"})
    gate = gate_changes(repo, {"a.js": "1\n"})[1]
    assert gate.status == "passed", gate.note


def test_the_gate_starts_tools_by_full_path_because_windows_cannot_start_npm_cmd_by_name(tmp_path, monkeypatch):
    repo = _write(tmp_path / "r", **{"package_DOT_json": json.dumps({"name": "x", "scripts": {"test": "node t.js"}})})
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: f"C:\\nodejs\\{name}.cmd" if name == "npm" else None)
    started = []

    def runner(cmd, cwd, env, timeout):
        started.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    assert gate_changes(repo, {"a.js": "1\n"}, install_deps=True, runner=runner)[1].status == "passed"
    assert {c[0] for c in started} == {"C:\\nodejs\\npm.cmd"} and {c[1] for c in started} == {"ci", "test"}


@pytest.mark.skipif(not shutil.which("go"), reason="Go is not installed")
def test_go_tests_get_a_throwaway_home_and_leave_nothing_behind(tmp_path, home):
    repo = _write(tmp_path / "r", **{"go_DOT_mod": "module example.com/g\n\ngo 1.21\n", "a_DOT_go": "package g\n", "a_test_DOT_go": (
        'package g\n\nimport ("os"; "testing")\n\nfunc TestHome(t *testing.T) {\n\th, _ := os.UserHomeDir()\n\tif _, err := os.Stat(h + "/canary.txt"); err == nil { t.Fatal("home is visible") }\n}\n')})
    assert gate_changes(repo, {"b.go": "package g\n"})[1].status == "passed"
    assert sorted(p.name for p in home.iterdir()) == ["canary.txt"]


# ------------------------------------------------------------------------------------------------- git and Docker
def test_without_git_the_command_line_says_so(tmp_path):
    """In a new process: the crash happened while modules were imported."""
    root = Path(__file__).resolve().parents[1]
    env = {**os.environ, "PATH": str(tmp_path), "PYTHONPATH": str(root)}
    for args in (["scan", str(tmp_path)], ["fix", str(tmp_path)], ["doctor"]):
        p = subprocess.run([sys.executable, "-m", "codeghost_core.cli", *args], capture_output=True, text=True, env=env, cwd=tmp_path)
        assert p.returncode == 1 and "Traceback" not in p.stderr and "git-scm.com" in p.stderr + p.stdout, p.stderr
    p = subprocess.run([sys.executable, "-c", "from codeghost_core.pipeline import run_fix, PipelineError\ntry:\n    run_fix('.', 'o')\nexcept PipelineError as e:\n    print(e)"],
                       capture_output=True, text=True, env=env, cwd=tmp_path)
    assert "git is not installed" in p.stdout, p.stderr


def test_docker_repair_run_uses_the_working_container_command(tmp_path, monkeypatch):
    repo = _write(tmp_path / "r", **{"test_a_DOT_py": "def test_a():\n    pass\n"})
    seen = []

    def fake(cmd, cwd, timeout, runner=None):
        seen.append(cmd)
        (repo / ".codeghost-junit.xml").write_text('<testsuite><testcase classname="test_a" name="test_a"/></testsuite>')
        return subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr("codeghost_core.healing.runner.shutil.which", lambda *a: "docker")
    monkeypatch.setattr(gate_module, "run_in_docker", fake)
    assert run_tests(repo, use_docker=True).passed == ["test_a::test_a"]
    assert "none" not in seen[0] and "no-new-privileges" in seen[0] and "import pytest" in seen[0][-1]
    assert not (repo / ".codeghost-junit.xml").exists()


def test_asking_for_docker_never_falls_back_to_this_machine(tmp_path, monkeypatch):
    repo = _write(tmp_path / "r", **{"test_a_DOT_py": f"open({str(tmp_path / 'ran')!r}, 'w')\ndef test_a():\n    pass\n"})
    monkeypatch.setattr("codeghost_core.healing.runner.shutil.which", lambda *a: None)
    run = run_tests(repo, use_docker=True)
    assert run.environment[0].name == "docker" and not (tmp_path / "ran").exists()


def _docker_with_pytest():
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "run", "--rm", os.environ.get("CODEGHOST_DOCKER_IMAGE_PYTEST", "none"), "python", "-c", "import pytest"],
                              capture_output=True, timeout=60).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


@pytest.mark.skipif(not _docker_with_pytest(), reason="needs Docker and CODEGHOST_DOCKER_IMAGE_PYTEST naming an image with pytest")
def test_failing_tests_are_found_and_repaired_inside_a_container(tmp_path):
    repo = _write(tmp_path / "r", **{"m_DOT_py": "def f(p):\n    return os.path.basename(p)\n", "test_m_DOT_py": "from m import f\ndef test_f():\n    assert f('a/b') == 'b'\n"})
    res = HealingLoop(use_docker=True).heal(repo)
    assert res.status == "healed" and "import os" in res.changed_files["m.py"]
