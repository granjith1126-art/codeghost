"""Run the project's own tests before and after the fixes, and undo any fix that breaks a test that used to pass.

``--verify-tests`` turns this on. It EXECUTES THE REPOSITORY'S CODE (its tests), which is why it is opt-in. Use
``--sandbox docker`` to run the tests inside a locked-down container instead of on your machine.

Suites understood: pytest (Python), ``npm test`` (Node), ``go test`` and Maven (Java). Per-test results are used where the
tool reports them (pytest, Go, Maven); for npm only the overall pass/fail is known.

Fixes are kept or undone per FILE (a file's fixes are one unit). If tests fail after all fixes, the changed files are
searched by halves for the ones that cause it; the survivors are re-run once more to confirm the suite is green again.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set, Tuple

from codeghost_core.healing.environment import EnvProblem, diagnose, merge, missing_runner, npm_test_script, unsupported_runner
from codeghost_core.healing.isolation import TOOL_ENV_KEYS, confined_env, copy_without_escaping_links, maven_repository
from codeghost_core.healing.runner import run_with_tree_kill

IGNORE_COPY = shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache", ".mypy_cache")
DOCKER_IMAGES = {"pytest": "python:3.12-slim", "npm": "node:22-slim", "go": "golang:1.23", "maven": "maven:3.9-eclipse-temurin-21"}


@dataclass
class Suite:
    kind: str                  # pytest | npm | go | maven
    command: List[str]
    install: List[str] = field(default_factory=list)       # run first when install_deps is on


@dataclass
class SuiteResult:
    ran: bool = False
    ok: bool = False                       # the command finished and every test passed
    per_test: bool = False                 # passed/failed hold individual test ids
    passed: Set[str] = field(default_factory=set)
    failed: Set[str] = field(default_factory=set)
    note: str = ""
    seconds: float = 0.0
    environment: List[EnvProblem] = field(default_factory=list)     # what this machine lacks to run (some of) the tests


@dataclass
class GateResult:
    suite: str = ""
    command: str = ""
    status: str = "skipped"                # skipped | passed | reverted | reverted_all | unstable
    note: str = ""
    baseline_passed: int = 0
    reverted: List[Dict] = field(default_factory=list)     # [{"file_path": ..., "tests": [...]}]
    environment: List[Dict] = field(default_factory=list)  # EnvProblem.to_dict: why tests could not run; not failures of the software
    seconds: float = 0.0

    def to_dict(self) -> Dict:
        return {k: getattr(self, k) for k in ("suite", "command", "status", "note", "baseline_passed", "reverted", "environment", "seconds")}


# ------------------------------------------------------------------------------------------------ detection
def detect_suite(repo: Path, xml_path: Path, which: Callable = shutil.which) -> Optional[Suite]:
    """``which`` finds a program. For a container, where the image brings the tools, pass one that always says yes."""
    py = sys.executable or shutil.which("python3") or shutil.which("python") or "python"
    if (repo / "go.mod").is_file() and which("go"):
        return Suite("go", ["go", "test", "./...", "-json", "-count=1"])
    if (repo / "pom.xml").is_file() and which("mvn"):
        return Suite("maven", ["mvn", "-B", "-q", "test", "-Dmaven.test.failure.ignore=true"])
    if npm_test_script(repo) and which("npm"):
        return Suite("npm", ["npm", "test", "--silent"], install=["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"])
    has_py_tests = any((repo / n).exists() for n in ("pytest.ini", "tox.ini", "conftest.py", "tests", "test")) or \
        any(repo.glob("test_*.py")) or any(repo.glob("*/test_*.py"))
    if has_py_tests:
        install = [py, "-m", "pip", "install", "-q", "-r", "requirements.txt"] if (repo / "requirements.txt").is_file() else []
        return Suite("pytest", [py, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--continue-on-collection-errors", f"--junitxml={xml_path}"], install=install)
    return None


# ------------------------------------------------------------------------------------------------ parsing
def parse_junit_files(files: List[Path]) -> Tuple[Set[str], Set[str]]:
    passed: Set[str] = set()
    failed: Set[str] = set()
    for path in files:
        try:
            root = ET.parse(path).getroot()
        except (ET.ParseError, OSError):
            continue
        for case in root.iter("testcase"):
            tid = f"{case.get('classname', '')}::{case.get('name', '')}"
            if case.find("skipped") is not None:
                continue
            (failed if (case.find("failure") is not None or case.find("error") is not None) else passed).add(tid)
    return passed, failed


def parse_go_json(text: str) -> Tuple[Set[str], Set[str]]:
    passed: Set[str] = set()
    failed: Set[str] = set()
    for line in text.splitlines():
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if ev.get("Test") and ev.get("Action") in ("pass", "fail"):
            (passed if ev["Action"] == "pass" else failed).add(f"{ev.get('Package', '')}::{ev['Test']}")
    return passed, failed


# ------------------------------------------------------------------------------------------------ running
def docker_command(kind: str, workdir: Path, inner: List[str], install: List[str], memory: str = "2g", image: Optional[str] = None) -> List[str]:
    """The `docker run` that runs the suite with no access to the host except the throwaway copy. The network stays on so
    dependencies can be installed; drop privileges, memory, process count and the host filesystem are what is limited.

    On Linux/macOS the container runs as the calling user's uid:gid: with every capability dropped, the container's root
    could not write into a work folder owned by a normal user (no CAP_DAC_OVERRIDE), and running as that user also keeps
    files it creates owned by them. HOME points into the work folder, so `pip install --user` and tool caches stay there."""
    user = [f"--user={os.getuid()}:{os.getgid()}"] if hasattr(os, "getuid") else []
    pip_user = ["--user"] if user else []
    bootstrap = ""
    if kind == "pytest":                      # the host's python path means nothing inside the image
        inner = ["python"] + inner[1:]
        if install:
            install = ["python"] + install[1:]
            if "install" in install:
                k = install.index("install") + 1
                install = install[:k] + pip_user + install[k:]
        # python:*-slim has no pytest: install it first, or every run fails with "No module named pytest"
        bootstrap = ('python -c "import pytest" 2>/dev/null || '
                     "python -m pip install -q --disable-pip-version-check --root-user-action=ignore "
                     + ("--user " if pip_user else "") + "pytest")
    script = " && ".join(x for x in (bootstrap, shlex.join(install) if install else "", shlex.join(inner)) if x)
    name = f"codeghost-{uuid.uuid4().hex[:12]}"           # so a timed-out run can be removed (see run_in_docker)
    return ["docker", "run", "--rm", "--name", name, "--label", "codeghost=test-run", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", memory,
            "--pids-limit", "512", *user, "-e", "HOME=/work/.codeghost-home", "-v", f"{workdir}:/work", "-w", "/work",
            image or docker_image(kind), "sh", "-c", script]


def run_in_docker(cmd: List[str], cwd: str, timeout: int, runner: Callable = None) -> "subprocess.CompletedProcess":
    """Run a ``docker_command`` and, if it times out, remove the container. Killing the ``docker run`` client does not
    stop the container: a test stuck in a loop would keep running (and using CPU) after CodeGhost gave up on it."""
    runner = runner or run_with_tree_kill
    try:
        return runner(cmd, cwd, os.environ.copy(), timeout)
    except subprocess.TimeoutExpired:
        if "--name" in cmd:
            try:
                subprocess.run(["docker", "rm", "-f", cmd[cmd.index("--name") + 1]], capture_output=True, timeout=60)
            except (OSError, subprocess.SubprocessError):
                pass
        raise


def docker_image(kind: str) -> str:
    """The image for a suite kind; CODEGHOST_DOCKER_IMAGE_<KIND> (e.g. ..._PYTEST) overrides it, for example with an image
    that already has pytest and the project's dependencies, or one from an internal registry."""
    return os.environ.get(f"CODEGHOST_DOCKER_IMAGE_{kind.upper()}") or DOCKER_IMAGES[kind]


def _full_path(command: List[str]) -> List[str]:
    """Windows starts a bare name only if it is an .exe, but ``npm`` and ``mvn`` are .cmd files there."""
    return [shutil.which(command[0]) or command[0], *command[1:]]


def run_suite(workdir: Path, suite: Suite, timeout: int = 600, sandbox: str = "none", install_deps: bool = False,
              runner: Callable = run_with_tree_kill, env_base: Optional[Path] = None) -> SuiteResult:
    """``env_base`` is where the run's throwaway HOME goes (default: inside ``workdir``)."""
    res = SuiteResult()
    started = time.time()
    xml = workdir / ".codeghost-junit.xml"
    command = [c.replace(str(xml), "/work/.codeghost-junit.xml") for c in suite.command] if sandbox == "docker" else suite.command
    try:
        if sandbox == "docker":
            if not shutil.which("docker"):
                res.note = "Docker is not installed, so the tests were not run (--sandbox docker)."
                return res
            cmd = docker_command(suite.kind, workdir, command, suite.install if install_deps else [])
            proc = run_in_docker(cmd, str(workdir), timeout, runner)
        else:
            env = confined_env(workdir, TOOL_ENV_KEYS, base=env_base, tools=suite.kind)
            if suite.kind == "maven":
                command = command + maven_repository()
            if install_deps and suite.install:
                done = runner(_full_path(suite.install), str(workdir), env, timeout)
                if done.returncode != 0:
                    tail = ((done.stdout or "") + (done.stderr or "")).strip()[-300:]
                    res.environment.append(diagnose(suite.kind, workdir, tail) or EnvProblem(
                        "install_failed", "dependencies", f"Installing the project's dependencies failed: {tail}"))
            proc = runner(_full_path(command), str(workdir), env, timeout)
    except subprocess.TimeoutExpired:
        res.note = f"The test run did not finish within {timeout}s."
        res.ran = True
        return res
    except (OSError, subprocess.SubprocessError) as exc:
        res.note = f"Could not start the tests: {exc}"
        return res
    res.ran = True
    res.seconds = round(time.time() - started, 1)
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if suite.kind == "pytest":
        res.passed, res.failed = parse_junit_files([xml])
        res.per_test = xml.exists()
    elif suite.kind == "go":
        res.passed, res.failed = parse_go_json(proc.stdout or "")
        res.per_test = bool(res.passed or res.failed)
    elif suite.kind == "maven":
        res.passed, res.failed = parse_junit_files(list(workdir.glob("**/target/surefire-reports/*.xml")))
        res.per_test = bool(res.passed or res.failed)
    if res.per_test:
        res.ok = not res.failed and bool(res.passed)
    else:
        res.ok = proc.returncode == 0
    if not res.ok:
        res.environment += _environment_problems(suite.kind, workdir, xml, res, out)
        if not res.failed and not res.per_test:
            res.note = out.strip()[-300:]
    return res


def _environment_problems(kind: str, workdir: Path, xml: Path, res: SuiteResult, output: str) -> List[EnvProblem]:
    """What this machine lacks, from each failed test when there are results per test, else from everything printed."""
    if kind == "pytest" and res.per_test:
        from codeghost_core.healing.runner import parse_junit, split_environment
        return split_environment(kind, workdir, parse_junit(xml, workdir)[1], output)[2]
    if res.per_test and kind != "go":                       # JUnit results from Maven: the build worked, so these are real failures
        return []
    return merge(p for p in [diagnose(kind, workdir, output)] if p)


# ------------------------------------------------------------------------------------------------ the gate
def _materialize(repo: Path, dest: Path, changes: Dict[str, str]) -> None:
    if dest.exists():
        shutil.rmtree(dest)
    copy_without_escaping_links(repo, dest, ignore=IGNORE_COPY)
    for rel, text in changes.items():
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode("utf-8"))


def gate_changes(repo: Path, changed: Dict[str, str], *, timeout: int = 600, sandbox: str = "none", install_deps: bool = False,
                 log: Callable[[str], None] = lambda m: None,
                 runner: Callable = run_with_tree_kill) -> Tuple[Dict[str, str], GateResult]:
    """Returns (the fixes to keep, what happened). Never raises: a suite that cannot run just skips the gate."""
    gate = GateResult()
    started = time.time()
    if not changed:
        gate.note = "No fixes to check."
        return changed, gate
    with tempfile.TemporaryDirectory(prefix="codeghost_gate_") as tmp:
        work = Path(tmp) / "w"
        xml = work / ".codeghost-junit.xml"
        _materialize(repo, work, {})
        # A container brings its own tools, so what is installed here does not matter for it.
        which = (lambda tool: tool) if sandbox == "docker" else shutil.which
        suite = detect_suite(work, xml, which)
        if suite is None:
            absent, other = missing_runner(work, which), unsupported_runner(work)
            if absent:
                gate.environment = [absent.to_dict()]
                gate.note = f"{absent.message} The fixes were not test-checked."
            elif other:
                gate.note = f"This looks like a {other} project. CodeGhost cannot run its tests yet, so the fixes were not test-checked."
            else:
                gate.note = "No test suite found (pytest, npm test, go test or Maven), so the fixes were not test-checked."
            return changed, gate
        gate.suite, gate.command = suite.kind, " ".join(suite.command[:4])
        log(f"Running the project's tests before the fixes ({suite.kind})")
        base = run_suite(work, suite, timeout, sandbox, install_deps, runner, Path(tmp))
        gate.environment = [p.to_dict() for p in base.environment]
        if not base.ran or (not base.ok and not base.per_test) or (base.per_test and not base.passed):
            gate.note = ("The tests could not be run on the original code, so the fixes were not test-checked. "
                         + (" ".join(p.message for p in base.environment[:3]) or base.note or "Install the project's dependencies first, or pass --install-deps."))[:400]
            return changed, gate
        before_ok = base.passed if base.per_test else set()
        gate.baseline_passed = len(before_ok)
        if base.environment:
            gate.note = "Some tests could not run here, so they checked nothing: " + " ".join(p.message for p in base.environment[:3])

        def newly_broken(res: SuiteResult) -> List[str]:
            if not res.ran:
                return ["(the test run did not finish)"]
            if res.per_test:
                # A fix that stops a test file from loading makes its tests vanish instead of fail.
                lost = before_ok - res.passed
                return sorted(lost if res.failed - base.failed or not res.passed else lost & res.failed)
            return [] if res.ok else ["(the suite now fails)"]

        def check(files: List[str]) -> List[str]:
            _materialize(repo, work, {f: changed[f] for f in files})
            return newly_broken(run_suite(work, suite, timeout, sandbox, install_deps, runner, Path(tmp)))

        files = sorted(changed)
        log(f"Running the tests with {len(files)} changed file(s)")
        broken = check(files)
        if not broken:
            gate.status, gate.seconds = "passed", round(time.time() - started, 1)
            return changed, gate

        bad: Dict[str, List[str]] = {}

        def search(group: List[str], known_broken: List[str]) -> None:
            if len(group) == 1:
                bad[group[0]] = known_broken
                return
            mid = len(group) // 2
            for half in (group[:mid], group[mid:]):
                b = check(half)
                if b:
                    search(half, b)

        search(files, broken)
        keep = {f: changed[f] for f in files if f not in bad}
        if keep:
            again = check(sorted(keep))
            if again:                      # the survivors interact badly: give up on all fixes rather than guess
                gate.status = "reverted_all"
                gate.note = "Tests still failed with the remaining fixes, so no fix was kept."
                gate.reverted = [{"file_path": f, "tests": again[:5]} for f in files]
                gate.seconds = round(time.time() - started, 1)
                return {}, gate
        gate.status = "reverted" if bad else "unstable"
        if not bad:
            gate.note = "The tests failed with all fixes but passed with each part; the failure may be flaky. Fixes were kept."
            keep = dict(changed)
        gate.reverted = [{"file_path": f, "tests": t[:5]} for f, t in bad.items()]
        gate.seconds = round(time.time() - started, 1)
        return keep, gate
