"""Run the project's own tests before and after the fixes, and undo any fix that breaks a test that used to pass.

``--verify-tests`` turns this on. It EXECUTES THE REPOSITORY'S CODE (its tests), which is why it is opt-in. The tests run in a closed
container (see ``codeghost_core/closed``); ``--sandbox none`` runs them on this machine instead.

Suites understood: pytest (Python), ``npm test`` (Node), ``go test`` and Maven (Java). Per-test results are used where the
tool reports them (pytest, Go, Maven); for npm only the overall pass/fail is known.

Fixes are kept or undone per FILE (a file's fixes are one unit). If tests fail after all fixes, the changed files are
searched by halves for the ones that cause it; the survivors are re-run once more to confirm the suite is green again.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set, Tuple

from codeghost_core.closed import default_sandbox, run_tests_closed
from codeghost_core.healing.environment import MISSING_TOOL, EnvProblem, diagnose, merge, missing_runner, npm_test_script, unsupported_runner
from codeghost_core.healing.isolation import TOOL_ENV_KEYS, confined_env, copy_without_escaping_links, maven_repository
from codeghost_core.healing.runner import run_with_tree_kill

IGNORE_COPY = shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache", ".mypy_cache")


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
    code: int = -1                         # how the command ended
    incomplete: bool = False               # the tool stopped early (a module did not build, its process was killed): some tests never ran
    counted: Tuple[int, int] = (0, 0)      # npm: (passed, failed) as the test tool's own summary says; it names no tests
    seconds: float = 0.0
    environment: List[EnvProblem] = field(default_factory=list)     # what this machine lacks to run (some of) the tests
    why: Dict[str, str] = field(default_factory=dict)               # failed test -> its message, where the tool gives one
    done: Optional[object] = None                                   # closed.Finished: how the container ran, for the evidence
    notes: List[str] = field(default_factory=list)                  # container: where the prepared packages differ from the project's lists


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
    runs: Optional[Tuple[SuiteResult, SuiteResult]] = None  # without the fixes, and with those that were kept; for the evidence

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


_NODE_COUNTS = (  # (passed, failed) of the usual tools: node's own runner (two styles), mocha, jest, vitest, ava, tap
    (r"^(?:#|ℹ) pass +(\d+)", r"^(?:#|ℹ) fail +(\d+)"), (r"^\s*(\d+) passing\b", r"^\s*(\d+) failing\b"),
    (r"^Tests:\s.*?(\d+) passed", r"^Tests:\s.*?(\d+) failed"), (r"^\s*Tests\s.*?(\d+) passed", r"^\s*Tests\s.*?(\d+) failed"),
    (r"^\s*(\d+) tests? passed", r"^\s*(\d+) tests? failed"),
)


_NODE_NONE = re.compile(r"^(?:#|ℹ) tests +0\s*$", re.M)


def count_node_tests(text: str) -> Tuple[int, int]:
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    for good, bad in _NODE_COUNTS:                          # a package can start its tool several times
        found = [sum(map(int, re.findall(p, text, re.M))) for p in (good, bad)]
        if any(found):
            return found[0], found[1]
    return 0, 0


# ------------------------------------------------------------------------------------------------ running
def _full_path(command: List[str]) -> List[str]:
    """Windows starts a bare name only if it is an .exe, but ``npm`` and ``mvn`` are .cmd files there."""
    return [shutil.which(command[0]) or command[0], *command[1:]]


def run_suite(workdir: Path, suite: Suite, timeout: int = 600, sandbox: Optional[str] = None, install_deps: bool = False,
              runner: Callable = run_with_tree_kill, env_base: Optional[Path] = None, log: Callable[[str], None] = lambda m: None,
              environment=None) -> SuiteResult:
    """``env_base`` is where the run's throwaway HOME goes (default: inside ``workdir``). In a container the packages the project lists are
    always prepared, so ``install_deps`` matters only on this machine. ``environment``: a prepared one to use as it is."""
    sandbox = sandbox or default_sandbox()
    res = SuiteResult()
    started = time.time()
    xml = workdir / ".codeghost-junit.xml"
    command = suite.command
    try:
        if sandbox == "docker":
            command = [c.replace(str(xml), "/work/.codeghost-junit.xml") for c in command]
            done = run_tests_closed(suite.kind, workdir, command, timeout, log, environment=environment)
            res.done = done
            res.notes = list(done.environment.notes) if done.environment else []
            if not done.ran:
                res.note = done.note
                res.environment = [EnvProblem(MISSING_TOOL if done.environment is None else "not_prepared", "closed container", done.note)]
                return res
            if done.timed_out:
                raise subprocess.TimeoutExpired(command, timeout)
            res.note = done.note
            proc = subprocess.CompletedProcess(command, done.code, done.output, "")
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
    res.ran, res.code = True, proc.returncode
    res.seconds = round(time.time() - started, 1)
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if suite.kind == "pytest":
        res.passed, res.failed = parse_junit_files([xml])
        res.why = failure_messages([xml])
        res.per_test = xml.exists()
    elif suite.kind == "go":
        res.passed, res.failed = parse_go_json(proc.stdout or "")
        res.per_test = bool(res.passed or res.failed)
    elif suite.kind == "maven":
        reports = list(workdir.glob("**/target/surefire-reports/*.xml"))
        res.passed, res.failed = parse_junit_files(reports)
        res.why = failure_messages(reports)
        res.per_test = bool(res.passed or res.failed)
    elif suite.kind == "npm":
        res.counted = count_node_tests(out)
    if res.per_test:
        # Maven runs with failing tests ignored, so any error is something else. For the others, failing tests explain the error.
        res.incomplete = proc.returncode != 0 if suite.kind == "maven" else not res.failed and proc.returncode not in ((0, 1) if suite.kind == "pytest" else (0,))
        res.ok = not res.failed and bool(res.passed) and not res.incomplete
        if res.incomplete:
            why = re.search(r"^.*(?:forked VM terminated|COMPILATION ERROR|Failed to execute goal|OutOfMemoryError).*$", out, re.M)
            res.note = f"Not all tests ran: the test tool stopped early. {why.group(0).strip()[:300] if why else ''}".strip()
    else:
        res.ok = proc.returncode == 0
        if res.ok and suite.kind == "npm" and not any(res.counted) and _NODE_NONE.search(out):
            res.ok, res.note = False, "The project's test command ended without an error, but it found no test to run."
    if not res.ok:
        res.environment += _environment_problems(suite.kind, workdir, xml, res, out)
        if not res.failed and not res.per_test:
            res.note = res.note or out.strip()[-300:]
    return res


def _environment_problems(kind: str, workdir: Path, xml: Path, res: SuiteResult, output: str) -> List[EnvProblem]:
    """What this machine lacks, from each failed test when there are results per test, else from everything printed."""
    if kind == "pytest" and res.per_test:
        from codeghost_core.healing.runner import parse_junit, split_environment
        return split_environment(kind, workdir, parse_junit(xml, workdir)[1], output)[2]
    if res.per_test and kind != "go":                       # JUnit results from Maven: the build worked, so these are real failures
        return []
    return merge(p for p in [diagnose(kind, workdir, output)] if p)


def failure_messages(files: List[Path]) -> Dict[str, str]:
    """Why each failed test failed, in a few words (JUnit result files)."""
    out: Dict[str, str] = {}
    for path in files:
        try:
            root = ET.parse(path).getroot()
        except (ET.ParseError, OSError):
            continue
        for case in root.iter("testcase"):
            bad = case.find("failure") if case.find("failure") is not None else case.find("error")
            if bad is not None:
                out[f"{case.get('classname', '')}::{case.get('name', '')}"] = (bad.get("message") or (bad.text or "").strip()[-300:])[:300]
    return out


# ------------------------------------------------------------------------------------------------ the gate
def _materialize(repo: Path, dest: Path, changes: Dict[str, str]) -> None:
    if dest.exists():
        shutil.rmtree(dest)
    copy_without_escaping_links(repo, dest, ignore=IGNORE_COPY)
    for rel, text in changes.items():
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode("utf-8"))


def newly_broken(before: SuiteResult, after: SuiteResult) -> List[str]:
    """Tests that passed before a change and do not pass after it."""
    before_ok = before.passed if before.per_test else set()
    if not after.ran:
        return ["(the test run did not finish)"]
    if after.incomplete and not before.incomplete:
        return sorted(before_ok - after.passed) or ["(the test tool stopped early)"]
    if after.per_test:
        # A fix that stops a test file from loading makes its tests vanish instead of fail.
        lost = before_ok - after.passed
        return sorted(lost if after.failed - before.failed or not after.passed else lost & after.failed)
    return [] if after.ok else ["(the suite now fails)"]


class PatchTrials:
    """Runs the project's tests with one proposed patch at a time, so that a fix is chosen among patches that break nothing.

    ``gate_changes`` still judges all fixes together at the end. At most ``MAX_RUNS`` runs are spent here; a patch after that is not
    tried on its own. The limit is a number, not a time, so the same input gives the same decisions on a slower computer."""
    MAX_RUNS = 40

    def __init__(self, repo: Path, *, timeout: int = 600, sandbox: Optional[str] = None, install_deps: bool = False,
                 log: Callable[[str], None] = lambda m: None, runner: Callable = run_with_tree_kill):
        self.repo, self.timeout, self.sandbox = Path(repo), timeout, sandbox or default_sandbox()
        self.install_deps, self.log, self.runner = install_deps, log, runner
        self.runs = 0
        self.rejected: List[Dict] = []
        self._results: Dict[Tuple[str, str], SuiteResult] = {}
        self._base: Optional[SuiteResult] = None
        self._usable: Optional[bool] = None

    def _run(self, changes: Dict[str, str]) -> Optional[SuiteResult]:
        with tempfile.TemporaryDirectory(prefix="codeghost_try_", ignore_cleanup_errors=True) as tmp:
            work = Path(tmp) / "w"
            _materialize(self.repo, work, changes)
            suite = detect_suite(work, work / ".codeghost-junit.xml", (lambda tool: tool) if self.sandbox == "docker" else shutil.which)
            if suite is None:
                return None
            self.runs += 1
            return run_suite(work, suite, self.timeout, self.sandbox, self.install_deps, self.runner, Path(tmp), self.log)

    @property
    def usable(self) -> bool:
        """The unchanged code's tests run here and at least one passes."""
        if self._usable is None:
            self.log("Running the project's tests before any fix is chosen")
            self._base = self._run({})
            b = self._base
            self._usable = bool(b and b.ran and (b.passed if b.per_test else b.ok))
            if self._usable:
                self.timeout = min(self.timeout, max(60, int(b.seconds * 10)))         # an endless loop needs no more
        return self._usable

    def results(self) -> str:
        """What the unchanged code's tests say, for the model."""
        if not self.usable:
            return ""
        b = self._base
        if not b.per_test:
            return "The project's tests pass."
        text = f"{len(b.passed)} tests pass and {len(b.failed)} fail. A change must not break a passing one."
        return text + "".join(f"\nfails: {t}: {b.why.get(t, '')[:200]}" for t in sorted(b.failed)[:3])

    def broken_by(self, rel: str, before: str, after: str) -> Optional[Tuple[List[str], str]]:
        """(passing tests that ``after`` breaks, why). An empty list: it breaks none. None: it was not tried."""
        if not self.usable:
            return None
        original = (self.repo / rel).read_bytes().decode("utf-8", errors="replace") if (self.repo / rel).is_file() else None
        for text in ([before] if before != original else []) + [after]:
            if (rel, text) not in self._results:
                if self.runs >= self.MAX_RUNS:
                    return None
                self._results[(rel, text)] = self._run({rel: text}) or SuiteResult()
        now = self._results[(rel, after)]
        already = set(newly_broken(self._base, self._results[(rel, before)])) if before != original else set()      # by an earlier fix in this file
        broken = [t for t in newly_broken(self._base, now) if t not in already]
        why = next((f"{t}: {now.why[t]}" for t in broken if now.why.get(t)), now.note)
        return broken, why


def gate_changes(repo: Path, changed: Dict[str, str], *, timeout: int = 600, sandbox: Optional[str] = None, install_deps: bool = False,
                 log: Callable[[str], None] = lambda m: None,
                 runner: Callable = run_with_tree_kill) -> Tuple[Dict[str, str], GateResult]:
    """Returns (the fixes to keep, what happened). Never raises: a suite that cannot run just skips the gate."""
    sandbox = sandbox or default_sandbox()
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
        base = run_suite(work, suite, timeout, sandbox, install_deps, runner, Path(tmp), log)
        gate.environment = [p.to_dict() for p in base.environment]
        if not base.ran or (not base.ok and not base.per_test) or (base.per_test and not base.passed):
            gate.note = ("The tests could not be run on the original code, so the fixes were not test-checked. "
                         + (" ".join(p.message for p in base.environment[:3]) or base.note or "Install the project's dependencies first, or pass --install-deps."))[:600]
            return changed, gate
        before_ok = base.passed if base.per_test else set()
        gate.baseline_passed = len(before_ok)
        if base.environment:
            gate.note = "Some tests could not run here, so they checked nothing: " + " ".join(p.message for p in base.environment[:3])
        elif base.incomplete:
            gate.note = base.note + " This happens without the fixes too, so the missing tests checked nothing."

        def check(files: List[str]) -> List[str]:
            _materialize(repo, work, {f: changed[f] for f in files})
            result = run_suite(work, suite, timeout, sandbox, install_deps, runner, Path(tmp))
            gate.runs = (base, result)
            return newly_broken(base, result)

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
