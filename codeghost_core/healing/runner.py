"""Run a project's tests in isolation and parse the failures.

Tests run as a subprocess with a timeout, a scrubbed environment (no API keys
or tokens leak into code under test) or, when a container is asked for, in
the closed runner (codeghost_core/closed), which has no network.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from codeghost_core.healing.environment import MISSING_TOOL, EnvProblem, _python_modules, diagnose, merge, needs_internet
from codeghost_core.healing.isolation import SAFE_ENV_KEYS, confined_env  # noqa: F401  (SAFE_ENV_KEYS is imported from here elsewhere)

FRAME_RE = re.compile(r'File "(?P<file>[^"]+)", line (?P<line>\d+), in (?P<func>\S+)')


def run_with_tree_kill(cmd, cwd, env, timeout: int) -> "subprocess.CompletedProcess":
    """``subprocess.run`` with a timeout that also kills the child's children.

    Plain ``subprocess.run(timeout=...)`` only kills the direct child. On Windows, ``mvn.cmd`` starts a JVM that keeps
    running (and keeps the output pipe open), so a test with an endless loop made the whole run hang forever.
    """
    kwargs = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt" else {"start_new_session": True}
    proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **kwargs)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            if os.name == "nt":
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, timeout=30)
            else:
                import signal
                os.killpg(proc.pid, signal.SIGKILL)
        except (OSError, subprocess.SubprocessError):
            proc.kill()
        try:
            out, err = proc.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            out, err = "", ""
        raise subprocess.TimeoutExpired(cmd, timeout, output=out, stderr=err)
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)


@dataclass
class Frame:
    file: str
    line: int
    function: str


@dataclass
class TestFailure:
    test_id: str
    error_type: str
    message: str
    traceback: str
    frames: List[Frame] = field(default_factory=list)


@dataclass
class TestRun:
    passed: List[str]
    failed: List[TestFailure]
    errors_output: str
    returncode: int
    timed_out: bool = False
    # Tests that could not run because this machine lacks something. They are not in ``failed``: they show no bug.
    blocked: List[TestFailure] = field(default_factory=list)
    environment: List[EnvProblem] = field(default_factory=list)
    done: Optional[object] = None                            # closed.Finished: how the container ran, for the evidence

    @property
    def ok(self) -> bool:
        return not self.failed and not self.blocked and not self.environment and not self.timed_out and self.returncode in (0, 5)

    @property
    def failed_ids(self) -> List[str]:
        return [f.test_id for f in self.failed]


def _parse_frames(text: str, workdir: Path) -> List[Frame]:
    frames = []
    root = workdir.resolve()
    for m in FRAME_RE.finditer(text):
        raw_path = m.group("file")
        try:
            rel = Path(raw_path).resolve().relative_to(root).as_posix()
        except ValueError:
            rel = raw_path.replace("\\", "/")
        frames.append(Frame(rel, int(m.group("line")), m.group("func")))
    return frames


def parse_junit(xml_path: Path, workdir: Path) -> tuple[List[str], List[TestFailure]]:
    passed: List[str] = []
    failed: List[TestFailure] = []
    if not xml_path.exists():
        return passed, failed
    root = ET.parse(xml_path).getroot()
    for case in root.iter("testcase"):
        test_id = f"{case.get('classname', '')}::{case.get('name', '')}"
        problem = case.find("failure")
        if problem is None:
            problem = case.find("error")
        if problem is None:
            if case.find("skipped") is None:
                passed.append(test_id)
            continue
        text = problem.text or ""
        message = problem.get("message", "") or ""
        etype = message.split(":", 1)[0].strip()
        if not re.fullmatch(r"[A-Za-z_][\w.]*", etype) or ":" not in message:            # "assert [1] == [2]\n  At index 0 diff: ..." names no error
            etype = problem.get("type") or ("AssertionError" if message.startswith("assert ") else "Error")
        failed.append(TestFailure(test_id, etype.split(".")[-1], message, text, _parse_frames(text, workdir)))
    return passed, failed


def run_tests(
    workdir: Path,
    test_args: Optional[List[str]] = None,
    timeout: int = 300,
    use_docker: bool = False,
) -> TestRun:
    """Run pytest in ``workdir`` and return passed tests, failures of the software, and tests this machine could not run.

    With ``use_docker`` the tests run in the same closed container as ``--sandbox docker``."""
    workdir, done = Path(workdir).resolve(), None
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "report.xml"
        # One module that cannot be imported must not hide the results of all the others.
        pytest_args = ["-q", "-p", "no:cacheprovider", "--tb=native", "--continue-on-collection-errors", *(test_args or [])]
        try:
            if use_docker:
                from codeghost_core.closed import run_tests_closed
                report = workdir / ".codeghost-junit.xml"
                done = run_tests_closed("pytest", workdir, [sys.executable, "-m", "pytest", *pytest_args, "--junitxml=/work/.codeghost-junit.xml"], timeout)
                if not done.ran:                             # asked for isolation: never fall back to running on this machine
                    return not_run(done)
                if done.timed_out:
                    return TestRun([], [], done.output[-4000:], -1, timed_out=True, done=done)
                proc = subprocess.CompletedProcess(done.command, done.code, done.output, "")
            else:
                cmd = [sys.executable, "-m", "pytest", *pytest_args, f"--junitxml={report}"]  # same interpreter, also on Windows
                proc = run_with_tree_kill(cmd, workdir, confined_env(workdir, base=Path(tmp)), timeout)
        except subprocess.TimeoutExpired as exc:
            return TestRun([], [], str(exc.stdout or "")[-4000:], -1, timed_out=True)
        passed, failed = parse_junit(report, workdir)
        if use_docker:
            report.unlink(missing_ok=True)
            for frame in (fr for f in failed for fr in f.frames):       # paths inside the container -> paths in the repository
                frame.file = frame.file.removeprefix("/work/")
        output = (proc.stdout + proc.stderr)[-8000:]
        if not passed and not failed and proc.returncode not in (0, 5):
            # Collection error (e.g. SyntaxError while importing): surface it as a failure.
            failed = [TestFailure("<collection>", _guess_error_type(output), output.strip().splitlines()[-1] if output.strip() else "",
                                  output, _parse_frames(output, workdir))]
        failed, blocked, problems = split_environment("pytest", workdir, failed, output, closed=use_docker)
        return TestRun(passed, failed, output, proc.returncode, blocked=blocked, environment=problems, done=done)


def not_run(done) -> TestRun:
    """The closed runner ran nothing. That says nothing about the software."""
    return TestRun([], [], done.note, -1, environment=[EnvProblem(MISSING_TOOL if done.environment is None else "not_prepared", "closed container", done.note)])


def split_environment(kind: str, workdir: Path, failed: List[TestFailure], output: str, closed: bool = False) -> tuple:
    """(failures of the software, tests blocked by this machine, what is missing). In a closed container a test that needs the
    internet fails because of the container."""
    if not failed:
        return failed, [], []
    own = _python_modules(workdir) if kind == "pytest" else None
    real, blocked, problems = [], [], []
    for f in failed:
        whole = f.test_id in ("<collection>", "<build>")                # nothing ran: only the tool's own output says why
        text = output if whole else f"{f.traceback}\n{f.message}"
        problem = diagnose(kind, workdir, text, own) or (needs_internet(text) if closed else None)
        if problem is None:
            real.append(f)
        else:
            problem.tests.append(f.test_id)
            blocked.append(f)
            problems.append(problem)
    return real, blocked, merge(problems)


def _guess_error_type(output: str) -> str:
    m = re.findall(r"^E?\s*(\w+(?:Error|Exception))\b", output, re.MULTILINE)
    return m[-1] if m else "Error"
