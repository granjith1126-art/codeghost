"""Run a project's tests in isolation and parse the failures.

Tests run as a subprocess with a timeout, a scrubbed environment (no API keys
or tokens leak into code under test) and, when Docker is available and
requested, inside a container with no network.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

SAFE_ENV_KEYS = {"PATH", "HOME", "LANG", "LC_ALL", "PYTHONPATH", "TMPDIR", "TEMP", "TMP",
                 # Windows needs these for Python and subprocesses to start
                 "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "USERPROFILE", "APPDATA", "LOCALAPPDATA"}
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

    @property
    def ok(self) -> bool:
        return not self.failed and not self.timed_out and self.returncode in (0, 5)

    @property
    def failed_ids(self) -> List[str]:
        return [f.test_id for f in self.failed]


def _scrubbed_env(workdir: Path) -> Dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in SAFE_ENV_KEYS}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPATH"] = os.pathsep.join(p for p in [str(workdir), str(workdir / "src")] if Path(p).exists())
    return env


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
        etype = message.split(":", 1)[0].strip() if ":" in message else (problem.get("type") or "Error")
        failed.append(TestFailure(test_id, etype.split(".")[-1], message, text, _parse_frames(text, workdir)))
    return passed, failed


def run_tests(
    workdir: Path,
    test_args: Optional[List[str]] = None,
    timeout: int = 300,
    use_docker: bool = False,
    docker_image: str = "python:3.12-slim",
) -> TestRun:
    """Run pytest in ``workdir`` and return passed tests and parsed failures."""
    workdir = Path(workdir).resolve()
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "report.xml"
        pytest_args = ["-q", "-p", "no:cacheprovider", "--tb=native", f"--junitxml={report}", *(test_args or [])]
        if use_docker and shutil.which("docker"):
            cmd = ["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--memory", "1g",
                   "--pids-limit", "256", "-v", f"{workdir}:/work", "-v", f"{tmp}:/report", "-w", "/work",
                   docker_image, "sh", "-c",
                   "pip install -q pytest >/dev/null 2>&1; python -m pytest "
                   + " ".join(shlex.quote(a.replace(str(report), "/report/report.xml")) for a in pytest_args)]
        else:
            cmd = [sys.executable, "-m", "pytest", *pytest_args]  # same interpreter, also on Windows
        try:
            proc = run_with_tree_kill(cmd, workdir, _scrubbed_env(workdir), timeout)
        except subprocess.TimeoutExpired as exc:
            return TestRun([], [], str(exc.stdout or "")[-4000:], -1, timed_out=True)
        passed, failed = parse_junit(report, workdir)
        output = (proc.stdout + proc.stderr)[-8000:]
        if not passed and not failed and proc.returncode not in (0, 5):
            # Collection error (e.g. SyntaxError while importing): surface it as a failure.
            failed = [TestFailure("<collection>", _guess_error_type(output), output.strip().splitlines()[-1] if output.strip() else "",
                                  output, _parse_frames(output, workdir))]
        return TestRun(passed, failed, output, proc.returncode)


def _guess_error_type(output: str) -> str:
    m = re.findall(r"^E?\s*(\w+(?:Error|Exception))\b", output, re.MULTILINE)
    return m[-1] if m else "Error"
