"""Run a Maven project's JUnit tests and parse the failures.

Mirrors ``codeghost_core/healing/runner.py`` (the Python/pytest runner) so the rest
of the healing loop can treat Java the same way: a ``TestRun`` of passed
test ids and parsed ``TestFailure`` objects with a traceback to localize
from.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import List, Optional, Tuple

from codeghost_core.closed import run_tests_closed
from codeghost_core.healing.environment import MISSING_TOOL, EnvProblem
from codeghost_core.healing.isolation import TOOL_ENV_KEYS, confined_env, maven_repository
from codeghost_core.healing.runner import TestFailure, TestRun, not_run, run_with_tree_kill, split_environment

SUREFIRE_DIR = Path("target") / "surefire-reports"


def _parse_surefire_report(xml_path: Path) -> Tuple[List[str], List[TestFailure]]:
    passed: List[str] = []
    failed: List[TestFailure] = []
    try:
        root = ET.parse(xml_path).getroot()
    except ET.ParseError:
        return passed, failed
    classname = root.get("name", xml_path.stem)
    for case in root.iter("testcase"):
        test_id = f"{case.get('classname', classname)}::{case.get('name', '')}"
        problem = case.find("failure")
        if problem is None:
            problem = case.find("error")
        if problem is None:
            if case.find("skipped") is None:
                passed.append(test_id)
            continue
        text = problem.text or ""
        etype = (problem.get("type") or "AssertionError").split(".")[-1]
        message = problem.get("message", "") or ""
        failed.append(TestFailure(test_id, etype, message, text, frames=[]))
    return passed, failed


def run_java_tests(
    workdir: Path,
    test_args: Optional[List[str]] = None,
    timeout: int = 300,
    use_docker: bool = False,
) -> TestRun:
    """Run ``mvn test`` in ``workdir`` and return passed tests and parsed failures.

    ``test_args`` may include a Maven ``-Dtest=...`` style filter. With ``use_docker`` it runs in the closed container.
    """
    workdir, done = Path(workdir).resolve(), None
    mvn = shutil.which("mvn")
    if mvn is None and not use_docker:
        return TestRun([], [], "Maven ('mvn') is not installed or not on PATH.", -1, environment=[EnvProblem(
            MISSING_TOOL, "mvn", "Maven is not installed or not on PATH, so the project's tests were not run.")])

    reports_dir = workdir / SUREFIRE_DIR
    if reports_dir.exists():
        shutil.rmtree(reports_dir)

    # surefire.timeout kills a test JVM stuck in an endless loop before our own (longer) timeout fires
    cmd = [mvn, "-q", "-B", "-DtrimStackTrace=false", f"-Dsurefire.timeout={max(30, timeout // 3)}", *maven_repository(),
           "test", *(test_args or [])]
    try:
        if use_docker:
            done = run_tests_closed("maven", workdir, [c for c in cmd if not (c or "").startswith("-Dmaven.repo.local=")], timeout)
            if not done.ran:                                 # asked for isolation: never fall back to running on this machine
                return not_run(done)
            if done.timed_out:
                return TestRun([], [], done.output[-4000:], -1, timed_out=True, done=done)
            proc = subprocess.CompletedProcess(done.command, done.code, done.output, "")
        else:
            with tempfile.TemporaryDirectory(prefix="codeghost-home-", ignore_cleanup_errors=True) as home:
                proc = run_with_tree_kill(cmd, workdir, confined_env(workdir, TOOL_ENV_KEYS, base=Path(home), tools="maven"), timeout)
    except subprocess.TimeoutExpired as exc:
        return TestRun([], [], str(exc.stdout or "")[-4000:], -1, timed_out=True)

    passed: List[str] = []
    failed: List[TestFailure] = []
    if reports_dir.exists():
        for xml_path in sorted(reports_dir.glob("TEST-*.xml")):
            p, f = _parse_surefire_report(xml_path)
            passed += p
            failed += f

    output = (proc.stdout + proc.stderr)[-8000:]
    if not failed and proc.returncode != 0:                  # also when some tests passed before Maven stopped
        # Compile error or Maven couldn't even reach the test phase (e.g. missing
        # dependencies). Surface it as a single failure so the loop has something
        # to report rather than silently looking like "no tests found".
        failed = [TestFailure("<build>", "BuildError", output.strip().splitlines()[-1] if output.strip() else "",
                              output, frames=[])]

    failed, blocked, problems = split_environment("maven", workdir, failed, output, closed=use_docker)
    return TestRun(passed, failed, output, proc.returncode, blocked=blocked, environment=problems, done=done)
