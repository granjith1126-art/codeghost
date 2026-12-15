"""Run a Maven project's JUnit tests and parse the failures.

Mirrors ``codeghost_core/healing/runner.py`` (the Python/pytest runner) so the rest
of the healing loop can treat Java the same way: a ``TestRun`` of passed
test ids and parsed ``TestFailure`` objects with a traceback to localize
from.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import List, Optional, Tuple

from codeghost_core.healing.runner import SAFE_ENV_KEYS, TestFailure, TestRun, run_with_tree_kill

SUREFIRE_DIR = Path("target") / "surefire-reports"


def _scrubbed_env() -> dict:
    env = {k: v for k, v in os.environ.items() if k in SAFE_ENV_KEYS}
    # Maven needs its own install dir and repo cache located; keep those if present
    # so the sandbox's offline/local repo (if any) is still found.
    for key in ("MAVEN_HOME", "M2_HOME", "M2", "JAVA_HOME"):
        if key in os.environ:
            env[key] = os.environ[key]
    return env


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
) -> TestRun:
    """Run ``mvn test`` in ``workdir`` and return passed tests and parsed failures.

    ``test_args`` may include a Maven ``-Dtest=...`` style filter.
    """
    workdir = Path(workdir).resolve()
    mvn = shutil.which("mvn")
    if mvn is None:
        return TestRun([], [], "Maven ('mvn') is not installed or not on PATH.", -1, timed_out=False)

    reports_dir = workdir / SUREFIRE_DIR
    if reports_dir.exists():
        shutil.rmtree(reports_dir)

    # surefire.timeout kills a test JVM stuck in an endless loop before our own (longer) timeout fires
    cmd = [mvn, "-q", "-B", "-DtrimStackTrace=false", f"-Dsurefire.timeout={max(30, timeout // 3)}", "test", *(test_args or [])]
    try:
        proc = run_with_tree_kill(cmd, workdir, _scrubbed_env(), timeout)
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
    if not passed and not failed and proc.returncode != 0:
        # Compile error or Maven couldn't even reach the test phase (e.g. missing
        # dependencies). Surface it as a single failure so the loop has something
        # to report rather than silently looking like "no tests found".
        failed = [TestFailure("<build>", "BuildError", output.strip().splitlines()[-1] if output.strip() else "",
                              output, frames=[])]

    return TestRun(passed, failed, output, proc.returncode)
