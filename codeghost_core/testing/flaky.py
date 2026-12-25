"""Tests that tend to be flaky: a static check (reads files) and an optional rerun (runs the repository's tests).

The static check only says "this test depends on something that changes between runs" (wall clock, unseeded randomness, real
sleeps, the network, a fixed temp path, shared global state, retry/skip markers). It does not know that the test is flaky.

``rerun`` runs the chosen tests N times on a throwaway copy of the repository and reports the ones that passed in some runs and
failed in others. It EXECUTES THE REPOSITORY'S CODE, so the command line asks for it explicitly (``--rerun N``). They
run in a closed container, unless the person chose ``--sandbox none``. Per-test results exist for pytest and Go; other runners are not supported here.
"""
from __future__ import annotations

import re
import shutil
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional

from codeghost_core.analysis.codegraph import _walk
from codeghost_core.closed import default_sandbox
from codeghost_core.healing.isolation import copy_without_escaping_links
from codeghost_core.healing.runner import run_with_tree_kill
from codeghost_core.healing.test_gate import IGNORE_COPY, Suite, SuiteResult, run_suite
from codeghost_core.testing.select import is_test_file

# (rule, severity, languages, regex, message)
PATTERNS = [
    ("FLAKY_SLEEP", "warning", "py js go java", r"\btime\.sleep\s*\(\s*[0-9.]+|\bsetTimeout\s*\([^)]*,\s*\d{3,}|\btime\.Sleep\s*\(|\bThread\.sleep\s*\(",
     "A real sleep makes the test depend on timing; wait for the condition (poll with a timeout, fake timers) instead."),
    ("FLAKY_RANDOM", "warning", "py js go java", r"\brandom\.(?:random|randint|choice|shuffle|sample|uniform)\s*\(|\bMath\.random\s*\(|\brand\.(?:Int|Intn|Float64|Shuffle)\w*\s*\(|\bnew\s+Random\s*\(\s*\)",
     "Unseeded randomness: a failing input cannot be reproduced; seed it and print the seed."),
    ("FLAKY_CLOCK", "info", "py js go java", r"\bdatetime\.(?:now|utcnow|today)\s*\(|\btime\.time\s*\(|\bDate\.now\s*\(|\bnew\s+Date\s*\(\s*\)|\btime\.Now\s*\(|\bSystem\.currentTimeMillis\s*\(|\bLocalDate(?:Time)?\.now\s*\(",
     "Reads the wall clock: results change with the time of day, month end, time zone or a slow machine; inject or freeze the clock."),
    ("FLAKY_NETWORK", "warning", "py js go java", r"\brequests\.(?:get|post|put|delete|head)\s*\(\s*f?['\"]https?://|\burlopen\s*\(\s*['\"]https?://|\b(?:fetch|axios\.(?:get|post))\s*\(\s*['\"`]https?://(?!localhost|127\.0\.0\.1)|\bhttp\.(?:Get|Post)\s*\(\s*\"https?://(?!localhost|127\.0\.0\.1)|\bnew\s+URL\s*\(\s*\"https?://(?!localhost|127\.0\.0\.1)",
     "Calls a real remote server: the test fails whenever the network or that server does; use a mock or a local fake."),
    ("FLAKY_FIXED_TMP", "info", "py js go java", r"['\"`]/tmp/[\w.\-/]+['\"`]|['\"]C:\\\\Temp\\\\|\bos\.path\.join\s*\(\s*['\"]/tmp['\"]",
     "A fixed path in the shared temp folder: parallel runs and leftovers from earlier runs collide; use tmp_path / mkdtemp."),
    ("FLAKY_RETRY_MARKER", "info", "py js go java", r"@pytest\.mark\.flaky|@flaky\b|@retry\b|\bjest\.retryTimes\s*\(|@RepeatedTest|@Retry\b|@pytest\.mark\.skip\(reason=['\"][^'\"]*flak",
     "The test is already marked as retried or flaky: a known problem hidden behind retries."),
    ("FLAKY_FOCUSED", "warning", "js", r"\b(?:it|test|describe)\.only\s*\(|\bfdescribe\s*\(|\bfit\s*\(",
     "A focused test (.only) makes every other test in the suite silently not run."),
    ("FLAKY_GLOBAL_STATE", "info", "py", r"^\s*global\s+\w+",
     "A test changes a module-level global: later tests see it, so the result depends on test order."),
    ("FLAKY_ENV_MUTATION", "info", "py", r"\bos\.environ\[[^\]]+\]\s*=|\bos\.putenv\s*\(|\bos\.chdir\s*\(",
     "Changes process-wide state without undoing it; use monkeypatch.setenv / monkeypatch.chdir."),
]
LANG_OF = {".py": "py", ".js": "js", ".jsx": "js", ".ts": "js", ".tsx": "js", ".mjs": "js", ".go": "go", ".java": "java"}
COMMENT = re.compile(r"^\s*(#|//|\*|/\*)")


@dataclass
class FlakyFinding:
    path: str
    line: int
    rule_id: str
    severity: str
    message: str
    snippet: str

    def to_dict(self) -> dict:
        return dict(self.__dict__)


def scan_flaky_patterns(root: Path, only: Optional[List[str]] = None) -> List[FlakyFinding]:
    root = Path(root)
    wanted = set(only) if only else None
    out: List[FlakyFinding] = []
    compiled = [(r, s, set(l.split()), re.compile(rx, re.M if r == "FLAKY_GLOBAL_STATE" else 0), m) for r, s, l, rx, m in PATTERNS]
    for rel, p in _walk(root):
        if wanted is not None and rel not in wanted:
            continue
        lang = LANG_OF.get(p.suffix.lower())
        if not lang or not is_test_file(rel):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        seeded = bool(re.search(r"random\.seed\s*\(|\brand\.Seed\s*\(|rand\.New\s*\(|new\s+Random\s*\(\s*\w", text))
        for n, line in enumerate(text.splitlines(), 1):
            if COMMENT.match(line):
                continue
            for rule, sev, langs, rx, msg in compiled:
                if lang not in langs or not rx.search(line):
                    continue
                if rule == "FLAKY_RANDOM" and seeded:
                    continue
                out.append(FlakyFinding(rel, n, rule, sev, msg, line.strip()[:160]))
    out.sort(key=lambda f: ({"warning": 0, "info": 1}.get(f.severity, 2), f.path, f.line))
    return out


@dataclass
class RerunResult:
    runs: int = 0
    ran: bool = False
    suite: str = ""
    command: str = ""
    flaky: List[Dict] = field(default_factory=list)          # [{"test", "passed_runs", "failed_runs"}]
    always_failing: List[str] = field(default_factory=list)
    stable_passing: int = 0
    note: str = ""

    def to_dict(self) -> dict:
        return dict(self.__dict__)


def _suite_for(repo: Path, tests: List[str], xml: Path, in_container: bool = False) -> Optional[Suite]:
    py = sys.executable or shutil.which("python3") or shutil.which("python") or "python"
    py_tests = [t for t in tests if t.endswith(".py")]
    go_dirs = sorted({str(Path(t).parent) for t in tests if t.endswith("_test.go")})
    if py_tests:
        return Suite("pytest", [py, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={xml}", *py_tests])
    if go_dirs and (repo / "go.mod").is_file() and (in_container or shutil.which("go")):
        return Suite("go", ["go", "test", *[("./" + d if d != "." else ".") for d in go_dirs], "-json", "-count=1"])
    return None


def rerun(repo: Path, tests: List[str], runs: int = 5, timeout: int = 600, sandbox: Optional[str] = None, install_deps: bool = False,
          log: Callable[[str], None] = lambda m: None, runner: Callable = run_with_tree_kill) -> RerunResult:
    """Run ``tests`` ``runs`` times on a throwaway copy and report tests whose outcome changed between runs."""
    sandbox = sandbox or default_sandbox()
    res = RerunResult(runs=runs)
    if runs < 2:
        res.note = "At least 2 runs are needed to see a difference."
        return res
    with tempfile.TemporaryDirectory(prefix="codeghost-flaky-") as tmp:
        work = Path(tmp) / "repo"
        copy_without_escaping_links(repo, work, ignore=IGNORE_COPY)
        xml = work / ".codeghost-junit.xml"
        suite = _suite_for(work, tests, xml, sandbox == "docker")
        if suite is None:
            res.note = "No supported runner for these tests (pytest and Go are supported; select Python or Go tests)."
            return res
        res.suite, res.command = suite.kind, " ".join(suite.command)
        passed_in: Dict[str, int] = {}
        failed_in: Dict[str, int] = {}
        done = 0
        for i in range(runs):
            log(f"run {i + 1}/{runs}")
            if xml.exists():
                xml.unlink()
            r: SuiteResult = run_suite(work, suite, timeout, sandbox, install_deps and i == 0, runner, Path(tmp), log)
            if not r.ran or not r.per_test:
                res.note = " ".join(p.message for p in r.environment) or r.note or "The tests did not produce per-test results."
                if not r.ran:
                    return res
                continue
            done += 1
            for t in r.passed:
                passed_in[t] = passed_in.get(t, 0) + 1
            for t in r.failed:
                failed_in[t] = failed_in.get(t, 0) + 1
        res.ran = done > 0
        res.runs = done
        for t in sorted(set(passed_in) | set(failed_in)):
            p, f = passed_in.get(t, 0), failed_in.get(t, 0)
            if p and f:
                res.flaky.append({"test": t, "passed_runs": p, "failed_runs": f})
            elif f:
                res.always_failing.append(t)
            else:
                res.stable_passing += 1
    return res
