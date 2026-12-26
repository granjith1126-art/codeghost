"""The local model on the repair benchmark's development bugs, asked in several ways. ``python -m evaluation.bench run --ways ...`` uses it.

The repair loop is CodeGhost's own. Only the test runs differ: these projects are from 2005 to 2020 and need the benchmark's own old tools, so a run
happens in the place where the benchmark built the project, without network, on a throwaway machine. A patch is written there, tested and taken
out again. The loop is told which failing test belongs to the bug; tests that fail for other reasons are left out.

What the loop calls repaired is "plausible": the bug's tests pass, no other test broke, twice. Only a comparison with the original fix by hand
can say that it is right.
"""
from __future__ import annotations

import re
import time
import traceback
from pathlib import Path
from typing import Callable, Dict, List, Optional

from codeghost_core.evidence import Evidence
from codeghost_core.healing.loop import HealingLoop
from codeghost_core.healing.material import same_every_time
from codeghost_core.healing.runner import TestFailure, TestRun, parse_junit

WAYS: Dict[str, Optional[dict]] = {
    "rules": None,
    "without": dict(show_results=False, candidates=1, max_attempts=3),
    "with": dict(show_results=True, candidates=1, max_attempts=3),
    "with-3": dict(show_results=True, candidates=3, max_attempts=9)}


class InPlace(HealingLoop):
    """The repair loop with the benchmark's way to run tests. ``built`` is the folder where the project was built."""

    def __init__(self, built: Path, tests: Callable[[], TestRun], **options):
        super().__init__(**options)
        self.built, self.tests = Path(built), tests

    def _run_fresh(self, work: Path, changes: Optional[Dict[str, str]] = None, timeout: Optional[int] = None) -> TestRun:
        wanted = {rel: (work / rel).read_bytes() for rel in self._repaired}
        wanted.update({rel: text.encode("utf-8") for rel, text in (changes or {}).items()})
        original = {rel: (self.built / rel).read_bytes() for rel in wanted}
        try:
            for rel, data in wanted.items():
                (self.built / rel).write_bytes(data)
            run = self.tests()
        finally:
            for rel, data in original.items():
                (self.built / rel).write_bytes(data)
        for f in run.failed:
            f.message, f.traceback = same_every_time(f.message, self.built), same_every_time(f.traceback, self.built)
        return run

    def _keep_evidence(self, repo, work, chosen, *rest) -> None:
        self._repaired |= set(chosen.proposal.changes)
        if self.evidence:
            super()._keep_evidence(repo, work, chosen, *rest)


def repair_in_every_way(built: Path, scratch: Path, tests: Callable[[], TestRun], language: str, ways: List[str], model) -> Dict[str, dict]:
    out = {}
    for way in ways:
        options, started = WAYS[way], time.time()
        evidence = Evidence(scratch / "evidence" / way, {"name": scratch.name})
        try:
            res = InPlace(built, tests, model=model if options else None, language=language, evidence=evidence, timeout=3600, **(options or {})).heal(built)
        except Exception:                                                    # noqa: BLE001 - recorded, never dropped
            out[way] = {"status": "error", "plausible": False, "reason": traceback.format_exc()[-600:], "seconds": round(time.time() - started)}
            continue
        out[way] = {"status": res.status, "plausible": res.status == "healed", "failing": res.initial_failures[:20], "flaky": res.flaky[:20], "diff": res.diff,
                    "seconds": round(time.time() - started),
                    "attempts": [{"outcome": a.outcome, "reason": a.reason[:300], "file": a.file_path, "function": a.function, "asked": a.asked, "diff": a.diff[:6000]} for a in res.attempts]}
    return out


# ------------------------------------------------------------------------------------------------ BugsInPy
def wanted_tests(cmds: List[str]) -> List[str]:
    """Names of the tests in BugsInPy's commands: ``pytest a/test_b.py::T::test_c`` or ``python -m unittest -q a.test_b.T.test_c``. '' for a whole file."""
    names = []
    for cmd in cmds:
        for word in cmd.split():
            if "::" in word:
                names.append(word.rsplit("::", 1)[1].partition("[")[0])
            elif re.search(r"unittest", cmd) and re.fullmatch(r"[\w.]+\.\w+", word) and not word.endswith(".py") and word != "unittest":
                names.append(word.rsplit(".", 1)[1])
            elif re.fullmatch(r"[\w./-]*\.py", word):
                names.append("")
    return names


def python_tests(repo: Path, env: dict, cmds: List[str], test_files: List[str], run: Callable, offline: bool) -> Callable[[], TestRun]:
    names, others = wanted_tests(cmds), []                         # others: tests that fail before any patch and do not belong to this bug

    def mine(test_id: str) -> bool:
        name = test_id.rpartition("::")[2].partition("[")[0]
        return any(not n or n == name for n in names)

    def once() -> TestRun:
        xml = repo / ".cg-junit-model.xml"
        xml.unlink(missing_ok=True)
        code, output = run([f"{env['VIRTUAL_ENV']}/bin/python", "-m", "pytest", "-q", "-p", "no:cacheprovider", "--tb=native", "--continue-on-collection-errors",
                            f"--junitxml={xml}", *[f for f in test_files if (repo / f).exists()]], repo, env, offline=offline, tail=8000)
        if code == 124 or not xml.exists():
            return TestRun([], [], output, -1, timed_out=code == 124)
        passed, failed = parse_junit(xml, repo)
        xml.unlink()
        if not others:
            others.append({f.test_id for f in failed if not mine(f.test_id)})
        failed = [f for f in failed if f.test_id not in others[0]]
        return TestRun(passed, failed, output, 1 if failed else 0)
    return once


# ------------------------------------------------------------------------------------------------ Defects4J
def java_tests(work: Path, triggers: List[str], relevant: Callable[[], Optional[set]], alone: List[str], single: Callable[[str], Optional[set]]) -> Callable[[], TestRun]:
    """``relevant`` runs all tests that touch the changed classes, ``single`` one test by itself. Both return the failing tests, None when nothing ran."""
    def traces() -> Dict[str, str]:
        text = (work / "failing_tests").read_text(errors="replace") if (work / "failing_tests").exists() else ""
        return {p.partition("\n")[0].strip(): p.partition("\n")[2] for p in re.split(r"^--- ", text, flags=re.M)[1:]}
    others: List[set] = []                                                    # tests that fail before any patch and do not belong to this bug

    def once() -> TestRun:
        for name in ("failing_tests", "all_tests"):
            (work / name).unlink(missing_ok=True)
        broken = relevant()
        if broken is None:
            return TestRun([], [TestFailure("<build>", "BuildError", "the project does not compile or its tests do not start", "")], "", 1)
        said, broken = traces(), set(broken)
        names = (work / "all_tests").read_text(errors="replace") if (work / "all_tests").exists() else ""
        ran = {f"{m[2]}::{m[1]}" for m in re.finditer(r"^(\S+)\(([\w.$]+)\)\s*$", names, re.M)}
        for test in alone:                                                    # shows the bug only when it runs without the others
            ran.add(test)
            if test in (single(test) or {test}):
                broken.add(test)
                said.update(traces())
        if not others:
            others.append(broken - set(triggers))
        failed = []
        for test in sorted(broken - others[0]):
            trace = said.get(test, "")
            kind, _, message = trace.partition("\n")[0].partition(": ")
            failed.append(TestFailure(test, kind.rsplit(".", 1)[-1].strip() or "Error", message, trace[:20_000]))
        return TestRun(sorted((ran | set(triggers)) - broken), failed, "", 1 if failed else 0)
    return once
