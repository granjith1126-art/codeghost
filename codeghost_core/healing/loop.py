"""The self-healing loop: test -> localize -> patch -> verify -> repeat."""

from __future__ import annotations

import logging
import os
import re
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set

from codeghost_core.files import replace_file
from codeghost_core.healing.isolation import copy_without_escaping_links
from codeghost_core.healing.java_runner import run_java_tests
from codeghost_core.healing.local_model import CodeModel
from codeghost_core.healing.localize import Suspect, localize
from codeghost_core.healing.patcher import build_prompt, extract_function, looks_like_cheating, splice, unified_diff
from codeghost_core.healing.polyglot import (
    build_prompt_java,
    extract_method_java,
    looks_like_cheating_java,
    localize_java,
    splice_java,
)
from codeghost_core.healing.rules import apply_rules
from codeghost_core.healing.runner import TestFailure, TestRun, run_tests
from codeghost_core.risk.history_miner import extract_function_spans

logger = logging.getLogger(__name__)
IGNORE = shutil.ignore_patterns(".git", "__pycache__", ".venv", "venv", "node_modules", "*.pyc",
                                ".pytest_cache", "target", "build", ".idea")

# File extension self-healing writes back, per language (used to detect changed files at the end).
LANGUAGE_FILE_EXT = {"python": ".py", "java": ".java"}


@dataclass
class Attempt:
    number: int
    source: str  # "rule:<name>" or "model:<name>"
    target_test: str
    file_path: Optional[str]
    function: Optional[str]
    diff: str
    outcome: str  # accepted | still_failing | regression | invalid_answer | rejected:<why>
    failed_after: List[str] = field(default_factory=list)


@dataclass
class HealingResult:
    status: str  # already_passing | healed | partially_healed | not_healed | environment_blocked (no bug found: the tests could not run here)
    initial_failures: List[str]
    remaining_failures: List[str]
    attempts: List[Attempt]
    diff: str
    changed_files: Dict[str, str]
    environment: List[dict] = field(default_factory=list)   # what this machine lacks to run the tests (EnvProblem.to_dict)
    build_error: str = ""   # tail of the build output when the project could not even reach its tests

    def summary(self) -> str:
        fixed = len(self.initial_failures) - len(self.remaining_failures)
        blocked = sum(len(p["tests"]) for p in self.environment)
        if self.environment and not self.initial_failures:
            return f"{self.status}: {self.environment[0]['message']}"
        return ((f"{blocked} test(s) could not run here; " if blocked else "") + f"{self.status}: fixed {fixed}/{len(self.initial_failures)} failing tests "
                f"in {len(self.attempts)} attempts")


def _test_source(workdir: Path, test_id: str) -> Optional[str]:
    """Source of the failing test function, from a junit id like 'tests.test_x.TestC::test_y'."""
    module, _, name = test_id.partition("::")
    parts = module.split(".")
    for cut in range(len(parts), 0, -1):
        path = workdir / Path(*parts[:cut]).with_suffix(".py")
        if path.exists():
            prefix = ".".join(parts[cut:])
            qualname = f"{prefix}.{name}" if prefix else name
            qualname = qualname.split("[")[0]  # parametrized ids
            for span in extract_function_spans(path.read_text(encoding="utf-8", errors="replace")):
                if span.qualname == qualname:
                    return span.code
    return None


def _test_source_java(workdir: Path, test_id: str) -> Optional[str]:
    """Source of the failing @Test method, from a Surefire id like 'com.foo.BarTest::testX'."""
    from codeghost_core.healing.polyglot import extract_function_spans as extract_spans_poly

    fqcn, _, name = test_id.partition("::")
    simple_class = fqcn.rsplit(".", 1)[-1]
    for path in workdir.rglob(f"{simple_class}.java"):
        source = path.read_text(encoding="utf-8", errors="replace")
        for span in extract_spans_poly("java", source):
            if span.qualname.split(".")[-1] == name:
                return span.code
    return None


class HealingLoop:
    def __init__(
        self,
        model: Optional[CodeModel] = None,
        max_attempts: int = 6,
        test_args: Optional[List[str]] = None,
        timeout: int = 300,
        use_docker: bool = False,
        risk_scores: Optional[Dict[tuple, float]] = None,
        language: str = "python",
    ):
        self.model = model
        self._tried_java: Dict[tuple, set] = {}
        self.max_attempts = max_attempts
        self.test_args = test_args
        self.timeout = timeout
        self.use_docker = use_docker
        self.risk_scores = risk_scores or {}
        if language not in LANGUAGE_FILE_EXT:
            raise ValueError(f"self-healing has no test runner for language {language!r} yet "
                              f"(supported: {sorted(LANGUAGE_FILE_EXT)})")
        self.language = language

    def _run(self, workdir: Path) -> TestRun:
        if self.language == "java":
            return run_java_tests(workdir, self.test_args, timeout=self.timeout, use_docker=self.use_docker)
        return run_tests(workdir, self.test_args, timeout=self.timeout, use_docker=self.use_docker)

    def heal(self, repo: Path, in_place: bool = False) -> HealingResult:
        repo = Path(repo).resolve()
        with tempfile.TemporaryDirectory(prefix="codeghost_heal_") as tmp:
            work = Path(tmp) / repo.name
            copy_without_escaping_links(repo, work, ignore=IGNORE)
            result = self._heal_copy(repo, work)
            if in_place and result.changed_files:
                for rel, text in result.changed_files.items():
                    replace_file((repo / rel).resolve(), text.replace("\n", os.linesep).encode("utf-8"))      # as write_text did
            return result

    def _heal_copy(self, repo: Path, work: Path) -> HealingResult:
        self._tried_java = {}
        baseline = self._run(work)
        initial = baseline.failed_ids
        environment = [p.to_dict() for p in baseline.environment]
        if baseline.ok:
            return HealingResult("already_passing", [], [], [], "", {})
        if environment and not initial:                 # nothing failed because of the code: there is nothing to repair
            return HealingResult("environment_blocked", [], [], [], "", {}, environment)

        originally_passing: Set[str] = set(baseline.passed)
        current = baseline
        attempts: List[Attempt] = []
        feedback: Dict[str, List[str]] = {}
        suspect_cursor: Dict[str, int] = {}
        stuck: Set[str] = set()

        while len(attempts) < self.max_attempts:
            open_failures = [f for f in current.failed if f.test_id not in stuck]
            if not open_failures:
                break
            failure = open_failures[0]
            proposal = self._propose(work, failure, feedback, suspect_cursor, attempts)
            if proposal is None:
                stuck.add(failure.test_id)
                continue
            source, changes, suspect, invalid_reason = proposal
            number = len(attempts) + 1
            if invalid_reason:
                attempts.append(Attempt(number, source, failure.test_id, suspect.file_path if suspect else None,
                                        suspect.span.qualname if suspect else None, "", invalid_reason))
                continue

            originals = {rel: (work / rel).read_text(encoding="utf-8") for rel in changes}
            diff = "".join(unified_diff(rel, originals[rel], new) for rel, new in changes.items())
            for rel, new in changes.items():
                (work / rel).write_text(new, encoding="utf-8")
            rerun = self._run(work)

            not_passing = {*rerun.failed_ids, *(b.test_id for b in rerun.blocked)}
            # A patch that stops a test module from loading makes its tests vanish instead of fail.
            ordinary = not failure.test_id.startswith(("::", "<"))           # "::module" and "<build>" are not tests: they go away when fixed
            target_fixed = not rerun.timed_out and (failure.test_id in rerun.passed if ordinary else failure.test_id not in not_passing)
            lost = originally_passing - set(rerun.passed)
            regressions = sorted(lost if not_passing - set(current.failed_ids) - {b.test_id for b in current.blocked} else lost & not_passing)
            improved = len(rerun.failed) < len(current.failed)
            if target_fixed and not regressions and improved:
                outcome = "accepted"
                current = rerun
            else:
                outcome = "regression" if regressions else "still_failing"
                for rel, text in originals.items():
                    (work / rel).write_text(text, encoding="utf-8")
                still = next((f for f in rerun.failed if f.test_id == failure.test_id), None)
                note = f"Patch:\n{diff}\nResult: " + (
                    f"broke previously passing tests {regressions[:3]}" if regressions
                    else f"{still.error_type}: {still.message[:300]}" if still else "no improvement")
                feedback.setdefault(failure.test_id, []).append(note)
            attempts.append(Attempt(number, source, failure.test_id, suspect.file_path if suspect else next(iter(changes)),
                                    suspect.span.qualname if suspect else None, diff, outcome, rerun.failed_ids))
            logger.info("attempt %d (%s) on %s: %s", number, source, failure.test_id, outcome)

        changed = {}
        ext = LANGUAGE_FILE_EXT[self.language]
        for path in work.rglob("*"):
            if path.is_file() and path.suffix == ext:
                rel = path.relative_to(work).as_posix()
                original = repo / rel
                text = path.read_text(encoding="utf-8", errors="replace")
                if original.exists() and original.read_text(encoding="utf-8", errors="replace") != text:
                    changed[rel] = text
        diff = "".join(unified_diff(rel, (repo / rel).read_text(encoding="utf-8"), text) for rel, text in sorted(changed.items()))
        remaining = current.failed_ids
        status = "healed" if current.ok else ("partially_healed" if len(remaining) < len(initial) else "not_healed")
        build_error = ""
        if "<build>" in initial:
            build_error = "\n".join(baseline.errors_output.strip().splitlines()[-40:])[-4000:]
        return HealingResult(status, initial, remaining, attempts, diff, changed, environment, build_error)

    def _propose(self, work: Path, failure: TestFailure, feedback, suspect_cursor, attempts):
        """Next candidate change for ``failure``: a rule first, then the model on the next suspect."""
        if self.language == "java":
            return self._propose_java(work, failure, feedback, suspect_cursor, attempts)

        tried_rules = {a.source for a in attempts if a.target_test == failure.test_id}
        rule = apply_rules(work, failure)
        if rule and f"rule:{rule[0]}" not in tried_rules:
            return f"rule:{rule[0]}", rule[1], None, None
        if self.model is None:
            return None
        test_src = _test_source(work, failure.test_id)
        suspects = localize(work, failure, self.risk_scores, test_source=test_src)
        if not suspects:
            return None
        idx = suspect_cursor.get(failure.test_id, 0)
        suspect_cursor[failure.test_id] = idx + 1
        suspect: Suspect = suspects[(idx // 2) % len(suspects)]  # two tries per suspect, then move on
        prompt = build_prompt(suspect, failure, test_src, feedback.get(failure.test_id))
        answer = self.model.generate(prompt)
        source = f"model:{self.model.name}"
        func_name = suspect.span.qualname.split(".")[-1]
        new_fn = extract_function(answer, func_name)
        if new_fn is None:
            return source, {}, suspect, "invalid_answer"
        cheat = looks_like_cheating(new_fn, suspect.span.code)
        if cheat:
            return source, {}, suspect, f"rejected:{cheat}"
        original = (work / suspect.file_path).read_text(encoding="utf-8")
        new_source = splice(original, suspect, new_fn)
        if new_source is None or new_source == original:
            return source, {}, suspect, "invalid_answer"
        return source, {suspect.file_path: new_source}, suspect, None

    def _propose_java(self, work: Path, failure: TestFailure, feedback, suspect_cursor, attempts):
        """Java analogue of ``_propose``. No rule layer yet (see codeghost_core/healing/rules.py docstring) --
        every Java attempt goes to the local model."""
        if self.model is None:
            return None
        test_src = _test_source_java(work, failure.test_id)
        suspects = localize_java(work, failure, self.risk_scores, test_source=test_src)
        if not suspects:
            return None
        idx = suspect_cursor.get(failure.test_id, 0)
        suspect_cursor[failure.test_id] = idx + 1
        suspect = suspects[(idx // 2) % len(suspects)]
        prompt = build_prompt_java(suspect, failure, test_src, feedback.get(failure.test_id))
        source = f"model:{self.model.name}"
        method_name = suspect.span.qualname.split(".")[-1]
        seen = self._tried_java.setdefault((failure.test_id, suspect.file_path, method_name), set())
        new_method, cheat = None, None
        # The small local model often repeats the exact same patch; ask again, hotter, until it offers something new.
        for temperature in (0.2, 0.6, 0.9):
            answer = self.model.generate(prompt, temperature=temperature)
            candidate = extract_method_java(answer, method_name)
            if candidate is None:
                break
            key = re.sub(r"\s+", " ", candidate)
            if key in seen:
                continue
            seen.add(key)
            new_method = candidate
            break
        if new_method is None:
            return source, {}, suspect, "invalid_answer"
        cheat = looks_like_cheating_java(new_method, suspect.span.code)
        if cheat:
            return source, {}, suspect, f"rejected:{cheat}"
        original = (work / suspect.file_path).read_text(encoding="utf-8")
        new_source = splice_java(original, suspect, new_method)
        if new_source is None or new_source == original:
            return source, {}, suspect, "invalid_answer"
        return source, {suspect.file_path: new_source}, suspect, None
