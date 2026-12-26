"""The self-healing loop: test -> localize -> patch -> verify -> repeat."""

from __future__ import annotations

import logging
import os
import re
import shutil
import tempfile
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set

from codeghost_core.evidence import Evidence, Run, attempts_of
from codeghost_core.files import replace_file
from codeghost_core.healing.isolation import copy_without_escaping_links
from codeghost_core.healing.java_runner import run_java_tests
from codeghost_core.healing.local_model import CodeModel
from codeghost_core.healing.localize import Suspect, localize
from codeghost_core.healing.material import MAX_QUESTIONS, Material, TooLarge, asked_for, same_every_time
from codeghost_core.healing.patch_guard import copies_the_test, refuse_code, refuse_files
from codeghost_core.healing.patch_review import review_python_patch
from codeghost_core.healing.patcher import answer_tokens, extract_function, looks_like_cheating, repair_prompt, splice, unified_diff
from codeghost_core.healing.polyglot import (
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
    # accepted | not_chosen (it passes, another one is better) | unstable | still_failing | regression | invalid_answer | too_large |
    # model_error | rejected:<why>
    outcome: str
    failed_after: List[str] = field(default_factory=list)
    reason: str = ""                                          # what the tests or the check said
    asked: List[str] = field(default_factory=list)            # functions and tests the model asked to see
    shown: List[str] = field(default_factory=list)            # what its prompt held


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
    flaky: List[str] = field(default_factory=list)          # passed in one run of the unchanged code and failed in the other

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


@dataclass
class _Language:
    test_source: Callable
    localize: Callable
    extract: Callable
    splice: Callable
    cheats: Callable


_LANGUAGES = {"python": _Language(_test_source, localize, extract_function, splice, looks_like_cheating),
              "java": _Language(_test_source_java, localize_java, extract_method_java, splice_java, looks_like_cheating_java)}
TEMPERATURES = (0.2, 0.6, 0.9)              # a small model often repeats itself; hotter until the answer is a new one
PATCH_REVIEW = ("[scope-name]", "[duplicate-def]", "[api-signature]")      # of the written criteria, those a passing test does not settle


@dataclass
class Proposal:
    """One change that may be tried, or the reason why it is not."""
    source: str
    changes: Dict[str, str] = field(default_factory=dict)
    suspect: Optional[Suspect] = None
    refused: Optional[str] = None
    why: str = ""                           # more about ``refused``, for the record and for the next question
    asked: List[str] = field(default_factory=list)
    shown: List[str] = field(default_factory=list)
    new_function: str = ""


@dataclass
class _Trial:
    """What the tests say about one change."""
    proposal: Proposal
    diff: str
    run: TestRun
    outcome: str                            # passes | regression | still_failing
    reason: str = ""


def _changed_lines(diff: str) -> int:
    return sum(line[:1] in "+-" and not line.startswith(("+++", "---")) for line in diff.splitlines())


class HealingLoop:
    """Repairs failing tests one after the other. Every run, of the original as well as of a patch, starts from its own fresh copy, so a
    patch cannot leave anything behind for the next run. ``candidates`` patches are tried per round and the best one is kept:
    fewest failures left, then smallest change, then the order in which they were proposed.

    ``show_results=False`` is for measurements: the model learns which test fails, and nothing of what any run printed."""

    def __init__(
        self,
        model: Optional[CodeModel] = None,
        max_attempts: int = 6,
        test_args: Optional[List[str]] = None,
        timeout: int = 300,
        use_docker: bool = False,
        risk_scores: Optional[Dict[tuple, float]] = None,
        language: str = "python",
        candidates: int = 1,
        log: Callable[[str], None] = lambda message: None,
        show_results: bool = True,
        evidence: Optional[Evidence] = None,
    ):
        self.model = model
        self._tried: Dict[tuple, set] = {}
        self._material: Optional[Material] = None
        self.max_attempts = max_attempts
        self.test_args = test_args
        self.timeout = timeout
        self.use_docker = use_docker
        self.risk_scores = risk_scores or {}
        self.candidates = max(1, candidates)
        self.log = log
        self.show_results = show_results
        self.evidence = evidence
        if language not in LANGUAGE_FILE_EXT:
            raise ValueError(f"self-healing has no test runner for language {language!r} yet "
                              f"(supported: {sorted(LANGUAGE_FILE_EXT)})")
        self.language = language

    def _run(self, workdir: Path, timeout: Optional[int] = None) -> TestRun:
        run = run_java_tests if self.language == "java" else run_tests
        return run(workdir, self.test_args, timeout=timeout or self.timeout, use_docker=self.use_docker)

    def _run_fresh(self, work: Path, changes: Optional[Dict[str, str]] = None, timeout: Optional[int] = None) -> TestRun:
        """The tests on a new copy of ``work`` with ``changes`` in it. The copy is deleted afterwards."""
        with tempfile.TemporaryDirectory(prefix="codeghost_try_", ignore_cleanup_errors=True) as tmp:
            copy = Path(tmp) / work.name
            shutil.copytree(work, copy, symlinks=True)
            for rel, text in (changes or {}).items():
                (copy / rel).write_text(text, encoding="utf-8")
            run = self._run(copy, timeout)
            for f in [*run.failed, *run.blocked]:                      # the copy is gone, and its name must not reach the model
                f.message, f.traceback = same_every_time(f.message, copy), same_every_time(f.traceback, copy)
            return run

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
        self._tried = {}
        self._repaired: Set[str] = set()
        self._material = Material(work)
        started = time.monotonic()
        baseline = self._run_fresh(work)
        seconds = time.monotonic() - started
        initial = baseline.failed_ids
        environment = [p.to_dict() for p in baseline.environment]
        if baseline.ok:
            return HealingResult("already_passing", [], [], [], "", {})
        if environment and not initial:                 # nothing failed because of the code: there is nothing to repair
            return HealingResult("environment_blocked", [], [], [], "", {}, environment)

        # A test that fails in one run and passes in the next proves nothing about a patch, so the unchanged code runs twice.
        again = self._run_fresh(work) if initial else baseline
        flaky = (set(initial) ^ set(again.failed_ids)) - {b.test_id for b in [*baseline.blocked, *again.blocked]} if not again.timed_out else set()
        if flaky:
            self.log(f"{len(flaky)} test(s) pass in one run and fail in the next, so they are not used: {', '.join(sorted(flaky)[:3])}")
        originally_passing: Set[str] = set(baseline.passed) & set(again.passed) if not again.timed_out else set(baseline.passed)
        # An endless loop should not cost the whole time limit: ten times what the unchanged code needed is enough.
        limit = min(self.timeout, max(60, int(seconds * 10)))
        current = baseline
        attempts: List[Attempt] = []
        feedback: Dict[str, List[str]] = {}
        suspect_cursor: Dict[str, int] = {}
        stuck: Set[str] = set(flaky)

        def record(p: Proposal, test_id: str, outcome: str, diff: str = "", failed_after: Optional[List[str]] = None, reason: str = "") -> None:
            attempts.append(Attempt(len(attempts) + 1, p.source, test_id, p.suspect.file_path if p.suspect else next(iter(p.changes), None),
                                    p.suspect.span.qualname if p.suspect else None, diff, outcome, failed_after or [], reason, p.asked, p.shown))
            logger.info("attempt %d (%s) on %s: %s %s", len(attempts), p.source, test_id, outcome, reason)
            self.log(f"Patch {len(attempts)} for {test_id}: {outcome.replace('_', ' ')}{f' ({reason})' if reason else ''}")

        while len(attempts) < self.max_attempts:
            open_failures = [f for f in current.failed if f.test_id not in stuck]
            if not open_failures:
                break
            failure = open_failures[0]
            proposals = self._proposals(work, failure, feedback, suspect_cursor, attempts, min(self.candidates, self.max_attempts - len(attempts)))
            if not proposals:
                stuck.add(failure.test_id)
                continue
            trials = [None if p.refused else self._try(work, p, failure, current, originally_passing, flaky, limit) for p in proposals]
            good = sorted((t for t in trials if t and t.outcome == "passes"), key=lambda t: (len(t.run.failed), _changed_lines(t.diff)))
            chosen = None
            for t in good:                                               # best first; the others are only needed when it does not hold
                if chosen is None:
                    t.reason = copies_the_test(t.proposal.suspect.span.code, t.proposal.new_function, _LANGUAGES[self.language].test_source(work, failure.test_id),
                                               self.language) or "" if t.proposal.suspect else ""
                    if t.reason:
                        t.outcome = "rejected:copies the test"
                        continue
                    second = self._try(work, t.proposal, failure, current, originally_passing, flaky, limit)
                    if second.outcome != "passes":
                        t.outcome, t.reason = "unstable", f"it passed once and then not again: {second.reason}"[:300]
                        continue
                    t.outcome, chosen = "accepted", t
                else:
                    t.outcome, t.reason = "not_chosen", "it passes too, but another patch leaves fewer failures or changes less"
            for p, t in zip(proposals, trials):
                notes = feedback.setdefault(failure.test_id, [])
                if t is None:
                    record(p, failure.test_id, p.refused, reason=p.why)
                    if p.refused.startswith("rejected:"):
                        notes.append(f"{p.new_function}\nRefused without a test run: it {p.refused[9:]}")
                    elif p.why:
                        notes.append(f"No patch: {p.why}.")
                    continue
                record(p, failure.test_id, t.outcome, t.diff, t.run.failed_ids, t.reason)
                if t.outcome not in ("accepted", "not_chosen"):
                    notes.append(f"Patch:\n{t.diff}\nResult: {t.reason if self.show_results else 'it did not solve the problem'}")
            if chosen is not None:
                if self.evidence:
                    self._keep_evidence(repo, work, chosen, second, current, attempts, failure.test_id, flaky)
                for rel, new in chosen.proposal.changes.items():
                    (work / rel).write_text(new, encoding="utf-8")
                current = chosen.run
                self._material.refresh()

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
        remaining = current.failed_ids + sorted(flaky & set(initial) - set(current.failed_ids))      # passing by chance is not a repair
        status = "healed" if current.ok and not remaining else ("partially_healed" if len(remaining) < len(initial) else "not_healed")
        build_error = ""
        if "<build>" in initial:
            build_error = "\n".join(baseline.errors_output.strip().splitlines()[-40:])[-4000:]
        return HealingResult(status, initial, remaining, attempts, diff, changed, environment, build_error, sorted(flaky))

    def _keep_evidence(self, repo: Path, work: Path, chosen: _Trial, second: _Trial, current: TestRun, attempts: List[Attempt], test_id: str, flaky: Set[str]) -> None:
        before = {rel: (work / rel).read_text(encoding="utf-8") for rel in {*self._repaired, *chosen.proposal.changes}}
        self._repaired |= set(chosen.proposal.changes)
        number = next(a.number for a in reversed(attempts) if a.outcome == "accepted")
        self.evidence.keep(f"repair-{self.evidence.count + 1:03}", repo, before, {**before, **chosen.proposal.changes}, chosen.diff,
                           [Run.of(current), Run.of(chosen.run), Run.of(second.run)], self.model if chosen.proposal.source.startswith("model:") else None,
                           kind="failing test", target=test_id, source_of_patch=chosen.proposal.source, attempt=number, flaky=sorted(flaky),
                           attempts=attempts_of(a for a in attempts if a.target_test == test_id))

    def _try(self, work: Path, proposal: Proposal, failure: TestFailure, current: TestRun, originally_passing: Set[str], flaky: Set[str],
             limit: int) -> _Trial:
        """Run the tests with this change, on a fresh copy, and compare with the results without it."""
        originals = {rel: (work / rel).read_text(encoding="utf-8") for rel in proposal.changes}
        diff = "".join(unified_diff(rel, originals[rel], new) for rel, new in proposal.changes.items())
        run = self._run_fresh(work, proposal.changes, limit)
        before = set(current.failed_ids) - flaky
        after = set(run.failed_ids) - flaky
        not_passing = {*run.failed_ids, *(b.test_id for b in run.blocked)}
        # A patch that stops a test module from loading makes its tests vanish instead of fail.
        ordinary = not failure.test_id.startswith(("::", "<"))           # "::module" and "<build>" are not tests: they go away when fixed
        target_fixed = not run.timed_out and (failure.test_id in run.passed if ordinary else failure.test_id not in not_passing)
        lost = originally_passing - set(run.passed)
        regressions = sorted(lost if not_passing - set(current.failed_ids) - {b.test_id for b in current.blocked} - flaky or not run.passed
                             else lost & not_passing)
        if target_fixed and not regressions and len(after) < len(before):
            return _Trial(proposal, diff, run, "passes")
        if run.timed_out:
            return _Trial(proposal, diff, run, "still_failing", f"the tests did not finish within {limit} s with this patch")
        broken = next((f for f in run.failed if f.test_id in regressions), None)
        still = next((f for f in run.failed if f.test_id == failure.test_id), None)
        if regressions:
            why = f"broke previously passing tests {regressions[:3]}" + (f": {broken.error_type}: {broken.message[:200]}" if broken else "")
            return _Trial(proposal, diff, run, "regression", why)
        return _Trial(proposal, diff, run, "still_failing", f"{still.error_type}: {still.message[:300]}" if still else "no improvement")

    # ---------------------------------------------------------------------------------------------- proposals
    def _proposals(self, work: Path, failure: TestFailure, feedback, suspect_cursor, attempts, count: int) -> List[Proposal]:
        """Up to ``count`` changes for ``failure``: a rule alone, else patches of the model for the next suspect. Empty: nothing left."""
        if self.language == "python":                                    # no rule layer for Java yet (see codeghost_core/healing/rules.py)
            tried_rules = {a.source for a in attempts if a.target_test == failure.test_id}
            rule = apply_rules(work, failure)
            if rule and f"rule:{rule[0]}" not in tried_rules:
                return [self._checked(work, Proposal(f"rule:{rule[0]}", rule[1]))]
        if self.model is None:
            return []
        lang = _LANGUAGES[self.language]
        test_src = lang.test_source(work, failure.test_id)
        suspects = lang.localize(work, failure, self.risk_scores, test_source=test_src)
        if not suspects:
            return []
        idx = suspect_cursor.get(failure.test_id, 0)
        suspect_cursor[failure.test_id] = idx + 1
        # one patch at a time: two tries per suspect, then move on; several at a time: the next suspect in the next round
        suspect = suspects[(idx // 2 if self.candidates == 1 else idx) % len(suspects)]
        out: List[Proposal] = []
        for k in range(count):
            p = self._ask_model(work, failure, suspect, test_src, feedback.get(failure.test_id), first=k)
            out.append(p)
            if p.refused in ("too_large", "model_error"):                 # asking again would end the same way
                break
        return out

    def _checked(self, work: Path, p: Proposal) -> Proposal:
        why = refuse_files(p.changes, self.language, work)
        if why:
            p.changes, p.refused = {}, f"rejected:{why}"
        return p

    def _ask_model(self, work: Path, failure: TestFailure, suspect: Suspect, test_src: Optional[str], previous: Optional[List[str]],
                   first: int = 0) -> Proposal:
        """One new patch for ``suspect``. The first question holds the test, its output, the function and the functions it calls. Only when
        that did not settle it, and for every further patch of a round, come callers, other tests and the list of what the model may
        ask to see: a small model given everything at once tends to copy the function or to ask for what it already has."""
        lang = _LANGUAGES[self.language]
        name = suspect.span.qualname.split(".")[-1]
        p = Proposal(f"model:{self.model.name}", suspect=suspect)
        material = self._material or Material(work)
        if not self.show_results:
            failure = replace(failure, error_type="", message="", traceback="")
        func = material.function_at(suspect.file_path, suspect.span.start, suspect.span.end, name)
        test_name = re.split(r"\W", failure.test_id.rpartition("::")[2])[0]
        seen = self._tried.setdefault((failure.test_id, suspect.file_path, suspect.span.qualname), set())
        unchanged = re.sub(r"\s+", " ", suspect.span.code.strip())
        new_function, may_ask = None, True
        p.why = "the answer holds no usable function"
        for temperature in TEMPERATURES[first % len(TEMPERATURES):] or TEMPERATURES[-1:]:
            candidate = None
            while True:
                related = material.related(func, skip={test_name}, asked=p.asked, wide=bool(previous) or first > 0)
                offers = related.offers if may_ask and len(p.asked) < MAX_QUESTIONS else {}
                try:
                    prompt = repair_prompt(suspect, failure, test_src, previous, related=related, language=self.language, offer=bool(offers))
                except TooLarge:
                    p.refused = "too_large"
                    return p
                p.shown = prompt.shown
                try:
                    answer = self.model.generate(prompt.text, max_tokens=answer_tokens(suspect.span.code), temperature=temperature)
                except Exception as exc:                                  # one unusable question must not end the whole repair
                    logger.warning("the model could not answer: %s", exc)
                    p.refused = "model_error"
                    return p
                if self.evidence:
                    self.evidence.asked(prompt.text, answer, temperature)
                candidate = lang.extract(answer, name)
                if candidate is not None or not offers or "SHOW:" not in answer:
                    break
                wanted = asked_for(answer, offers)
                if wanted:
                    p.asked.append(wanted)
                else:
                    may_ask = False                                       # it asks for something that is not on the list: once more, without the list
            if candidate is None:
                break
            key = re.sub(r"\s+", " ", candidate.strip())
            p.why = "the answer is the function as it was, without a change" if key == unchanged else "the answer repeats an earlier patch"
            if key != unchanged and key not in seen:
                seen.add(key)
                new_function = candidate
                break
        if new_function is None:
            p.refused = "invalid_answer"
            return p
        p.new_function, p.why = new_function, ""
        cheat = lang.cheats(new_function, suspect.span.code)
        if cheat:
            p.refused = f"rejected:{cheat}"
            return p
        original = (work / suspect.file_path).read_text(encoding="utf-8")
        new_source = lang.splice(original, suspect, new_function)
        if new_source is None or new_source == original:
            p.refused = "invalid_answer"
            return p
        p.changes = {suspect.file_path: new_source}
        why = refuse_code(original, new_source, self.language)
        if why is None and self.language == "python":
            why = next((r for r in review_python_patch(original, new_source) if r.startswith(PATCH_REVIEW)), None)
        if why:
            p.changes, p.refused = {}, f"rejected:{why}"
            return p
        return self._checked(work, p)
