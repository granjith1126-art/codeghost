"""Repair benchmark on Defects4J (Java): CodeGhost's deterministic repair against real bugs with developer-written tests.

Per bug (Defects4J's own metadata and tooling):
  1. `defects4j checkout -v <id>b`, `compile`, `test -r` (relevant tests: every test class that loads a modified class).
     Reproduced = the bug's trigger tests fail on the buggy version. Anything else is recorded, never dropped.
  2. `codeghost fix --no-model` on the buggy tree (rules only; no AI). No patch = abstention.
  3. The patch is applied; the project must compile, then the relevant tests run again. Regression = a relevant test that
     passed on the buggy version and fails after the patch.
  Outcomes and patch locality (against Defects4J's human patch) as in evaluation/repair_bugsinpy.py.

Run it with `python -m evaluation.bench` (setup, run, compare). RUNS each project's build and tests on this machine, without
network and in an environment without your tokens and keys.
"""
from __future__ import annotations

import shutil
from pathlib import Path
from typing import Optional, Sequence, Set

from evaluation.repair_bugsinpy import Setup, _run, codeghost_patch, confirmed, describe_patch, patch_files_lines

HARNESS_VERSION = 2                        # see repair_bugsinpy


def d4j(env: dict, *args: str, cwd: Path, timeout: int = 1800, offline: bool = True):
    return _run(["defects4j", *args], cwd, env, timeout=timeout, offline=offline)


def failing(work: Path) -> Optional[Set[str]]:
    f = work / "failing_tests"
    if not f.exists():
        return None
    return {ln[4:].strip() for ln in f.read_text(errors="replace").splitlines() if ln.startswith("--- ")}


def relevant_outcomes(env: dict, work: Path, offline: bool, alone: Sequence[str] = ()) -> Optional[Set[str]]:
    """Failing relevant tests (None if the test run itself broke). ``alone``: tests that also run by themselves."""
    rc, _ = d4j(env, "test", "-r", cwd=work, timeout=3600, offline=offline)
    found = failing(work) if rc == 0 else None
    for test in alone if found is not None else ():
        if d4j(env, "test", "-t", test, cwd=work, offline=offline)[0] == 0:
            found |= failing(work) or set()
    return found


def compiled_folder(env: dict, work: Path, name: str, scratch: Path, offline: bool) -> Optional[Path]:
    """Where the project's class files go. None for a folder that is not below the project."""
    out = scratch / name
    d4j(env, "export", "-p", name, "-o", str(out), cwd=work, offline=offline)
    rel = out.read_text().strip() if out.exists() else ""
    folder = (work / rel).resolve()
    return folder if rel and work.resolve() in folder.parents else None


def score_bug(setup_: Setup, bug: str, scratch: Path) -> dict:
    proj, num = bug.rsplit("-", 1)
    home, work, offline = setup_.root / "defects4j", scratch / "repo", setup_.offline
    env = setup_.env(scratch, [f"{home}/framework/bin"])
    env.update(JAVA_HOME=f"{setup_.tool('java')}/lib/jvm", D4J_TMP_DIR=env["TMPDIR"])
    res: dict = {"bug": bug}
    rc, out = d4j(env, "checkout", "-p", proj, "-v", f"{num}b", "-w", str(work), cwd=scratch, offline=offline)
    if rc != 0:
        return {**res, "outcome": "env_failed", "reason": "checkout: " + out[-300:]}
    rc, out = d4j(env, "compile", cwd=work, offline=offline)
    if rc != 0:
        return {**res, "outcome": "env_failed", "reason": "buggy version does not compile: " + out[-300:]}
    d4j(env, "export", "-p", "tests.trigger", "-o", str(scratch / "trigger"), cwd=work, offline=offline)
    trig = (scratch / "trigger").read_text().split() if (scratch / "trigger").exists() else []
    trig = [t for t in trig if "::" in t]
    before = relevant_outcomes(env, work, offline)
    if before is None:                                       # a few old builds expect JUnit on Ant's own class path
        env["BENCH_ANT_JUNIT"] = "1"
        before = relevant_outcomes(env, work, offline)
        res["junit_on_ant_class_path"] = before is not None
    if before is None:
        return {**res, "outcome": "env_failed", "reason": "tests do not run on the buggy version"}
    res["regression_tests"] = len((work / "all_tests").read_text(errors="replace").splitlines()) if (work / "all_tests").exists() else 0
    alone = [t for t in trig if t not in before]             # some bugs only show when the test runs without the others
    if alone:
        res["trigger_tests_run_alone"] = alone
        before = relevant_outcomes(env, work, offline, alone) or before
    res["trigger_tests"] = trig
    res["failing_before"] = sorted(before)
    res["reproduced"] = bool(trig) and all(t in before for t in trig)
    ref = (home / "framework" / "projects" / proj / "patches" / f"{num}.src.patch").read_bytes().decode("utf-8", errors="replace")
    rf = patch_files_lines(ref, side="new")                  # Defects4J patches go fixed -> buggy
    res["reference_files"] = sorted(rf)
    if setup_.ways:
        from evaluation.bench_model import java_tests, repair_in_every_way
        compiled = [d for d in (compiled_folder(env, work, name, scratch, offline) for name in ("dir.bin.classes", "dir.bin.tests")) if d]

        def from_scratch() -> Optional[Set[str]]:
            """Ant compiles only changed files. A test that uses a method whose signature the patch changes would keep its old class file."""
            for folder in compiled:
                shutil.rmtree(folder, ignore_errors=True)
            return relevant_outcomes(env, work, offline) if d4j(env, "compile", cwd=work, offline=offline)[0] == 0 else None
        if not res["reproduced"]:
            return {**res, "outcome": "not_reproduced"}
        return {**res, "outcome": "model_run", "ways": repair_in_every_way(
            work, scratch, java_tests(work, trig, from_scratch, alone, lambda t: failing(work) if d4j(env, "test", "-t", t, cwd=work, offline=offline)[0] == 0 else None), "java", setup_.ways, setup_.model)}
    patch, meta = codeghost_patch(setup_, work, scratch)
    res["codeghost"] = meta
    if not patch.strip():
        return {**res, "outcome": "abstained" if meta["status"] else "codeghost_failed"}
    res["patch"] = describe_patch(patch, rf)
    (scratch / "cg.patch").write_bytes(patch.encode("utf-8"))   # bytes: keep CRLF exactly
    if _run(["git", "apply", "--whitespace=nowarn", str(scratch / "cg.patch")], work, env)[0] != 0:
        return {**res, "outcome": "patch_not_applicable"}
    rc, out = d4j(env, "compile", cwd=work, offline=offline)
    res["patch"]["compiles"] = rc == 0
    if rc != 0:
        return {**res, "outcome": "incorrect_breaks_tests", "reason": "patched version does not compile"}
    after = relevant_outcomes(env, work, offline, alone)
    if after is None:
        return {**res, "outcome": "incorrect_breaks_tests", "reason": "tests no longer run"}
    res["target_tests_pass"] = bool(trig) and not any(t in after for t in trig)
    res["regressions"], res["unstable_tests"] = confirmed(after - before, lambda: (relevant_outcomes(env, work, offline, alone) or after) - before)
    if res["regressions"]:
        res["outcome"] = "incorrect_breaks_tests"
    elif not res["reproduced"]:
        res["outcome"] = "patch_on_unreproduced_bug"
    elif res["target_tests_pass"]:
        res["outcome"] = "plausible"
    else:
        res["outcome"] = "incorrect_bug_remains"
    return res
