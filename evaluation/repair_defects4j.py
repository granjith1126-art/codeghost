"""Repair benchmark on Defects4J (Java): CodeGhost's deterministic repair against real bugs with developer-written tests.

Per bug (Defects4J's own metadata and tooling):
  1. `defects4j checkout -v <id>b`, `compile`, `test -r` (relevant tests: every test class that loads a modified class).
     Reproduced = the bug's trigger tests fail on the buggy version. Anything else is recorded, never dropped.
  2. `codeghost fix --no-model` on the buggy tree (rules only; no AI). No patch = abstention.
  3. The patch is applied; the project must compile, then the relevant tests run again. Regression = a relevant test that
     passed on the buggy version and fails after the patch.
  Outcomes and patch locality (against Defects4J's human patch) as in evaluation/repair_bugsinpy.py.

    python -m evaluation.repair_defects4j --d4j <datasets>/raw/rjust_defects4j --splits <datasets>/splits \\
        --work <scratch> --split dev [--bugs Lang-1 ...] [--limit N]

Needs Java 11 (JAVA_HOME) and an initialised Defects4J. RUNS each project's build and tests on this machine.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import List, Optional, Set

from evaluation.repair_bugsinpy import ROOT, _run, codeghost_patch, describe_patch, patch_files_lines, summarise

HARNESS_VERSION = 1


def d4j(env: dict, *args: str, cwd: Path, timeout: int = 1800):
    return _run(["defects4j", *args], cwd, env, timeout=timeout)


def failing(work: Path) -> Optional[Set[str]]:
    f = work / "failing_tests"
    if not f.exists():
        return None
    return {ln[4:].strip() for ln in f.read_text(errors="replace").splitlines() if ln.startswith("--- ")}


def relevant_outcomes(env: dict, work: Path) -> Optional[Set[str]]:
    """Failing relevant tests (None if the test run itself broke)."""
    rc, _ = d4j(env, "test", "-r", cwd=work, timeout=3600)
    return failing(work) if rc == 0 else None


def score_bug(d4j_home: Path, bug: str, scratch: Path, env: dict) -> dict:
    proj, num = bug.rsplit("-", 1)
    work = scratch / f"{bug}"
    shutil.rmtree(work, ignore_errors=True)
    res: dict = {"bug": bug}
    rc, out = d4j(env, "checkout", "-p", proj, "-v", f"{num}b", "-w", str(work), cwd=scratch)
    if rc != 0:
        return {**res, "outcome": "env_failed", "reason": "checkout: " + out[-300:]}
    rc, out = d4j(env, "compile", cwd=work)
    if rc != 0:
        return {**res, "outcome": "env_failed", "reason": "buggy version does not compile: " + out[-300:]}
    d4j(env, "export", "-p", "tests.trigger", "-o", str(work / ".cg-trigger"), cwd=work)
    trig = (work / ".cg-trigger").read_text().split() if (work / ".cg-trigger").exists() else []
    (work / ".cg-trigger").unlink(missing_ok=True)
    trig = [t for t in trig if "::" in t]
    before = relevant_outcomes(env, work)
    if before is None:
        return {**res, "outcome": "env_failed", "reason": "tests do not run on the buggy version"}
    res["trigger_tests"] = trig
    res["reproduced"] = bool(trig) and all(t in before for t in trig)
    ref = (d4j_home / "framework" / "projects" / proj / "patches" / f"{num}.src.patch").read_bytes().decode("utf-8", errors="replace")
    rf = patch_files_lines(ref, side="new")                  # Defects4J patches go fixed -> buggy
    res["reference_files"] = sorted(rf)
    # CodeGhost sees the tree without Defects4J's own bookkeeping files
    patch, meta = codeghost_patch(work, scratch / "cg-out")
    res["codeghost"] = meta
    if not patch.strip():
        return {**res, "outcome": "abstained"}
    res["patch"] = describe_patch(patch, rf)
    (scratch / "cg.patch").write_bytes(patch.encode("utf-8"))   # bytes: keep CRLF exactly
    if _run(["git", "apply", "--whitespace=nowarn", str(scratch / "cg.patch")], work)[0] != 0:
        return {**res, "outcome": "patch_not_applicable"}
    rc, out = d4j(env, "compile", cwd=work)
    res["patch"]["compiles"] = rc == 0
    if rc != 0:
        return {**res, "outcome": "incorrect_breaks_tests", "reason": "patched version does not compile"}
    after = relevant_outcomes(env, work)
    if after is None:
        return {**res, "outcome": "incorrect_breaks_tests", "reason": "tests no longer run"}
    res["regressions"] = sorted(after - before)
    res["target_tests_pass"] = bool(trig) and not any(t in after for t in trig)
    if res["regressions"]:
        res["outcome"] = "incorrect_breaks_tests"
    elif not res["reproduced"]:
        res["outcome"] = "patch_on_unreproduced_bug"
    elif res["target_tests_pass"]:
        res["outcome"] = "plausible"
    else:
        res["outcome"] = "incorrect_bug_remains"
    return res


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--d4j", type=Path, required=True)
    ap.add_argument("--splits", type=Path, required=True)
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--split", choices=["dev", "heldout"], default="dev")
    ap.add_argument("--bugs", nargs="*")
    ap.add_argument("--limit", type=int)
    ap.add_argument("--out", type=Path, default=ROOT / "reports" / "validation" / "repair_benchmark")
    args = ap.parse_args(argv)
    ids = [x for x in (args.splits / "defects4j" / f"{args.split}.txt").read_text().split() if x]
    if args.bugs and set(args.bugs) - set(ids):
        ap.error(f"not in the {args.split} list: {sorted(set(args.bugs) - set(ids))}")
    bugs = args.bugs or sorted(ids, key=lambda b: (b.rsplit("-", 1)[0], int(b.rsplit("-", 1)[1])))
    if args.limit:
        bugs = bugs[:args.limit]
    env = {**os.environ, "TZ": "America/Los_Angeles",                      # Defects4J requires this time zone
           "PATH": f"{args.d4j}/framework/bin:" + (f"{os.environ['JAVA_HOME']}/bin:" if os.environ.get("JAVA_HOME") else "")
           + os.environ.get("PATH", "")}
    args.out.mkdir(parents=True, exist_ok=True)
    args.work.mkdir(parents=True, exist_ok=True)
    state = args.out / f"defects4j-{args.split}.partial.jsonl"
    done = {json.loads(ln)["bug"]: json.loads(ln) for ln in state.read_text().splitlines()} if state.exists() else {}
    head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    dirty = bool(subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain", "--untracked-files=no"],
                                capture_output=True, text=True).stdout.strip())
    stale = {r.get("codeghost_commit") for r in done.values()} - {head}
    if stale:
        ap.error(f"{state} was made with CodeGhost {sorted(stale)}, not {head}: move it away to start over")
    started = time.time()
    for n, bug in enumerate(bugs, 1):
        if bug in done:
            continue
        t0 = time.time()
        try:
            row = score_bug(args.d4j, bug, args.work, env)
        except Exception as e:                                             # noqa: BLE001
            row = {"bug": bug, "outcome": "harness_error", "reason": repr(e)[:300]}
        row["seconds"] = round(time.time() - t0, 1)
        row["codeghost_commit"], row["worktree_dirty"] = head, dirty
        shutil.rmtree(args.work / bug, ignore_errors=True)
        done[bug] = row
        with state.open("a") as fh:
            fh.write(json.dumps(row) + "\n")
        print(f"[defects4j] {n}/{len(bugs)} {bug} {row['outcome']} ({row['seconds']}s, total {time.time() - started:.0f}s)",
              file=sys.stderr, flush=True)
    rows = [done[b] for b in bugs if b in done]
    for r in rows:                                                         # summarise() groups by project via "/"
        r.setdefault("project", r["bug"].rsplit("-", 1)[0])
    summ = summarise([{**r, "bug": r["bug"].replace("-", "/", 1) if "/" not in r["bug"] else r["bug"]} for r in rows])
    commit = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
    d4j_commit = subprocess.run(["git", "-C", str(args.d4j), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    res = {"dataset": "Defects4J (rjust/defects4j)", "split": args.split, "harness_version": HARNESS_VERSION,
           "repair": "CodeGhost deterministic rules only (--no-model); no AI repairs were run", **summ, "rows": rows,
           "meta": {"codeghost_commit": commit, "defects4j_commit": d4j_commit or "unknown (no .git)",
                    "build_tool_note": "Major's bundled Ant replaced with stock Apache Ant 1.10.14 (mutation-testing.org "
                                       "unreachable); mutation analysis is not used",
                    "split_list_sha256": hashlib.sha256((args.splits / "defects4j" / f"{args.split}.txt").read_bytes()).hexdigest(),
                    "command": "python -m evaluation.repair_defects4j " + " ".join(argv if argv is not None else sys.argv[1:])}}
    (args.out / f"defects4j-{args.split}.json").write_text(json.dumps(res, indent=1))
    print(json.dumps({k: v for k, v in res.items() if k != "rows"}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
