# Repair benchmark (BugsInPy, Defects4J)

Does CodeGhost's automatic repair fix real bugs, leave them alone, or break working code? This benchmark answers that
with each dataset's own developer-written tests. It **never** uses the scanner to judge a patch: a patch is only as good as
the tests say it is.

## What is measured

| Arm | Status |
|---|---|
| Deterministic repair (`codeghost fix --no-model`: built-in rules only) | measured |
| AI repair (local GGUF model) | **not run**: huggingface.co is not reachable from this environment and `models/` is empty, so no model could be loaded. No model numbers are reported or estimated. |

CodeGhost's rules target security, configuration and code-quality findings, not the functional bugs in BugsInPy and
Defects4J. So the main questions are:

1. **Abstention**: does it leave the code alone when it has nothing relevant to fix?
2. **Harm**: when it does change code, does any previously passing test fail, or does the project stop compiling?
3. **Fix**: does any patch make the bug's failing tests pass (plausible)? Is any patch identical to the human fix?

## Outcomes (one per bug, nothing dropped)

| Outcome | Meaning |
|---|---|
| `env_failed` | the buggy version could not be checked out, installed or built (reason recorded) |
| `abstained` | CodeGhost produced no patch |
| `patch_not_applicable` | the patch does not apply to the buggy tree (a CodeGhost output defect) |
| `incorrect_breaks_tests` | the patched project does not compile/build, or a test that passed on the buggy version now fails |
| `incorrect_bug_remains` | no regression, but the bug's failing (trigger) tests still fail |
| `plausible` | the trigger tests pass and nothing regressed. **Not the same as correct**: only `identical_to_reference` is checked automatically; anything else needs a human review against the reference fix |
| `patch_on_unreproduced_bug` | a patch was made but the bug did not reproduce in this environment (buggy passes, or the human fix fails), so fix/no-fix can't be judged; regressions are still checked |

Each patch also records its locality against the human patch: files and lines shared with the reference, unintended files
(touched by CodeGhost but not by the reference), lines changed, and whether it compiles / the native extension rebuilds.

## Datasets, versions, licences

| Dataset | Version | Licence | Use here |
|---|---|---|---|
| BugsInPy (soarsmu/BugsInPy) | commit 11c5f1e | none stated: research use, do not redistribute | metadata, reference patches and test commands; project code fetched from GitHub per bug |
| Defects4J (rjust/defects4j) | commit 8c16da8 | MIT (framework); each project keeps its own licence | `defects4j checkout/compile/test/export` |

Neither dataset, nor any project checkout, is committed to this repository. Results files contain only bug ids, outcomes,
file paths, hashes and short logs.

## Splits

The 30% held-out lists in `datasets/splits/{bugsinpy,defects4j}/heldout.txt` (project files, sha256 of each list recorded
in every result) were made before this work. Harness and product changes were made only after looking at **dev** bugs.
`--bugs` refuses any bug that is not on the dev list, so held-out bugs can't be inspected one at a time. Each held-out list
is run once, with a frozen CodeGhost commit and harness, recorded in the result's `meta`.

## Aborted BugsInPy held-out attempt (kept on record)

The first BugsInPy held-out run (harness at e49098e) was stopped after 3 completed bugs (ansible/1 to ansible/3; the 4th was interrupted), because their rows
showed a harness defect. BugsInPy's `setup.sh` for ansible runs `python setup.py install`, which copies the package into
site-packages, where it shadows the working tree. So neither the human fix nor a CodeGhost patch was actually tested.
The same rows on dev (ansible/10, ansible/12) confirmed it. The harness now runs `setup.sh` with `setup.py install` ->
`setup.py develop` and `pip install .` -> `pip install -e .`. CodeGhost itself was not changed, and its patches are
deterministic, so the restart cannot tune CodeGhost to the held-out bugs. The aborted rows are kept in
`bugsinpy-heldout.aborted-attempt1.jsonl`; the reported run is the second, complete one.

## Environment (what differs from each dataset's reference setup)

- Python 3.6/3.7 interpreters come from conda-forge (micromamba), because uv cannot download them here; 3.8+ from uv.
- Venvs are seeded with `setuptools<70` and `wheel` (old `setup.py` files import `pkg_resources`).
- Packages that BugsInPy's requirements miss but the bug's tests import are installed by one fixed rule
  (`env_added_packages`); the repository's code is never changed.
- C extensions (pandas) are built with conda-forge gcc 9 plus libxcrypt, because gcc 13 promotes warnings in these
  old releases to errors.
- Defects4J: Major (mutation testing) is unreachable (mutation-testing.org is blocked). Its bundled Ant is replaced with
  stock Apache Ant 1.10.14 plus JUnit 4.12. Mutation analysis is not used. Java 11 from conda-forge, `TZ=America/Los_Angeles`.
- All project builds and tests run directly on this container (no extra sandbox) with network access, as the datasets'
  own scripts require. This is an isolated, throwaway cloud container, but it is **not** a security sandbox. Do not run
  this harness on a machine that holds credentials.

## Commands

```bash
python -m evaluation.repair_bugsinpy --bugsinpy <ds>/raw/soarsmu_BugsInPy --splits <ds>/splits --work <scratch> \
    --split heldout --pythons <tools> --toolchain <tools>/gcc9
JAVA_HOME=<tools>/jdk11 python -m evaluation.repair_defects4j --d4j <ds>/raw/rjust_defects4j --splits <ds>/splits \
    --work <scratch> --split heldout
```

Both runs resume from `<out>/<dataset>-<split>.partial.jsonl` if interrupted. A resumed run must use the same commit.

## Held-out results

### Defects4J (249 held-out bugs, scored once, complete)

CodeGhost e49098e (5c6a3b8 after the history rewrite), deterministic rules only, `defects4j-heldout.json`. All 249 bugs
reproduced in this environment.

| Outcome | Bugs |
|---|---|
| plausible (bug fixed, no regression) | **0** |
| identical to the human fix | **0** |
| incorrect, bug remains (no regression) | 215 |
| incorrect, breaks tests | 1 |
| abstained (no patch) | 33 (13.3%) |
| env_failed / patch_not_applicable | 0 |

- None of the 216 patches touches a line that the human fix touches; 10 touch a file that it touches. Every patch changes
  at least one file that the human fix does not (security/quality rule fixes elsewhere in the project).
- The one regression is Mockito-30: the patch edits `JUnitFailureHacker.java` and
  `JUnitFailureHackerTest::shouldReplaceException` then fails. `--verify-tests` would undo this patch.
- Reading: CodeGhost's rules do not fix functional Java bugs, which is expected, and they rarely break working code
  (1 of 216 patches). They also rarely abstain on a real project: most projects have some finding a rule rewrites.

### BugsInPy (166 held-out bugs): PARTIAL, 77 evaluated, 89 not evaluated

**This is not a complete benchmark result.** The run was stopped on request on 2026-12-23 at 11:12Z, after 77 of the 166
held-out bugs. The other 89 bugs (34 pandas, 16 youtube-dl, 14 scrapy, 11 thefuck, 8 tornado, 2 each sanic, spacy and
tqdm) were **not evaluated**; they are listed in `bugsinpy-heldout.partial-summary.json`; the 77 rows are in `bugsinpy-heldout-partial-rows.jsonl`. Because the run goes through the
held-out list in a fixed order, the evaluated subset is not a random sample: it is weighted towards keras, matplotlib,
pandas, black, ansible and luigi, and contains no bug from the eight projects above.

CodeGhost c069818 (6c49caa after the history rewrite), deterministic rules only:

| Outcome (77 evaluated bugs) | Bugs |
|---|---|
| plausible (bug fixed, no regression) | **0** |
| identical to the human fix | **0** |
| incorrect, bug remains (no regression) | 47 |
| incorrect, breaks tests | 8 |
| abstained (no patch) | 5 |
| patch made, but the bug did not reproduce here (fix/no-fix can't be judged) | 17 |
| not evaluated | 89 |

So no successful repair was shown on the 60 evaluated bugs whose outcome can be judged. This does not show that every
repair capability fails: it covers only this subset, only the deterministic rules (no model arm), and only functional bugs,
which the rules were not written for.

Resuming: run the BugsInPy command above from the same commit (worktree at c069818). It skips every bug already in
`bugsinpy-heldout.partial.jsonl` and appends the rest; the bug that was in progress when the run stopped was not
recorded and will be run again from the start.
