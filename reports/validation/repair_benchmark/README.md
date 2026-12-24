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
`evaluation/bench.py` only accepts the listed development bugs, so held-out bugs can't be inspected one at a time. Each held-out list
is run once, with a frozen CodeGhost commit and harness, recorded in the result's `meta`.

## Aborted BugsInPy held-out attempt (kept on record)

The first BugsInPy held-out run (harness at e49098e) was stopped after 3 completed bugs (ansible/1 to ansible/3; the 4th was interrupted), because their rows
showed a harness defect. BugsInPy's `setup.sh` for ansible runs `python setup.py install`, which copies the package into
site-packages, where it shadows the working tree. So neither the human fix nor a CodeGhost patch was actually tested.
The same rows on dev (ansible/10, ansible/12) confirmed it. The harness now runs `setup.sh` with `setup.py install` ->
`setup.py develop` and `pip install .` -> `pip install -e .`. CodeGhost itself was not changed, and its patches are
deterministic, so the restart cannot tune CodeGhost to the held-out bugs. The aborted rows are kept in
`bugsinpy-heldout.aborted-attempt1.jsonl`; the reported run is the second, complete one.

## Harness version 2 (2026-12-24)

`evaluation/bench.py` replaces the two separate command lines. `docs/benchmarks.md` ("Repair benchmark") has the commands, what is
pinned and what a run records. Building it uncovered faults in version 1, which produced the once-only held-out numbers. **Version 2
results are therefore not comparable with them, and the held-out bugs were not run again.**

| Fault in version 1 | Effect | Now |
|---|---|---|
| JUnit was on Ant's own class path while tests ran | Java tests that use Hamcrest matchers failed on every version, so a patch that broke them went unnoticed: harm on Defects4J may have been **understated** | only while compiling, or for the one build that cannot start its tests otherwise (recorded in the row) |
| Joda-Time's old build copies JUnit into the shared Ant | every bug after it ran differently | prevented; and a run stops if any build changes the shared tools |
| Python packages newer than the project | tests failed for unrelated reasons, or the bug did not reproduce | exact versions first, the rest from 2020-12-01 or earlier |
| The regression baseline was measured before late-added packages were installed | tests that only then could run were not counted | measured again afterwards |
| One data file listed as a test stopped the whole regression run | no regression tests counted | the other files still run |
| A build that fails without the patch too was blamed on the patch | harm **overstated** | compared with the unpatched build |
| A test that fails now and then counted as a regression | harm **overstated** | it must fail twice; otherwise it is listed as unstable |
| The projects' code saw every environment variable, tokens included | unsafe | an allow-list, and no network while tests run |

### Environment differences that remain

- Python 3.6 to 3.8 and 3.12 come from conda-forge. BugsInPy asks for exact patch releases, which may differ.
- Packages that a project's list misses but its tests import are added by one fixed rule (`env_added_packages`).
- C extensions are built with gcc 9, because newer compilers reject these old releases.
- Defects4J runs on stock Ant instead of the one bundled with Major (mutation testing), which cannot be downloaded here and is not used.
- Tests have no network, so the few that look up an address fail before and after a patch and are not counted against it.
- Perl modules for the Defects4J command line come from `apt`; versions are recorded, not pinned.

## Baseline on development bugs (2026-12-24)

CodeGhost at the state of `fix/audit-defects` (1eee4da) plus this harness, built-in rules only, **no model**. 100 development bugs per
dataset, chosen by a fixed rule before any of them was scored. No held-out bug was used. Harness faults were found and fixed on these
same development bugs; CodeGhost itself was not changed.

| | BugsInPy (Python) | Defects4J (Java) |
|---|---|---|
| Bugs | 100 | 100 |
| Bug reproduced here | 90 | 100 |
| **Bugs repaired** (trigger tests pass, nothing broken) | **0** | **0** |
| Patch made, bug remains | 78 | 81 |
| Patch broke passing tests | 1 (keras/23) | 0 |
| No patch | 13 | 15 |
| CodeGhost crashed | 0 | 4 |
| Patch on a bug that does not reproduce | 8 | 0 |
| Patches that touch a file of the human fix | 5 | 1 |
| Reproduced bugs where harm could be checked with other tests | 70 of 79 patched | 81 of 81 patched |

**No repair was demonstrated.** That is expected: the rules look for security, configuration and quality findings, not for the
functional bugs in these datasets. Nearly every patch changes something unrelated to the bug (87% of Python bugs, 81% of Java).

### Defects this found in CodeGhost

The table above is from before any fix. 1 and 2 are fixed since; see "After the two fixes".

1. **A Java loop with an empty body, such as `while (it.next() != null);`, can crash the whole scan** (`java_taint.py`, `TypeError` in
   `exec`). Collections-4, -10, -11 and Compress-47. A five-line servlet reproduces it with `codeghost scan`.
2. **`yaml.load` is rewritten to `yaml.safe_load` without checking what the program writes.** Keras saves models with `yaml.dump`, which
   writes tuples in a form `safe_load` refuses, so two passing tests of keras/23 fail.
3. Slow on large Python projects: an ansible bug takes about 18 minutes, nearly all of it CodeGhost's own analysis.

### After the two fixes

The 11 development bugs these fixes can affect (the four that crashed, and all seven Keras bugs) were run again with the fixed CodeGhost: **no crash and no
broken test**; the bug remains in all 11 (`after-fixes.json`). The other 189 were not run again, so the table was not updated.

### Bugs that do not reproduce (counted, not dropped)

- Fault in the dataset (a helper file is missing, or the reference patch leaves out its Cython part): PySnooper/2, scrapy/33, black/5,
  spacy/5, spacy/8, pandas/153.
- The buggy version passes here: PySnooper/1, sanic/2, scrapy/7.
- A package it needs was withdrawn: sanic/4.

### Repeatability

- 40 bugs (20 per dataset) run twice, in two separately installed setups: **40 of 40 identical** in outcome, patch (SHA-256), failing
  tests, regressions and installed packages (`repeat-compare.json`).
- The baseline gave the same result for those 40 again, and 66 Java bugs that ran twice with it were also identical.
- Both setups were on one machine, installed from zero with the same pins, then updated with a fix to the Ant stand-in; a file-by-file
  comparison found the tools equal apart from install records. Another machine has not been tried.

### Limits

- The Python and Java halves ran at two commits (`meta.codeghost_commit`). They differ in one line of the harness: the safety check
  stopped the first Java run after 66 bugs because Java had written its list of fonts next to the tools. All 100 were run again.
- 9 patched Python bugs have no other test that passed before, so harm could not be seen there.
- "Repaired" means the tests pass. Nobody has had to judge correctness, because no patch got that far.
- 200 of the 940 development bugs were run; the other 740 were not.

Files: `baseline-bugsinpy.json`, `baseline-defects4j.json` (conditions, summary and one row per bug), `repeat-compare.json`.
