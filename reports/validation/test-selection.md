# Test selection: does the selected subset still catch real regressions?

**Executed:** 2026-12-15, `scripts/mutation_test_selection.py` on a Linux sandbox (2 CPUs), against Click (`656c391`) and Flask (`49943b5`),
with their own test suites in a throw-away virtual environment. Raw results: `test-selection-click.json`, `test-selection-flask.json`
(and `test-selection-flask-before-fix.json`, the run that exposed the graph bug below). The script executes the repositories' tests.

## Method

1. Each repository's full suite must pass unmodified (Click 4.4 s, 43 test files, 2,707 tests (its 31,000 stress tests are deselected by the project's own configuration); Flask 1.5 s, 22 test files, 494 tests).
2. Seeded faults ("mutants"): `==`->`!=`, `<`->`>=`, `and`->`or`, `True`->`False`, `+`->`-`, `return x`->`return None`, inside functions of `src/`. A fixed
   random seed picks 40 sites in Click and 60 in Flask. Each mutant is applied alone and the checkout is restored afterwards.
3. A mutant is **killed** when at least one test of the full suite fails. Survivors (Click 11, Flask 12) are left out: they are either equivalent to the original
   or not covered by any test, so no selection could be blamed for missing them.
4. For each killed mutant, `select_tests()` is asked for the tests of the mutated file, given the enclosing function as the changed symbol (what `codeghost tests`
   derives from `git diff`). Four lists are *run for real* and the mutant counts as caught when one of the listed tests fails:
   `candidates` (the full list), `focused` (the strongest tier only), `top25`, `top10`.

## Results

| Repository | Killed mutants | Full suite (sum of seconds) | candidates | focused | top25 | top10 |
|---|---|---|---|---|---|---|
| Click | 29 | 134 s | **29/29** (129 s, median 43 files = the whole suite) | 25/29 = 86% (31 s, median 4) | **29/29** (108 s) | **29/29** (38 s, median 10) |
| Flask | 48 | 73 s | **48/48** (73 s, median 22 files = the whole suite) | 33/48 = 69% (21 s, median 1) | **48/48** (71 s) | 44/48 = 92% (55 s) |
| Both | 77 | 207 s | 77/77 | **58/77 = 75%** | 77/77 | 73/77 = 95% |

What this shows, and what it does not:

- **`focused` is not safe as a gate.** It misses a quarter of the seeded faults (19 of 77). It is useful as a fast first pass; the failing tests it misses are the ones that
  reach the changed function only through other code (for example `make_metavar` is exercised by help-output tests that never name it).
- **The full candidate list caught every killed mutant (77/77), but saved almost nothing**: 4% of the time on Click and 0% on Flask. In coupled projects every test
  imports the package, so "every test that can reach the file" is the whole suite (43 of 43 files in Click for the median mutant, 22 of 22 in Flask). Dependency-based selection cannot reduce execution time there without giving up coverage.
- **`top25` caught 77/77 and `top10` 73/77.** On Click `top10` used 28% of the time and still caught all 29. On Flask it missed 4 (92%).
  With 77 mutants in two repositories these figures have wide uncertainty (95% interval for 73/77 is roughly 87-98%). Nobody should read "top10 is safe" from them.
- **Time saved is small in absolute terms because both suites take seconds.** The percentages say how the saving scales; the benchmark does not show a meaningful wall-clock
  gain for a project like these. A slow suite (minutes) is where a ranked subset could matter, and none was measured.
- Mutation operators are simple, and the 77 killed mutants are only the ones these suites detect. Real regressions are different (concurrency, packaging, platform behaviour).

## Defects this benchmark found in the selector (fixed, with tests)

| Defect | Effect on the earlier numbers | Fix |
|---|---|---|
| `import flask` could not be resolved when a second file also matched the module name (`src/flask/__init__.py` and a helper `tests/test_apps/.../flask.py`), so the import edge was dropped | The full candidate list missed 2 of 48 Flask mutants (`tests/test_instance_config.py`, `tests/test_subclassing.py`): **the old selector could silently omit tests** | An ambiguous module name now adds an edge to every candidate file (a missing edge hides tests, an extra edge only adds one) |
| Test-support files (`conftest.py`, `tests/typing/*.py` examples) were listed as tests; running them by name fails at collection | Candidate runs on Click errored, which a naive harness reads as "caught"; I noticed because a "failure" had no failing test | Only files pytest would collect by name (`test_*.py`, `*_test.py`) are listed |
| Example projects with their own test folders (`examples/tutorial/tests`) were listed although the project's `testpaths = ["tests"]` excludes them; running them breaks | Flask candidates errored after the first fix | Python tests outside the configured `testpaths` are not listed |

The earlier proxy numbers in the README (share of author-edited tests found, from `scripts/measure_test_selection.py`) were measured before these fixes and are not repeated here.

## Not measured

- Tests that fail only in combination (order dependence), flaky tests (mutants were run once each), tests that need services.
- Compiled or non-Python projects. The selector supports other languages, but only Python repositories were benchmarked.
- A project whose suite takes minutes. No change was made to ranking itself: with 77 mutants I would only be fitting the ranking to this sample.

## Practical guidance that follows

Use `--focus` for quick feedback while editing, and **run the candidate list or `--top 25` before merging**. Use `--top 10` only as an extra fast check.
