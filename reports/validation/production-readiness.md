# Production-readiness assessment

Date: 2026-12-21 (after Cycle 2 and the stabilization fixes, see [`stabilization-report.md`](stabilization-report.md)). Based only on experiments executed and recorded in `reports/validation/`.

## Verdict

| Use | Ready? | Why |
|---|---|---|
| **Scanner** (find problems, report, SARIF, PR review comments, monitoring) as an advisory tool | **Yes, with caveats** | **Semgrep held-out (the only independent number left): 34.3% recall (86/251), 93.5% specificity.** Semgrep overall 53.0% (748/1,412), 89.7% specificity, 87 false positives (74 at `v4`). CodeQL 32.9% (1,139/3,465), 74.6% specificity, but CodeQL has been re-run and targeted in every milestone since its one-shot run (24.0%), so it is now a development set. Self-authored cases: 126/138 and 37/39 held-out. Recall is far from the 95% goal |
| **Rule-based fixes** with human review of the diff | **Yes, with caveats** | Deterministic fixes, checked by re-scan, syntax, locality and (new) SQL binding checks. The SQL repair wrote `?` for every driver until the stabilization fix; it now follows the imported driver and refuses identifiers and `IN` lists. Repair suites (23 + 15 + 24 cases) are self-written alongside the fixes, so they are not evidence of real-world correctness |
| **Local-model fixes** | **No (suggestions only)** | Of 13 model patches that passed automatic verification, 1 was correct by hand review (1.5B: 0 of 7, 3B: 1 of 6); 11 of the 13 targeted code that was not a bug. Stricter checks added in the sprint refuse all 12 wrong patches; on the same snapshot each model now has 2 verified patches, both reviewed correct (n = 2, one reviewer). No model was promoted (`repair-quality.md`) |
| **`fix --pr` and Action `pr` mode against GitHub** | **Yes, except the fork path** | Real PR created on a disposable repo, rerun returns the same PR, a foreign branch is never overwritten; the Action created a new PR with the setting on, failed clearly with it off, and its artifact contents were inspected. The real Action run exposed and fixed a bug (the workflow token reports no permissions). Not run: the fork path on GitHub (`github-action.md`) |
| **Test selection as a merge gate** | `--focus`: **No**; candidate list or `--top 25`: yes but nearly the whole suite on coupled projects | Mutation benchmark on Click and Flask |
| **Install from the wheel (Linux and Windows, Python 3.10 and 3.12)** | **Yes** | CI job `install-matrix` builds the wheel, installs it into a fresh venv and runs the installed command on a vulnerable sample project; the Windows job found and fixed a real bug (below) |
| **Running a repository's tests** (`--verify-tests`, verifier test run) | **Only with `--sandbox docker` for untrusted code** | Without Docker the tests run as you: secrets are stripped from the environment and escaping symlinks removed, but deliberate absolute-path or network access is not stopped. `--sandbox docker` now really runs pytest (it was silently skipped before) |
| **PyPI release / hosted service** | **Not yet; needs your decision** | Install evidence now exists (`release-preparation.md`), but the local model engine on Windows is untested (the package now installs as `codeghost_core`, no longer as a top-level `backend` module). No tag or release was created; no hosted service is planned |

## Evidence by area

### Repair quality (the weakest area)
- 1.5B and 3B GGUF models ran on identical findings (aiohttp snapshot, 18 findings). Automatic verification reported 7 (1.5B) and 6 (3B) model fixes. Manual review judged **0 of 7 and 1 of 6** correct. The verifier's checks (finding gone, no new finding, parses, no undefined names) are necessary but they do not establish that a fix is correct.
- Consequences already built from this: a locality guard (a model patch may change only the finding's statement), scanner fixes found while reading patches, and a README that tells users to review every diff.
- Cannot conclude: which model is better. Both are poor on this sample; one repository, one reviewer, project tests not run.

### Detection
- Independent corpus that is still unseen: the Semgrep held-out partition (251 positives / 215 negatives): **34.3% recall, 93.5% specificity**.
- Semgrep overall: 53.0% recall, 89.7% specificity. CodeQL: 32.9% recall, 74.6% specificity (development set now; see above).
- False positives rose from 74 (`v4`) to 96 (Cycle 2). Reading the dev-partition sites found four scanner errors, fixed in the stabilization branch (87 now); the rest are listed with causes in `stabilization-report.md`.
- Self-authored cases (138 known-bad, 58 look-alikes; 49 held-out): 91.3% strict, 98.3% specificity; held-out 37/39. Ground truth was written by the same author as the rules.
- Weak spots: cross-file and library-wrapper taint (CodeQL SQLi 12.2%), SSRF hosts vs paths, JS/TS frameworks, Go beyond single packages, PHP/C/Rust beyond single-line rules.

### Test selection
- On Click and Flask the candidate list caught 77 of 77 killed mutants but is almost the whole suite; `--focus` caught 58 of 77 (75%); `--top 25` caught 77 of 77. Three selector defects were found and fixed by the benchmark.
- Not shown: behaviour on large suites (where selection matters most), non-Python projects, or real regressions rather than planted ones.

### GitHub integration
- Executed on GitHub (disposable repo `codeghost-pr-sandbox`): real PR creation, rerun (same PR, branch updated), foreign-branch protection, `main` unchanged, failure exit codes, Action modes `report` (with artifact) and `pr` (push, rerun, and the error when the repository setting is off).
- The real Action run found a bug the unit tests could not: the workflow token reports every permission as false, so CodeGhost wrongly tried to fork. Fixed (push first, fork only when refused) and tested.
- Not executed: the fork path on GitHub (needs a second account or a repository the token cannot push to). Details: `github-action.md`.

### Engineering hygiene
- 559 automated tests (554 passed, 3 skipped, 2 deselected on Linux, 2026-12-21). CI: `tests` (now Ubuntu and Windows), `install-matrix` (wheel on Linux/Windows, Python 3.10/3.12), `cli-and-docker`.
- CI status before the stabilization branch: `tests` was **red on Linux** at `119a091` and `1acdb49` (the invalid `cmdi_portable_py` oracle); reports that said every test passed were run on Windows only.
- Windows folder-path crash and Python 3.10 `tomllib` issue: found and fixed earlier.
- Secrets handling: tokens are passed through the environment and never printed; the verifier's test run no longer inherits them.

## What must happen before calling it production-ready

1. Run the fork path once with a second GitHub account (`github-action.md`).
2. Clean Windows and Linux installs: done in CI for the wheel and the rules-only path (`release-preparation.md`). Still open: `setup` with the local model on Windows (needs a C++ toolchain or a prebuilt `llama-cpp-python` wheel).
3. Repeat the model comparison on a second repository with a second reviewer, with project tests (`--verify-tests`) as an extra signal; until a model passes, ship with the model **off by default** for fixes or label its patches "suggestion only".
4. Detection: held-out Semgrep recall is 34.3%. A new independent corpus is needed, because CodeQL's tests are now a development set; and a large, real-world repair benchmark (real bugs, independently written expected fixes) is needed before repair numbers mean more than "the rules do what they were written to do".
5. Push the `v1.0.0` tag yourself when you approve a release. No release or tag was created in this milestone.

## Honest summary

CodeGhost is a broad, well-tested **scanner and reviewable rule-fixer**, suitable for advisory use on your own repositories. It is **not** production-ready as an autonomous fixer: detection recall on the only unseen corpus is about a third, the repair numbers come from self-written cases, the fork path is unproven on GitHub, and a repository's tests are only contained when run with `--sandbox docker`.
