# Production-readiness assessment

Date: 2026-12-15. Based only on experiments executed for this milestone and earlier ones recorded in `reports/validation/`.
Updated after the post-benchmark sprint (2026-12-15). Test suite: 474 passed, 2 network tests deselected, on Linux and (471 passed, 3 skipped) on Windows in CI. CI on the latest commit is green on Linux and Windows.

## Verdict

| Use | Ready? | Why |
|---|---|---|
| **Scanner** (find problems, report, SARIF, PR review comments, monitoring) as an advisory tool | **Yes, with caveats** | **Semgrep labelled tests (v4): 45.0% recall on the labelled line (28.3% on the untouched held-out split, 48.6% dev), 68.3% file-level, 91.2% specificity (94.4% held-out), 21.4% incl. unmapped.** **CodeQL one-shot (untuned): 24.0% mapped recall (87.9% precision, 80.2% specificity; 11.0% incl. 4,121 unmapped CWEs).** Self-authored recall (88.4% / 94.9% held-out) is not an independent rate; heuristic rules have noise |
| **Rule-based fixes** with human review of the diff | **Yes, with caveats** | Small set of deterministic fixes; the review found and fixed two defects (import placed above a shebang, debug flag) |
| **Local-model fixes** | **No (suggestions only)** | Of 13 model patches that passed automatic verification, 1 was correct by hand review (1.5B: 0 of 7, 3B: 1 of 6); 11 of the 13 targeted code that was not a bug. Stricter checks added in the sprint refuse all 12 wrong patches; on the same snapshot each model now has 2 verified patches, both reviewed correct (n = 2, one reviewer). No model was promoted (`repair-quality.md`) |
| **`fix --pr` and Action `pr` mode against GitHub** | **Yes, except the fork path** | Real PR created on a disposable repo, rerun returns the same PR, a foreign branch is never overwritten; the Action created a new PR with the setting on, failed clearly with it off, and its artifact contents were inspected. The real Action run exposed and fixed a bug (the workflow token reports no permissions). Not run: the fork path on GitHub (`github-action.md`) |
| **Test selection as a merge gate** | `--focus`: **No**; candidate list or `--top 25`: yes but nearly the whole suite on coupled projects | Mutation benchmark on Click and Flask |
| **Install from the wheel (Linux and Windows, Python 3.10 and 3.12)** | **Yes** | CI job `install-matrix` builds the wheel, installs it into a fresh venv and runs the installed command on a vulnerable sample project; the Windows job found and fixed a real bug (below) |
| **PyPI release / hosted service** | **Not yet; needs your decision** | Install evidence now exists (`release-preparation.md`), but the local model engine on Windows is untested (the package now installs as `codeghost_core`, no longer as a top-level `backend` module). No tag or release was created; no hosted service is planned |

## Evidence by area

### Repair quality (the weakest area)
- 1.5B and 3B GGUF models ran on identical findings (aiohttp snapshot, 18 findings). Automatic verification reported 7 (1.5B) and 6 (3B) model fixes. Manual review judged **0 of 7 and 1 of 6** correct. The verifier's checks (finding gone, no new finding, parses, no undefined names) are necessary but they do not establish that a fix is correct.
- Consequences already built from this: a locality guard (a model patch may change only the finding's statement), scanner fixes found while reading patches, and a README that tells users to review every diff.
- Cannot conclude: which model is better. Both are poor on this sample; one repository, one reviewer, project tests not run.

### Detection
- 138 known-bad cases across 11 languages/formats and 58 safe look-alikes: recall 78.3% to 87.7% (tuned), 89.7% (35/39) on held-out, specificity 57/58 and 10/10.
- Weak spots with documented causes: no taint tracking for Go, some JavaScript framework patterns (JWT decode, prototype pollution, Prisma raw queries), Django settings and Node files gated by path, a Java redirect form, shell `rm -rf $DIR/*`.
- Ground truth was written by the same author as the rules. The numbers say "the rules do what their author intended", not "the tool finds 90% of real vulnerabilities".
- False positives: 82% of 88 hand-read findings had the stated condition true, but only 31% were in deployed, hand-written code that a maintainer would change. Findings in examples, tests and fixtures are `info`.

### Test selection
- On Click and Flask the candidate list caught 77 of 77 killed mutants but is almost the whole suite; `--focus` caught 58 of 77 (75%); `--top 25` caught 77 of 77. Three selector defects were found and fixed by the benchmark.
- Not shown: behaviour on large suites (where selection matters most), non-Python projects, or real regressions rather than planted ones.

### GitHub integration
- Executed on GitHub (disposable repo `codeghost-pr-sandbox`): real PR creation, rerun (same PR, branch updated), foreign-branch protection, `main` unchanged, failure exit codes, Action modes `report` (with artifact) and `pr` (push, rerun, and the error when the repository setting is off).
- The real Action run found a bug the unit tests could not: the workflow token reports every permission as false, so CodeGhost wrongly tried to fork. Fixed (push first, fork only when refused) and tested.
- Not executed: the fork path on GitHub (needs a second account or a repository the token cannot push to). Details: `github-action.md`.

### Engineering hygiene
- 474 automated tests; CI on Linux (tests, Action, Docker image build) and on Windows (wheel install on Python 3.10 and 3.12, full test suite).
- **Windows bug found by the new CI job and fixed**: `codeghost fix C:\some\folder` crashed because the repository name was derived by splitting only on `/`, so the temporary working copy resolved onto the user's own folder (`FileExistsError`; 87 Windows test failures had the same cause). `_repo_name` now strips separators and drive letters, with a regression test. Before this fix a Windows folder path never worked; link-based runs were unaffected.
- Found and fixed earlier: Python 3.10 `tomllib` incompatibility on the user's laptop VM.
- Secrets handling: tokens are passed through the environment and never printed; GitHub push protection was respected (key-shaped test strings are assembled at runtime).

## What must happen before calling it production-ready

1. Run the fork path once with a second GitHub account (`github-action.md`).
2. Clean Windows and Linux installs: done in CI for the wheel and the rules-only path (`release-preparation.md`). Still open: `setup` with the local model on Windows (needs a C++ toolchain or a prebuilt `llama-cpp-python` wheel).
3. Repeat the model comparison on a second repository with a second reviewer, with project tests (`--verify-tests`) as an extra signal; until a model passes, ship with the model **off by default** for fixes or label its patches "suggestion only".
4. Independent corpora: Semgrep's rule tests (`v4`: 45.0% overall, 28.3% held-out, 91.2% specificity) and CodeQL's annotated query tests (one-shot untuned: 24.0% mapped recall, 80.2% specificity, `external-codeql.json`) are now measured (`external-benchmark.md`). Still open: interprocedural taint beyond single-function provenance for Go/JS/non-servlet Java, XXE, SSRF/path traversal depth, and Python CodeQL negative specificity (30.5%).
5. Push the `v1.0.0` tag yourself when you approve a release. No release or tag was created in this milestone.

## Honest summary

CodeGhost is a credible, well-tested **scanner and reviewable rule-fixer** with unusually honest measurement, suitable for portfolio demonstration and for advisory use on your own repositories. It is **not yet** an autonomous fixer: the local models' fixes should be treated as unreviewed suggestions, and the GitHub pull-request path has not been proven against GitHub.
