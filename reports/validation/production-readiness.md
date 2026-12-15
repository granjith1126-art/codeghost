# Production-readiness assessment

Date: 2026-12-15. Based only on experiments executed for this milestone and earlier ones recorded in `reports/validation/`.
Test suite at the time of writing: 459 passed, 2 network tests deselected. CI on the latest pushed commits: see the repository's Actions tab.

## Verdict

| Use | Ready? | Why |
|---|---|---|
| **Scanner** (find problems, report, SARIF, PR review comments, monitoring) as an advisory tool | **Yes, with caveats** | Recall 88% on a self-built benchmark and about 90% on held-out cases; 31% of findings from the newer heuristic rules were actionable on 17 real repositories, so expect noise |
| **Rule-based fixes** with human review of the diff | **Yes, with caveats** | Small set of deterministic fixes; the review found and fixed two defects (import placed above a shebang, debug flag) |
| **Local-model fixes** | **No** | Of 13 model patches that passed automatic verification, 1 was correct by hand review (1.5B: 0 of 7, 3B: 1 of 6) |
| **`fix --pr` and Action `pr` mode against GitHub** | **Not validated** | Logic is unit-tested with fakes; no real pull request has been created |
| **Test selection as a merge gate** | `--focus`: **No**; candidate list or `--top 25`: yes but nearly the whole suite on coupled projects | Mutation benchmark on Click and Flask |
| **PyPI release / hosted service** | **No** | Clean Windows and Linux installs not yet validated; no hosted service is planned |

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
- Executed: failure handling (exit codes), local-remote publish test with a fake API, branch-overwrite protection, re-run behaviour, Action modes review/report/monitor in this repository's CI.
- Not executed: real PR creation, fork path, Action `pr` mode, artifact download, the repository-setting failure message. Details and the exact steps to finish: `github-action.md`.

### Engineering hygiene
- 459 automated tests; CI on Linux for tests and the Action; Docker image build in CI.
- Found and fixed earlier: Python 3.10 `tomllib` incompatibility on the user's laptop VM.
- Secrets handling: tokens are passed through the environment and never printed; GitHub push protection was respected (key-shaped test strings are assembled at runtime).

## What must happen before calling it production-ready

1. Create a disposable repository and run the five PR/Action checks in `github-action.md`.
2. Install from a clean Windows machine and a clean Linux machine (fresh clone, `setup`, `doctor`, `fix` on a small repo); only then consider PyPI.
3. Repeat the model comparison on a second repository with a second reviewer, with project tests (`--verify-tests`) as an extra signal; until a model passes, ship with the model **off by default** for fixes or label its patches "suggestion only".
4. Build an independent vulnerability corpus (for example intentionally vulnerable applications with published ground truth) so recall is not measured against the author's own cases.
5. Push the `v1.0.0` tag yourself when you approve a release. No release or tag was created in this milestone.

## Honest summary

CodeGhost is a credible, well-tested **scanner and reviewable rule-fixer** with unusually honest measurement, suitable for portfolio demonstration and for advisory use on your own repositories. It is **not yet** an autonomous fixer: the local models' fixes should be treated as unreviewed suggestions, and the GitHub pull-request path has not been proven against GitHub.
