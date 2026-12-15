# Model comparison: Qwen2.5-Coder 1.5B vs 3B (real GGUF files, one real repository)

**Executed:** 2026-12-15, `scripts/compare_models.py aio-libs/aiohttp` with `qwen2.5-coder-1.5b-instruct-q4_k_m.gguf` and
`qwen2.5-coder-3b-instruct-q4_k_m.gguf` (the files from the author's `models/` folder), llama.cpp 0.3.2 built from source, on a
4-CPU Linux VM on the author's laptop (Python 3.10). Same snapshot for every run (`06be1d47323a7b8d8604beb7ffe053bf70d50643`),
same findings for every run, 3 candidate answers per finding, a rules-only baseline run on the same findings.
Project tests were **not** run (`--verify-tests` was not used), so regressions that CodeGhost's own checks cannot see are exactly
what the manual review below looks for.

**Single rater, one repository, one run per model. This is an anecdote, not a benchmark.** The reviewer is the same assistant that
wrote the tool; no second person reviewed the patches. Verdicts are in [`model-comparison/review-verdicts.csv`](model-comparison/review-verdicts.csv)
with a reason for each.

## Result 1: what CodeGhost reported (original run, 15 distinct findings, 18 handed in)

| Run | Fixed | Fixed by rules | Model asked | "Verified" model fixes | Failed / invalid | Regressions caught | Model seconds (this VM) | s per finding |
|---|---|---|---|---|---|---|---|---|
| rules only | 2 | 2 | 0 | 0 | - | 0 | 2.5 | - |
| 1.5B | 9 | 2 | 10 | 7 | 2 + 1 | 0 | 102.6 | 10.3 |
| 3B | 9 | 2 | 9 | 6 | 2 + 1 | 0 | 170.9 | 19.0 |

"Fixed" counts findings that disappeared (the 3B patch for line 93 of `bench-asyncio-write.py` also cleared the finding on line 92).
Seconds are the sum of stored generation times on this VM, not on the author's laptop or a faster machine.
By fix count the two models look the same, and a tie on this number says nothing about which patches are right.

## Result 2: what a person finds when they read each "verified" patch

| Model | Verified patches | Judged correct | Judged wrong | Regressions caught by CodeGhost's own checks |
|---|---|---|---|---|
| 1.5B | 7 | **0** | 7 | 0 |
| 3B | 6 | **1** | 5 | 0 |
| rules (both runs) | 2 | 0 clean, 2 partly wrong | - | 0 |

- **"Verified" meant "the finding disappeared and nothing new appeared and the file still parses". It did not mean correct.**
  Precision of verified model patches here: 1.5B 0/7, 3B 1/6. The verifier caught none of the wrong ones.
- The one correct patch (3B, `UNGUARDED_DIVISION` in `tools/bench-asyncio-write.py`) guards the division by an empty list.
- Patterns in the wrong patches: deleting a neighbouring statement the finding was not about (7 of 12), "fixing" something that
  was not a bug (an intentional `1 / 0` in a test, the empty-async-generator idiom `raise/return` then `yield`), using an API wrongly
  (`ast.literal_eval(code, globs)`), and rewriting a `.dockerignore` as if it were a Dockerfile.
- The 3B model was not better than the 1.5B model on correctness here (1 vs 0 of a handful) and was about 1.9x slower per finding.
  With one correct patch in the whole sample that is not evidence that 3B is better, or that it is worse. **No model was selected
  on this evidence**, and the default model choice is unchanged.

## Root causes, and what was changed because of this review

Reading the patches found defects in CodeGhost itself, not only in the models:

| Defect | Where | Change (commit "Model patches must stay local to the finding...") |
|---|---|---|
| Scanner flagged `raise`/`return` followed by `yield` as dead code (it is the standard way to write a generator that fails or is empty) | `universal_scanner.py` | no longer reported |
| Scanner flagged deliberate `1 / 0` in test files as an error | `universal_scanner.py` | not reported in test paths |
| `.dockerignore` classified as a Dockerfile, giving `DOCKER_MISSING_FROM` | `universal_scanner.py` | classified as other |
| Verifier accepted patches that deleted code the finding was not about | `findings_fix.py` | new `stays_local` check: a model patch may change only the finding's statement (for dead code, the block it is in) and add imports; anything else is `invalid_answer` |
| Rule fix put `import os` above the shebang line | `findings_fix.py` | import goes after shebang, encoding line, docstring and `__future__` imports (test added) |

**Replay after the changes** (same stored model answers, same snapshot, `/tmp/cmp-after`, 9 distinct findings now because 5 false
findings no longer exist): 1.5B and 3B each fix 2 (both by rules), model verified fixes **0 of 4** asked for each, 3 invalid answers
each. The guard also refused the one correct 3B patch, because it rewrote three lines around the division (the line-92 and line-93
findings plus the return statement) and the check only allows edits to the finding's own statement. That is the cost of the stricter
check: fewer wrong patches get through, and some good ones are refused. A person can still approve such a fix with `--ask`.
Re-running the models with the new prompts was not done, so how the models behave under the new filter on fresh answers is unmeasured.

## Not measured

- Whether the patches break the project's tests (`--verify-tests` not run on aiohttp).
- A second repository (pygoat has 14 findings the model would be asked about) and a second reviewer.
- Speed on the author's laptop outside the VM, or on other hardware.
- Larger (7B) models.

## Reproduce

```bash
python scripts/compare_models.py aio-libs/aiohttp --ref 06be1d47323a7b8d8604beb7ffe053bf70d50643 \
  --models models/qwen2.5-coder-1.5b-instruct-q4_k_m.gguf models/qwen2.5-coder-3b-instruct-q4_k_m.gguf \
  --out compare-aiohttp --max-findings 40 --budget-seconds 100      # repeat the same command while it exits 75
```
