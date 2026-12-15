# AI repair quality: why 1 of 13 model patches was correct, what changed, and what the re-run shows

Executed 2026-12-15 on the user's laptop VM (4 CPUs, no GPU), Qwen2.5-Coder 1.5B and 3B, Q4_K_M GGUF. Reviewer for every judgement below: one person (the
assistant that wrote the code), which is a limit on all "human-reviewed" statements. Nothing here selects or promotes a model.

## 1. Why 12 of 13 patches were wrong: failure categories

The 13 accepted model patches from the first comparison (aiohttp snapshot `06be1d47`, 7 from 1.5B and 6 from 3B), classified one by one. A patch can have several
labels. Raw verdicts: `model-comparison/review-verdicts.csv`.

| Category | Patches | What it looked like |
|---|---|---|
| **Incorrect root cause: the finding was not a bug** | **11 of 13** | the scanner flagged deliberate test code (`raise` followed by `yield` to make an async generator, `1 / 0` inside `pytest.raises(ZeroDivisionError)`) or a `.dockerignore` it took for a Dockerfile. Any patch that makes such a finding disappear is wrong by construction |
| **Unrelated changes** | 9 of 13 | deleted the assignment the next line uses (`app = web.Application()`, `mock_logger = mock.Mock()`), replaced a whole ignore file with `FROM python`, pasted a duplicate `def calc_headers` |
| **Regression of behaviour** | 9 of 13 | removed the `raise` a test relies on, removed a `yield` so an async generator became a coroutine, left `app` undefined |
| **Incorrect API usage** | 1 of 13 | `ast.literal_eval(code, globs)`: one argument, and it cannot evaluate code objects |
| **Incomplete patch** | 0 of 13 | none; the one correct patch was slightly broader than needed |
| Correct | 1 of 13 | 3B guarded `mean`, `sd` and the square-root return in `tools/bench-asyncio-write.py` |

Reading: the earlier "1 of 13" mostly measured the scanner and the missing gates. Only 2 of the 13 patches targeted a real finding; one of those was correct. The
model also had no way to know a test raised on purpose, because it only saw five lines.

## 2. What changed (all in `codeghost_core/healing/`)

| Change | Closes |
|---|---|
| Scanner fixes made during the previous milestone (yield after raise, literal zero division in tests, `.dockerignore`) | most of the "not a bug" findings |
| **Abstention**: the model is not asked when the author marked the line intentional (`pragma: no cover`, `type: ignore[...]`, `noqa`, `nosec`, "intentional"), or the code is a test | "not a bug" findings the scanner still emits |
| `UNREACHABLE_CODE` and `LITERAL_ZERO_DIVISION` are manual-review rules, never sent to the model | 9 of the 13 patches (7 + 2 in the sample) |
| **Evidence**: the model sees the whole enclosing function (up to 60 lines) with the flagged statement set apart, plus the rule's recipe, and is told not to rename or remove anything | neighbouring-line deletions |
| **Boundary**: a reply is spliced only over the flagged statement's own lines (a whole-function reply is accepted but judged by the boundary check); `stays_local` refuses edits elsewhere | unrelated changes |
| **Independent review** (`patch_review.py`, deterministic, never sees the prompt): refuses a patch when a name the function reads is no longer defined, a function changes between plain/async/generator or loses parameters, a `raise`/`assert` disappears, a function is defined twice, or a new standard-library call does not fit its signature | regressions, API misuse, duplicates |
| Verifier fix: the division check now compares syntax trees, so `x / (len(a) if a else 1)` is accepted (it was refused as "division deleted") | valid fixes wrongly refused |
| Reply tolerance: blank lines left by hoisted imports and lost indentation are repaired | format-only failures, mostly in 3B |

Rejection criteria are written out in the module docstring of `patch_review.py`, with one reason code each.

## 3. Replay: would the new checks have stopped the 13 original patches?

`scripts/replay_patches_through_reviewer.py` applies each original accepted patch to the original file and asks the current code (no model run).

| Mechanism | Of the 12 wrong patches refused | Of the 1 correct patch refused |
|---|---|---|
| Abstention / rule now manual (model never asked) | 11 | 0 |
| Boundary check (`stays_local`) | 10 | **1** (the correct 3B patch edits three lines; known false rejection) |
| Independent reviewer alone | 6 (scope-name 4, lost-raise 3, function-kind 2, api-signature 1, duplicate-def 1; several fire together) | 0 |
| Any mechanism | **12 of 12** | 1 of 1 |

The reviewer alone does not catch the "test raises on purpose" patches that only change a literal (`1 / 0` to `pass`); abstention and the boundary check do. No single
mechanism is enough, and the correct patch was lost to the boundary check in this replay, which is why the prompt now asks for a statement-only reply.

## 4. Same benchmark, re-run

Same snapshot and same stored list of 18 findings (`findings.json`, ground truth not edited), `compare_models.py --candidates 3`, current code. Only 9 distinct
findings still exist in the current scanner, as in the earlier "after fixes" replay.

| | Before: 1.5B | Before: 3B | After: 1.5B | After: 3B |
|---|---|---|---|---|
| Verified model patches | 7 | 6 | 2 | 2 |
| Reviewed correct | 0 | 1 | **2** | **2** |
| Reviewed wrong | 7 | 5 | 0 | 0 |
| Model asked | 10 | 9 | 4 | 4 |
| Model time per finding | 10.3 s | 19.0 s | 12.0 s | 20.5 s |
| Rule fixes reviewed correct | 0 of 2 | 0 of 2 | 2 of 2 | 2 of 2 |

After the change both models patched the two real `UNGUARDED_DIVISION` findings in `tools/bench-asyncio-write.py` correctly (1.5B: `if len(spent) > 0 else 0`; 3B:
`(len(spent) if len(spent) > 0 else 1)`). Both failed on `tools/gen.py` (`exec` of a locally compiled file; `invalid_answer`, no patch) and the C header syntax finding
(`still_failing`). The shebang bug in the rule fixes is gone.

What this does **not** show: the sample is two real findings. The improvement comes from asking the model about fewer, better-defined findings and from refusing bad
patches; it does not show that either model got better at repair. I also made these changes after reading the failed patches, so this is not a held-out result.

## 5. Oracle-tested repair benchmark (an objective check, added because 2 patches cannot show a trend)

`benchmarks/repair/cases.py`: 23 small Python functions with one finding each (division 8, `eval` 3, deserialization 3, mutable default 4, `shell=True` 3,
bare `except` 2). A case is judged by running the patched code against a behaviour check that tests both "the flaw is gone" and "normal behaviour is unchanged"
(`scripts/run_repair_benchmark.py`; every original fails its check, `--validate-oracles`; reference fixes pass). Built-in rule fixes are switched off, so only the
model is measured. "Verified" = accepted by CodeGhost; "correct" = verified and passes the check.

| Run | Verified | Correct | False accepts | Notes |
|---|---|---|---|---|
| 1.5B, legacy pipeline (old prompt, no reviewer) | 23 | 23 | 0 | run before the division-check fix |
| 3B, legacy pipeline | 22 | 22 | 0 | one `invalid_answer` (the division-check bug) |
| 1.5B, strict, first version | 22 | 22 | 0 | `eval_load_value`: reply was not usable |
| 3B, strict, first version | 14 | 14 | 0 | 9 `invalid_answer`: 3B echoed the whole function with annotations; division check bug |
| 3B, strict, after division-check fix | 18 | 18 | 0 | 5 failures: whole-function replies with an `import` line, unindented replies |
| **1.5B, strict, final** | **22** | **22** | **0** | 1 failure: invented an undefined variable `d` (refused by the undefined-name check) |
| **3B, strict, final** | **23** | **23** | **0** | |

Observations:
- **No false accepts in any run**: nothing that passed CodeGhost's checks failed the behaviour check. On these easy cases the checks were not the limiting factor.
- Both models are strong on single-statement fixes whose recipe is in the prompt. The legacy pipeline already scored 23 and 22; the strict one matches it after three rounds of format fixes (3B went 14, 18, 23). **The strict pipeline did not make the models more correct on this set; it kept them equal while adding boundary and review protection.**
- Caveats: I wrote the cases and the checks; the prompt and parsing were tuned against this same set after seeing failures (iteration numbers above are the record), so the 23/23 is not a held-out result; the cases are easy and carry the recipe in the prompt; one run per model with temperature 0.1 for the first try; four draft cases were replaced before any model ran because the scanner did not flag them (a recall gap: `ratio = a / b` with plain parameters and `seen=set()` / `stack=list()` defaults are not reported). Raw results: `repair-quality/oracle-*.json`.

## 6. Promotion decision

Rule: promote a model only if human-reviewed correctness improves. On the original benchmark it did (0 of 7 to 2 of 2 for 1.5B; 1 of 6 to 2 of 2 for 3B), but the
evidence is two patches reviewed by the author of the change, after the change was designed around the failures. On the oracle set there is no difference between
the models or between pipelines. **Neither model is promoted.** The default stays what it was (the largest model that fits in free memory), model patches stay labelled
suggestions, and the strict pipeline stays on because it removes the demonstrated failure modes at no measured cost in correctness.

## 7. Remaining limitations

- Real repair evidence is 2 findings on one repository. Next steps: a second repository, a second reviewer, `--verify-tests` on a project with a suite.
- The boundary check refuses multi-line patches that are correct (it refused the one correct original patch).
- Non-Python files have no independent reviewer yet (only the finding-gone and no-new-finding checks, plus javac for Java).
- The reviewer cannot judge intent: `x / (len(a) if a else 1)` and `return 0` on an empty list are both accepted although one of them might not be what a maintainer wants.
