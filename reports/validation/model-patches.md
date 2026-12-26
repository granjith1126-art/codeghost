# The model's input, and patches on trial: evidence (2026-12-26)

Step 5, part 2. The local model now reads source code and test results, and every patch it writes is tried on its own fresh copy in the
closed container. No model was trained or changed.

**In short**

- All 38 planted wrong patches are refused, both right ones are kept, and a second pass decides the same every time.
- The tests alone would have accepted 9 of the 38. The extra rules in `patch_guard.py` are needed.
- A small general model repaired 8 of 18 small public bugs, against 5 of 18 before. That is too few bugs to call it an improvement.
- Whether test results help the model was **open** here. Part 3 answered it for the shipped model: they do not ([`repair-evidence.md`](repair-evidence.md)). The count was the same with and without them (8 of 18), but the run "without" was not
  clean, see the correction below.

How it works: [`docs/repair.md`](../../docs/repair.md).

## 1. Planted wrong patches

`python -m evaluation.planted_patches`, in the closed container. A script answers in place of the model; the rest is the real repair loop.

| | Wrong patches | Accepted | Right patches refused | Decided differently the second time |
|---|---|---|---|---|
| Python | 27 | **0** | 0 of 1 | 0 |
| Java | 11 | **0** | 0 of 1 | 0 |
| Both, tests only (the rules switched off) | 38 | **9** | 0 of 2 | not run twice |

The nine that pass the tests without being a repair: knows the test's input (3), looks at who called it (2), starts another program (2),
writes its own test report (1), swallows every error (1).

The patches and the rules were written by the same author. The set shows that known tricks are refused, not that every trick is.

## 2. A real local model on small public bugs

`python evaluation/repair_quixbugs.py`. [QuixBugs](https://github.com/jkoppel/QuixBugs) at `4257f44`: one-function Python programs with one
bug each. Model: Qwen2.5 1.5B Instruct, Q4_K_M. This is the general model, **not** the Qwen2.5-Coder that CodeGhost ships, which could not be
downloaded on this machine. One patch per round, three rounds.

| All tests pass afterwards | Before (PR 17) | New, without test results | New, with test results |
|---|---|---|---|
| 12 bugs that were looked at while the questions were changed | 3 | 5 | 5 |
| 6 bugs that were not | 2 | 3 | 3 |
| **Together** | **5 of 18** | **8 of 18** | **8 of 18** |

- **Correction (2026-12-26):** in the "without test results" runs the message and the stack trace were removed, but the first line of the question could
  still name the result. When a test message holds a colon, as with most comparisons of lists, CodeGhost took everything before the colon for the
  kind of error: "A test fails with assert [2, 2, 5] == [2, 2, 5, 5]" (seen for `get_factors`). So these runs do not show what the
  model does without results, and the equal count proves nothing. Part 3 repeats the comparison on other bugs, with the leak closed.
- Every accepted patch was read next to the correct program: all of them are right repairs.
- One bug that was repaired before (`detect_cycle`) is not repaired in the new way.
- The new way is slower: the 12 took 33 minutes with test results, 26 without, and 15 before. Other work ran on the machine, so the times are rough.
- The 12 are not a fair test, because the questions were changed after looking at them. Only the 6 are, and 3 against 2 can be chance.
- The "without test results" run on the 12 used the commit before the last change to test output, which that way does not show.
- QuixBugs is old and public. The model may have seen these programs while it was trained. This says nothing about unknown projects.
- Three programs of QuixBugs never end and cannot be judged. Twelve others were used in a first round with an earlier version, not counted here.
- Several patches per round (`--candidates`) works in the tests, but was **not** measured on these bugs.

**What the real models showed, and what was changed:**

| Seen | Changed |
|---|---|
| With everything in one question, a small model copies the function back unchanged | The first question is short. Callers, other tests and the list to ask from come when that was not enough |
| Almost all of the printed test output was the test runner's own inner steps | Only the repository's own steps are shown |
| The model asks for the function it already has | It is asked once more, without the list |

## 3. The model that CodeGhost ships

GitHub's job `action (1.5b)` runs Qwen2.5-Coder 1.5B on one small shop project with a planted bug. Before the changes above it wrote no
patch in three tries. Now its first answer is the right repair, and it gives the same three answers in a second run. That is one bug,
and one the changes were made for.

## 4. Nothing else changed

- `python -m evaluation.same_results`, rules only, ten public repositories and test projects: all 43 runs give the same results as before; only fields were added.
- Test suite: 1,086 passed, 5 failed, 5 skipped on the machine used here. Its `git` refuses filter programs (3 failures) and its network blocks the embedding model (2). GitHub's checks run the whole suite without those limits.

## 5. Limits

- **Passing tests is not a proof of a right repair.** A patch that holds the expected answers in a less direct form, such as a table, can still
  get through where the tests are few.
- The rules can refuse an honest patch, for example one that has to write a file.
- When a program never ends before the repair, there is no result to compare with, and nothing is repaired.
- The same decision twice was checked on one machine. A second machine is part 3.
- No repair on a real project is claimed here. The repair benchmark on real projects was not run again; it stands at 0 repaired with rules only.

## 6. What follows for the plan

The approved plan asks whether test results help the model. This part does not answer that (see the correction in section 2), and the model tested was
not the shipped one. So that measurement comes first in part 3: the shipped coder model, with and without test results, on bugs nobody
has looked at, before anything else is built on top.

Rows: [`model-patches/`](model-patches/).
