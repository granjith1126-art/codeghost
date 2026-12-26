# Rules of the comparison, written before the first run (2026-12-26)

**Question:** does the shipped local model (Qwen2.5-Coder 1.5B Instruct, Q4_K_M) repair more bugs when it sees what the test run printed?

- **Bugs:** all usable bugs of HumanEvalFix, Python (164 functions, pinned file): 145, listed in `usable.json`. Usable means: the original function
  passes every assertion, and the broken one fails a shown assertion. That was checked without a model. Nobody read the bugs before, and no
  question was changed for them.
- Four of the 145 never end on the unchanged code (10, 76, 156, 160). CodeGhost repairs nothing then, so they count as not repaired in every way.
- **Ways, each once per bug:**
  - `without`: the model gets the test, the function and what it calls, but nothing a run printed. It is told only that earlier patches did not work.
  - `with`: the same, plus the error, the values, the stack trace, and the results of its earlier patches.
  - `with-3`: as `with`, with three patches per round.
- `without` and `with` have three patches in all, `with-3` nine.
- **Counted:** right repairs. All shown assertions pass, and so do the held-back ones, which neither CodeGhost nor the model sees.
- **Answer:** `with` against `without`, on the bugs that only one of them repairs (exact sign test, two-sided). Below 0.05 it is called a difference.
  Otherwise the answer is "no difference shown". `with-3` is a second question and does not change this answer.
- **One run.** Its numbers are published whatever they are. A job that breaks for a technical reason is repeated on the same commit, for its own bugs.
- **Limit known beforehand:** the functions come from HumanEval, which is public and well known. The model may have seen the right versions in training, so
  the share of repairs says nothing about other projects. That is the same for every way, so the comparison still holds.
