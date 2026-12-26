# Evidence for every repair, and what the shipped model can do (2026-12-26)

Step 5, part 3. No model was trained or changed. How it works: [`docs/repair.md`](../../docs/repair.md#the-evidence-of-a-repair-and-running-it-again).

| Question | Answer |
|---|---|
| Can another computer repeat an accepted repair without the internet? | **Yes**, for a Python and a Java sample project (section 1) |
| Do test results help the shipped model? | **No, they make it worse:** 84 right repairs of 145 with them, 98 without (section 2) |
| How many of the 40 development bugs does the shipped model repair? | **Running.** Rules: [`MODEL_RULES.md`](../../evaluation/bench_env/MODEL_RULES.md) |

## 1. Replay on a second machine

Workflow `replay`, on two fresh virtual machines of GitHub:

1. The first repairs two small shops (one planted bug each, `evaluation/planted_patches.py`) with the shipped Qwen2.5-Coder 1.5B. Both were
   repaired with the first answer. It hands over the projects and the evidence folders, nothing else.
2. The second downloads the packages once. Then the replay runs in a network of its own with nothing in it; a request to pypi.org fails there.

| | Before the repair | After the repair | Replay without internet |
|---|---|---|---|
| Python | 4 passed, 1 failed | 5 passed | same, test by test |
| Java | 3 passed, 1 failed | 4 passed | same, test by test |

**What this check found.** The first version of `replay` did not notice a changed file in the evidence folder when the tests still gave the same
results (a comment added to the repaired file). Now every file in the folder has a checksum in `repair.json`, and a changed folder is refused
before anything runs. The checksums show accidents and careless changes. They are no signature: whoever changes the record too is not noticed.

**Limits.** Two very small projects, written for this purpose. Both machines are the same type, so this says nothing yet about another processor or Docker
Desktop. "Same" is about test results, not about whether the repair is right.

## 2. The shipped model with and without test results

Question, bugs, ways and the test for the answer were written down before the run: [`evaluation/model_study/RULES.md`](../../evaluation/model_study/RULES.md).
145 public Python bugs (HumanEvalFix) that were not used before. Qwen2.5-Coder 1.5B Instruct, Q4_K_M, on GitHub's machines, one run, no job
repeated. "Right" means that all assertions pass, also those that neither CodeGhost nor the model saw.

| | Right | Passed the shown tests, failed a held-back one | Patches tried at most | Seconds per bug |
|---|---|---|---|---|
| `without` test results | **98 of 145** | 1 | 3 | 64 |
| `with` test results | **84 of 145** | 2 | 3 | 76 |
| `with-3`: with results, three patches per round | **98 of 145** | 3 | 9 | 159 |

**Answer by the rules:** 16 bugs were repaired only without results, 2 only with them (exact sign test, two-sided: 0.0013). That is a difference, against
showing the results. Three times as many patches bring the model back to where it is without results (11 bugs each way, 1.0), at more than twice the time.

**Why, as far as the answers show.** This was looked at after the run, so it is an explanation to test, not a result.

- With results the model more often gives the function back unchanged: 35 answers against 13.
- The very first answer is right less often: 74 bugs against 84. So the first question already suffers, not only the later rounds.
- Likely cause: more text in the question distracts a model of this size. The same was seen in part 2, where asking with everything at once did worse.

**What this does not say**

- Nothing about larger models. They may use results well.
- Nothing about the test runs themselves. They still decide in every way which patch is accepted; only what the model reads differs.
- The shares are no forecast for other projects. The functions are small, public and well known, and the model may have seen the right versions in training.

**Consequence.** The plan says: when results do not help, report it and propose a change before building more. CodeGhost shows the results to the model today
(since PR 18). Proposal: do not show them to models of this size, and decide for larger models after the same measurement. Not changed yet.

All 435 rows with every answer's outcome and patch: [`model-study/`](model-study/).
