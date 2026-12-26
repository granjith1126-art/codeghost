# Evidence for every repair, and what the shipped model can do (2026-12-26)

Step 5, part 3. No model was trained or changed. How it works: [`docs/repair.md`](../../docs/repair.md#the-evidence-of-a-repair-and-running-it-again).

| Question | Answer |
|---|---|
| Can another computer repeat an accepted repair without the internet? | **Yes**, for a Python and a Java sample project (section 1) |
| Do test results help the shipped model? | **No, they make it worse:** 84 right repairs of 145 with them, 98 without (section 2) |
| How many of the 40 development bugs does the shipped model repair? | **One.** For 20 of the 36 that ran, CodeGhost never gave the model a function of the right file (section 3) |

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

## 3. The shipped model on the 40 development bugs

Rules, written before the run: [`MODEL_RULES.md`](../../evaluation/bench_env/MODEL_RULES.md). 20 Python bugs (BugsInPy) and 20 Java bugs (Defects4J) of real projects,
on GitHub's machines without network, commit `aab90b3`. 36 ran; 4 could not be reproduced (PySnooper/1, PySnooper/2, scrapy/33, spacy/8), as in step 3.

| | `rules` | `without` test results | `with` test results | `with-3` |
|---|---|---|---|---|
| Plausible: pass all tests | 0 | 1 | 1 | 2 |
| **Repaired**, after comparing by hand | **0** | **1** | **1** | **1** |
| Answers of the model | – | 76 | 76 | 225 |
| Patches refused because they broke a passing test or the build | – | 26 | 21 | 60 |
| Seconds per bug, middle value (longest) | 11 (119) | 126 (434) | 133 (3,852) | 339 (4,373) |

40 bugs are too few for a rate, and one repair says nothing about which way is better.

**The plausible patches, compared by hand with the developers' fix**

- **Lang-29, repaired** (`without` and `with`, the same patch). A method returned `float` instead of `int`. The patch corrects the type like the developers did. It
  also copies the called method into this one and makes it public, which was not needed. Same behaviour, worse code.
- **Lang-29 in `with-3`, repaired with a reservation.** Corrects the type, but no longer passes the limit of three numbers. The result is the same, except that a
  version text with a fourth or later number above 2,147,483,647 now ends in an error.
- **tqdm/6 in `with-3`, not repaired.** All tests pass, but the patch is wrong: `len()` returns 0 where the developers return the known total. The project's tests do not
  look at that. A person who trusted the green tests would have got a new bug.

**Where it fails**

| Of the 36 bugs | |
|---|---|
| CodeGhost found no function, so the model was never asked | 10 |
| The model only got functions of files that the developers' fix does not touch | 10 |
| The model got a function of the right file and did not repair it | 15 |
| Repaired | 1 |

So for 20 of 36 a better model alone would hardly have helped. For six of the first ten (black/8, cookiecutter/2, httpie/2, pandas/55, scrapy/24,
youtube-dl/6) the test is a Python method inside a class. CodeGhost's search cannot read such a method, because it is cut out with its indentation, and
finds nothing. This was repeated outside the benchmark for two of them, and both functions are found when the indentation is removed. The four Java cases (Codec-2, JacksonCore-2,
JacksonXml-4, JxPath-16) are not explained yet. **Nothing of this is changed yet.** These bugs are development bugs, so they may be looked at.

**Limits**

- These runs used the benchmark's own tool chains on throwaway machines, not CodeGhost's closed container, so there is no evidence folder that `replay` could repeat.
- When a Java patch did not compile, the model was told so in `with`, but without the compiler's message. "Broke a passing test" includes these patches.
- `with` and `with-3` have no meaning as a comparison here. The answer to that question is section 2.

All rows with every patch: [`model-bench/`](model-bench/).
