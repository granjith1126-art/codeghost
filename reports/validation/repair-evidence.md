# Evidence for every repair, and what the shipped model can do (2026-12-26)

Step 5, part 3. No model was trained or changed. How it works: [`docs/repair.md`](../../docs/repair.md#the-evidence-of-a-repair-and-running-it-again).

| Question | Answer |
|---|---|
| Can another computer repeat an accepted repair without the internet? | **Yes**, for a Python and a Java sample project (section 1) |
| Do test results help the shipped model? | **Running.** Rules written before the run: [`evaluation/model_study/RULES.md`](../../evaluation/model_study/RULES.md) |
| How many of the 40 development bugs does the shipped model repair? | **Not run yet.** Only a trial with two bugs, to see that the machinery works |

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
