# How fixes are made and checked

## Two kinds of patch

1. **Deterministic rule fixes.** A built-in transformation for a known pattern (parameterised SQL for the detected
   driver, `yaml.safe_load`, `shlex.quote`/argument lists, a pinned GitHub Action, a safe config value, a dependency bump
   within the same major version, ...). Same input, same patch. Confidence 0.95.
   `yaml.load` stays with a person when the repository itself writes Python-specific YAML (`yaml.dump`, own constructors), which
   `safe_load` refuses.
2. **Local-model fixes.** Only when no rule applies and a model file is present. The model (Qwen2.5-Coder GGUF, CPU,
   no network) is asked up to `--candidates` times. Model patches are reported separately from rule patches in
   `summary.json` and `report.md`.

`--no-model` uses rules only. If no model is installed, CodeGhost works the same way and lists the findings it could not fix.

## What every patch must pass

- The file still parses (and Java still compiles when a JDK is present).
- The finding it targets is gone, and no new finding appears in the file.
- A Python patch does not use a name it never imported; a division is guarded, not deleted.
- SQL patches use the placeholder style of the detected driver, never put a placeholder inside a quoted literal, and keep
  the placeholder and parameter counts equal.
- With `--verify-tests`, the project's own tests are run before and after; fixes that break a passing test are undone file
  by file (this runs the repository's code, in a [closed container](docker.md#running-a-repositorys-tests-in-a-container)).

With `--verify-tests`, a patch of the local model also has to pass the tests **alone**, on a fresh copy, before one of the patches is
chosen (at most 40 such runs per request; the check of all fixes together still follows).

## Repairing a failing test (`--run-tests`)

1. The unchanged code runs twice, each time from a fresh copy. A test that passes only sometimes is reported and not used as proof.
2. A built-in rule is tried first. Otherwise the local model proposes up to `--candidates` patches for one suspect function.
3. Every patch is checked against the rules below, then run in its own fresh copy and container.
4. Of the patches that make the failing test pass and break no passing one, the best is kept: fewest failures left, then smallest change.
   It has to pass a second fresh run.
5. The others are recorded with the reason, and the next round tells the model why they failed.

### What the model reads

One fixed limit (14,000 characters) holds everything. The first question has the failing test, what the run printed, the function and the
functions it calls. When that was not enough, and for every further patch of a round, callers, other tests that use it and earlier attempts
with their results are added; small models did worse when they got all of it at once. What does not fit is cut or left out; the function itself
never is. `attempts` in the evidence lists what was shown. For a finding the model gets the same kind of source, and with `--verify-tests` the
test results.

The model has no shell and no tool. Its answer is either a patch for that one function, or `SHOW: <name>` for a function or test from a
short list that CodeGhost puts into the question (at most two questions). Any other answer has no effect. Text from the repository is
marked as data and cannot imitate that mark or the model's own control words.

### What a patch may not do

A patch of a failing test may change product source only: no tests, build files, package lists, CI or container files, and nothing through
a link. A patch of the model is refused, even with green tests, when it newly ends the process, looks for the test run or its caller,
starts a program, uses the network, writes a file, builds code at run time, hides every error, or returns the value the test expects for the
input the test uses. This also refuses some honest patches (a repair that really has to write a file, for example).

**A patch that passes all this is plausible, not proven.** A patch can fit the tests and still be wrong, for instance by copying the
expected value in a way these rules do not know. Read the diff.

### The evidence of a repair, and running it again

Each repair that tests confirmed leaves a folder in `codeghost-out/evidence/`: `repair-001` and so on for failing tests, `fixes` for findings
fixed with `--verify-tests`.

| File | Holds |
|---|---|
| `repair.json` | where the source came from, a SHA-256 of each file, CodeGhost's version, the model file and its settings, the container image, packages and limits, every patch tried with the reason it was refused, the result of each test before and after |
| `patch.diff`, `before/`, `after/` | the change, and the changed files in full |
| `output-before.txt`, `output-after.txt` | what the test runs printed |
| `questions/` | what the model was asked and what it answered |

The folder contains parts of your source code. It stays on your computer; look at it before you pass it on.

```bash
python codeghost.py replay codeghost-out/evidence                              # a repository from GitHub
python codeghost.py replay codeghost-out/evidence --repo <folder> --offline    # a folder, and nothing is downloaded
```

`replay` runs the recorded tests before and after the repair in the closed container and compares test by test. It asks no model. Another image,
other package versions or changed source files are named in the answer. An evidence folder that was changed after the repair is refused. "Same" means that the tests gave the same results again. It
does not mean that the repair is right.

Some findings are never fixed automatically and go to `manual_review`: committed private keys (they must be rotated),
major-version dependency upgrades, heuristic rule families (Dockerfile, OpenAPI, missing authorization), literal division by
zero, unreachable code.

## What "verified" means

A verified patch passed the checks above. It does not mean the patch is semantically correct: the checks cannot tell
whether the program still does what its author intended. Always read the diff. CodeGhost never claims a patch is correct.

The website's repair preview says `VERIFIED_FIX` only when the project's tests ran and passed. Without them the same patch is
`SUGGESTION_ONLY` and `partially_verified`: the finding is gone, but nothing confirmed that the program still works. A
rewrite that can change behaviour (`eval` to `literal_eval`, `pickle` to `json`) needs a person's approval in both cases.

## Measured repair accuracy

Repair is measured on real bugs with their developers' tests (Defects4J for Java, BugsInPy for Python), on a held-out
split that is run once at a frozen commit. Each bug is reported as correct (the developer's failing tests pass and no
passing test breaks), incorrect, rejected by the verifier, abstained (no patch offered) or regression. These benchmarks
measure deterministic repair only: the model arm is reported as not run when no model is available, never estimated.
Results are in [`reports/validation/repair_benchmark/`](../reports/validation/) on the benchmark branch.
