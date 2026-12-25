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
