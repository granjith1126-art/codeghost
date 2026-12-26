# The local model on the 40 development bugs: rules, written before the full run (2026-12-26)

- **Bugs:** the 40 of the step 3 baseline that ran twice (`--bugs repeat`: 20 BugsInPy, 20 Defects4J). All development bugs. No held-out bug is used.
- **Ways, each once per bug:** `rules` (no model), `without` (model, no test results), `with` (model with test results), `with-3` (three patches per round).
- **Model:** the shipped Qwen2.5-Coder 1.5B Instruct, Q4_K_M. No answer of another AI system is used.
- **Plausible:** the bug's failing tests pass, and no test that passed before fails, twice in a row. For Defects4J these are the relevant tests (`test -r`),
  for BugsInPy the test files of the bug.
- **Repaired:** plausible, and the same behaviour as the developers' fix when both are compared by hand. That is decided after the run, bug by bug, with the
  reason written down.
- **Published for each way:** plausible, repaired, patches refused because they broke something, bugs that could not run, time per bug.
- **Where:** on GitHub's throwaway machines, without network and without a token, because these old projects need their own prepared tool chains. So this is not
  CodeGhost's closed container, and there is no evidence folder that `replay` could repeat.
- **Known before the full run:** a trial with cookiecutter/2 and Lang-29 ran first. It showed a fault of the measurement, now corrected: class files of tests were
  not compiled again after a patch changed a method's return type. Both bugs run again. The result of the 145-bug comparison was known too.
- 40 bugs are too few for a rate. The numbers show what happens, not how often it would happen elsewhere.
