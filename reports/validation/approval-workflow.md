# Human-approval workflow: validation run

Date: 2026-12-15. Disposable repository (2 Python files, 5 intentional findings: an AWS-style key, two hard-coded credentials, `DEBUG = True`, `subprocess(..., shell=True)`),
a git repo of its own. The original folder was hashed before and after every run. Rules only (no model). Nothing here tests the model.

## Command line (`fix --ask`, driven through a real pseudo-terminal)

| Question | Result |
|---|---|
| Does it explain the finding and show the change? | Yes: rule, file:line, message, the offending line, a unified diff, who proposed it, confidence, what was checked |
| Does it wait for a decision? | Yes, one prompt per fix: `[y]es / [n]o / [a]ll / [q]uit / [e] variable name` |
| Does "no" stick? | Yes: all-no run, corrected copy identical to the original, `declined = 4` |
| Does "quit" stop? | Yes: later findings untouched |
| Is the original folder modified? | No, in every run (hash identical) |
| Findings with no safe edit | Shown with guidance, no change made |
| **Gap found** | Plain `--ask` runs the automatic pass first, so 4 of the 5 findings were fixed in the output copy **without a question**. By design (it asks only about what the automatic pass could not settle), but it is not "every change waits for a yes". |

**Added:** `--ask-all` skips the automatic pass; every proposed fix waits for a yes. Covered by `tests/test_ask_fix.py` (decline-all changes nothing; yes-to-one applies exactly one; plain `--ask` unchanged).

## Website panel (real browser, local server, same repository)

| Question | Result |
|---|---|
| Shows the change | Yes, "Show change" opens the diff per fix |
| Respects rejection | Yes: "Select none" gives 0 of 4 selected, and the download is built only from ticked fixes |
| Default | All automatic fixes start **ticked** (reject by unticking); "Needs your decision" items start unticked and need "Propose a fix" then a tick |
| Repository modified? | No; the website only produces a patch or zip |
| **Bug found** | Ticking one fix that builds on a fix you left unticked (it relies on the `import os` the other one added) produced an **empty patch with status 200**. The panel did warn ("Cannot be applied without a fix you left out"), but the download link gave an empty file. |

**Fixed:** such a download now returns HTTP 409 naming the fix ("#5 build on a fix you left out"), a partial selection carries an `X-CodeGhost-Skipped` header, and `tests/test_selection_download.py` covers it.

## Not covered
Model-proposed fixes (no model in the sandbox), a repository the user does not own, Windows terminals, and `--ask` when stdin is piped (it refuses by design).
