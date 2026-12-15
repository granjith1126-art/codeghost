"""Predict -> Investigate -> Repair -> Verify, as separate roles that check each other.

* Predict:     rank the findings by severity x how many files depend on the file (code graph).
* Investigate: for each finding, collect evidence (enclosing function, callers, whether it can be reached from a request handler,
               whether tests touch the file, git history when available) and write a case file.
* Repair:      the existing rule fixer (and the local model, if present) proposes a patch and checks that the finding goes away.
* Review:      a separate reviewer reads the patch and can veto it (suppression comments, new dangerous constructs, removed checks,
               changed function signatures, edits far from the finding).
* Verify:      the patched files are syntax-checked with the language's own tool where one is installed, and re-scanned.

Nothing is applied to the original, pushed or opened as a pull request; the output is a patch and a report for a person to approve.
No external AI service is used. The roles are rules and the optional local model, not separate language models."""
