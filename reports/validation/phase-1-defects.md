# Phase 1: the eight defects of the architecture audit

2026-12-23. Base: `rc/completion` at `8ee5f85`. Rules only; no model was loaded. No detection or repair benchmark was rerun
and no held-out set was touched. Machine: Linux container, 4 cores, Python 3.12.

## Tests

| | Before (audit) | After |
|---|---|---|
| Passed | 685 | 797 |
| Failed | 2 | 2 (the same two: they download an embedding model from a host blocked here; CI deselects them) |
| Skipped | 6 | 3 (`lightgbm` is not installed) |

The Docker tests ran this time, with an image that already has pytest (`CODEGHOST_DOCKER_IMAGE_PYTEST`), because
containers here cannot reach the package index.

109 tests are new. Run against the old code, 65 of them fail; the others check behaviour that had to stay as it was. Several of the
65 fail there because the old code has no such field or function, which is not proof of the defect by itself.

Existing tests that were changed, because they asserted the defect:

- Eight checks in `test_m5_m6_m7`, `test_m8_m9_platform`, `test_phase4_repair` and `test_sql_params` expected `VERIFIED_FIX`
  for patches no test had run on. They now expect `SUGGESTION_ONLY`. The patches themselves are the same.
- One test in `test_m5_m6_m7` kept its test function where pytest does not look. "No tests collected" counted as a pass.

## Real repositories, old code against new code

`fix --no-model` on a fresh clone. "Altered" counts files, links and folders in `corrected-repo/` that differ from the original.

| Repository | Findings fixed | Files changed on purpose | Altered, old | Altered, new |
|---|---|---|---|---|
| anxolerd/dvpwa | 1 of 12 | 1 | 2 | 1 |
| OWASP/NodeGoat | 11 of 38 | 6 | 11 | 6 |
| OWASP/railsgoat | 4 of 31 | 2 | 134 | 2 |

Findings and patches are byte-identical between the two versions on these three and on itsdangerous, black and commander.js
(where nothing was fixed), so scanning and rule fixes did not change. The originals stayed clean.

## Found while fixing

- Running `fix` on a linked git worktree with uncommitted edits committed a "codeghost snapshot" to the user's own branch. Fixed.
- `--run-tests --sandbox docker` ignored the sandbox and ran the code on the machine. Fixed: Python runs in the container; Java is
  refused with a message.
- A patch that stopped a test file from loading was not noticed, because its tests vanished instead of failing. Fixed.
- On Windows, `--verify-tests` could not start npm or Maven (`npm.cmd`, `mvn.cmd`) and skipped the tests. Older than this
  branch; found by a new test when GitHub ran it on Windows. Fixed.

## Not solved here

- Nothing here shows that repair works better: these are safety and honesty fixes.
- Without Docker, repository code can still open absolute paths and use the network.
- Settings in the user's home (Maven mirrors, private package indexes) are no longer visible to test runs.
- `CONFIRMED_RISK` is still the default when nothing disproves a finding (planned with false-positive reduction).
- The scan engine has a similar weakness with `or` conditions. It was left alone because changing it alters benchmark results.
- Windows was run only by GitHub's checks on the pull request; macOS was not run.
