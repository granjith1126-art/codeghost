# GitHub Action and pull-request mode: validation report

Executed 2026-12-15 against a real disposable repository, `granjith1126-art/codeghost-pr-sandbox` (private, created by the project owner,
containing a README and a 7-line `app.py` with one fixable and one manual-review finding). Nothing in this report touched a repository that
was not disposable. Every row says whether a command or a GitHub Actions run did it.

## Executed on GitHub

| # | Check | Result |
|---|---|---|
| 1 | `fix <repo> --pr --no-model` (token from the environment) | **Pass.** exit 0. Branch `codeghost/fixes` pushed, PR #1 opened with the expected diff (`yaml.load` to `yaml.safe_load`, 1 addition, 1 deletion), `main` unchanged (`ef56d8a` before and after) |
| 2 | Rerun of the same command | **Pass.** exit 0, same URL (PR #1), branch updated with a new commit, still one PR |
| 3 | Branch not made by CodeGhost (`my-feature`, a human commit), `--pr-branch my-feature` | **Pass.** CodeGhost used `my-feature-<timestamp>` and opened PR #2; `my-feature` kept commit `ecbcc00` |
| 4 | `--pr` with no token (private repo) | **Pass.** exit 1, "A GitHub token is required"; the corrected repo and patch are still written |
| 5 | `--pr` on a repository that does not exist | **Pass.** exit 1, message names the three likely causes |
| 6 | Action `mode: report` (workflow_dispatch) | **Pass.** job green, outputs `findings-before=4`, `findings-fixed=1`; an artifact `codeghost-corrected-repo` (about 3 kB) is attached to the run. **Its contents were not inspected**: downloading the artifact is blocked by this environment's network allowlist |
| 7 | Action `mode: pr` first run | **Found a bug, fixed.** The token GitHub gives a workflow run reports every permission as `false` on `GET /repos/...` (confirmed by a probe workflow) although it can push, so CodeGhost concluded "no push access", tried to fork and got 403 `Resource not accessible by integration` |
| 8 | Action `mode: pr` after the fix | **Pass for the push and the rerun path.** Branch pushed with the workflow token, job green, existing PR #1 returned, output `pull-request=https://github.com/granjith1126-art/codeghost-pr-sandbox/pull/1` |
| 9 | Action `mode: pr` with the repository setting "Allow GitHub Actions to create and approve pull requests" **off** (default) and no open PR | **Pass (failure is the correct result).** Branch pushed, job fails with exit 1 and the message names the setting to turn on, or to pass a personal token as the `token` input |
| 10 | Same, after the project owner turned the setting **on**, with PR #1 closed | **Pass.** The Action created a **new** pull request (#3) from `codeghost/fixes`, job green, output `pull-request=.../pull/3`; `main` unchanged |
| 11 | Contents of the `codeghost-corrected-repo` artifact, read by a second job with `actions/download-artifact` (downloading from outside GitHub is blocked here) | **Pass.** It holds `codeghost-fixes.patch` (the `yaml.safe_load` diff), `corrected-repo.zip`, `report.md` and `report.sarif`. It does not hold `summary.json` |

## Found by this validation (all fixed, with unit tests)

1. **Workflow token reports no permissions.** Old code: `can_push = permissions.push`, so every Action run in `pr` mode tried to fork and failed.
   Now: if nothing is reported true, CodeGhost pushes first and forks only if the push is refused (`tests/test_cli.py`: reports-no-permissions and refused-push cases).
2. **A rerun could not find its own pull request when creating one was not allowed.** The open pull request is now looked up before trying to create one.
3. **The "Actions may not create pull requests" error gave no instruction.** It now names the setting.

## NOT executed

| Item | State |
|---|---|
| Fork path against GitHub (token without push access) | **not run.** It needs a repository the token cannot push to; using someone else's public repository would open a pull request on a stranger's project, so it was not done. The logic is covered with a local remote that refuses pushes and a fake fork API (`tests/test_cli.py`), which proves the code path, not GitHub's fork timing |
| `--pr` with an invalid token | not checkable here: this environment's proxy supplies its own credentials, and a request with a bad token still returned 200 |
| Protected branches, signed-commit rules, large repositories | not run |

## Housekeeping
- The sandbox repository holds PRs #1 (closed during test 9), #2 and #3, the branches `codeghost/fixes`, `my-feature`, `my-feature-<timestamp>`, and two test workflows
  (`codeghost.yml`, `probe.yml`). Delete the repository when you are done.
- The leftover branch `codeghost/pr-test` on the project repository was deleted by you through the browser.

## Risk assessment
`--pr` from the command line and Action `pr` and `report` modes are validated against GitHub: create, rerun, foreign-branch protection, the setting-off failure and the setting-on creation, artifact contents.
The one gap is the fork path, which is proven only by unit tests with a local remote and a fake fork API.
