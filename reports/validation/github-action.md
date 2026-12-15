# GitHub Action and pull-request mode: validation report

Date: 2026-12-15. Scope: `codeghost fix <repo> --pr` (`backend/pr_publish.py`) and the composite Action in `action.yml`
(modes `report`, `pr`, `review`, `monitor`).

**Headline: real pull-request creation against GitHub was NOT executed.** The environment this validation ran in cannot create
a disposable repository (see "Why it did not run"), and CodeGhost must not be pointed at a repository that is not disposable.
What follows separates what was executed from what was not. Nothing below is marked as passed unless a command or a CI run did it.

## What was executed

| # | Check | How | Result |
|---|---|---|---|
| A | `--pr` without a token | CLI run | exit 1, "could not open a pull request: A GitHub token is required" (before the fix it exited 0 and the failure was easy to miss) |
| B | `--pr` with a bogus token on a public repo | CLI run | exit 1, "Repository not found, or it is private, or the token was rejected or lacks access to it"; the token was not echoed |
| C | `--pr` on a repository that does not exist | CLI run | exit 1 |
| D | `--pr` with a folder target | CLI run | exit 1, "--pr only works when the target is a GitHub link" (before: exit 0) |
| E | Nothing to fix with `--pr` | unit test | prints "no pull request opened", exit 0 (not a failure) |
| F | Full publish path against a **local bare git remote** and a **fake GitHub API** | `tests/test_cli.py::test_pull_request_pushes_a_branch_and_calls_the_api` | branch `codeghost/fixes` is pushed, one commit, the API receives the expected `POST /pulls` body |
| G | A branch named `codeghost/fixes` that CodeGhost did **not** create | unit test (fake API, local remote) | the push goes to a new branch `codeghost/fixes-<timestamp>`; the existing branch is untouched |
| H | Re-run while a CodeGhost pull request is already open | unit test (fake API returning 422 "already exists") | the branch is updated and the URL of the open pull request is returned instead of an error |
| I | Action modes `review`, `report`, `monitor` via `uses: ./` | `.github/workflows/cli-and-docker.yml`, GitHub-hosted runners | green on commits d0c189e, 1567eb4 and 506ce69 (visible in the repository's Actions tab). The run for the latest commit was still in progress when this report was written |

Items G and H came from code review, not from an incident: the original code force-pushed to a fixed branch name and would
have overwritten any branch of that name, and a second run would have failed with a 422. Both are fixed and covered by tests F-H.
Those tests use fakes, so they prove the logic, not GitHub's behaviour.

## What was NOT executed

| Item | Why it matters | State |
|---|---|---|
| Real pull request created on GitHub | the only proof the REST calls, branch push and PR body are accepted by GitHub | **not run** |
| Push permission (token can push to the repo) | the direct-branch path | **not run** |
| Fork path (token cannot push, CodeGhost forks and opens the PR from the fork) | likely the most common case for other people's repositories; fork creation is asynchronous on GitHub, so a wait/retry is the likely failure point | **not run** |
| Action `mode: pr` on GitHub | needs the repository setting "Allow GitHub Actions to create and approve pull requests" and `contents: write` + `pull-requests: write`; the failure message when the setting is off has not been seen | **not run** |
| Artifact upload of the corrected repo and patch from the Action (`report` mode) | the `actions/upload-artifact` steps exist in `action.yml` (lines 219, 230), but their result on a real run has not been inspected here | **not inspected** |
| Verification that the original repository stays unchanged after a real run | in the unit test the working checkout is a temp clone and the default branch is not pushed to; on GitHub this has not been confirmed by comparing commits | **not run** |
| Private repositories, large repositories, protected branches, signed-commit requirements | | **not run** |

## Why it did not run

A disposable repository was needed, and creating one failed in this session:

- The GitHub connector's `create_repository` returned 403 ("Resource not accessible by integration").
- `POST /user/repos` with the session's token returned 403 ("sessions are bound to their configured repositories").

Both are permission boundaries, so I did not look for another route around them. I also did not test against `granjith1126-art/codeghost`
itself, because opening pull requests on the project's own repository is not a disposable test.

## To finish this validation (needs you)

1. Create an **empty private repository** you do not mind losing, for example `codeghost-pr-sandbox`, and put a small Python or
   Dockerfile project in it that has at least one fixable finding.
2. Make it available to this session with push access (or run the commands below yourself):
   ```bash
   export GITHUB_TOKEN=...            # a fine-grained token limited to that one repository: contents write, pull requests write
   python codeghost.py fix https://github.com/<you>/codeghost-pr-sandbox --pr --no-model
   ```
3. Record: PR URL, the branch name, that `main` has the same commit id before and after, and the contents of the PR body.
4. Repeat with a token that has **read-only** access (expect the fork path or a clear error), and a second time to see the
   re-run behaviour (expect the same PR URL).
5. For the Action, add `uses: granjith1126-art/codeghost@main` with `mode: pr` to the sandbox repository, run it, and also run it once
   with the "create pull requests" setting off to capture the real error text.

Leftover from earlier work: the branch `codeghost/pr-test` on the project repository could not be deleted from here (branch deletion
is blocked in this environment). Delete it in the GitHub UI.

## Risk assessment for PR mode as it stands

- Failure handling in the CLI is now covered (exit codes are non-zero when `--pr` was requested and failed).
- The overwrite and duplicate-PR hazards are fixed in code and unit-tested.
- Unknown: everything that depends on GitHub's real behaviour. Until steps 1-5 are done, describe `--pr` as **implemented and
  unit-tested, not validated against GitHub**.
