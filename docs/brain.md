# The central brain

Every request goes through one component, `codeghost_core/brain/`: the command line, the website and the `heal`, `explain`, `fix`,
`pr` and `scan` modes of the old `codeghost_core/main.py`. Its other modes only read, and need no permission. It plans the steps, checks what they may do, runs them and records what came out.

It is a set of fixed rules. It contains no language model, it does not learn, and it does not make CodeGhost repair more
bugs. The work is still done by the scanner, the fixer and the other modules; `brain/tools.py` lists them.

## From request to steps

| Request | Steps |
|---|---|
| `scan` | get, scan, report |
| `fix` | get, scan, fix, check, deliver, report |
| `investigate` | the steps of `fix`, then investigate |
| website: scan, then fix | get, risk, scan, show; then fix, check, keep |

Options add steps: `--run-tests` repairs failing tests before `fix`, `--verify-tests` tests the fixes after it (and the model's patches one by one during `fix`, which then needs `run-code` too), `--ask` asks a
person, `--in-place` writes into the folder, `--pr` opens the pull request. `graph`, `intel`, `tests`, `prepare`, `replay`, `monitor`, `review` and
the old modes are one step each. `setup`, `doctor`, `update-db` and `serve` look after the installation and are not requests.

A sentence works too: `python codeghost.py do "fix the problems in owner/repo"`. Every word has to be understood. If not, you
get a question and nothing runs. `--plan` shows the steps without running them.

## What needs permission

| Permission | Protects | Given by |
|---|---|---|
| `run-code` | running the repository's own code | `--run-tests` (also of `prepare`), `--verify-tests`, `--rerun`, the command `replay`, the old modes; on the website, the server's setting |
| `write-folder` | changing your own folder | `--in-place`, `--update-baseline` |
| `publish` | pushing, opening a pull request, posting a review | `--pr`, `--post`, `--live` |

A permission belongs to one request. A sentence never grants one: `do` tells you which `--allow` it would need. The whole plan
is checked before the first step. Text inside a repository is data: no file in it can add a step or a permission.

A folder also brings its own git settings and hooks, and git starts programs named there even for `git status`. CodeGhost switches
them off for every git command it runs (`codeghost_core/gitsafe.py`); your own `~/.gitconfig` still counts.

## Six result states

| State | Meaning |
|---|---|
| `proposed` | A change exists, but it is not in the corrected copy (turned down, or waiting for you) |
| `applied` | It is in the corrected copy and nothing has checked it yet (only seen between two steps) |
| `tested` | The project's tests ran with it and do not support it: it broke one and was undone, or the results changed from run to run |
| `verified` | The problem was there, is gone, and the project's tests ran and passed |
| `partially_verified` | The problem is gone and no new one appeared, but no project test confirmed the change |
| `unverified` | It is in the corrected copy, but its check could not run |

`verified` does not prove a fix is right: the project's tests may not reach the changed line. `summary.json` has the counts in
`result_states`, and each entry of `fixes` has `state` and `state_why`. `task.json` also lists the checks made and missing.

## Stopping and resuming

After each step the record (`task.json`) and the working data are saved. The data, including the copy of the repository, stays
in a private temporary folder until the task ends. After Ctrl-C or a crash, `python codeghost.py resume <output folder>` goes on
after the last finished step. If the temporary folder is gone, the request starts again.

- Permissions are given again with `--allow`; those in the record do not count. A refusal loses nothing: allow it and go on.
- Two runs never work on one request: the second one is refused while the first is alive.
- Your files are replaced in one move, so a crash while writing leaves the old file or the fixed one, never half of one.
- If the temporary folder is gone and the record names files on this machine (`--baseline`, `--cache-dir`, `--model-path`), give the
  original command again: the record alone does not prove that CodeGhost wrote it.
- A request keeps the model it was given. If it continues with another one, the result says so.
- A step is tried three times at most.
- A pull request is never sent a second time. If the stop came while it was being opened, look on GitHub first.
- `--in-place` writes nothing if you changed one of the files in the meantime.
- On the website, pressing the fix button again continues a run that a server stop interrupted.
