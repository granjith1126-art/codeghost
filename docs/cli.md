# Command line

`python codeghost.py <command>` from a checkout, or `codeghost <command>` after `pip install`. Nothing starts a server or
opens a browser unless you run `serve`. Progress goes to stderr; with `--json` one JSON object goes to stdout.

## Commands

| Command | What it does | Changes files? | Runs repository code? |
|---|---|---|---|
| `scan <target>` | Lists findings in every file | No | No |
| `fix <target>` | Scans, fixes, verifies each fix, writes the corrected repository, a patch and reports | Only the copy in `--out` (and the folder itself with `--in-place`) | Only with `--run-tests` or `--verify-tests` |
| `review <repo> --base <ref>` | Reports only what the change since `<ref>` introduced (pull-request mode) | No | No |
| `investigate <repo> --out <dir>` | Predict, investigate, repair, review, verify; writes `cases.json`, `agent-report.md`, `agent-approved.patch` | No | No |
| `do "<sentence>" [target]` | A request in a simple sentence: scan, fix, investigate or describe a repository. Fixed rules, no language model. An unclear sentence gets a question. `--plan` only shows the steps | Like the command it becomes | Only with `--allow run-code` |
| `resume <out>` | Continues a scan, fix or investigation that was stopped, from its last finished step | Like the stopped command | Only with `--allow run-code` |
| `tests <repo>` | Tests a change can affect, untested files, flaky-test patterns | No | Only with `--rerun N` |
| `prepare <repo>` | Downloads what the project's tests need, so that they run without the internet. `--run-tests`, `--offline`, `--list`, `--remove` | No (fills a Docker volume) | Only with `--run-tests` |
| `replay <evidence>` | Runs the tests of a stored repair again, before and after it, and compares with the evidence. `--repo`, `--offline`, `--json`. Exit code 0 same, 10 different, 1 not replayed, 2 bad arguments | No | Yes, in the closed container only |
| `monitor <repo> --state <file>` | Scans, compares with the last run, writes `monitor.html/md/json` | No (writes the state file) | No |
| `graph <repo>` | Import and call graph: `--impact FILE`, `--cycles`, `--rank` | No | No |
| `intel <repo>` | Languages, support tiers, dependencies, frameworks, entry points | No | No |
| `serve` | Starts the website (see [web-api.md](web-api.md)) | No | Only if test execution is allowed |
| `setup` | Installs requirements and downloads the local model (`--no-model` to skip it) | Installs packages | No |
| `update-db` | Downloads the OSV database (PyPI, npm, Maven, Go, crates.io) for offline use | Writes the database | No |
| `doctor` | Prints `[ok]` / `[!!]` for each requirement | No | No |

`<target>` is a GitHub link, `owner/repo`, or a folder. A remote repository is cloned into a temporary folder; the original
is never modified.

## Flags shared by `scan` and `fix`

| Flag | Meaning |
|---|---|
| `--out DIR` | Output folder (default `./codeghost-out/<repo name>`) |
| `--json` | One JSON summary on stdout |
| `--token TOKEN` | GitHub token for private repositories (or `GITHUB_TOKEN`); never printed or stored |
| `--ref REF` | Branch, tag or commit |
| `--full-history` | Clone the whole history instead of the latest commit |
| `--cache-dir DIR` | Reuse findings of unchanged files from an earlier scan. Invalidated by a change to the file, the scanner, the vulnerability database, any `.java`/`.properties` file (Java), or any C/C++ file (whole-program C analysis) |
| `--baseline FILE`, `--update-baseline` | Hide known findings; record the current ones as known |
| `--history` | Also search the git history for secrets that were committed and later removed |
| `--sbom` | Also write `sbom.cdx.json` (CycloneDX with known vulnerabilities) |
| `--min-severity {info,warning,error}` | Hide findings below this level |
| `--strict` | Exit 10 when findings remain (scan: any error-level finding; fix: any unfixed finding) |
| `--quiet` | No progress messages |

## Flags for `fix` only

| Flag | Meaning |
|---|---|
| `--in-place` | Folders only: also write the fixes into the folder |
| `--no-model` | Built-in rules only |
| `--model-path FILE` | Use this `.gguf` model; by default the largest of 7B/3B/1.5B in `models/` that fits in free RAM |
| `--candidates N` | Model answers compared per finding, and patches tried per round for a failing test (default 3) |
| `--allow-major-upgrades` | Let dependency fixes cross a major version (may break the application) |
| `--run-tests` | Also repair failing Python/Java tests. **Runs the repository's code** |
| `--verify-tests` | Run the project's tests before and after; undo fixes that break a passing test. A patch of the local model is also tested alone before it is chosen. **Runs the repository's code** |
| `--sandbox {none,docker}` | Where the project's tests run. Default `docker`: a [closed container](docker.md#running-a-repositorys-tests-in-a-container) without network; without Docker they do not run. `none`: as your user, on your computer |
| `--install-deps` | Only with `--sandbox none`: install the project's dependencies first. The closed container always prepares them |
| `--ask`, `--ask-all` | Interactive: apply a proposed fix only after a yes (needs a terminal) |
| `--no-folder` | Write the zip and patch, not `corrected-repo/` |
| `--pr`, `--pr-branch NAME` | Open a pull request with the fixes (needs a token; forks when you cannot push) |

## Outputs of `fix`

`summary.json` (also printed with `--json`): `status`, `findings_before`, `findings_fixed`, `files_changed`, `manual_review`,
`unfixed`, `environment`, `delivery`, `outputs`. Files: `corrected-repo/`, `corrected-repo.zip`, `codeghost-fixes.patch` (`git apply` it to your
checkout), `report.md`, `report.sarif`.

`corrected-repo/` and the zip hold the whole repository: every file, link, executable bit, checked-out submodule and (for a
folder) empty folder. Only the fixed files differ. After writing it, CodeGhost reads the copy back and compares it with the
original; `delivery` holds the result (`complete`, `problems`) and lists what was left out and why: `.git`, installed
packages such as `node_modules`, and files git ignores (they may hold secrets). When nothing was fixed, no copy is written.

`environment` lists what this machine lacks to run the project's tests (a package, a program, a version). Those tests are
not counted in `tests_failing_before`: they show no fault in the software. When there is nothing else to report, `status`
is `environment_blocked`.

`task.json` is the record of the request: the plan, what was allowed, each step with its evidence, and every fix with its
result state. It never holds a token or file contents. See [brain.md](brain.md).

## Exit codes

`0` finished, `1` failed (message on stderr), `2` bad arguments, `10` finished with `--strict` and findings remain.

## Severity and context

Every finding has a rule id, severity (`error`, `warning`, `info`), category, file, line and message; taint findings also
carry the source line and the call path, and C/C++ findings carry a confidence. Findings in documentation, examples,
tests, benchmarks and vendored third-party folders are lowered one level and say so in the message; syntax errors and
live credential formats (AWS, GitHub, Stripe, ...) keep their level. Parts of a file the analyzer could not read are
reported as `info` limitations (`C_PARSE_LIMITATION`, `ANALYSIS_LIMITATION`) instead of being silently skipped.
