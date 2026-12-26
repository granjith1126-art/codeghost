# CodeGhost for AI coding agents

This file is for AI coding agents (any agent that can run shell commands). If a user gave you
this repository **and a link to their own repository**, your job is: run CodeGhost on their repository and hand back the
corrected repository. Do not start the website. Do not call any external AI/API: CodeGhost fixes code with rules plus a small
model that runs on this machine.

## The task, step by step

1. **Check the install** (one time):
   ```bash
   python codeghost.py doctor          # prints [ok] / [!!] for each requirement
   python codeghost.py setup           # only if something is [!!]; installs packages and downloads the ~1.1 GB local model
   ```
   Needs Python 3.10+ and git. `setup --no-model` skips the model download; fixes then use built-in rules only (still useful).

2. **Run it on the user's repository** (a GitHub link, `owner/repo`, or a folder):
   ```bash
   python codeghost.py fix <USER_REPO_LINK> --out codeghost-out --json
   ```
   Progress goes to stderr, a single JSON object goes to stdout. It scans every file in the repo (any language, config, CI,
   Docker, Terraform, dependency manifests), fixes what it can, and verifies each fix (the finding disappears and no new one
   appears; Java fixes must also compile). The original repository is never modified unless you pass `--in-place` on a folder.

3. **Read `codeghost-out/summary.json`** (same as the stdout JSON). Key fields: `status`, `findings_before`, `findings_fixed`,
   `files_changed`, `result_states` (how far each fix was checked, see `docs/brain.md`), `manual_review` (needs a human decision), `unfixed`, `outputs`.

4. **Give the user the corrected repository.** Outputs in `codeghost-out/`:
   - `corrected-repo/` and `corrected-repo.zip`: the whole repository with the fixes applied
   - `codeghost-fixes.patch`: apply to the user's checkout with `git apply codeghost-fixes.patch`
   - `report.md`, `report.sarif`: every finding, fixed or not
   For a folder on this machine, `--in-place` writes the fixes into it; then show `git diff`.

5. **Report to the user**: what was fixed, and list `manual_review` and `unfixed` items in plain words (for example a committed
   private key must be rotated, a vulnerable dependency needs a major-version upgrade). Tell them to review the diff.

## Rules for you

- **Never launch the UI/website** (`python codeghost.py serve`) unless the user asks for it. Everything above is headless.
- **Do not commit, push or open a pull request unless the user asks.** If they do ask for a pull request:
  `python codeghost.py fix <link> --pr` (needs `GITHUB_TOKEN`; forks the repo if the user cannot push to it).
- **`--run-tests` executes the repository's own code** (it repairs failing Python/Java tests). Use it only if the user agrees.
- **Private repositories**: set `GITHUB_TOKEN` in the environment (or `--token`), or clone it first and pass the folder path.
  Never print or store the token.
- Only list problems, change nothing: `python codeghost.py scan <repo>`. Useful flags: `--strict` exits with code 10 when
  findings remain, `--ref <branch|tag|sha>`, `--no-model`, `--quiet`,
  `--allow-major-upgrades` (bump vulnerable dependencies across a major version; may break the app, tell the user to run their tests),
  `--model-path <file.gguf>` (force one model; by default CodeGhost uses the largest of the 7B/3B/1.5B files in `models/` that fits in free RAM).
- More flags (all optional):
  - `--candidates N` tries N model answers per finding (and N patches per round for a failing test) and keeps the best verified one.
  - `--verify-tests` runs the project's own tests before and after, and undoes any fix that breaks them. It RUNS the repository's
    code, so ask the user first. They run in a closed container without network, and not at all without Docker
    (say so to the user). `--sandbox none` runs them as the user on their computer: never choose it yourself.
  - `python codeghost.py prepare <repo> [--run-tests] [--offline] [--list] [--remove]` downloads what the tests need, once, so that they run offline. Projects
    it cannot prepare are reported with the reason; pass that on.
  - `python codeghost.py replay <out>/evidence [--repo <folder>] [--offline]` runs the tests of stored repairs again and compares. It RUNS the repository's
    code in the closed container, so ask the user first. The evidence holds parts of their source: do not upload it anywhere.
  - `--baseline FILE` and `--update-baseline` hide known findings, so only new ones show. `.codeghost.yml` in the repository sets
    rules, ignores and severity. `--min-severity {info,warning,error}` filters the report.
  - `--history` also searches the git history for secrets. `--sbom` also writes `sbom.cdx.json` (CycloneDX).
  - `--no-folder` writes the zip and patch but not `corrected-repo/`.
  - `--ask` walks a person through every finding that needs a decision and applies a fix only after they say yes. It needs an interactive
    terminal, so an agent should not use it: report `manual_review` and `unfixed` to the user and tell them to run `--ask` themselves (`--ask-all` makes every fix, not only the open ones, wait for a yes).
  - `python codeghost.py review <repo> --base <ref>` reports only what a change introduced (pull-request mode).
  - `python codeghost.py graph <repo> [--impact FILE] [--cycles] [--rank] [--out graph.json]` builds the import/call graph (blast radius of a file, import cycles, findings ranked by how many files depend on them).
  - `python codeghost.py investigate <repo> --out agent-out [--no-model] [--max-cases N]` runs Predict, Investigate, Repair, Review, Verify and writes `cases.json`, `agent-report.md` and `agent-approved.patch` without touching the repository; report the cases with status `manual`, `needs_review` or `unfixed` to the user.
  - `python codeghost.py tests <repo> [--base REF | --files F...] [--untested] [--flaky]` lists the tests a change can affect, untested files and flaky-test patterns (reads files only). `--focus` / `--top N` shorten the list for coupled repositories (the full list is a superset; say which one you used). `--rerun N` EXECUTES the repository's tests N times, so ask the user first.
  - `python codeghost.py monitor <repo> --state codeghost-monitor.json [--fail-on-new error]` scans (changes nothing), compares with the last run and writes `monitor.html/md/json`; exit 10 when something new appeared. Keep the state file between runs.
  - `python codeghost.py resume <out-folder>` continues a stopped `scan`, `fix` or `investigate`. `python codeghost.py do "<sentence>"` turns a simple sentence into one of these commands; its `--allow run-code|write-folder|publish` flags are the user's to give, so ask first.
  - `python codeghost.py update-db` refreshes the offline vulnerability database.
  - Installed with pip, the same commands are `codeghost ...`; `codeghost-hook` is the pre-commit hook.
- New rule families (Dockerfile, OpenAPI, missing authorization) are heuristics and always land in `manual_review`; tell the user what was and was not seen.
- Exit codes: `0` finished, `1` failed (message on stderr), `2` bad arguments, `10` finished but findings remain (`--strict`).
- Fixes by the small model can still be wrong. Always show the user the diff; do not claim the code is "verified correct",
  only that the specific findings no longer appear.

## Example prompt a user can give you

> Clone https://github.com/granjith1126-art/codeghost, follow its AGENTS.md, and run it on https://github.com/me/my-project.
> Give me the corrected repository.

## What is in this repository

| Path | What |
|---|---|
| `codeghost.py` | the command line (`fix`, `scan`, `doctor`, `setup`, `serve`) |
| `codeghost_core/pipeline.py` | headless scan + fix + export, importable: `from codeghost_core.pipeline import run_fix` |
| `codeghost_core/brain/` | plans every request, checks permissions, records the steps (`docs/brain.md`) |
| `codeghost_core/analysis/` | scanner for every file type, dependency and CI/Kubernetes/Terraform rules |
| `codeghost_core/healing/` | rule fixes, local-model fallback, verification |
| `codeghost_core/api/`, `frontend/` | the optional website (only for `serve`) |

Run the tests with `python -m pytest tests -q`.
- `python scripts/compare_models.py <repo> --models A.gguf B.gguf --out compare-out` compares repair models on one snapshot (reads the repo; `--verify-tests` RUNS its tests, so ask first). Report `compare.md` and say that "verified" is not "correct".
