# Release preparation evidence

Executed 2026-12-15. No tag and no release were created; PyPI was not touched.

## CI on the release candidate

Latest commit at the time of writing was checked on GitHub Actions (run ids are in the repository's Actions tab):

| Workflow | Result |
|---|---|
| `tests` (Linux, Python 3.12, full suite) | success |
| `cli-and-docker` (CLI, Docker image, Action modes, model matrix) | success |
| `install-matrix` / `wheel-install` (ubuntu and windows, Python 3.10 and 3.12) | 4 of 4 success |
| `install-matrix` / `tests-windows` (full suite, Windows, Python 3.12) | success: 471 passed, 3 skipped, 2 deselected network tests |

The first run of `install-matrix` failed on Windows: `codeghost fix <Windows folder path>` raised `FileExistsError`, and 87 tests failed. Cause and fix:
`_repo_name` split the target on `/` only, so `C:\...\target` became the "name"; `Path(tmp) / name` with an absolute right-hand side is that absolute path, so the
working copy was the user's own folder. It is now sanitised (regression test `test_repo_name_never_contains_a_path_separator_or_drive`). Three further Windows test
failures were tests, not product: files written with `write_text` get CRLF on Windows, and the runner's global `autocrlf=true` changed a clone; the tests now write bytes and clone with
`autocrlf=false`. A fourth edit to a test missed its target and was caught by CI before it counted.

## Clean installs

- **Linux (sandbox, Python 3.13, and CI Python 3.10/3.12):** wheel and sdist built from `git archive HEAD` (a clean tree, no local models or caches), installed into a new venv outside the
  source tree in 3.9 s, `pip check` reports no broken requirements, 25 packages. `codeghost --version`, `doctor`, `fix --no-model --json` on a sample project (4 findings, 2 fixed:
  `yaml.load` to `safe_load`, `pyyaml` 5.3 to 5.4.1; shell=True and an unguarded division reported as unfixed), original folder untouched, patch/zip/SARIF written.
- **Windows (GitHub-hosted `windows-latest`, Python 3.10 and 3.12):** the same smoke script (`scripts/install_smoke.py`, 14 checks) passes after the fix.
- Not covered: macOS; a developer's own Windows laptop (the checks ran on GitHub's runner, not on a personal machine); `codeghost setup` with the local model on any OS in CI (the
  engine `llama-cpp-python` needs a compiler or a prebuilt wheel; on Windows this is the most likely first-run failure); Python 3.11 and 3.13 are untested in CI.

## Exit codes (installed command, verified in the smoke test on both OSes)

`fix` on a good folder: 0. `--strict` with findings left: 10. Missing path: 1. Unknown flag: 2. `fix` on a non-existent GitHub link: 1 (checked on Linux).
`doctor` exits non-zero while the optional model is missing (output is what is checked).

## Package contents and dependencies

- Wheel: 110 files, 1.26 MB uncompressed (401 kB); contains `codeghost_core/*`, the two risk models (`risk_v2.joblib`, `baseline_model.joblib`); no model weights, no tests, no secrets-like files
  (the only name matches are `codeghost_core/analysis/secrets.py` and `tests/test_secrets.py` in the sdist).
- sdist: 191 files, 489 kB, no file above 5 MB. Includes tests, benchmarks, docs and reports; the benchmark cases are part of the sdist.
- Declared dependencies in `pyproject.toml` match `requirements-cli.txt` exactly. Optional extras: `model`, `web`, `research`, `dev`.
- **Package namespace:** the package used to install as a top-level module named `backend`, which could collide with any other project. It is now `codeghost_core`
  (directory renamed, imports, entry points, Dockerfiles, workflows and scripts updated; 477 tests pass; a clean wheel install exposes only `codeghost_core` and `backend` is no longer importable).
  The rename broke one thing the tests caught: a pickled model stores the module path of its classes, so `risk_v2.joblib` failed to load (`No module named 'backend.risk.v2_model'`) and the
  API's risk scoring silently fell back to nothing. The shipped models were re-saved under the new name and a test now guards against the old path. Old self-made model files
  (for example `risk_v3_*.joblib` trained before the rename) must be retrained.
- The root `codeghost.py` (used as `python codeghost.py ...` in AGENTS.md) is not in the wheel; the installed equivalent is the `codeghost` command.
- Dependencies were not audited for vulnerabilities (no network access to the advisory database from the build environment).

## Release decision

Evidence supports tagging `v1.0.0` as a **source release** with the limitations in `production-readiness.md`. A PyPI upload still needs the model-engine install validated on Windows. **No tag was pushed.** To tag after you approve:
`git tag -a v1.0.0 -m "CodeGhost 1.0.0" && git push origin v1.0.0` (run from your machine; the sandbox's credentials cannot push tags).
