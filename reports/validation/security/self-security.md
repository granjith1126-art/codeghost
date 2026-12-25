# Security of CodeGhost itself (hostile repositories)

CodeGhost reads repositories it does not trust and, in some modes, runs their code. This page lists what was tested,
what failed and was fixed, and what is **not** protected.

## Scanning (reads files only)

Tests: [`tests/test_self_security.py`](../../../tests/test_self_security.py) (8 tests, Linux; the symlink and file-name
tests are skipped on Windows), [`tests/test_fix_symlinks.py`](../../../tests/test_fix_symlinks.py),
[`tests/test_isolation.py`](../../../tests/test_isolation.py).

| Attack | Result |
|---|---|
| Symlink to a file or folder outside the repository (`link.py -> /outside/secret.py`) | not read, no finding from its content |
| Symlink loop, dangling symlink | scan terminates |
| Hostile file names (`-rf.py`, `--output=x.py`, newline, `$(touch pwned).py`, 200-character name, non-ASCII) | scanned; nothing executed |
| Zip with `../../escaped.txt` and `/abs/...` entries | nothing extracted to disk |
| Zip bomb (200 MB of zeros, ~200 KB compressed) | bounded (finishes well under 60 s) |
| Oversized file (2.4 MB), binary file named `.c`, invalid UTF-8 and NUL bytes | skipped or read safely |
| 5,000-deep parentheses in Python, 20,000-deep in C, 100,000-deep JSON array | **the JSON file crashed the whole scan (RecursionError). Fixed**: each file is isolated, and a file a checker cannot finish is reported as `ANALYSIS_LIMITATION`, never as clean |
| `.codeghost.yml` with `!!python/object/apply:os.system` | not executed (safe YAML loader) |
| A token in the environment | never appears in findings |

Found on real repositories and fixed in the same way: an exception inside the C/C++ analysis (SQLite) ended the whole
scan with exit code 1; it is now one `ANALYSIS_LIMITATION` finding and the other results are kept.

## Fixing (writes a copy)

`fix` writes to a copy (`corrected-repo/`) and a patch; the original is changed only with `--in-place` on a folder. Fixes
never write through a symlink (a dangling link in black's `docs/` used to crash `fix`).

## Running the repository's code (`--verify-tests`, `--run-tests`, `tests --rerun`)

These modes **execute untrusted code**. What each level does and does not stop:

| Mode | Stops | Does NOT stop |
|---|---|---|
| `--sandbox none` (the default until 2026-12-25; a subprocess as you) | environment reduced to an allow-list (no tokens or API keys); HOME and temp point into a throwaway copy; symlinks leaving the copy are removed; timeout kills the whole process tree | code that opens an absolute path, reads your files, or uses the network: it runs with your user's rights |
| closed container (default since 2026-12-25, [report](../closed-runner.md)) | no network; nothing of the computer mounted; no variables; ordinary user without capabilities; read-only system; limits on memory, processes, processor, disk, output and time | a kernel or Docker escape; tests that lie about their own result |

Do not use either mode on code you would not run yourself. Neither is a security boundary against a determined
attacker. With `--sandbox none`, `--install-deps` additionally runs the project's dependency installation (setup scripts can run code).

## Not tested yet

- Concurrent scans of different repositories in one process (the web server): per-scan temporary folders are separate,
  but no concurrency test exists.
- Windows-specific attacks (junctions, reserved names such as `CON`), macOS.
- Resource limits for the web API (request size, scan concurrency).
