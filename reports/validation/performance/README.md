# Performance

All numbers come from a shared 4-core container with other benchmarks running at the same time, so they are upper bounds.
Scans are rules only (no model). Source data: `reports/validation/real_world/*.json` (analyzer 77fc12b) and the C/C++
repository-level runs (`cve_repo`, per-snapshot `scan_seconds`).

## Real-world repositories: cold, warm and incremental scans

Cold = first scan. Warm = second scan with `--cache-dir` and nothing changed. Incremental = warm scan after a comment was
appended to one source file (the file is named in each result JSON). Peak memory is the resident size of the process tree.

| Repository | Language | Files | Cold s | Cold CPU s | Warm s | Incremental s | Peak MB |
|---|---|---|---|---|---|---|---|
| django | Python | 6,936 | 201.8 | 167.7 | 137.7 | 146.2 | 285 |
| openssl | C | 5,686 | 294.1 | 279.1 | 22.4 | 190.8 | 980 |
| curl | C | 4,666 | 169.6 | 157.8 | 5.2 | 4.8 | 366 |
| fastapi | Python | 3,300 | 56.9 | 32.5 | 11.9 | 13.1 | 186 |
| sqlite | C | 2,292 | 94.9 | 92.8 | 24.6 | 31.5 | 361 |
| commons-io | Java | 721 | 38.0 | 25.4 | 14.9 | 33.6 | 186 |
| hono | TypeScript | 550 | 18.9 | 14.3 | 4.3 | 5.0 | 186 |
| libpng | C | 508 | 142.8 | 85.8 | 3.7 | 135.7 | 176 |
| jq | C | 410 | 141.4 | 95.3 | 6.8 | 140.0 | 186 |
| commons-text | Java | 273 | 16.2 | 12.1 | 6.5 | 15.5 | 128 |
| flask | Python | 229 | 10.0 | 6.2 | 3.3 | 4.3 | 128 |
| zlib | C | 218 | 25.9 | 18.9 | 3.1 | 18.6 | 186 |
| express | JavaScript | 216 | 5.2 | 3.4 | 1.9 | 1.6 | 128 |
| slim | PHP | 144 | 2.5 | 1.6 | 1.3 | 1.1 | 128 |
| hyper | Rust | 142 | 5.9 | 3.9 | 2.0 | 1.9 | 128 |
| gin | Go | 130 | 6.7 | 4.6 | 2.1 | 2.6 | 128 |
| koa | JavaScript | 127 | 2.9 | 2.0 | 1.7 | 1.8 | 128 |
| spring-petclinic | Java | 120 | 3.6 | 2.2 | 2.0 | 2.3 | 128 |
| requests | Python | 117 | 5.6 | 4.3 | 3.2 | 3.7 | 128 |

Total: 26,785 files in 1,243 s cold (about 22 files per second on this machine).

What the table shows:

- **The warm cache works for unchanged trees.** openssl drops from 294 s to 22 s, curl from 170 s to 5 s.
- **Incremental C scans are close to cold scans** in jq, libpng, zlib and openssl. The C data-flow analysis is whole-program,
  so editing one file appears to re-run it for the whole program. curl's incremental time stays low after editing a test
  program; why it differs from the other C repositories has not been profiled yet.
- **Django's warm scan is slow (138 s).** The cause has not been profiled yet; it is a known limitation.
- **Memory** stays under 400 MB except openssl (980 MB), where the C program is 5,686 files.

## C/C++ time budget

The C/C++ data-flow analysis has a default wall-clock budget of 120 s per repository, which keeps plain scans bounded
but makes results on large C code depend on machine load (see `../reproducibility/README.md`). Without the budget,
bounded only by steps: zlib 39 to 54 s, jq 502 to 513 s, libpng 272 s, with identical findings on 77fc12b and 6df05f2.

## C/C++ repository snapshots (dev CVEs)

In the CVEfixes dev run at f12f9d6 (33 snapshots scanned, both sides), the slowest snapshots were openssl (13 MB of C,
846 s and 835 s per side), FFmpeg (29 MB, 589 to 982 s per side) and HHVM (29 MB, 494 and 547 s).

## Scaling bug found and fixed (6df05f2)

The first reserve-v3 repository, FreeRDP (14 MB of C), never finished a single snapshot within 37 minutes. Profiling with
py-spy showed nearly all time in `Program.null_checked_by_callers`: for every function that can return NULL it decoded and
regex-searched the text of every file in the program, so cost grew with functions times program size. The fix decodes the
text once and skips files that do not contain the function's name, which the pattern needs anyway, so results cannot
change. Measured:

| Check | Before (77fc12b) | After (6df05f2) |
|---|---|---|
| FreeRDP vulnerable snapshot | over 37 min (killed by a restart, twice) | 245 s |
| Juliet C/C++ dev, earlier rule set | 704 s | 466 s (different machine load), identical counts on every CWE |
| zlib, jq, libpng findings, time budget off | 113 / 99 / 214 | identical lists (file, line, rule, message) |
