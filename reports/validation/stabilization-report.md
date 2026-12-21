# Stabilization: correctness defects, false-positive investigation and current numbers

Date: 2026-12-21. Base: `1acdb49` (Cycle 2). Everything below was re-run on Linux (Python 3.13) from this branch.
Corpora: Semgrep rules `bcee624`, CodeQL `19129901de` (sparse checkout of the four security test directories).

## 1. Defects fixed

| Defect | What was wrong | Fix | Evidence |
|---|---|---|---|
| `cmdi_portable_py` repair oracle invalid on Linux | The injected payload was `x; open(...)`: Python code after `;` is a shell syntax error on `sh`, so the *unfixed* code passed the check and the test failed on every Linux CI run (it only worked on Windows) | The payload now injects a second command with `&`, which separates commands in both `sh` and `cmd.exe`, and that command writes the marker file. The unfixed code now really fails the check on Linux | `tests/test_codeghost_2_platform.py::test_extended_repair_oracle_suite` passes on Linux; the `tests` workflow now runs on Ubuntu and Windows |
| SQL repair used `?` for every driver | psycopg2, psycopg, pymysql, MySQLdb, mysql.connector and pg8000 take `%s`; `LIKE '%{n}%'` became `LIKE '%?%'`, which binds nothing and raises `ProgrammingError`; a variable query became `execute('?', (q,))`. The verifier approved all of these | New `codeghost_core/healing/sql_params.py`: the placeholder comes from the driver the file imports, else the one driver kind the repository imports, else no automatic repair. A value inside a quoted literal takes the literal with it (`LIKE ?` with `'%' + str(n) + '%'`). No repair for identifiers, `IN (...)` lists or a bare variable. The CLI rule fix (`langfix`) uses the same driver detection | `tests/test_sql_params.py` (sqlite queries are executed; the `format` drivers are checked with `%`-formatting, which is what they do) |
| Verifier missed run-time SQL errors | Only syntax, re-scan and locality were checked | `REJECTED_RUNTIME_SQL`: a patched `execute(sql, params)` is refused when its placeholder style does not match the driver, a placeholder sits inside a quoted literal, or the placeholder and parameter counts differ | `test_verifier_rejects_a_patch_that_would_raise_at_run_time` (also shows that sqlite really raises) |
| Incremental scan cache returned stale Java findings | Entries were keyed on the file's own bytes only, but Java findings depend on other `.java` files (helper methods) and `.properties` values; the scanner version was a hand-edited string | Entries now also carry a context hash: scanner source code, the OSV database, and (for Java) every `.java`/`.properties` file. Deleted and renamed files are dropped. `--cache-dir` added to `scan` and `fix` | `tests/test_scan_cache.py`: warm scan equals cold scan after a `.properties` change (the old cache missed `JAVA_WEAK_CRYPTO`), a helper change, a delete and a rename, a scanner change, and through the CLI |
| Verifier test run not isolated | `_run_isolated_tests` passed the whole environment (tokens, API keys) and copied symlink targets from outside the repository into the run | Allow-listed environment, HOME and temp directories inside the throwaway copy, symlinks that leave the copy removed before anything runs, process-tree timeout, optional `sandbox="docker"` (`codeghost_core/healing/isolation.py`) | `tests/test_isolation.py` runs a malicious repository (secret env var + symlink to a host file) |
| `--sandbox docker` never ran Python tests | `python:3.12-slim` has no pytest, so every Python gate was "skipped" and fixes were kept untested | The container installs pytest when the image lacks it; `CODEGHOST_DOCKER_IMAGE_<KIND>` can point at an image that already has it | With a Linux Docker daemon, a fix that breaks a test is now reverted inside the container (`test_docker_sandbox_actually_runs_pytest_and_reverts_a_breaking_fix`) |

What the isolation does **not** do: with `sandbox="none"` the tests still run as you, so code that deliberately opens an
absolute path or the network is not stopped. Only `sandbox="docker"` keeps the run away from host files. The network
stays on in Docker so pytest and dependencies can be installed.

## 2. False-positive investigation (Semgrep, dev partition only)

Between `v4` (74 FP) and Cycle 2 (96 FP) false positives rose by 22. `scripts/list_external_fps.py` lists every false
positive in the **dev** partition with its code line; held-out false positives are only counted, never listed, so the
held-out partition stays unseen.

Comparing the dev lists at `9576d31` (v4) and `1acdb49`: 18 sites became false positives and 9 stopped being false
positives. Many of the 22 also come from rule IDs added to `benchmarks/false_negatives/classes.py`, which made existing
findings count for a class. The new sites, by cause:

| New FP | Cause | Action |
|---|---|---|
| `os.spawnve(os.P_WAIT, "/bin/ls", ["-a"], os.environ)` (3 sites) | The environment argument of `*e` spawn/exec variants was treated as argv | **Fixed**: the last argument of `*e` variants is not argv |
| `shell.parse(hardcodedScript)` (2) | A Groovy script held in a variable assigned only a string literal | **Fixed**: no finding when every assignment is a literal |
| `rand.Read(nil)` with `crypto/rand` and `mrand "math/rand"` (2) | Any `rand.` call counted as math/rand when math/rand was imported under an alias | **Fixed**: the rule uses math/rand's actual import name |
| Laravel `selectRaw('price * ? as p', [$tainted])` (1) | Bindings array not recognised when `?` is not directly before the array | **Fixed**: a literal first argument with a bindings array is parameterized |
| Go `client.Post(url, ...)` after a `fmt.Sprintf` URL (3), Flask `requests.get(api_url)` (1), Java `String.format("http://%s/...", "demo-provider", id)` (1) | SSRF provenance does not separate a fixed host from a tainted path | Open |
| Express `path.join(opts.path, somePath)` (2) | Path-traversal taint on options objects | Open |
| `node-expat` require, Go `parser.New()` (2) | XXE flagged on parser creation, not on an unsafe option | Open |
| `// diff rule` before `conn.query(createStmt)` (1) | The code *is* injectable; Semgrep labels it `ok` for this rule because another rule covers it | Not a scanner error; left as is |

Every fix has a safe look-alike and a dangerous variant in `tests/test_fp_reductions_dev.py`.

## 3. Current numbers (this branch)

| Benchmark | Cycle 2 (`1acdb49`) | This branch | Change |
|---|---|---|---|
| Semgrep overall (1,412 pos / 845 neg) | 53.0% recall, 748 TP, **96 FP**, 88.6% spec | 53.0% recall, 748 TP, **87 FP**, 89.7% spec | −9 FP, recall unchanged |
| Semgrep dev (1,161 / 630) | 57.0%, 80 FP | 57.0%, 73 FP | −7 FP |
| Semgrep held-out (251 / 215, never inspected) | 34.3%, 16 FP, 92.6% spec | 34.3%, 14 FP, 93.5% spec | −2 FP (generic fixes, not tuned on these sites) |
| CodeQL (3,465 / 582) | 32.9%, 1,139 TP, 148 FP, 74.6% spec | same | none |
| Self-authored main (138 / 58) | 126/138, 57/58 | 126/138, 57/58 | none |
| Self-authored held-out (39 / 10) | 37/39, 10/10 | 37/39, 10/10 | none |
| Hand-written repair scenarios (`real_world_cases.py`) | 16/18 fixed, 6/6 refusals, 3/3 bad patches rejected | same | none |
| Original 23 repair oracles (`--validate-oracles`) | 0 invalid | 0 invalid | none |

How to read these:
- **CodeQL is no longer an independent test.** It was pre-registered to run once, untuned (24.0%, 115 FP). It has since
  been re-run in every milestone and Milestone 11 targeted its gaps, so its numbers are development numbers.
- **The held-out Semgrep partition is the only independent number left**: 34.3% recall, 93.5% specificity.
- **The repair suites are self-written.** The 15 extended and 24 "real-world" cases were written in the same commits as
  the fixes they test. They show that the fixes do what they were written to do, not how they do on real projects.
- False positives are still above `v4` (87 vs 74 overall, 14 vs 12 held-out).

Files: `external-semgrep-stabilization.json`, `external-codeql-stabilization.json`, `fn-main-stabilization.json`,
`fn-heldout-stabilization.json`, `repair-real-world-stabilization.json`.

## 4. Reproduce

```bash
git clone https://github.com/semgrep/semgrep-rules && git -C semgrep-rules checkout bcee624
python scripts/run_external_benchmark.py semgrep semgrep-rules --out semgrep.json
python scripts/list_external_fps.py semgrep-rules > dev-fps.jsonl          # dev partition only
git clone --filter=blob:none --sparse https://github.com/github/codeql && cd codeql \
  && git sparse-checkout set javascript/ql/test/query-tests/Security python/ql/test/query-tests/Security \
     java/ql/test/query-tests/security go/ql/test/query-tests/Security && git checkout 19129901de && cd ..
python scripts/run_external_codeql.py codeql --out codeql.json
python scripts/run_fn_benchmark.py --out fn.json && python scripts/run_fn_benchmark.py --set heldout --out fn-h.json
python scripts/eval_real_world_repair.py --out rw.json
python -m pytest tests -q --deselect tests/test_e2e_full_pipeline.py::test_cli_mode_scan_execution \
  --deselect tests/test_retriever.py::test_real_bge_embedding_and_retrieval
```
