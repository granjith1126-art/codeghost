# Changelog

All notable changes to CodeGhost are documented in this file.

## [Unreleased] — Release candidate: real repositories, hardening, documentation (2026-12-22)

Branch `rc/completion` (draft PR 11), stacked on the C/C++ work in PR 9. No tag or release.

### Added
- **Real-world suite** (`evaluation/real_world.py`, `evaluation/real_world_manifest.json`): 19 public repositories at
  pinned commits (C, Python, Java, JavaScript/TypeScript, Go, Rust, PHP); records cold, warm (cache) and incremental scan
  time, CPU, peak memory, findings, parse limitations; `sample` draws findings for hand labelling.
- **Self-security tests** for hostile repositories (`tests/test_self_security.py`) and a report of what is and is not
  isolated (`reports/validation/security/self-security.md`).
- **Whole-project C/C++ cache**: zlib 16.1 s cold → 3.4 s warm.
- **Documentation** in `docs/` and `CONTRIBUTING.md`; MCC in the benchmark harnesses (`evaluation/metrics.py`).
- Supported-language matrix with evidence, baseline inventory, risk register, completion tracker.

### Added: evidence for every repair, and running it again (2026-12-26)
- **`evidence/`** in the output folder: for each repair that tests confirmed, the source checksums, model file, container image, packages, every patch
  tried, the result of each test, and the questions and answers of the model.
- **`codeghost replay <evidence>`** runs those tests again, also on another computer and without the internet, and compares test by test.
- **Fixed:** several runs that prepared the same project at the same moment could end with "No such file" while they stored its record.
- `python -m evaluation.model_study` compares the shipped model with and without test results on public bugs. **Result: it repairs fewer with
  them, 84 against 98 of 145** (`reports/validation/repair-evidence.md`). `python -m evaluation.bench run --ways`
  runs the model on the development bugs of the repair benchmark. **Result: 1 of 36 repaired**, and a second patch passed all tests but is wrong.

### Added: the model reads source and test results, and every patch is tried on its own (2026-12-26)
- **Failing tests** (`--run-tests`): the local model gets the failing test, the run's output, callers, called functions and other tests under one
  fixed limit, and may ask for a function or test from a fixed list. Up to `--candidates` patches per round run in their own fresh copy
  and container; the best one that breaks nothing is kept after a second run. Tests that pass only sometimes are not used as proof.
- **Findings**: the model reads the source around the finding; with `--verify-tests` each of its patches is tested alone before one is chosen.
- **Refused even with green tests:** patches that leave the process, recognise the test run, write files, hide errors, copy the expected value, or
  touch tests, build or container files (`codeghost_core/healing/patch_guard.py`).
- **Same input, same decision:** each question to the local model has a fixed seed and starts from an empty model state; temporary paths and
  durations are removed from what it reads.
- **Security:** words such as `<|im_start|>` in a repository's files no longer reach the model as control words.
- `python -m evaluation.planted_patches`: 38 planted wrong patches, all refused. Test results do not help the small shipped model: `reports/validation/repair-evidence.md`.

### Added: a repository's tests run in a closed container (2026-12-25)
- **Changed default:** `--verify-tests`, `--run-tests`, `tests --rerun` and the website's heal run a repository's code only in a container without
  network, files or tokens of yours. **Without Docker they no longer run it.** `--sandbox none` or `CODEGHOST_SANDBOX=none` keeps the old way.
- **`codeghost prepare`** downloads what the tests need, once, without running an install script. After that the tests run offline.
  Python, Node.js, Java with Maven, and Go.
- Java repair (`--run-tests`) works in the container too, and test results of `npm test` are counted.
- **Fixed:** a Maven run that stopped early counted as a success when the tests before the stop had passed, so `--verify-tests` could keep a fix that
  stops the build. An `npm test` that finds no test is no success either.
- 30 pinned public repositories and hostile test projects: `reports/validation/closed-runner.md`.

### Added: one central brain for every request (2026-12-24)
- **`codeghost_core/brain/`** plans each request with fixed rules, checks permissions before the first step, runs the existing modules
  and records plan, evidence and results in `task.json`. No language model is part of it. The command line, the website and the old
  `main.py` modes `heal`, `explain`, `fix`, `pr` and `scan` go through it.
- **Six result states** for every fix, in `summary.json`, `task.json` and the website's answers. `verified` needs tests that ran and passed.
- **`codeghost resume`** continues a stopped request; **`codeghost do "<sentence>"`** accepts a simple sentence and asks when it is unclear.
- `--in-place` no longer overwrites a file you edited while CodeGhost was working.
- **Changed:** the website follows the repository's `.codeghost.yml` and known-findings list, and its patch keeps Windows line endings, so
  it equals the command line's patch. `summary.json` of `investigate` names the real repository instead of a temporary folder.
- `python -m evaluation.same_results` compares two versions of CodeGhost on fixed repositories
  (`reports/validation/central-brain.md`).
- **Security: a folder's own git settings and hooks no longer start programs** when CodeGhost reads it (`core.fsmonitor`, `filter.*`, hooks).
- **A crash while writing with `--in-place` leaves whole files**, two runs cannot work on one request, and a refused `resume` loses nothing.
- **A damaged model file no longer ends the request**: the built-in rules run and the result says why there was no model.

### Fixed: two defects the repair benchmark found (2026-12-24)
- **A Java loop with an empty body no longer ends the scan** (`while (it.next() != null);`, four of 100 Defects4J bugs). A Java file
  that the data-flow index cannot read is now reported as not analysed instead.
- **`yaml.load` is not rewritten to `yaml.safe_load` in a repository that writes Python-specific YAML** (`yaml.dump`, own constructors,
  `!!python/` tags). `safe_load` refuses such files: the rewrite broke two passing Keras tests. The finding goes to `manual_review`.

### Added: reproducible repair benchmark (2026-12-24)
- **`python -m evaluation.bench setup / run / compare`** installs BugsInPy and Defects4J with every tool pinned, runs CodeGhost's
  rule-based repair on 40 or 200 development bugs, records the conditions of the run, and compares two runs bug by bug.
  Held-out bugs cannot be run with it. It replaces the two separate command lines.
- Benchmark projects no longer see the tokens and keys of the person who runs them, and their tests have no network.
- Faults of the first harness are fixed and listed in `reports/validation/repair_benchmark/README.md`; its held-out numbers stay on
  record but are not comparable.

### Fixed: the eight defects of the architecture audit (2026-12-23)
- **Corrected repository is complete**: links, executable bits, empty folders, submodule contents, `build`/`dist`/`target` sources
  and `export-ignore` files are kept, and the copy is compared with the original file by file (`delivery` in `summary.json`).
  Found on the way: in a linked git worktree, the internal snapshot was committed to the user's own branch; it no longer is.
- **Missing dependencies are not failing tests**: missing packages, programs and versions are reported in `environment`
  (status `environment_blocked` when nothing else is wrong). One module that cannot load no longer hides the other tests, and
  a fix that stops tests from loading now counts as breaking them.
- **Tests never see the user's home folder**: `--run-tests`, `--verify-tests` and `tests --rerun` use a temporary one.
- **`VERIFIED_FIX` needs passing tests**; otherwise the patch is a suggestion. "No tests collected" is no longer a pass.
  `tempfile.mktemp` is no longer rewritten to a call that returns a tuple.
- **Weak checks no longer dismiss a real injection** (`startswith`, `or` conditions, a check on another value); strong ones
  such as `isalnum` are recognised.
- **Without git** the command line explains what to install instead of crashing.
- **The Docker runner for failing tests works** and is available with `--run-tests --sandbox docker`; it never falls back to this machine.
- **Windows: `--verify-tests` runs npm and Maven suites.** It could not start `npm.cmd` / `mvn.cmd` and reported the tests as skipped.
- **The 3B model's licence** (Qwen Research, non-commercial) is stated correctly.

### Fixed (each found on a real repository, each with a regression test in `tests/test_real_world_regressions.py`)
- **Crashes**: an exception in the C analysis (SQLite) or a 100,000-deep JSON file ended the whole scan; each file and
  each whole-project analysis is now isolated and reports `ANALYSIS_LIMITATION`. A dev CVE snapshot crashed on `delete`.
- **C/C++**: macro regions were 438 syntax errors in zlib (now one info limitation per file); comment text matched
  pattern rules; state-machine NULLs; short-circuits decided by constants; `&(expr)`; `#ifdef` between `if` and `else`
  gave a use-after-free; cast pointer arithmetic gave an invalid free; NULL-returning functions reported where callers
  never check (jq 30 → 2); `--j` indexes; divisors checked `> 0.0`; numeric `sprintf` formats and literal `strcpy`
  sources were errors; `#warning` text.
- **Python**: rst headings and changelog rules as merge conflicts; `except: ... raise` as a bare except; `__repr__` as an
  XSS handler; YAML application tags (`!!python/name:`) as syntax errors; `str.replace` on a call result as
  `Path.replace`; FastAPI dependency parameters (`SessionDep`, `Depends(...)`) as request input; ORM `session.delete()`
  as an HTTP request.
- **Java**: library writers (`IOUtils`, escapers) as HTTP-response XSS; `readObject` serialization hooks as insecure
  deserialization; `System.getProperties()` without a response as information disclosure.
- **JavaScript/TypeScript**: jQuery selectors and `$(elem)` as DOM XSS; the `dangerouslySetInnerHTML` prop's name as a use;
  doc-comment examples as routes without auth; a token regex as a credential; a run-time PEM wrapper as a private key;
  grammar gaps reported once per line (now one warning per file).
- **Go**: `"0.0.0.0/0"` as division by zero; a method declaration as a SQL call.
- **Rust**: `unwrap()` inside `#[cfg(test)]` modules and `tests.rs`.
- **Templates and PHP**: conditional template tags as broken HTML; `loadXML` without `LIBXML_NOENT` as an XXE vulnerability
  (now an info note).
- Findings in documentation, examples, tests, benchmarks and vendored folders drop one severity level and say so; live
  credential formats keep theirs.

### Not changed
- No held-out set was rescored. Development checks after the false-positive fixes: Juliet C dev 589/600, 0 FP; FN suite
  12 missed / 2 false alarms (unchanged); OWASP Python dev identical; Juliet Java dev identical.

## [Unreleased] — Stabilization: correctness defects and honest reporting (2026-12-21)

### Fixed
- **Extended repair oracle `cmdi_portable_py` was invalid on Linux** (its `;` payload is a shell syntax error, so the unfixed code passed). The injected command now uses `&`, valid in `sh` and `cmd.exe`. The `tests` workflow, red on Linux at `119a091` and `1acdb49`, now also runs on Windows.
- **SQL repair placeholders** (`codeghost_core/healing/sql_params.py`): `?` for sqlite3, `%s` for psycopg2/psycopg/pymysql/MySQLdb/mysql.connector/pg8000/aiopg/aiomysql, from the file's import or else the repository's; no automatic repair when the driver is unknown, for identifiers, `IN (...)` lists or a bare query variable. `LIKE '%{n}%'` becomes `LIKE ?` with `'%' + str(n) + '%'`. Literal `%` is doubled for `%s` drivers. The CLI rule fix uses the same driver detection.
- **Verifier** refuses SQL that would fail at run time (`REJECTED_RUNTIME_SQL`): wrong placeholder style, placeholder inside a quoted literal, placeholder/parameter count mismatch.
- **Incremental scan cache** returned stale Java findings after a `.properties` or helper change. Entries are now also keyed on the scanner source, the OSV database and (Java) all `.java`/`.properties` files; deleted and renamed files are dropped; `--cache-dir` added to `scan`/`fix`.
- **Verifier test run isolation**: allow-listed environment (no tokens), HOME/temp inside the throwaway copy, escaping symlinks removed, process-tree timeout, optional Docker.
- **`--sandbox docker`** installs pytest when the image lacks it; before, every Python gate was silently skipped. `CODEGHOST_DOCKER_IMAGE_<KIND>` overrides the image.
- **False positives** found by reading dev-partition Semgrep sites (`scripts/list_external_fps.py`, held-out never listed): `os.spawn*e`/`exec*e` environment treated as argv, Groovy scripts held in literal-only variables, Go `crypto/rand` mistaken for an aliased `math/rand`, Laravel raw SQL with a bindings array.

### Measured (Cycle 2 → this release)
- **Semgrep**: 53.0% recall unchanged (748 TP); false positives **96 → 87** (dev 80 → 73, held-out 16 → 14); specificity 88.6% → 89.7%; held-out recall 34.3%, specificity 92.6% → 93.5%.
- **CodeQL** (now a development set): unchanged, 32.9% recall, 148 FP, 74.6% specificity.
- Self-authored suites, repair suites and oracle validation unchanged. Report: [`reports/validation/stabilization-report.md`](reports/validation/stabilization-report.md).

### Known limitations
- With `sandbox="none"`, a repository's tests still run as you; only `--sandbox docker` keeps them away from host files.
- False positives remain above `v4` (87 vs 74); open causes are listed in the stabilization report.

## [Unreleased] — Cycle 2: External Precision, XXE/SSRF & Repair Hardening (2026-12-21)

### Added & Improved
- **String-Literal Masking & Exact Guard Scoping (`engine/semantics.py`, `engine/cfg.py`)**: `_eval_expr_taint` masks non-interpolated string literals (keeping Python `f"{...}"` and JS `` `${...}` `` active) so SQL/HTML column names in string constants never falsely taint literals; `_apply_guards` preserves dotted branch guards (e.g. `ALLOWED_HOSTS.includes(req.query.next)`); `_is_safe_parameterized_sql` supports keyword bound params and AWS Lambda `lambda_handler(event, context)`.
- **XXE, SSRF, Open Redirect & Python Import Aliases (`provenance.py`, `vuln_intel.py`, `py_security.py`, `langrules.py`, `langrules_ext.py`, `taint.py`, `ast_ir.py`, `java_taint.py`, `universal_scanner.py`)**:
  - Tracked unhardened Java XML parsers and Go `libxml2` `XMLParseNoEnt` variables to their `.parse()` / `.read()` / `.build()` / `.unmarshal()` / `.transform()` sink lines; scoped Python `resolve_entities=False` checks.
  - Added RFC 3986 authority-invariant `is_safe_fixed_ssrf_url` & `is_safe_fixed_redirect` guards, Go HTTP client (`client.Get/Post/Do`, `mux.Vars`, `chi.URLParam`) SSRF tracking, Python host-position URL interpolation checks, and `_JAVA_TAINT_LEGACY` suppression for request-bound Java `JAVA_SSRF_URL` / `JAVA_OPEN_REDIRECT`.
  - Resolved Python `from X import y [as z]` & `import X as z` aliases in `taint.py` and `ast_ir.py`; filtered regex `.exec()` from `JS_COMMAND_INJECTION`, non-HTML JSON/`text/plain` responses from `JS_REFLECTED_XSS`, added Node `vm` eval checks and module-level JWT constant secret resolution.
- **Autonomous Repair Pipeline & Real-World Benchmark (`repair_pipeline.py`, `langfix.py`, `vuln_intel.py`, `benchmarks/repair/real_world_cases.py`, `scripts/eval_real_world_repair.py`)**:
  - Fixed Python `%s` SQL parameterization fallback bug in `_collect_sql`, multi-flag `EXPRESS_INSECURE_COOKIE` remediation in `langfix.py`, and scoped `NOSQL_INJECTION` `JSON.parse(req...)` checks to Mongo/NoSQL files.
  - Added 24-scenario real-world repair + abstention suite and 3 adversarial verifier tests (`16/18` fixable verified, `16/16` oracle-correct, `5/5` unit tests passing, `0.0%` regression rate, `6/6` abstention accuracy).

### Measured Before/After (CG2 `119a091` → Cycle 2 Final)
- **Semgrep (`bcee624`)**: **52.4% → 53.0%** overall recall (`740 → 748 TP`), FP reduced **`102 → 96`** (`88.6%` precision/specificity, `F1=0.6631`); dev **`56.5% → 57.0%`** (`662 TP`, `80 FP`), untouched held-out **`33.5% → 34.3%`** (`86 TP`, `92.6%` specificity).
- **CodeQL (`19129901de`, untouched)**: **32.1% → 32.9%** recall (`1,113 → 1,139 TP`, `151 → 148 FP`, `88.5%` precision); **XXE (`CWE-611`) jumped `14.7% → 38.8%` (`19 → 52 TP`, `96.3%` precision)**.
- **Pytest Full Suite**: **`528 passed, 6 skipped, 2 deselected`** (`215.45s`, `0` failures); clean-venv wheel install smoke **`14/14`** passed.
- Full report: [`reports/max_opt/cycle_2_final_report.md`](reports/max_opt/cycle_2_final_report.md).

## [Unreleased] — CodeGhost 2.0 Maximum Performance Engineering Initiative (2026-12-17)

### Added & Improved
- **Program Dependence Graph & Slicing (`codeghost_core/engine/pdg.py`)**: added `ProgramDependenceGraph` combining CFG control edges and def-use data edges with `backward_slice(sink_line)`.
- **Engine Throughput & Incremental Scan Cache (`codeghost_core/analysis/scan_cache.py`, `ir.py`, `ast_ir.py`, `interprocedural.py`, `universal_scanner.py`)**: added O(1) `FunctionIR.block_for_line` cache, single-parse Python AST sharing across all analyzers, `calls_by_line` + dirty-callee worklist propagation in `compute_function_summaries`, and crash-safe `IncrementalScanCache` (`cache_dir` parameter on `scan_repository_all_files`, **2.09x** warm speedup on `132` files with identical findings).
- **Expanded Multi-Language Detection (`py_security.py`, `taint.py`, `semantics.py`, `vuln_intel.py`, `langrules.py`, `langrules_ext.py`)**: Python `os.spawn*`/`os.exec*`/`pty.spawn`/shell `-c` argv arrays, Flask non-HTML `render_template`, `HTTPConnection` SSRF; Java `GroovyShell` RCE, empty `X509TrustManager` / always-true `HostnameVerifier` (`TLS_VERIFICATION_DISABLED`), Servlet CORS headers, PrintWriter/ResponseEntity HTML XSS; JS `Buffer.from` JWT secrets & `path.join` traversal; Go `text/template` HTTP XSS & function-scoped `math/rand`; PHP WordPress `wp_remote_*` SSRF & Laravel raw SQL.
- **Expanded Repair Pipeline & Extended Oracle (`repair_pipeline.py`, `benchmarks/repair/extended_cases.py`)**: added AST synthesizers for Python SQL parameterization, `html.escape` XSS, `sha256` hashing, `secrets` RNG, `debug=False`, `os.path.basename` path hardening, and `shlex.split` inside f-string subprocess repairs; verified **`15/15` (100.0%)** extended oracle cases (**`35/38` = `92.1%`** combined with original 23).
- **Feedback Gating & PSI Drift Monitoring (`codeghost_core/monitoring/feedback.py`)**: atomic `FeedbackStore` requiring independent held-out regression pass + verified event threshold (`approve_rule_promotion`) and `compute_psi_drift()`.

### Measured Before/After (Phase 0 Baseline → CodeGhost 2.0)
- **Semgrep (`bcee624`)**: **47.1% → 52.4%** recall (`665 → 740 TP`, +75 TP), **70.3% → 77.3%** file-level upper bound, **87.9%** specificity/precision; untouched held-out **29.1% → 33.5%** recall (`73 → 84 TP`), `92.6%` specificity.
- **CodeQL (`19129901de`, untouched)**: **31.7% → 32.1%** recall (`1,099 → 1,113 TP`), **63.7% → 65.9%** file-level upper bound, **88.1%** precision (`0` added FP).
- **Pytest Full Suite**: **`526 passed, 6 skipped, 2 deselected`** (`tests/test_codeghost_2_platform.py` added); CLI install smoke **`14/14`**.
- Full report: [`reports/max_opt/final_codeghost_2_report.md`](reports/max_opt/final_codeghost_2_report.md).

## [Unreleased] — Milestone 11: Detection Recall & Cross-Language Intelligence (2026-12-17)

### Added & Improved
- **XXE Detection (`vuln_intel.py`, `py_security.py`, `universal_scanner.py`)**: enclosing-method brace-scoped Java XXE across `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `TransformerFactory`, `SchemaFactory`, `SAXBuilder`, `SAXReader`, and `Jaxb2Marshaller`; Python AST alias-aware XXE for `lxml.etree`, `xml.sax`, `minidom`, `pulldom`, `ElementTree`, and zero-arg `XMLParser()`; aliased JS `libxmljs2` / `node-expat`, PHP `LIBXML_NOENT`, and Go `XMLParseNoEnt`.
- **SSRF & Path Traversal Provenance (`engine/semantics.py`, `engine/cfg.py`, `analysis/taint.py`, `analysis/vuln_intel.py`)**: multi-arg/keyword/receiver sink extraction (`http.NewRequest`, `http.NewRequestWithContext`, `requests.request`, `url.openConnection`, `pathlib.Path.read_text/write_text`, `http.ServeFile`, `new File(base, p)`), expression provenance for SSRF/Path across JS/TS/Go/Java, and canonical containment vs bypassable guard checks (`getCanonicalPath`/`is_relative_to`/`commonpath`/`filepath.Rel` vs `getAbsolutePath().startsWith` / `.replace("../", "")`).
- **Go & Java Interprocedural Taint (`engine/ast_ir.py`, `engine/interprocedural.py`, `analysis/java_taint.py`, `analysis/universal_scanner.py`)**: Go multi-value LHS splitting, `go.mod` + Go package directory index (`go_pkg_files`), Java `object_creation_expression` + Spring annotation (`@GetMapping`/`@RequestParam`) + class field DI type extraction, and `JAVA_SSRF_URL`/`JAVA_OPEN_REDIRECT` in `java_taint.py`; wired `analyze_module_interprocedural` and `analyze_texts_interprocedural` into repository scans.
- **Python False-Positive Reduction (`engine/semantics.py`, `analysis/py_security.py`, `analysis/universal_scanner.py`)**: scoped `w`/`r`/`c` route heuristics strictly to Go, function-scoped Python `var_exprs`/`str_consts` maps, numeric-safe & pre-escaped XSS filtering, and recursive `shlex.quote` variable resolution for `SUBPROCESS_SHELL_TRUE`.

### Measured Before/After (Phase 6/7 → Milestone 11)
- **Semgrep (`bcee624`)**: **46.4% → 47.1%** recall (`655 → 665 TP`), **68.5% → 70.3%** file-level upper bound, **89.6%** specificity; untouched held-out **28.7% → 29.1%** recall / **94.4%** specificity (`12 FP`, zero added held-out FPs).
- **CodeQL (`19129901de`, untouched)**: **27.8% → 31.7%** recall (`965 → 1,099 TP`, +134 TP), **52.2% → 63.7%** file-level upper bound, **87.3% → 87.9%** precision; Python specificity **39.0% → 47.5%** (+8.5 pts), XXE **3.0% → 14.2%**, SSRF **13.5% → 23.3%**, Path Traversal **28.0% → 44.5%**, Java **14.2% → 19.6%**.
- **Pytest Full Suite**: **`521 passed, 6 skipped, 2 deselected`** (`tests/test_m11_detection_and_taint.py` added).
- Report: [`reports/performance/milestone_11_report.md`](reports/performance/milestone_11_report.md).

## [Unreleased] — Performance Improvement Program (Phases 0–7, 2026-12-17)

### Added & Improved
- **Scanner Throughput & M2 CFG Integration (`codeghost_core/analysis/universal_scanner.py`)**: precomputed Python AST parent/parameter/assignment maps once per file (~3.8x speedup on `codeghost_core/analysis`: `21.4s -> 5.6s`), integrated M2 CFG dead-code pruning and semantic data-flow upgrades, and attached calibrated `confidence` + `explanation` fields to `FileErrorRecord` without silently dropping low-confidence findings.
- **XXE, SSRF, Path Traversal & C/Rust Rules (`vuln_intel.py`, `langrules_ext.py`, `taint.py`, `py_security.py`)**: multi-line Java/Python/JS XXE parsers, Go/JS/Java SSRF & `filepath.Join` path traversal checks, C format-string (`CWE-134`), Rust path traversal (`CWE-22`), plus `cache_key` MD5, `yaml.CSafeLoader`/`BaseLoader`, `is_safe_url`/`url_for`, and inline redirect regex guard FP reductions.
- **Risk Prediction (`codeghost_core/risk/v3_model.py`, `scripts/evaluate_risk_models.py`)**: added `scikit-learn` monotone `HistGradientBoostingClassifier` (`hgb`), `RandomForestClassifier` (`rf`), and out-of-fold calibrated blends when `lightgbm` is absent; benchmarked chronological & package-held-out splits against unseen pre-trained `risk_v2.joblib` (`PR-AUC 0.114` vs LOC `0.049`; kept `risk_v2.joblib` as default pending multi-repo 180d evidence).
- **Autonomous Repair & Verification (`repair_pipeline.py`, `verification/engine.py`)**: added AST-preserving deterministic Python repairs (`MUTABLE_DEFAULT_ARG`, `UNGUARDED_DIVISION`, `DANGEROUS_EVAL_EXEC`, `UNSAFE_DESERIALIZATION`, `SUBPROCESS_SHELL_TRUE`, `XXE_UNPROTECTED_PARSER`), `score_candidate_patch` quality scoring, and optional isolated `mypy`/`javac` checks.

### Measured Before/After (Phase 0 Baseline → Phase 6/7)
- **Semgrep (`bcee624`)**: **45.7% → 46.4%** recall (`645 → 655 TP`), **0.603 → 0.608** Micro-F1, **0.431 → 0.437** Macro-F1; untouched held-out **28.7%** recall / **94.4%** specificity (`12 FP`).
- **CodeQL (`19129901de`)**: **24.4% → 27.8%** recall (`844 → 965 TP`, +121 TP), **45.7% → 52.2%** file-level upper bound, **0.382 → 0.422** Micro-F1, **0.377 → 0.404** Macro-F1, **75.9%** specificity.
- **Self-authored FN suite**: **88.4% → 91.3%** strict recall (`126/138`), **98.3%** specificity (`57/58`).
- **Repair Oracle (`benchmarks/repair/cases.py`)**: **2/23 (8.7%) → 20/23 (87.0%)** oracle-correct (`23/23` verified fixes, `0` regressions; `shell_ls/cat/wc` hit `WinError 2` for POSIX binaries on Windows).
- Full reports in [`reports/performance/`](reports/performance/final_validation_report.md).

## [Unreleased] — Autonomous Security Platform Evolution (Milestones 0–10, 2026-12-16)

### Added
- **Unified Repository Intelligence (`codeghost_core/intelligence/`, M1)**: `build_repository_profile`, `codeghost intel` CLI subcommand, and `GET /api/scans/{scan_id}/intel` exposing language inventory with honest `support_tier` labels (`inventory_only` for C#/Ruby/Kotlin/Swift), 10-ecosystem dependency manifest parsing, framework/entry-point/auth/trust boundaries, and infra asset mapping.
- **Unified AST, CFG, Interprocedural & Cross-Language Engine (`codeghost_core/engine/`, M2–M3)**:
  - Python `ast` and Tree-sitter (JS/TS/TSX/Java/Go) CFGs with reachability analysis (`unreachable_lines`), loop/exception/early-return modeling, and predicate guards (`isdigit()`, `isinstance()`, allowlists, path prefix checks).
  - Project-wide `FunctionSummary` fixed-point taint analysis (`analyze_project_interprocedural`) and frontend-to-backend HTTP API flow tracer (`trace_cross_language_flows`).
- **Expanded Vulnerability Intelligence (`codeghost_core/analysis/vuln_intel.py`, M4)**: context-sensitive rules for NoSQLi, LDAP, XPath, SSTI/SpEL, CSRF disablement, CORS Origin reflection, HTTP request smuggling, Open Redirect, unverified JWT decode (JS/Java/Go), insecure password hashing, insecure cookies, weak crypto/TLS, XXE, ReDoS, TOCTOU, log injection, and heuristic IDOR.
- **Evidence-Grounded Investigator, Safe Repair Pipeline & Independent Verifier (M5–M7)**: `SecurityInvestigator` (`codeghost_core/investigation/`), `VerificationEngine` (`codeghost_core/verification/`), and `AutonomousRepairPipeline` (`codeghost_core/healing/repair_pipeline.py`) with strict component separation, abstention on weak evidence, isolated sandbox testing, and AI suggestion-only enforcement.
- **Continuous Security Intelligence & Platform UI (M8–M9)**: regression (`reopened`) / hotspot tracking in `codeghost_core/monitor.py`, default-branch protection in `pr_publish.py`, FastAPI endpoints (`/security-intelligence`, `/investigate`, `/repair-preview`), and React `SecurityIntelPanel`.

### Fixed
- **Provenance Performance (`codeghost_core/analysis/provenance.py`, M10)**: replaced quadratic $O(N^2)$ top-level brace scanning and unbounded quantifier backtracking in `_FUNC_HEADER_RE` / `_ASSIGN_LINE_RE` with a single-pass $O(N)$ scanner, eliminating >300s stalls on large JS CodeQL test files (full CodeQL run now completes in ~27s).

### Benchmark Summary (Milestone 10)
- **Semgrep (`bcee624`, M10 `external-semgrep-m10.json`)**: **45.7%** overall mapped recall (`645 TP / 767 FN`), **90.2%** specificity (`83 FP / 762 TN`), **88.6%** precision; untouched held-out **28.7%** recall / **94.4%** specificity (`12 FP / 203 TN`).
- **CodeQL (`19129901de`, untuned M10 `external-codeql-m10.json`)**: **24.4%** mapped recall (`844 TP / 2621 FN`), **45.7%** file-level upper bound, **80.4%** specificity (`114 FP / 468 TN`), Python specificity improved from `30.5%` -> **`39.0%`**.
- **Self-authored FN suite (`fn-results-m10.json`)**: **88.4%** strict recall (`122/138`), **91.3%** any warning+ (`126/138`), **98.3%** specificity (`57/58`).

## [Unreleased] — Detection Intelligence Sprint (2026-12-15)

### Added
- **Shared multi-line statement and provenance engine (`codeghost_core/analysis/provenance.py`)**:
  - Comment-stripped, string-masked views (`prepare_text`) preserving exact line offsets and JS/TS `${...}` template expressions.
  - Balanced multi-line call extraction (`find_calls`) across JS/TS, Java (including generic constructors), and Go.
  - Function-scope assignment and parameter provenance (`extract_braced_scopes`, `analyze_braced_expr`) tracking `=`, `+=`, `append()`, `String.format()`, `fmt.Sprintf()`, `StringBuilder`, numeric casts, and HTML sanitizers.
  - Python AST SQL provenance (`py_find_sql_issues`) resolving multi-line SQL expressions and intermediate variables.
- **Expanded multi-language security rules**:
  - **SQL injection**: Spring `@Query`, `JdbcTemplate`/`NamedParameterJdbcTemplate`, `PreparedStatementCreatorFactory`, Hibernate/JPA `createQuery`/`createNativeQuery`, JDBC `Statement`, Apache Turbine (`BasePeer`, `GroupPeer`, `Torque`, `Criteria.CUSTOM`), Go `database/sql`/`*Context`/`sqlx`/`go-pg`/`gorm`/`fmt.Sprintf`, multi-line Python DB drivers (`pg8000`, `aiopg`, `psycopg`, `sqlalchemy.text`), and multi-line JS SQL calls.
  - **XSS**: Express `res.send`/`write`/`end`, Handlebars/EJS/Pug/Nunjucks dynamic templates, jQuery insecure selectors and DOM methods, Java `ResponseEntity`/writer/multi-line HTML returns, Python Jinja2 `Environment(autoescape=False)`/omitted `autoescape`, `make_response`/`Response`/`Markup`, and Go `template.HTML`/`JS`/`URL` and writer formatting.
  - **JWT (`SECRET_JWT`, `JS_JWT_NONE_ALG`)**: hardcoded signing secrets (`jsonwebtoken`, `express-jwt`, `jose`, PyJWT, JJWT/Auth0 `Algorithm.HMAC*`, Go `SignedString`), unverified `jwt.decode()`, `algorithms=["none"]`, `ignoreExpiration: true`, `verify_signature: False`, and `Jwts.parser().parse()`.
  - **Cookies & CORS**: Flask/Django/FastAPI `set_cookie` missing/disabled flags, multi-line Express cookie options, Java `setSecure(false)`/`setHttpOnly(false)`, Java Servlet/Filter `Access-Control-Allow-Origin` (`*`, `Null`, `*.`, unvalidated `Origin` reflection), Express `cors({ origin: true, credentials: true })` and header reflection, and Go wildcard CORS header.
- **Independent benchmarks & tests**:
  - Added `tests/test_provenance.py` covering positive, negative, look-alike, and evidence-explanation cases.
  - Recorded `reports/validation/external-semgrep-v4.json` (dev/held-out split) and one-shot `reports/validation/external-codeql.json` (never tuned against).

### Changed
- **False-positive reductions**: parameterized Python DB queries (`pg8000`, `aiopg`, `psycopg`), React `dangerouslySetInnerHTML` and `.innerHTML =` guarded by `DOMPurify.sanitize` / `sanitize` or static literals, numeric coercion guards (`int()`, `Integer.parseInt()`, `strconv.Atoi()`, `Number()`), and CORS allowlist checks.
- **Windows CLI/test-gate reliability**: `codeghost_core/healing/test_gate.py` and `codeghost_core/testing/flaky.py` now prefer `sys.executable` before searching `python3` on PATH, preventing Windows Microsoft Store `python3` alias failures.
- **No AI auto-fix change**: deterministic rule fixes continue to apply only verified safe rewrites; local LLM repair remains disabled by default unless configured and still requires review (`--ask` / suggestion-only).

### Benchmark Before / After (Semgrep `bcee624`, mapped classes)
| Set | Before (`v3`) | After (`v4`) |
|---|---:|---:|
| Overall mapped (1,412 pos / 845 neg) | 27.8% recall · 89.0% specificity (93 FP) | **45.0%** recall · **91.2%** specificity (74 FP) |
| Dev partition (1,161 pos / 630 neg) | 29.3% recall · 89.5% specificity (66 FP) | **48.6%** recall · **90.2%** specificity (62 FP) |
| Held-out partition (251 pos / 215 neg; untouched) | 21.1% recall · 87.4% specificity (27 FP) | **28.3%** recall · **94.4%** specificity (12 FP) |

- **CodeQL (`19129901de`, one-shot, untuned)**: **24.0%** recall (832 / 3,465 mapped positives), **80.2%** specificity (115 FP / 467 TN), **87.9%** precision, **11.0%** recall including 4,121 unmapped CWE positives.

### Unresolved Gaps
- Interprocedural / cross-file taint outside Python and OWASP-style Java servlets (CodeQL Go recall 7.8%, Java 11.5%).
- Zero-recall / low-coverage classes: XXE (`0/19` Semgrep, `0/134` CodeQL), CWE-117 log injection, ReDoS (`CWE-400`), SSRF (`11.7%` CodeQL), path traversal (`12.4%` CodeQL).
- Lower CodeQL Python specificity (`30.5%`, 41 FP / 18 TN) and minor Semgrep specificity drops on XSS (`86.9% -> 84.7%`) and insecure cookies (`100% -> 97.4%`).

## [1.0.0] — Baseline Release Candidate (2026-12-15)
- Polyglot repository scanner, git history miner, Risk v2 logistic regression scorer, Qdrant/BM25 precedent retriever, deterministic + local-GGUF fixer with test gate, GitHub Action (`report`, `review`, `pr`, `monitor`), and FastAPI/React UI.
- Not yet tagged or published to PyPI pending maintainer approval.
