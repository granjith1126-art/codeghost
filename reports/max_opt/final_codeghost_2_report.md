# CodeGhost 2.0 — Maximum Performance Engineering & Optimization Final Report

**Date**: 2026-12-17  
**Repository**: `granjith1126-art/codeghost`  
**Branch**: `codeghost-v2` / `main`

---

## 1. Executive Summary of Verified Improvements (Phase 0 Baseline → CodeGhost 2.0)

| Benchmark / Capability | Phase 0 Baseline (`1d954a7`) | CodeGhost 2.0 Final | Delta |
|---|---:|---:|---:|
| **Semgrep (`bcee624`) — Overall (1,412 pos / 845 neg)** | 47.1% (`665 TP`) | **52.4% (`740 TP`)** | **+5.3 pts (+75 TP)** |
| **Semgrep — File-Level Recall Upper Bound** | 70.3% | **77.3%** | **+7.0 pts** |
| **Semgrep — Dev Split (`1,161 pos / 630 neg`)** | 51.0% (`592 TP`) / 87.9% spec | **56.5% (`656 TP`)** / 86.3% spec | **+5.5 pts (+64 TP)** |
| **Semgrep — Untouched Held-Out Split (`251 pos / 215 neg`)** | 29.1% (`73 TP`) / 94.4% spec | **33.5% (`84 TP`)** / 92.6% spec | **+4.4 pts (+11 TP)** |
| **CodeQL (`19129901de`, untouched, `3,465 pos / 582 neg`)** | 31.7% (`1,099 TP`) / 63.7% UB | **32.1% (`1,113 TP`)** / **65.9% UB** | **+14 TP (+2.2 pts UB, 0 added FP)** |
| **Self-authored FN Suite (`138 pos / 58 neg`)** | 91.3% strict / 98.3% spec | **91.3% strict (`126/138`) / 98.3% spec (`57/58`)** | Preserved (`0` regression) |
| **Repair Oracle — Original 23 Cases (`cases.py`)** | 87.0% (`20/23` Windows) | **87.0% (`20/23` Windows, `23/23` verified)** | Preserved (`shlex.split` Quoted-AST fix) |
| **Repair Oracle — Extended 15 Security/Reliability Cases (`extended_cases.py`)** | — | **100.0% (`15/15` verified & oracle-correct)** | New (`35/38 = 92.1%` combined) |
| **Self-Scan Speed (`codeghost_core`, cold uncached)** | `53.19s` (`129` files) | **`41.39s` (`132` files)** / **`37.43s` (130 files)** | **~22–30% faster cold AST/IR** |
| **Self-Scan Speed (Warm Incremental Cache, `132` files)** | `53.19s` (uncached) | **`19.78s` (`2.09x` speedup, 100% identical findings)** | New (`IncrementalScanCache`) |
| **Full Pytest Suite (`NO_PROXY=127.0.0.1,localhost`, 2 deselected)** | `521 passed, 6 skipped` | **`526 passed, 6 skipped`** (220.13s) | **+5 suites (`0` failures)** |
| **CLI Clean Install Smoke (`install_smoke.py`)** | 14/14 passed | **14/14 passed** | Clean |

---

## 2. Architecture & Engine Upgrades Delivered

### Phase 1 & 7: Engine Speed, Program Dependence Graph & Incremental Caching
- **Program Dependence Graph (`codeghost_core/engine/pdg.py`)**: Implemented `ProgramDependenceGraph`, `PDGNode`, `PDGEdge`, and `build_function_pdg(fn_ir)` with `backward_slice(sink_line)` combining CFG control dependencies and def-use data dependencies.
- **Single-Pass Python AST Sharing & Interprocedural Worklist (`ir.py`, `ast_ir.py`, `interprocedural.py`, `universal_scanner.py`)**: Cached `FunctionIR.block_for_line()` in O(1), shared a single `ast.parse()` across `_check_python`, `check_python_sql`, `check_python_security`, `check_py_async`, and `parse_module_ir`, added `calls_by_line` + `resolve_cache` + dirty-callee worklist convergence inside `compute_function_summaries`.
- **Incremental Content-Addressed Scan Cache (`codeghost_core/analysis/scan_cache.py`)**: SHA-256 content-hashed JSON cache with atomic `os.replace()` writes, integrated via `scan_repository_all_files(..., cache_dir=...)` achieving a **2.09x warm speedup** on `132` files with identical `FileErrorRecord` output.

### Phases 1, 4 & 5–6: Cross-Language Vulnerability Recall (Phase 0 -> CG2 External Validation)
- **Java (`vuln_intel.py`)**: Dynamic Groovy/ScriptEngine evaluation (`DANGEROUS_EVAL_EXEC`), empty `X509TrustManager` (`checkClientTrusted`/`checkServerTrusted`) & always-true `HostnameVerifier` (`TLS_VERIFICATION_DISABLED`), Servlet/Spring CORS headers (`JAVA_CORS_WILDCARD`), and PrintWriter/Servlet/ResponseEntity HTML concatenation (`JAVA_XSS_RAW_HTML`).
  - Semgrep Java rose `58.9% -> 66.3%` (`168 -> 189 TP`); CodeQL Java rose `19.6% -> 20.7%` (`242 -> 256 TP`).
- **Python (`py_security.py`, `taint.py`, `semantics.py`)**: `os.spawn*`/`os.exec*`/`os.posix_spawn`/`pty.spawn`/`asyncio.create_subprocess_shell`, shell interpreter argv arrays (`["sh", "-c", dynamic]`), Flask non-HTML `render_template(...)` extensions (`TAINT_XSS`), and `http.client.HTTPConnection`/`HTTPSConnection` SSRF.
  - Semgrep Python rose `47.2% -> 52.6%` (`307 -> 342 TP`, `92.5%` specificity).
- **JavaScript / Go / PHP (`langrules.py`, `langrules_ext.py`, `vuln_intel.py`)**: JS `Buffer.from`/`createSecretKey` JWT secret unwrapping + `path.join`/`path.resolve` traversal into `fs`/`res.sendFile`; Go `text/template` in HTTP handlers (`GO_UNESCAPED_HTML`) & function-scoped `math/rand` (`GO_WEAK_RANDOM`); PHP WordPress `wp_remote_*` SSRF & Laravel `DB::select`/`DB::raw` SQLi.
  - Semgrep category gains: `path_traversal` **`47.5% -> 65.0%`** (`82.5%` file UB), `ssrf` **`36.9% -> 44.0%`** (`79.8%` file UB, `90.9%` spec), `command_injection` **`49.5% -> 63.8%`** (`92.9%` file UB, `93.3%` prec), `tls_verification_off` **`46.4%`** (`100.0%` prec/spec); PHP **`24.2% -> 36.8%`**.

### Phase 2: ML Risk Prediction & Drift Monitoring
- Evaluated `risk_v2.joblib` (`LogisticRegression` trained on 10 multi-repo projects) vs single-repo `v3`, monotone `HistGradientBoosting`, `RandomForest`, and calibrated blend (`reports/performance/phase_3_risk_experiments.json`). Preserved `risk_v2.joblib` (`ROC-AUC = 0.659`, `PR-AUC = 0.114` vs LOC `0.049`) because single-repo `5`-positive trees overfitted (`0.31–0.55`), and added `compute_psi_drift()` (`codeghost_core/monitoring/feedback.py`) for score drift monitoring.

### Phase 3: Autonomous Repair Engine & Extended Oracle (`benchmarks/repair/extended_cases.py`, `repair_pipeline.py`)
- Added deterministic AST synthesizers in `repair_pipeline.py`: `PY_SQL_FORMAT`/`TAINT_SQL_INJECTION` SQL parameterization, `TAINT_XSS`/`DJANGO_MARK_SAFE` `html.escape`, `PY_WEAK_HASH` -> `sha256`, `PY_WEAK_RANDOM` -> `secrets`, `CONFIG_DEBUG_MODE` -> `False`, `TAINT_PATH_TRAVERSAL` -> `os.path.basename`, plus `shlex.split` inside `SUBPROCESS_SHELL_TRUE` `JoinedStr` tokenization.
- **Repair Oracle Results (`phase3_repair_cg2.json`)**:
  - Baseline 23 cases: **`23/23` verified, `20/23` (`87.0%`)** oracle-correct (`3` POSIX binaries `ls`/`cat`/`wc` absent on Windows).
  - Extended 15 diverse security/reliability cases: **`15/15` verified, `15/15` (`100.0%`)** oracle-correct.
  - Combined 38-case suite: **`38/38` verified, `35/38` (`92.1%`)** oracle-correct, `0` security regressions.

### Phases 8–9: Feedback Promotion Gate & Crash Recovery
- Implemented `FeedbackStore` (`codeghost_core/monitoring/feedback.py`) with atomic `os.replace()` writes and `approve_rule_promotion()` strictly blocking rule/threshold promotions unless `verified_count >= min_verified` AND `heldout_regression_ok=True`.

---

## 3. Honest Gap & Limitation Record (vs Aspirational Stretch Goals)
- **Why aspirational `95%+` external Semgrep/CodeQL recall targets were not claimed**:
  1. Single-file external harness (`run_external_benchmark.py`, `run_external_codeql.py`) places independent rules outside tight `WINDOW = (0, 2)` sink lines or splits taint helpers across unexecuted multi-file fixtures; file-level recall upper bound reached **77.3% (Semgrep)** and **65.9% (CodeQL)** even where strict line-window recall measured **52.4%** and **32.1%**.
  2. Reaching 90%+ on external CodeQL requires per-library TypeScript/Java/Go semantic type propagation for hundreds of framework APIs (`CWE-798`, `CWE-352`, `CWE-918`, `CWE-601`, custom sanitizers) without overfitting specific test files.
- **External Datasets Not Available Offline**: `BugsInPy`, `Defects4J`, `SWE-bench Verified`, and local `.gguf` LLM weights are not installed on this machine, so no unverified numbers are reported for them.
- **Artifacts**: `reports/max_opt/phase_0_baseline_report.md`, `reports/max_opt/external-semgrep-cg2.json`, `reports/max_opt/external-codeql-cg2.json`, `reports/max_opt/fn-results-cg2.json`, and `reports/max_opt/phase3_repair_cg2.json`.
