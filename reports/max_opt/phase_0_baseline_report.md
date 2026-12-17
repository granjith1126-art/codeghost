# CodeGhost 2.0 & Maximum Performance Program — Phase 0 Baseline Report

**Date**: 2026-12-17  
**Baseline Commit**: `1d954a7c9de98cad406a65ed0ed53577aa3db41b` (`main` & `codeghost-v2`)  
**Rule**: Captured cleanly prior to any CodeGhost 2.0 / Maximum Metric Optimization code edits.

---

## 1. Repository Audit Summary (`codeghost_core/`)

- **Subsystems Audited**:
  - `codeghost_core/intelligence/` (M1 repository profiling, framework & entry-point mapping, AST/tier honesty)
  - `codeghost_core/engine/` (M2/M3 IR, CFG builders, `semantics.py`, `interprocedural.py`, `cross_lang.py`)
  - `codeghost_core/analysis/` (`universal_scanner.py`, `vuln_intel.py`, `py_security.py`, `taint.py`, `java_taint.py`, `langrules.py`, `langrules_ext.py`, `provenance.py`, `codegraph.py`, `secrets.py`, `dependency_vulns.py`, `containers.py`, `iac_rules.py`, `osv.py`)
  - `codeghost_core/risk/` (`v2_model.py`, `v3_model.py`, `features.py`, `features_v3.py`, `history_miner.py`, `snapshot_dataset.py`, `scoring.py`)
  - `codeghost_core/healing/` (`findings_fix.py`, `repair_pipeline.py`, `langfix.py`, `langfix_ext.py`, `runner.py`, `test_gate.py`, `agent_loop.py`)
  - `codeghost_core/investigation/` (`investigator.py`, `explainer.py`, `retriever.py`, `vector_store.py`)
  - `codeghost_core/verification/` (`engine.py`)
  - `codeghost_core/monitoring/`, `github/`, `api/`, `cli.py`, `pipeline.py`
- **Stub / Technical Debt / Internal Security Check**:
  - Scanned `codeghost_core/**/*.py` for `TODO|FIXME|NotImplementedError|shell=True|mktemp\(`: zero stub `NotImplementedError` placeholders or unsafe `shell=True` calls in `codeghost_core` itself; all `shell=True` / `mktemp` occurrences are pattern/repair definitions or documentation strings.
  - Known test harness limitation on Windows: `repair_pipeline` AST list-splitting passes syntax/security re-scan (`VerificationEngine` accepts), while 3 POSIX-binary oracle fixtures (`shell_ls`, `shell_cat`, `shell_wc`) fail in isolated Windows `python -I` subprocesses (`FileNotFoundError` / `CalledProcessError` when POSIX binaries absent).

---

## 2. Reproduced Baseline Metrics

| Benchmark / Check | Baseline Value | Artifact / Evidence |
|---|---:|---|
| **Full Pytest Suite** (`NO_PROXY=127.0.0.1,localhost`, 2 deselected) | **`521 passed, 6 skipped, 2 deselected, 1 warning`** (212.74s) | Commit `1d954a7` test run |
| **Repair Oracle (`benchmarks/repair/cases.py`, 23 cases)** | **`23/23` invalid_oracles=0; `20/23` (`87.0%`) oracle-correct** (`3` POSIX-on-Windows failures: `shell_ls`, `shell_cat`, `shell_wc`) | `reports/max_opt/phase0_repair_baseline.json` |
| **Full Self-Scan Runtime (`scan_repository_all_files('codeghost_core')`)** | **`53.19s` for `129` files (`412 ms/file` avg)** (`33` errors, `54` warnings) | Timed in Phase 0 |
| **Single-File `cProfile` (`universal_scanner.py`, 1,911 lines)** | **`5.198s`** (`2.787s` in `_apply_engine_cfg_and_calibration`, `2.041s` in `_propagate_with_summaries`, `1.014s` in `_VarState.copy` x554k calls, 5 separate Python `ast.parse` passes) | Profiled in Phase 0 |
| **Semgrep (`bcee624`, 1,412 pos / 845 neg)** | **`47.1%` recall (`665 TP, 747 FN`)**, `70.3%` file UB, `89.6%` spec (`88 FP`), `88.3%` prec | `reports/performance/external-semgrep-m11.json` |
| **Semgrep Dev Split (`1,161 pos / 630 neg`)** | **`51.0%` recall (`592 TP`)**, `87.9%` spec (`76 FP`), `88.6%` prec | `reports/performance/external-semgrep-m11.json` |
| **Semgrep Held-Out Split (sealed, `251 pos / 215 neg`)** | **`29.1%` recall (`73 TP`)**, **`94.4%` spec (`12 FP`)**, `85.9%` prec | `reports/performance/external-semgrep-m11.json` |
| **CodeQL (`19129901de`, 3,465 pos / 582 neg)** | **`31.7%` recall (`1,099 TP, 2,366 FN`)**, `63.7%` file UB, `74.1%` spec (`151 FP`), `87.9%` prec | `reports/performance/external-codeql-m11.json` |
| **CodeQL Target Categories** | Path Traversal **`44.5%`** (`191/429`), SSRF **`23.3%`** (`138/592`), XXE **`14.2%`** (`19/134`), Python Spec **`47.5%`**, Java **`19.6%`**, JS **`41.0%`**, Go **`12.9%`** | `reports/performance/external-codeql-m11.json` |
| **Self-authored FN Suite (`138 pos / 58 neg`)** | **`91.3%` strict (`126/138`)**, `92.0%` any warning+, **`98.3%` spec (`57/58`)** | `reports/performance/fn-results-m11.json` |
| **ML Risk (`risk_v2.joblib` on `codeghost_core` temporal `n=4,416`)** | **`ROC-AUC = 0.659`**, **`PR-AUC = 0.114`**, **`Recall@20% = 27.3%`**, **`ECE = 0.044`** (outperformed single-repo `v3`/`hgb`/`rf`) | `reports/performance/phase_3_risk_experiments.json` |

---

## 3. Root-Cause Opportunities Identified in Phase 0

1. **Detection Recall Gaps (from Semgrep `dev`-only cluster analysis)**:
   - Python `default-mutable-list` / `default-mutable-dict` (**48 FN, 0 TP** in dev!): likely AST line placement (`def f(...)` vs default line, `list()`/`dict()` calls, or class `__init__`/method signatures) or marker alignment.
   - Python command/process execution (`dangerous-spawn-process`, `dangerous-system-call*`, `subprocess-injection` = **55 dev FNs**): missing `os.spawn*`, `os.exec*`, `posix_spawn`, `pty.spawn`, `asyncio.create_subprocess_*`, and shell-wrapper arrays `subprocess.run(["sh", "-c", ...])`.
   - Java `dangerous-groovy-shell` (**15 dev FNs**), `insecure-trust-manager` (**13 dev FNs**), `tainted-html-string` (**9 dev FNs**), `permissive-cors` (**8 dev FNs**).
   - Python `unescaped-template-extension` / `raw-html-format` / `autoescape` / `secure-set-cookie` (**40+ dev FNs**).
   - C `sscanf` multi-line/format-string (`12 dev FNs`), Go `text/template` (`go-insecure-templates`) + `math/rand` + `tainted-url-host`, PHP WordPress SSRF (`wp-ssrf-audit`) + Laravel SQLi (`laravel-sql-injection`).
   - JS `hardcoded-jwt-secret` (`Buffer.from(...)`, destructured imports, **18 dev FNs**).
2. **Engine Performance Bottlenecks**:
   - Eliminating redundant `ast.parse()` calls per Python file (1 parse shared across checkers), optimizing `_VarState.copy()` & CFG/call lookups inside `interprocedural.py`/`semantics.py`, and adding an incremental content-hash scan cache.
3. **Repair Oracle & Verification**:
   - Expanding Repair Oracle cleanly beyond `23` cases (`40+` diverse security & reliability cases across XSS, Path Traversal, SQLi, SSRF, XXE, Deserialization, Command Injection, Weak Hash/Random, Insecure Cookie, Mutable Default, Division by Zero) and fixing cross-platform command/IO patterns cleanly.
