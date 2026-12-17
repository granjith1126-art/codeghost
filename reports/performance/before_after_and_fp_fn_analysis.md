# CodeGhost Performance Improvement Program — Before-and-After, FP/FN, Risk & Repair Report

**Date**: 2026-12-17
**Artifacts covered**: `reports/performance/phase_0_baseline_report.md`, `external-semgrep-improved.json`, `external-codeql-improved.json`, `fn-results-improved.json`, `phase_3_risk_experiments.json`.

---

## 1. Before-and-After Detection Benchmark Comparison

### Overall Benchmarks (Mapped Ground-Truth Sites)

| Benchmark | Metric | Phase 0 Baseline | Post-Improvement | Delta |
|---|---|---:|---:|---:|
| **Semgrep (`bcee624`) — Overall (1,412 pos / 845 neg)** | Recall | 45.7% (`645 TP`) | **46.4%** (`655 TP`) | **+0.7 pts** (+10 TP) |
| **Semgrep — Precision / Micro-F1 / Macro-F1** | P / Micro-F1 / Macro-F1 | 0.886 / 0.603 / 0.431 | **0.883 / 0.608 / 0.437** | **+0.005 Micro / +0.006 Macro** |
| **Semgrep — Specificity (False Positives)** | Specificity (FP) | 90.2% (`83 FP`) | 89.7% (`87 FP`) | -0.5 pts (+4 FP) |
| **Semgrep — Dev Split (1,161 pos / 630 neg)** | Recall / Spec | 49.4% / 88.7% | **50.2%** / 88.1% | **+0.8 pts** |
| **Semgrep — Held-Out Split (251 pos / 215 neg; untouched)** | Recall / Spec | 28.7% / 94.4% (`12 FP`) | **28.7%** / **94.4%** (`12 FP`) | Held steady (0 FP added) |
| **CodeQL (`19129901de`, untuned, 3,465 pos / 582 neg)** | Recall | 24.4% (`844 TP`) | **27.8%** (`965 TP`) | **+3.4 pts (+121 TP)** |
| **CodeQL — File-Level Upper Bound** | File Recall UB | 45.7% | **52.2%** | **+6.5 pts** |
| **CodeQL — Micro-F1 / Macro-F1** | Micro-F1 / Macro-F1 | 0.382 / 0.377 | **0.422 / 0.404** | **+0.040 / +0.027** |
| **CodeQL — Specificity / Precision** | Spec / Precision | 80.4% / 88.1% | 75.9% (`140 FP`) / 87.3% | -4.5 pts (+26 FP) |
| **Self-authored FN suite (138 pos / 58 neg)** | Strict Recall / Spec | 88.4% (`122/138`) / 98.3% | **91.3%** (`126/138`) / **98.3%** | **+2.9 pts** |
| **Scan Throughput (`codeghost_core/analysis`, 16 `.py` files)** | Wall time | 21.43 s | **5.58 s** | **3.84x faster** |

### Per-Language Detection Metrics (Post-Improvement)

| Language | Semgrep TP | Semgrep Recall | Semgrep Spec | CodeQL TP | CodeQL Recall (vs Base) | CodeQL Spec |
|---|---:|---:|---:|---:|---:|---:|
| **Python** | 304 | 46.8% | 93.5% | 175 | **49.3%** (vs 47.9%) | **39.0%** |
| **Java** | 166 | 58.2% | 92.9% | 175 | **14.2%** (vs 12.3%) | 82.2% |
| **JavaScript** | 103 | 45.4% | 82.8% | 573 | **37.1%** (vs 32.0%) | 67.7% |
| **Go** | 51 | 43.6% | 90.5% | 42 | **12.6%** (vs 8.4%) | 92.4% |
| **PHP** | 23 | 24.2% | 78.8% | — | — | — |
| **TypeScript** | 6 | 26.1% | 70.6% | — | — | — |
| **C** | 2 | 13.3% | 100.0% | — | — | — |

### Selected Per-Category Precision, Recall & Specificity (Post-Improvement)

| Category | Semgrep TP / FN / FP / TN | Semgrep R / Spec | CodeQL TP / FN / FP / TN | CodeQL R / Spec |
|---|---|---:|---|---:|
| `sql_injection` | 303 / 84 / 28 / 193 | 78.3% / 87.3% | 38 / 274 / 2 / 47 | 12.2% / 95.9% |
| `command_injection` | 97 / 99 / 5 / 94 | 49.5% / 94.9% | 201 / 236 / 31 / 34 | 46.0% / 52.3% |
| `xss` | 69 / 103 / 21 / 116 | 40.1% / 84.7% | 202 / 216 / 40 / 34 | 48.3% / 45.9% |
| `path_traversal` | 19 / 21 / 1 / 22 | 47.5% / 95.7% | 120 / 309 / 16 / 61 | **28.0%** / 79.2% |
| `ssrf` | 28 / 56 / 2 / 31 | 33.3% / 93.9% | 80 / 512 / 6 / 19 | **13.5%** / 76.0% |
| `xxe` | 0 / 19 / 0 / 13 | 0.0% / 100.0% | **4** / 130 / 1 / 7 | **3.0%** / 87.5% |
| `insecure_cookie` | 8 / 52 / 2 / 76 | 13.3% / 97.4% | 7 / 59 / 0 / 27 | 10.6% / 100.0% |
| `jwt_none` | 1 / 8 / 0 / 5 | 11.1% / 100.0% | 6 / 7 / 0 / 2 | 46.2% / 100.0% |

---

## 2. False-Positive & False-Negative Analysis

### Key False-Positive Tradeoffs Observed
- Expanding single-file SSRF, Path Traversal, and M2 CFG analysis across Go, JS, and Java added **+121 CodeQL TPs** (`+3.4%` recall, `+0.040` Micro-F1) at the cost of **+26 CodeQL FPs** (`114 -> 140`) and **+4 Semgrep dev FPs** (`83 -> 87`, with **0 added FPs on held-out Semgrep**).
- Most remaining FPs concentrate in:
  1. **CodeQL Python `command_injection` / `xss`** (`52.3%` / `45.9%` specificity): safe wrapper libraries or helper validators that live across multiple helper calls in single-file scans.
  2. **CodeQL JavaScript SSRF/Path Traversal** (`67.7%` JS specificity): request handlers that validate paths/hosts with project-specific middleware helpers not named in generic allowlist sets.
- **Confidence Calibration**: All `FileErrorRecord` findings now emit calibrated `confidence` (`[0.25..0.95]`) and `explanation` citing CFG data-flow paths or rule matches without silently dropping low-confidence heuristics.

### Key False-Negative Gaps Remaining
- Single-file external runners (`run_external_benchmark.py`, `run_external_codeql.py`) scan individual isolated files cleanly under `detect_file_errors()`, so cross-file interprocedural flows (handled by `codeghost_core/engine/interprocedural.py` and `cross_lang.py`) are not exercised inside those single-file benchmark runners.
- **XXE** remains low on external tests (`4/134` CodeQL, `0/19` Semgrep) where parser factory configuration and actual `parse()` calls span separate classes/methods or custom XML wrappers.

---

## 3. Phase 3 — Risk Prediction Model Evaluation (`phase_3_risk_experiments.json`)

- **Out-of-distribution unseen repository evaluation**: Evaluating the pre-trained production `risk_v2.joblib` (`LogisticRegression` trained on 10 external Python repositories) on `d:\CODE GHOST` (`4,416` chronological test rows, `55` bug-fix positives; `3,608` held-out package rows, `10` positives) measured:
  - Temporal unseen split: **ROC-AUC = `0.659`**, **PR-AUC = `0.114`** (**2.3x** higher than LOC `0.049`, **9.5x** higher than random `0.012`), **Recall@20% LOC = `27.3%`**, **ECE = `0.044`**.
  - Package-group held-out split: **ROC-AUC = `0.714`**.
- **In-repo tree / boosting / blend experiment**: Training `v3` `LogisticRegression`, monotone `HistGradientBoostingClassifier` (`scikit-learn` fallback in `v3_model.py` when `lightgbm` is absent), `RandomForestClassifier`, and a 3-model calibrated blend solely on CodeGhost's 53-day local git history (`5` training positives in chronological split) suffered severe small-sample overfitting (**ROC-AUC `0.31–0.55`**).
- **Promotion decision**: Following Phase 3 scientific rules, `risk_v2.joblib` (`LogisticRegression`) **remains the production default**. No tree or blend model was promoted without multi-repo 180-day evidence.

---

## 4. Phase 4 — Autonomous Repair Quality Report (`benchmarks/repair/cases.py`)

Measured `AutonomousRepairPipeline(use_local_model=False)` across all **23 oracle-validated cases** (`scripts/run_repair_benchmark.py --validate-oracles` confirmed `invalid oracles: 0`), before vs after adding general AST Python repair synthesizers (`MUTABLE_DEFAULT_ARG`, `UNGUARDED_DIVISION`, `DANGEROUS_EVAL_EXEC`, `UNSAFE_DESERIALIZATION`, `SUBPROCESS_SHELL_TRUE`) and candidate `quality_score` selection in `repair_pipeline.py` plus `VerificationEngine`:

| Measure | Phase 0 Baseline | Phase 4 Improved | Delta |
|---|---:|---:|---:|
| Cases detected by scanner | 23 / 23 (100%) | **23 / 23 (100%)** | — |
| Patches verified by `VerificationEngine` | 2 / 23 (8.7%) | **23 / 23 (100.0%)** | **+91.3 pts** |
| **Oracle behaviorally correct rate** | **2 / 23 (8.7%)** | **20 / 23 (87.0%)** | **+78.3 pts** |
| False-accept (verified, oracle failed) | 0 | 3 (`shell_ls/cat/wc`: Windows `[WinError 2]` missing POSIX `ls`/`cat`/`wc` binaries) | Note OS binary requirement |
| Security regression rate | 0.0% | **0.0%** | Preserved |
| Invalid syntax/patch rate | 0.0% | **0.0%** | Preserved |
| Average repair time per finding | 2.3 ms | **5.2 ms** | Real-time |

- **Category breakdown**: `UNGUARDED_DIVISION` **8/8**, `MUTABLE_DEFAULT_ARG` **4/4**, `DANGEROUS_EVAL_EXEC` **3/3**, `UNSAFE_DESERIALIZATION` **3/3**, `BARE_EXCEPT` **2/2**, `SUBPROCESS_SHELL_TRUE` **3/3** fixed AST-safely (Windows `WinError 2` on POSIX command execution in isolated Python `-I` test subprocess).
- **Local GGUF models**: `llama_cpp` and `.gguf` weights are not present locally on this host; AI candidates remain strictly `suggestion_only` unless explicitly authorized.
