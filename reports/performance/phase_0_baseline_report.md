# Phase 0 — Complete Baseline Performance Report

**Date**: 2026-12-17
**Repository**: `granjith1126-art/codeghost` (branch `codeghost-v2` / `main` at `7a80485`)
**Environment**: Windows, Python 3.12 (`.venv`), `scikit-learn` + `scipy` + `qdrant_client` + `fastembed` installed (`lightgbm`, `xgboost`, `catboost`, `torch`, `llama_cpp` not installed; no local `.gguf` weights, `../clones`, or `BenchmarkJava` checkout present).

---

## 1. Test Suite Baseline
- Command: `pytest tests -q --deselect tests/test_e2e_full_pipeline.py::test_cli_mode_scan_execution --deselect tests/test_retriever.py::test_real_bge_embedding_and_retrieval` (with `NO_PROXY=127.0.0.1,localhost`)
- Result: **505 passed, 6 skipped, 2 deselected** (1 `PytestCollectionWarning` on `TestFailure` in `codeghost_core/healing/runner.py`).
- `scripts/install_smoke.py .\.venv\Scripts\codeghost.exe`: **14 / 14 passed**.

---

## 2. Reproducible Detection Benchmarks (Baseline Before Improvement Program)

| Dataset | Precision | Recall | FPR | FNR | Micro-F1 | Macro-F1 | Notes |
|---|---:|---:|---:|---:|---:|---:|---|
| **Semgrep (`bcee624`) — Overall Mapped (1,412 pos / 845 neg)** | **0.886** | **0.457** | **0.098** | **0.543** | **0.603** | **0.431** | `645 TP / 767 FN / 83 FP / 762 TN`; dev `49.4%` recall, held-out `28.7%` recall / `94.4%` spec |
| **CodeQL (`19129901de`, untuned, 3,465 mapped pos / 582 neg)** | **0.881** | **0.244** | **0.196** | **0.756** | **0.382** | **0.377** | `844 TP / 2621 FN / 114 FP / 468 TN`; Python spec `0.390` (FPR `0.610`); XXE `0/134` |
| **Self-authored FN suite (138 pos / 58 neg)** | **0.992** | **0.884** | **0.017** | **0.116** | **0.935** | — | `122/138` strict (`126/138` = `91.3%` any warning+), `57/58` negative specificity (`98.3%`); optimistic (author-written) |
| **OWASP BenchmarkJava v1.2** | *(not re-run)* | — | — | — | — | — | `BenchmarkJava` checkout absent locally; historical JSON (`evaluation/results/owasp_benchmark.json`) records dev-tuned `100.0% TPR / 0.0% FPR`, treated strictly as unverified dev artifact |

### Key Detection Root Causes Identified
1. **Engine integration gap**: `codeghost_core/engine/` (M2 AST/CFG/predicate-guard IR) is NOT yet wired into `universal_scanner.detect_file_errors()`.
2. **XXE (`0 / 134` on CodeQL, `0 / 19` on Semgrep)**: Single-file checks miss `DocumentBuilderFactory`/`SAXParserFactory`/`XMLInputFactory`/`SchemaFactory`/`TransformerFactory` multi-line factories without `setFeature`/`XMLConstants.FEATURE_SECURE_PROCESSING`, Python stdlib `xml.etree.ElementTree` / `xml.sax` / `xml.dom` / `lxml.etree` parsers on dynamic input without `defusedxml`, and Node XML parsers.
3. **SSRF & Path Traversal**: Low multi-language recall in JS (`fetch`/`axios`/`http.get` from request), Go (`http.Get`/`http.NewRequest`, `filepath.Join` without `strings.HasPrefix` containment), Java (`new URL(...)`, `Files.read*`, `Paths.get`), and Python (`send_file` / `open` without `abspath`/`commonpath` guards).
4. **Python Specificity (`39.0%` on CodeQL)**: Missing safe-pattern guards on `taint.py`, `py_security.py`, and `universal_scanner.py` (`resolve`/`commonpath` path guards, `startswith` prefix validation, `CSafeLoader`/`BaseLoader`, constant/quoted sub-expressions, `re.match`/`re.fullmatch` early exits).
5. **C/C++ and Rust depth**: Shallow regex rules compared to AST/Tree-sitter checks for Rust `Command`, `unsafe` raw pointers, format-string SQLi, and C/C++ buffer/format-string/allocation bugs.

---

## 3. Risk Prediction Baseline (`reports/risk_v2/results.json`)
- **Verified artifact (multi-repo clones absent locally; not re-run from raw clones in Phase 0)**:
  - Temporal split (`n = 64,496`, `754` positives across 10 Python repos):
    - `logistic_regression`: **ROC-AUC = 0.779**, **PR-AUC = 0.062**, **Precision@10% = 5.2%**, **Recall@20% LOC = 32.2%**
    - `random_forest`: ROC-AUC = `0.763`, PR-AUC = `0.069`, Recall@20% = `28.2%`
    - `gradient_boosting`: ROC-AUC = `0.737`, PR-AUC = `0.048`, Recall@20% = `23.1%`
    - Leave-one-repo-out mean ROC-AUC: **`0.740`**, Recall@20% LOC: **`38.5%`**
- **Action needed in Phase 3**: Add chronological + repo-held-out evaluation harness (`codeghost_core/risk/experiment_v4.py`) evaluating calibrated Logistic Regression, `HistGradientBoostingClassifier` / RandomForest / ExtraTrees + monotone percentile features & soft-voting ensembles directly on reproducible git-mined multi-repo function snapshots (including the current repository + local test/fixture repos).

---

## 4. Autonomous Repair Baseline (`benchmarks/repair/cases.py`)
- Validated oracle suite (`scripts/run_repair_benchmark.py --validate-oracles`): **23 / 23 valid oracle cases** (`invalid oracles: 0`).
- Measured deterministic `AutonomousRepairPipeline(use_local_model=False)` across all 23 cases:
  - **Detected**: `23 / 23` (`100.0%`)
  - **Fixed & verified**: **`2 / 23` (`8.7%`)**
  - **Oracle-correct**: **`2 / 2` (`100.0%` of fixed; `8.7%` overall)**
  - **False-accept rate**: `0` (`0%`)
  - **Regression rate**: `0` (`0%`)
  - **Average repair time**: `2.3 ms` per case
- **Root cause of 2/23 repair rate**: Existing deterministic rules in `findings_fix.py` abstain on `MUTABLE_DEFAULT_ARG`, `DANGEROUS_EVAL_EXEC`, `UNSAFE_DESERIALIZATION`, `UNGUARDED_DIVISION`, `SUBPROCESS_SHELL_TRUE` list tokenization, and `BARE_EXCEPT` when no GGUF model is loaded, even when safe, semantics-preserving AST transforms exist!

---

## 5. Runtime & Memory Baseline
- Command: `scan_repository_all_files(Path('codeghost_core/analysis'))` measured with `K32GetProcessMemoryInfo`:
  - Files scanned: `16` (all `.py`)
  - Wall time: **`21.43 s`** (`~1.34 s / file` — slow because repeated scanner / Tree-sitter / feature extraction overhead runs per file!)
  - Peak RSS WorkingSet: **`60.5 MB`** (Current RSS `57.0 MB`)
  - Semgrep benchmark (`~2,257` labelled sites across 7 languages): **`18 s`**
  - CodeQL benchmark (`~4,047` mapped labelled sites + unmapped across 4 languages): **`27 s`**
