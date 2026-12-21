# CodeGhost — Cycle 2 Maximum-Performance Engineering Report

**Date**: 2026-12-21  
**Repository**: `granjith1126-art/codeghost`  
**Base Commit**: `119a091`  

---

## 1. Executive Summary (Verified Baseline → CodeGhost 2.0 → Cycle 2)

| Benchmark / Suite | Milestone 11 | CodeGhost 2.0 (`119a091`) | Cycle 2 Final | Cycle 2 Precision / Spec / F1 |
|---|---:|---:|---:|---|
| **Semgrep Overall (`1,412` pos / `845` neg)** | 47.1% (`665 TP`) | 52.4% (`740 TP`, `102 FP`) | **53.0% (`748 TP`, `96 FP`)** | **P=88.6%, Spec=88.6%, F1=0.6631, UB=78.0%** |
| **Semgrep `dev` Split (`1,161` pos / `630` neg)** | 51.0% (`592 TP`) | 56.5% (`656 TP`, `86 FP`) | **57.0% (`662 TP`, `80 FP`)** | **P=89.2%, Spec=87.3%, F1=0.6957** |
| **Semgrep `heldout` Split (untouched, `251` pos / `215` neg)** | 29.1% (`73 TP`) | 33.5% (`84 TP`, `16 FP`) | **34.3% (`86 TP`, `16 FP`)** | **P=84.3%, Spec=92.6%, F1=0.4873** |
| **CodeQL Security Suite (untouched, `3,465` pos / `582` neg)** | 31.7% (`1,099 TP`) | 32.1% (`1,113 TP`, `151 FP`) | **32.9% (`1,139 TP`, `148 FP`)** | **P=88.5%, Spec=74.6%, F1=0.4794, UB=64.4%** |
| **CodeQL XXE (`CWE-611`, `134` pos / `8` neg)** | 14.2% (`19 TP`) | 14.7% (`19 TP`) | **38.8% (`52 TP`, `2 FP`)** | **P=96.3%, Spec=75.0%, F1=0.5532, UB=65.7%** |
| **FN Suite Main (`138` pos / `58` neg)** | 91.3% (`126/138`) | 91.3% (`126/138`) | **91.3% strict (`126/138`) / 92.0% any** | **Spec=98.3% (`57/58`)** |
| **FN Suite Held-Out (`39` pos / `10` neg)** | — | — | **94.9% strict (`37/39`) / 97.4% any** | **Spec=100.0% (`10/10`)** |
| **Real-World Repair + Abstention (`24` cases + `3` adversarial)** | — | — | **16/18 (`88.9%`) fixable, 16/16 (`100%`) verified** | **Tests 5/5 (`100%`), Reg 0.0%, Abstain 6/6 (`100%`)** |

---

## 2. Engineering Changes Implemented

1. **String-Literal Masking & Exact Guard Scoping (`codeghost_core/engine/semantics.py`, `interprocedural.py`)**
   - Added `_mask_plain_strings(expr)` inside `_eval_expr_taint` so SQL column identifiers inside string literals (e.g., `"INSERT INTO person (name) ..."` when an unrelated request variable `name` is tainted) do not falsely taint pure literal expressions, while keeping Python `f"{...}"` and JS `` `${...}` `` active.
   - Updated `_apply_guards` and `_eval_expr_taint` to retain dotted branch guards (e.g. `ALLOWED_HOSTS.includes(req.query.next)`) specifically on the guarded expression without over-clearing sibling fields.
   - Extended `_is_safe_parameterized_sql` to recognize keyword bound parameters (`call.kw_args`, e.g. SQLAlchemy `execute(stmt, name=name)`) and recognized AWS Lambda `lambda_handler(event, context)` entry taint.

2. **SSRF, XXE, Open Redirect, XSS & Import-Alias Analysis (`provenance.py`, `vuln_intel.py`, `py_security.py`, `langrules.py`, `langrules_ext.py`, `taint.py`, `ast_ir.py`, `java_taint.py`, `universal_scanner.py`)**
   - **SSRF (`CWE-918`)**: Added RFC 3986 authority-invariant helper `is_safe_fixed_ssrf_url` (`https?://host[:port]/...`) so fixed-host API calls (e.g. `"https://api.example.com/v1/" + id`) do not trigger SSRF false positives, added Go `http.Client` receiver tracking (`client.Get/Post/Do` + `mux.Vars`/`chi.URLParam`), added Python host-position URL interpolation (`f"http://{host}/..."`) in `py_security.py`, and brought `JAVA_SSRF_URL` / `JAVA_OPEN_REDIRECT` under `_JAVA_TAINT_LEGACY` suppression when `java_taint` confirms request flow.
   - **XXE (`CWE-611`)**: Tracked unhardened Java XML parser variables (`DocumentBuilder`, `SAXParser`, `XMLReader`, `SAXBuilder`, `SAXReader`, `Unmarshaller`, `Transformer`, `Validator`) to their `.parse()` / `.read()` / `.build()` / `.unmarshal()` / `.transform()` sink lines in `vuln_intel.py`, plus Go `libxml2` `XMLParseNoEnt` sink tracking and scoped Python `resolve_entities=False` / `defuse_stdlib` checks in `py_security.py`. CodeQL XXE recall rose **14.7% → 38.8%** (`19 → 52 TP`, `96.3%` precision).
   - **Open Redirect (`CWE-601`)**: Added `is_safe_fixed_redirect` (leading single-slash non-protocol-relative paths like `"/users/" + id` and `getContextPath() + "/..."`), scoped `TAINT_OPEN_REDIRECT` in `vuln_intel.py` via expression provenance, and guarded regex `JS_OPEN_REDIRECT` in `langrules.py`.
   - **JS Command Injection & Reflected XSS (`langrules.py`)**: Prevented regex `.exec(str)` calls from triggering `JS_COMMAND_INJECTION`, skipped non-HTML `res.send({ ... })` / `JSON.stringify(...)` / `text/plain` / `application/json` responses in `JS_REFLECTED_XSS`, added Node `vm` code execution detection (`vm.runInNewContext`), and resolved module-level JWT secret constants.
   - **Python Import Aliases (`taint.py`, `ast_ir.py`)**: Resolved `from X import y [as z]` and `import X as z` across both single-file `taint.py` and unified `ast_ir.py` (`from requests import get; get(url)`).
   - **Java XSS (`langrules_ext.py`)**: Allowed confirmed request-input writes on HTTP response writers without requiring literal HTML tags in the concatenation expression.

3. **Autonomous Repair Defects Fixed & Real-World Repair Evaluation (`repair_pipeline.py`, `langfix.py`, `vuln_intel.py`, `benchmarks/repair/real_world_cases.py`, `scripts/eval_real_world_repair.py`)**
   - Fixed `_collect_sql` in `repair_pipeline.py` where Python `%s` queries (`"SELECT ... '%s'" % email`) fell through into `conn.execute('?', ...)`; implemented proper `%s`/`%d` parameterization and strict refusal on unhandled `ast.Mod` shapes.
   - Fixed `EXPRESS_INSECURE_COOKIE` in `langfix.py` so both `httpOnly: false` and `secure: false` flags on the same line are remediated together instead of short-circuiting with `or`.
   - Scoped `NOSQL_INJECTION` on `JSON.parse(req...)` in `vuln_intel.py` to files that actually perform Mongo/NoSQL operations so converting `eval(req.query.expr)` to `JSON.parse(req.query.expr)` is not misclassified as NoSQL injection.

---

## 3. Exact External Benchmark Breakdown (`Cycle 2 Final`)

### 3.1 Semgrep (`bcee624`, `reports/validation/external-semgrep-cycle2-final.json`)
- **Overall Mapped**: `TP=748, FN=664, FP=96, TN=749 | P=0.8863, R=0.5297 (95% CI [0.504, 0.556]), Spec=0.8864, F1=0.6631, File UB=0.780`
- **Dev Split**: `TP=662, FN=499, FP=80, TN=550 | P=0.8922, R=0.5702, Spec=0.8730, F1=0.6957`
- **Held-Out Split (untouched)**: `TP=86, FN=165, FP=16, TN=199 | P=0.8431, R=0.3426, Spec=0.9256, F1=0.4873`

| Language | TP | FN | FP | TN | Precision | Recall | Specificity | F1 | File UB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `python` | 341 | 309 | 24 | 375 | 0.9342 | 0.5246 | 0.9398 | 0.6719 | 0.798 |
| `java` | 189 | 96 | 11 | 115 | 0.9450 | 0.6632 | 0.9127 | 0.7794 | 0.856 |
| `javascript` | 113 | 114 | 26 | 119 | 0.8129 | 0.4978 | 0.8207 | 0.6175 | 0.718 |
| `go` | 62 | 55 | 14 | 70 | 0.8158 | 0.5299 | 0.8333 | 0.6425 | 0.744 |
| `php` | 35 | 60 | 16 | 50 | 0.6863 | 0.3684 | 0.7576 | 0.4795 | 0.779 |
| `typescript` | 6 | 17 | 5 | 12 | 0.5455 | 0.2609 | 0.7059 | 0.3529 | 0.522 |
| `c` | 2 | 13 | 0 | 8 | 1.0000 | 0.1333 | 1.0000 | 0.2353 | 0.200 |

| Category / Class | TP | FN | FP | TN | Precision | Recall | Specificity | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `sql_injection` | 309 | 78 | 25 | 196 | 0.9251 | 0.7984 | 0.8869 | 0.8571 |
| `command_injection` | 125 | 71 | 9 | 90 | 0.9328 | 0.6378 | 0.9091 | 0.7576 |
| `xss` | 79 | 93 | 20 | 117 | 0.7980 | 0.4593 | 0.8540 | 0.5830 |
| `code_injection` | 50 | 37 | 8 | 39 | 0.8621 | 0.5747 | 0.8298 | 0.6897 |
| `ssrf` | 42 | 42 | 5 | 28 | 0.8936 | 0.5000 | 0.8485 | 0.6412 |
| `path_traversal` | 26 | 14 | 4 | 19 | 0.8667 | 0.6500 | 0.8261 | 0.7429 |
| `weak_hash` | 25 | 50 | 2 | 48 | 0.9259 | 0.3333 | 0.9600 | 0.4902 |
| `open_redirect` | 21 | 26 | 12 | 27 | 0.6364 | 0.4468 | 0.6923 | 0.5250 |
| `deserialization` | 20 | 24 | 5 | 20 | 0.8000 | 0.4545 | 0.8000 | 0.5797 |
| `tls_verification_off` | 13 | 15 | 0 | 11 | 1.0000 | 0.4643 | 1.0000 | 0.6341 |
| `hardcoded_secret` | 13 | 40 | 0 | 26 | 1.0000 | 0.2453 | 1.0000 | 0.3939 |
| `insecure_cookie` | 8 | 52 | 2 | 76 | 0.8000 | 0.1333 | 0.9744 | 0.2286 |
| `cors_wildcard` | 6 | 32 | 0 | 17 | 1.0000 | 0.1579 | 1.0000 | 0.2727 |
| `xxe` | 4 | 15 | 2 | 11 | 0.6667 | 0.2105 | 0.8462 | 0.3200 |
| `weak_random` | 3 | 6 | 2 | 9 | 0.6000 | 0.3333 | 0.8182 | 0.4286 |
| `unsafe_memory` | 2 | 13 | 0 | 8 | 1.0000 | 0.1333 | 1.0000 | 0.2353 |
| `jwt_none` | 1 | 8 | 0 | 5 | 1.0000 | 0.1111 | 1.0000 | 0.2000 |
| `debug_enabled` | 1 | 0 | 0 | 2 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| `mutable_default` | 0 | 48 | 0 | 0 | 0.0000 | 0.0000 | — | 0.0000 |

### 3.2 CodeQL (`19129901de`, untouched, `reports/validation/external-codeql-cycle2-final.json`)
- **Overall Mapped**: `TP=1139, FN=2326, FP=148, TN=434 | P=0.8850, R=0.3287 (95% CI [0.313, 0.345]), Spec=0.7457, F1=0.4794, File UB=0.644`

| Language | TP | FN | FP | TN | Precision | Recall | Specificity | F1 | File UB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `javascript` | 633 | 910 | 71 | 124 | 0.8991 | 0.4102 | 0.6359 | 0.5634 | 0.703 |
| `java` | 285 | 949 | 34 | 123 | 0.8934 | 0.2310 | 0.7834 | 0.3670 | 0.649 |
| `python` | 180 | 175 | 31 | 28 | 0.8531 | 0.5070 | 0.4746 | 0.6360 | 0.710 |
| `go` | 41 | 292 | 12 | 159 | 0.7736 | 0.1231 | 0.9298 | 0.2124 | 0.276 |

| CWE / Class | TP | FN | FP | TN | Precision | Recall | Specificity | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `xss` (`CWE-79`) | 203 | 215 | 40 | 34 | 0.8354 | 0.4856 | 0.4595 | 0.6142 |
| `command_injection` (`CWE-78`) | 191 | 246 | 30 | 35 | 0.8643 | 0.4371 | 0.5385 | 0.5805 |
| `path_traversal` (`CWE-22`) | 190 | 239 | 24 | 53 | 0.8879 | 0.4429 | 0.6883 | 0.5910 |
| `ssrf` (`CWE-918`) | 134 | 458 | 14 | 11 | 0.9054 | 0.2264 | 0.4400 | 0.3622 |
| `hardcoded_secret` (`CWE-798`) | 93 | 102 | 0 | 26 | 1.0000 | 0.4769 | 1.0000 | 0.6458 |
| `open_redirect` (`CWE-601`) | 89 | 178 | 26 | 47 | 0.7739 | 0.3333 | 0.6438 | 0.4660 |
| `code_injection` (`CWE-94/95`) | 56 | 142 | 0 | 7 | 1.0000 | 0.2828 | 1.0000 | 0.4409 |
| `xxe` (`CWE-611`) | 52 | 82 | 2 | 6 | 0.9630 | 0.3881 | 0.7500 | 0.5532 |
| `sql_injection` (`CWE-89`) | 38 | 274 | 2 | 47 | 0.9500 | 0.1218 | 0.9592 | 0.2159 |
| `weak_hash` (`CWE-327/328`) | 22 | 170 | 0 | 78 | 1.0000 | 0.1146 | 1.0000 | 0.2056 |
| `weak_random` (`CWE-338`) | 20 | 13 | 1 | 3 | 0.9524 | 0.6061 | 0.7500 | 0.7407 |
| `deserialization` (`CWE-502`) | 17 | 90 | 1 | 29 | 0.9444 | 0.1589 | 0.9667 | 0.2720 |
| `tls_verification_off` (`CWE-295`) | 16 | 38 | 7 | 20 | 0.6957 | 0.2963 | 0.7407 | 0.4156 |
| `insecure_cookie` (`CWE-614/1004`) | 7 | 59 | 0 | 27 | 1.0000 | 0.1061 | 1.0000 | 0.1918 |
| `jwt_none` (`CWE-347`) | 6 | 7 | 0 | 2 | 1.0000 | 0.4615 | 1.0000 | 0.6316 |
| `cors_wildcard` (`CWE-942`) | 5 | 13 | 1 | 9 | 0.8333 | 0.2778 | 0.9000 | 0.4167 |

---

## 4. Real-World Repair & Abstention Evaluation (`reports/validation/repair-real-world.json`)

- **Suite**: 24 scenarios (`benchmarks/repair/real_world_cases.py`, 18 fixable multi-language tasks + 6 abstain/stale/manual-only tasks) + 3 adversarial `VerificationEngine` checks (`scripts/eval_real_world_repair.py`).
- **Results**:
  - Verified fixes: **16 / 18** (`py_open_redirect` and partial Java string-return `java_sqli_stmt` cleanly refused as `UNFIXABLE`)
  - Patch correctness (security + functional oracles): **16 / 16 verified (100.0%)**, **16 / 18 overall (88.9%)**
  - Functional unit test pass rate (`pytest`): **5 / 5 (100.0%)**
  - Regression rate: **0 / 16 verified (0.0%)**
  - Original repository untouched: **24 / 24 (100.0%)**
  - Abstention accuracy (`ABSTAINED` / `UNFIXABLE` / `REJECTED` with zero false fixes): **6 / 6 (100.0%)**
  - Adversarial verifier rejections: **3 / 3** (`reject_introduced_vuln`, `reject_syntax_error`, `reject_test_regression`)

---

## 5. Honest Remaining Limitations

1. **CodeQL SSRF Specificity (`44.0%`, `14 FP / 11 TN`) & Multi-File Tests**: Negative denominator is small (`n=25`) and includes cross-helper validation wrappers outside single-file visibility.
2. **CodeQL SQLi (`12.2%`, `33.0%` UB)**: Many CodeQL Python/Java/Go ORM and builder sinks use multi-file wrapper APIs not yet modeled.
3. **`mutable_default` (`0/48`)**: CodeGhost emits `MUTABLE_DEFAULT_ARG` on the `def` signature line (`57` findings on the dev test files), while Semgrep's rule tags mutation lines inside the function body outside `WINDOW = (0, 2)`. We preserved semantic signature-line reporting rather than shifting rule lines for benchmark alignment.
4. **Windows Local Model & POSIX Repair Binaries**: `3` legacy `cases.py` repair tests (`shell_ls`, `shell_cat`, `shell_wc`) execute POSIX utilities absent on Windows; CI Linux runner covers full cross-OS parity.

---

## 6. Final Verification & Packaging (`2026-12-21`)
- **Full Pytest Suite**: `.\.venv\Scripts\python -m pytest tests -q --deselect tests/test_e2e_full_pipeline.py::test_cli_mode_scan_execution --deselect tests/test_retriever.py::test_real_bge_embedding_and_retrieval` → **`528 passed, 6 skipped, 2 deselected, 1 warning in 215.45s`** (with `NO_PROXY=127.0.0.1,localhost`).
- **Wheel Build & Clean-Venv Install Smoke (`install-matrix.yml` parity)**: `pip wheel --no-deps -w dist .` (`codeghost-1.0.0-py3-none-any.whl`) installed into a fresh temporary venv → `scripts/install_smoke.py` passed **`14/14`** checks (`all passed`).
- **Repair Oracle Baseline (`scripts/run_repair_benchmark.py --validate-oracles`)**: `invalid oracles: 0` across all `23` original cases.
