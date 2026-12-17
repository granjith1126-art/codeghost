# Changelog

All notable changes to CodeGhost are documented in this file.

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
