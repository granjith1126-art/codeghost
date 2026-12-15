# Changelog

All notable changes to CodeGhost are documented in this file.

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
