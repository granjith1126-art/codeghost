# Detection Sprint Status

Completed 2026-12-15 against `main` / `codeghost-v2` (baseline frozen at commit `16d89e9`). All rule and documentation changes were finished before executing the single pre-registered CodeQL benchmark run (no post-CodeQL rule tuning). No Git tag, GitHub release, or PyPI upload was created.

## Implemented in this sprint

- **Shared multi-line provenance helper (`codeghost_core/analysis/provenance.py`)**:
  - Comment-stripped, string-masked source views (`prepare_text`) preserving line offsets and keeping JS/TS `${...}` template expressions active.
  - Balanced multi-line call extraction (`find_calls`) across JS/TS, Java (including generic constructors such as `new ResponseEntity<...>(...)`), and Go.
  - Scope-aware backwards assignment and parameter provenance (`extract_braced_scopes`, `analyze_braced_expr`) tracking `=`, `+=`, `append()`, `String.format`, `fmt.Sprintf`, `StringBuilder`, numeric casts (`int`, `Integer.parseInt`, `strconv.Atoi`, `Number`), and HTML sanitizers (`DOMPurify.sanitize`, `sanitize`, `escapeHtml`, `HtmlUtils.htmlEscape`, `Encode.forHtml`, `StringEscapeUtils.escapeHtml4`, `html.EscapeString`).
  - Python AST SQL provenance helper (`py_find_sql_issues`) resolving multi-line formatted SQL strings and intermediate variables while excluding parameterized calls (`pg8000`, `aiopg`, `psycopg`, `sqlite3`) and `int(...)` casts.
- **Detection rules & false-positive reductions**:
  - **SQL injection**: Spring `@Query`, `JdbcTemplate`/`NamedParameterJdbcTemplate`, `PreparedStatementCreatorFactory`, Hibernate/JPA `createQuery`/`createNativeQuery`, JDBC `Statement`, Apache Turbine (`BasePeer`/`GroupPeer`/`Torque`/`Criteria.CUSTOM`), Go `database/sql`/`*Context`/`sqlx`/`go-pg`/`gorm`/`fmt.Sprintf`, multi-line Python SQL (`pg8000`/`aiopg`/`psycopg`/`sqlalchemy.text`), multi-line JS SQL; reduced FPs on parameterized queries and numeric conversions.
  - **XSS**: React `dangerouslySetInnerHTML` and `.innerHTML =` FP guards (`DOMPurify.sanitize`, `sanitize`, literals), Express `res.send`/`write`/`end`, Handlebars/EJS/Pug/Nunjucks template sinks, jQuery insecure selectors & DOM methods, Java `ResponseEntity` / writer / HTML concatenation, Python `jinja2.Environment` (`autoescape=False` / omitted) & `make_response` / `Markup`, Go `template.HTML`/`JS`/`URL` and HTTP writer HTML formatting.
  - **JWT security (`SECRET_JWT`, `JS_JWT_NONE_ALG`)**: hardcoded signing secrets (`jsonwebtoken`, `express-jwt`, `jose`, PyJWT, JJWT / Auth0 `Algorithm.HMAC*`, Go `SignedString`), unverified `jwt.decode()`, `algorithms=["none"]`, `ignoreExpiration: true`, `verify_signature: False`, `Jwts.parser().parse()`.
  - **Cookies & CORS**: Flask/Django/FastAPI `set_cookie` missing/disabled flags, multi-line Express `res.cookie` / `session`, Java `setSecure(false)`/`setHttpOnly(false)`, Java Servlet/Filter `Access-Control-Allow-Origin` (`*`, `Null`, `*.`, or unvalidated `Origin` header reflection), Express `cors({ origin: true, credentials: true })` and header reflection, Go `Access-Control-Allow-Origin: "*"`, with allowlist guards.
- **Tests**: added `tests/test_provenance.py` (positive, negative, look-alike, and evidence tests) and fixed Windows Python executable resolution in `test_gate.py` / `flaky.py` (`sys.executable` priority over Windows Store `python3` stub).

## Benchmark comparison

### Semgrep rule tests (`semgrep/semgrep-rules` @ `bcee624`, pre-registered split)

| Partition / Metric | Baseline (`v3`) | After (`v4`) | Delta |
|---|---:|---:|---:|
| **Overall mapped** (1,412 pos / 845 neg) | **27.8%** rec (393 TP, 1019 FN) · **89.0%** spec (93 FP) · **80.9%** prec | **45.0%** rec (635 TP, 777 FN) · **91.2%** spec (74 FP) · **89.6%** prec | **+17.2 pp** rec · **+2.2 pp** spec · **-19 FP** |
| **Overall incl. 1,561 unmapped** | 13.2% | 21.4% | +8.2 pp |
| **File-level upper bound** | 55.7% | 68.3% | +12.6 pp |
| **Dev partition** (1,161 pos / 630 neg) | **29.3%** rec (340 TP) · **89.5%** spec (66 FP) | **48.6%** rec (564 TP) · **90.2%** spec (62 FP) | **+19.3 pp** rec · **+0.7 pp** spec |
| **Held-out partition** (251 pos / 215 neg; never inspected or tuned) | **21.1%** rec (53 TP) · **87.4%** spec (27 FP) | **28.3%** rec (71 TP) · **94.4%** spec (12 FP) | **+7.2 pp** rec · **+7.0 pp** spec · **-15 FP** |

Key class shifts (`v3` -> `v4`):
- `sql_injection`: **31.5% -> 78.0%** recall (122 -> 302 TP), **79.2% -> 90.0%** specificity (46 -> 22 FP).
- `xss`: **15.7% -> 40.1%** recall (27 -> 69 TP), **86.9% -> 84.7%** specificity (18 -> 21 FP; regression of -2.2 pp / +3 FP).
- `hardcoded_secret`: **1.9% -> 24.5%** recall (1 -> 13 TP), **100.0%** specificity (0 FP).
- `cors_wildcard`: **7.9% -> 15.8%** recall (3 -> 6 TP), **100.0%** specificity (0 FP).
- `insecure_cookie`: **6.7% -> 13.3%** recall (4 -> 8 TP), **100.0% -> 97.4%** specificity (0 -> 2 FP; regression of -2.6 pp / +2 FP).
- `jwt_none`: **0.0% -> 11.1%** recall (0 -> 1 TP), **100.0%** specificity (0 FP).

Specificity regressions by language (`v3` -> `v4`): `go` 94.0% -> 90.5% (+3 FP), `java` 94.4% -> 92.9% (+2 FP), `javascript` 92.4% -> 90.3% (+3 FP); balanced by reductions in `python` (+23 TN / -23 FP, 88.2% -> 94.0%) and `typescript` (+4 TN / -4 FP, 47.1% -> 70.6%). Zero per-class recall regressions.

### CodeQL query tests (`github/codeql` @ `19129901de`, one-shot run, never tuned)

| Scope | TP | FN | Recall (CI95) | FP | TN | Specificity | Precision |
|---|---:|---:|---|---:|---:|---:|---:|
| **Overall mapped** | 832 | 2,633 | **24.0%** (22.6%–25.5%) | 115 | 467 | **80.2%** | **87.9%** |
| **Go** | 26 | 307 | 7.8% | 4 | 167 | 97.7% | 86.7% |
| **Java** | 142 | 1,092 | 11.5% | 25 | 132 | 84.1% | 85.0% |
| **JavaScript** | 490 | 1,053 | 31.8% | 45 | 150 | 76.9% | 91.6% |
| **Python** | 174 | 181 | 49.0% | 41 | 18 | 30.5% | 80.9% |

- File-level recall upper bound on CodeQL mapped classes: **42.8%**.
- Overall recall including 4,121 unmapped CWE positives (top unmapped: `java/CWE-117` 1,943, `javascript/CWE-400` 174, `javascript/CWE-20` 158, `go/CWE-681` 115): **11.0%**.

## Unresolved gaps

- **Interprocedural & cross-file taint outside Python/OWASP Java**: JS/TS/Go/non-request Java still rely on single-scope provenance (`provenance.py`), missing multi-hop wrapper functions (CodeQL Go 7.8%, Java 11.5%).
- **Low-coverage / zero-recall classes**: XXE (`0/19` Semgrep, `0/134` CodeQL), CWE-117 log injection, ReDoS (`CWE-400`), SSRF (`11.7%` CodeQL), and path traversal (`12.4%` CodeQL).
- **Python negative specificity on CodeQL (`30.5%`, 41 FP / 18 TN)** and **XSS / cookie specificity trade-offs** on Semgrep (`84.7%` / `97.4%`).
- **Scope**: more than half of Semgrep (1,561) and CodeQL (4,121) test sites fall outside CodeGhost's registered rule classes.
