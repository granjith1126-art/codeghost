# Detection against an independently labelled dataset

Executed 2026-12-15 on Linux (2 CPUs), CodeGhost rules only, no model, whole scan pipeline (line rules, language rules, taint analysis).
Runner: `scripts/run_external_benchmark.py`. Mapping written before the first run: `benchmarks/external/mapping.py`. Raw results:
`external-semgrep-v1.json` (first mapping), `external-semgrep-v2.json` (audited mapping, the numbers below).

## What is and is not independent

| Dataset | Labels from | Used while building CodeGhost? | Counts as external? |
|---|---|---|---|
| **Semgrep rule tests** (`semgrep/semgrep-rules`, commit `bcee624`, python, javascript, typescript, java, go, php, c) | Semgrep's authors: `ruleid:` marks a line that must be reported, `ok:` a line that must not | **No.** Never read before this run | **Yes** |
| OWASP BenchmarkJava v1.2 (2,740 Java servlets) | OWASP, `expectedresults-1.2.csv` | **Yes.** The analyzer was tuned while reading it (stated in the README) | **No: development set** |
| Self-authored benchmark (`false-negatives.md`, 138 + 49 held-out + negatives) | The author of the rules | n/a | **No: self-authored** |

OWASP re-run today after this sprint's changes: still 100.0% TPR, 0.0% FPR on all 11 categories (`evaluation/results/owasp_benchmark.md`). That number shows no
regression; it must not be read as accuracy on code the analyzer has not seen.

## Method

- Every `ruleid:`/`ok:` annotation in the test files of the seven languages is a labelled site (the line below the comment). 1,412 positives and 845 negatives map to a class
  CodeGhost has a rule for; **1,561 further positives have no CodeGhost rule class** (for example key sizes, `weak-ssl-version`, CSRF settings, file permissions, many
  correctness/lint rules). They are counted in the "overall" recall below, not hidden.
- Class membership reuses the rule-id sets of the self-authored benchmark (`benchmarks/false_negatives/classes.py`, unchanged).
- A positive is **detected** when a finding of the class is reported on the labelled line or the next two lines (any severity). A negative is a **false positive** when a finding
  of the class (error or warning) is reported there and it is not within the window of a labelled positive of the same class in that file.
- Each file is scanned alone under a neutral name, so path-based context downgrades do not apply.
- Mapping v1 used keyword matching on Semgrep rule ids and pulled in a few unrelated rules (`flask-cache-query-string` as SQL, `attr-mutable-initializer` as a mutable
  default argument, `hashids-with-flask-secret` as a hardcoded secret...). Mapping v2 removes 40 such rule ids (listed in `mapping.py`); I chose them by reading the rule
  ids and what they mean, not by looking at which ones CodeGhost missed. v1 and v2 results are both kept. The headline moves from 25.9% to 27.8%.
- Strict line matching is the primary metric. Because a scanner may report a real bug on a different line than Semgrep marks, a **file-level** figure is added as an upper
  bound: the class was reported anywhere in the file that contains the labelled positive.

## Results (mapping v2)

| Measure | Value |
|---|---|
| Recall on labelled lines, classes CodeGhost has (393 of 1,412) | **27.8%** (95% interval 25.6-30.2) |
| File-level recall (upper bound) | 55.7% |
| Recall counting all 2,973 labelled positives (393 of 2,973) | **13.2%** |
| Specificity on `ok:` lines (752 of 845 not reported) | **89.0%** |
| Precision on labelled sites (393 of 486 reports) | 80.9% (describes this corpus only; unlabelled reports are not counted) |
| Youden index (recall minus false-positive rate) | +0.17 |

By language (strict line matching):

| Language | Positives (mapped) | Detected | Recall (95% interval) | Positives with no CodeGhost class | Specificity |
|---|---|---|---|---|---|
| python | 650 | 271 | 41.7% (38.0-45.5) | 757 | 88.2% |
| typescript | 23 | 6 | 26.1% (12.5-46.5) | 86 | 47.1% |
| php | 95 | 23 | 24.2% (16.7-33.7) | 137 | 78.8% |
| java | 285 | 49 | 17.2% (13.3-22.0) | 188 | 94.4% |
| c | 15 | 2 | 13.3% (3.7-37.9) | 38 | 100% |
| go | 117 | 15 | 12.8% (7.9-20.1) | 112 | 94.0% |
| javascript | 227 | 27 | 11.9% (8.3-16.8) | 243 | 92.4% |

By class (per-rule counts are in the JSON: `per_rule` has tp, fp and precision for every CodeGhost rule, `per_semgrep_rule` has recall for every Semgrep rule):

| Class | Positives | Detected | Recall | File-level upper bound | False positives / negatives | Precision on labelled sites |
|---|---|---|---|---|---|---|
| command_injection | 196 | 93 | 47.4% | 78.6% | 5 / 99 | 94.9% |
| path_traversal | 40 | 19 | 47.5% | 55.0% | 1 / 23 | 95.0% |
| code_injection | 87 | 37 | 42.5% | 46.0% | 7 / 47 | 84.1% |
| deserialization | 44 | 18 | 40.9% | 50.0% | 7 / 25 | 72.0% |
| ssrf | 84 | 27 | 32.1% | 50.0% | 2 / 33 | 93.1% |
| sql_injection | 387 | 122 | 31.5% | 77.0% | 46 / 221 | 72.6% |
| weak_hash | 75 | 23 | 30.7% | 49.3% | 2 / 50 | 92.0% |
| weak_random | 9 | 3 | 33.3% | 33.3% | 0 / 11 | 100% |
| open_redirect | 47 | 10 | 21.3% | 57.4% | 5 / 39 | 66.7% |
| xss | 172 | 27 | 15.7% | 36.6% | 18 / 137 | 60.0% |
| unsafe_memory | 15 | 2 | 13.3% | 20.0% | 0 / 8 | 100% |
| tls_verification_off | 28 | 3 | 10.7% | 21.4% | 0 / 11 | 100% |
| cors_wildcard | 38 | 3 | 7.9% | 28.9% | 0 / 17 | 100% |
| insecure_cookie | 60 | 4 | 6.7% | 13.3% | 0 / 78 | 100% |
| hardcoded_secret | 53 | 1 | 1.9% | 3.8% | 0 / 26 | 100% |
| mutable_default | 48 | 0 | 0% | 100% | n/a | n/a |
| xxe | 19 | 0 | 0% | 0% | 0 / 13 | n/a |
| jwt_none | 9 | 0 | 0% | 0% | 0 / 5 | n/a |
| debug_enabled | 1 | 1 | (n=1) | | | |

## Why the numbers are low (checked on examples, not assumed)

1. **Detected, but at a different line (the gap between 27.8% and 55.7%).** Semgrep marks the sink or the mutation; CodeGhost often reports where the problem starts.
   `JAVA_SQL_INJECTION` fires on the line that builds the tainted `sql` string, while Semgrep marks the later `new PreparedStatementCreatorFactory(sql)`.
   `MUTABLE_DEFAULT_ARG` fires on the `def` line, Semgrep marks the later `default.append(...)` (0 of 48 on the line, 48 of 48 in the file). Neither is clearly wrong,
   but a reviewer of a pull request sees the finding on a different line from the one they would change.
2. **No rule for the pattern.** `jwt.sign(payload, 'hardcoded-secret')` (28 JavaScript cases), `res.addHeader("Access-Control-Allow-Origin", "*")` in a filter,
   a permissive `X509TrustManager`, XXE through Node XML libraries, and framework cookie/CSRF settings produce no finding of any kind (checked by scanning the example files).
3. **Taint stops at the variable.** Go `query := "SELECT ..." + id` followed later by `db.Exec(query)` is reported only at some of the sinks (23 positives, 2 detected).
4. **Python is the strongest** (41.7%) because it has the most rules and a real AST/taint analysis. JavaScript, Go and Java framework APIs (Express, Spring, GORM)
   are covered by regex rules only.
5. **Scope.** More than half of Semgrep's labelled lines (52.5%) are about things CodeGhost does not claim to look for.

False positives to know about: SQL (46 of 221 safe lines reported; mostly string-built queries that are safe because the value is constant), XSS (18 of 137), and
TypeScript (47% specificity on 17 safe lines, a small sample).

## What this changes

- The earlier self-authored benchmark (87.7% recall tuned, 89.7% held-out) measures how well the rules match patterns **I** thought of. On independently written
  tests, recall for the same code is 28% (13% against everything Semgrep labels). Quote the external number, and quote the self-authored one only with its label.
- Priorities for new rules, in the order of labelled positives missed: framework SQL sinks (Java Spring/JDBC/JPA, Go), XSS sinks in templates and responses, hardcoded
  secrets passed as arguments (`jwt.sign`, `hmac`), insecure cookies and CORS in framework APIs, XXE in JS/Java StAX. None of this was changed in this sprint, so the
  numbers above remain a clean "before" for the next one.

## Limitations

- Semgrep's tests were written to exercise Semgrep's own rules, in Semgrep's idiom; they favour taint-tracking tools and are not a sample of real code. They say what is
  missed on those patterns, not how many real bugs are missed.
- Positive and negative lines are not independent samples (several lines per file, similar code), so the intervals are narrower than they should be.
- The class mapping is regex-based on rule ids and imperfect even after the audit; individual classes with small counts (`debug_enabled`, `weak_random`) are noise.
- One external corpus. A second (for example CodeQL's annotated query tests) was not run.
- OWASP BenchmarkJava stays a development set; its 100% / 0% is not a prediction.
