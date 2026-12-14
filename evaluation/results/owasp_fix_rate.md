# Fix rate on OWASP BenchmarkJava (rules only, no model)

`codeghost fix BenchmarkJava --no-model` (benchmark commit 6fa3c60): 1494 findings, **370 fixed and verified** (25%) in 12 min on 2 CPU cores. A fix counts only if the finding is gone, no new finding appeared and the file still compiles as well as before (javac).

| Rule | Found | Fixed | Needs a human | Not fixed |
|---|---:|---:|---:|---:|
| JAVA_XSS_RAW_HTML | 282 | 0 | 0 | 282 |
| JAVA_SQL_INJECTION | 273 | 0 | 0 | 273 |
| JAVA_INSECURE_RANDOMNESS | 218 | 218 | 0 | 0 |
| JAVA_WEAK_CRYPTO | 153 | 113 | 0 | 40 |
| JAVA_PATH_TRAVERSAL | 141 | 0 | 0 | 141 |
| JAVA_WEAK_CIPHER | 131 | 0 | 131 | 0 |
| JAVA_COMMAND_EXEC | 126 | 0 | 0 | 126 |
| JAVA_TRUST_BOUNDARY | 83 | 0 | 83 | 0 |
| JAVA_INSECURE_COOKIE | 36 | 36 | 0 | 0 |
| JAVA_LDAP_INJECTION | 27 | 0 | 27 | 0 |

Rules without a fixer here (SQL/command/path injection, XSS) are left to the local model or a human: a safe fix needs the author's intent (which query, which base folder, which encoder).
