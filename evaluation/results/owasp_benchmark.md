# OWASP BenchmarkJava results

CodeGhost 1.0.0 (rules only, no model), 2740 test cases, scanned in 108 s.

| Category | Vulnerable | Safe | TPR | FPR | Score |
|---|---:|---:|---:|---:|---:|
| cmdi | 126 | 125 | 100.0% | 0.0% | +1.00 |
| crypto | 130 | 116 | 100.0% | 0.0% | +1.00 |
| hash | 129 | 107 | 100.0% | 0.0% | +1.00 |
| ldapi | 27 | 32 | 100.0% | 0.0% | +1.00 |
| pathtraver | 133 | 135 | 100.0% | 0.0% | +1.00 |
| securecookie | 36 | 31 | 100.0% | 0.0% | +1.00 |
| sqli | 272 | 232 | 100.0% | 0.0% | +1.00 |
| trustbound | 83 | 43 | 100.0% | 0.0% | +1.00 |
| weakrand | 218 | 275 | 100.0% | 0.0% | +1.00 |
| xpathi | 15 | 20 | 100.0% | 0.0% | +1.00 |
| xss | 246 | 209 | 100.0% | 0.5% | +1.00 |
| **all** | 1415 | 1325 | 100.0% | 0.1% | **+1.00** |

Score = TPR - FPR (0 is guessing, 1 is perfect). A case is flagged only by a finding of its own category.
