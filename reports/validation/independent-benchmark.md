# Independent detection benchmark (held-out data)

Date: 2026-12-21. CodeGhost 1.0.0, rules only, no model, scan only. Scorer and mappings: `evaluation/independent_benchmark.py`,
mapping v1, committed in 1f3c7f5 **before** CodeGhost was run on any held-out case. The only change after that is a PrimeVul
pairing fix (275202f) made after the first PrimeVul run stopped with an error before scanning anything.

## What makes this independent

- None of these datasets was used to write or tune CodeGhost. (OWASP Benchmark **Java** was, so it is not here.)
- Only the **held-out 30%** of each dataset is scored: `sha256(namespace:key) % 100 < 30`, split by commit or CVE so the same
  bug is on the same side in every dataset. The scorer's plumbing was checked on the dev 70% only. Nothing has been tuned on
  the held-out cases, and anything tuned from now on must be tuned on dev and re-measured here once.
- The datasets are not in this repository (licences and size). Their sources, commits, licences and split lists are in the
  project's `datasets/` folder (`MANIFEST.json`, `splits/`, `tools/fetch.sh`).

## Results

| Dataset (held-out) | Cases | Covered by a CodeGhost rule | Recall (TPR) | False-positive rate | Score (TPR - FPR) |
|---|---:|---:|---:|---:|---:|
| OWASP Benchmark Python | 397 | 321 cases in 11 of 14 categories | 46.8% | 14.9% | +0.32 |
| Juliet Java 1.3 | 7704 | 2698 cases in 22 of 96 CWEs | 49.4% | 46.2% | +0.03 |
| Juliet C/C++ 1.3 | 19187 | 9604 cases in 24 of 116 CWEs | 5.7% | 6.2% | -0.01 |
| SecBench.js (real npm packages) | 180 scored (5 gone from npm) | 92 in 3 of 5 classes | 65.2% at the labelled sink | no safe cases | n/a |
| PrimeVul paired test (real C/C++ CVE fixes) | 420 pairs | any security rule | 3/420 pairs correct (0.7%) | 16 pairs flagged on both versions | n/a |

Recall and false-positive rate above are over the cases CodeGhost has a rule for. Over all cases (uncovered categories count
as misses): OWASP Python TPR 38.1% / FPR 12.0%; Juliet Java 17.3% / 16.2%;
Juliet C/C++ 2.8% / 3.1%; SecBench.js sink recall 33.3%.

## What the numbers say

1. **CodeGhost finds sinks but does not tell tainted data from safe data in synthetic suites.** On Juliet, each case has a
   vulnerable function and a fixed twin that uses the same sink with safe data. CodeGhost flags both almost equally often
   (Java: 49.4% of bad functions, 46.2% of good ones), so its Juliet score is close to 0. For example
   SQL injection (CWE-89) is flagged in 97% of bad and 95% of good functions: the rule reports string-built queries
   whether or not the string comes from the user.
2. **On real JavaScript packages it does better.** SecBench.js code, command and path injection: the labelled sink is
   flagged in 60 of 92 packages (65%). It has no rule at all for prototype pollution or ReDoS (88 of the 180 packages).
3. **C/C++ detection is weak.** Juliet C/C++ recall is about 6% on covered CWEs, and on PrimeVul only
   3 of 420 real CVE fixes are told apart (the vulnerable function flagged and the fixed one not).
   C command injection is reported as `CPP_UNSAFE_FUNCTION` (an unsafe-function warning), which mapping v1 does not count
   as a command-injection claim.
4. **OWASP Benchmark Python** is the best case: weak hashing, insecure cookies and SQL injection are found with no false
   positives, but weak randomness (36 cases), XSS (8) and the three categories without a rule (LDAP, XPath, trust boundary) score 0.

## Per category / CWE

OWASP Benchmark Python:

| Category | Covered | Vulnerable | Safe | TPR | FPR | Score |
|---|---|---:|---:|---:|---:|---:|
| cmdi | yes | 0 | 1 | n/a | 0.0% |  |
| codeinj | yes | 7 | 12 | 100.0% | 100.0% | +0.00 |
| deserialization | yes | 7 | 11 | 100.0% | 36.4% | +0.64 |
| hash | yes | 28 | 24 | 100.0% | 0.0% | +1.00 |
| ldapi | no rule | 5 | 7 | 0.0% | 0.0% | +0.00 |
| pathtraver | yes | 24 | 37 | 25.0% | 16.2% | +0.09 |
| redirect | yes | 3 | 8 | 33.3% | 25.0% | +0.08 |
| securecookie | yes | 7 | 5 | 100.0% | 0.0% | +1.00 |
| sqli | yes | 2 | 6 | 100.0% | 0.0% | +1.00 |
| trustbound | no rule | 7 | 6 | 0.0% | 0.0% | +0.00 |
| weakrand | yes | 36 | 68 | 0.0% | 0.0% | +0.00 |
| xpathi | no rule | 17 | 34 | 0.0% | 0.0% | +0.00 |
| xss | yes | 8 | 14 | 0.0% | 0.0% | +0.00 |
| xxe | yes | 4 | 9 | 25.0% | 55.6% | -0.31 |

SecBench.js:

| Class | Covered | Scored | Flagged at sink | Flagged anywhere in package |
|---|---|---:|---:|---:|
| code-injection | yes | 11 | 8 (72.7%) | 9 (81.8%) |
| command-injection | yes | 27 | 15 (55.6%) | 17 (63.0%) |
| path-traversal | yes | 54 | 37 (68.5%) | 37 (68.5%) |
| prototype-pollution | no rule | 62 | 0 (0.0%) | 0 (0.0%) |
| redos | no rule | 26 | 0 (0.0%) | 0 (0.0%) |

Juliet Java, CWEs with a CodeGhost rule (the other 74 CWEs have none):

| CWE | Cases | TPR (bad flagged) | FPR (good flagged) | Score |
|---|---:|---:|---:|---:|
| CWE-23 | 144 | 96.5% | 96.5% | +0.00 |
| CWE-36 | 135 | 23.7% | 15.6% | +0.08 |
| CWE-78 | 124 | 95.2% | 83.9% | +0.11 |
| CWE-80 | 186 | 98.9% | 98.9% | +0.00 |
| CWE-81 | 101 | 0.0% | 0.0% | +0.00 |
| CWE-83 | 97 | 97.9% | 97.9% | +0.00 |
| CWE-89 | 669 | 96.7% | 95.4% | +0.01 |
| CWE-90 | 158 | 9.5% | 0.0% | +0.09 |
| CWE-134 | 199 | 0.0% | 0.0% | +0.00 |
| CWE-259 | 39 | 0.0% | 0.0% | +0.00 |
| CWE-321 | 10 | 0.0% | 0.0% | +0.00 |
| CWE-327 | 10 | 100.0% | 100.0% | +0.00 |
| CWE-328 | 10 | 100.0% | 0.0% | +1.00 |
| CWE-338 | 7 | 28.6% | 0.0% | +0.29 |
| CWE-369 | 534 | 0.0% | 0.0% | +0.00 |
| CWE-390 | 9 | 0.0% | 0.0% | +0.00 |
| CWE-396 | 12 | 0.0% | 0.0% | +0.00 |
| CWE-601 | 102 | 61.8% | 46.1% | +0.16 |
| CWE-614 | 9 | 100.0% | 0.0% | +1.00 |
| CWE-643 | 137 | 6.6% | 6.6% | +0.00 |
| CWE-759 | 4 | 0.0% | 0.0% | +0.00 |
| CWE-760 | 2 | 0.0% | 0.0% | +0.00 |

Juliet C/C++, CWEs with a CodeGhost rule (the other 92 CWEs have none):

| CWE | Cases | TPR (bad flagged) | FPR (good flagged) | Score |
|---|---:|---:|---:|---:|
| CWE-23 | 713 | 0.0% | 0.0% | +0.00 |
| CWE-36 | 695 | 0.0% | 0.0% | +0.00 |
| CWE-78 | 1448 | 0.0% | 0.0% | +0.00 |
| CWE-90 | 144 | 0.0% | 0.0% | +0.00 |
| CWE-121 | 1447 | 8.6% | 9.5% | -0.01 |
| CWE-122 | 1811 | 8.1% | 11.5% | -0.03 |
| CWE-124 | 570 | 9.1% | 9.1% | +0.00 |
| CWE-126 | 443 | 0.0% | 1.1% | -0.01 |
| CWE-127 | 575 | 9.6% | 9.6% | +0.00 |
| CWE-134 | 884 | 14.7% | 14.7% | +0.00 |
| CWE-242 | 8 | 100.0% | 0.0% | +1.00 |
| CWE-259 | 29 | 0.0% | 0.0% | +0.00 |
| CWE-321 | 33 | 0.0% | 0.0% | +0.00 |
| CWE-327 | 13 | 0.0% | 0.0% | +0.00 |
| CWE-328 | 10 | 0.0% | 0.0% | +0.00 |
| CWE-338 | 5 | 0.0% | 0.0% | +0.00 |
| CWE-369 | 272 | 0.0% | 0.0% | +0.00 |
| CWE-390 | 30 | 0.0% | 0.0% | +0.00 |
| CWE-396 | 16 | 0.0% | 0.0% | +0.00 |
| CWE-415 | 292 | 9.2% | 0.7% | +0.09 |
| CWE-467 | 16 | 0.0% | 0.0% | +0.00 |
| CWE-561 | 1 | 0.0% | 0.0% | +0.00 |
| CWE-680 | 144 | 0.0% | 4.2% | -0.04 |
| CWE-785 | 5 | 0.0% | 0.0% | +0.00 |

PrimeVul paired test, held-out commits (420 pairs; 30 records left out because they do not form one vulnerable/fixed pair):

| View | Pairs | P-C (correct) | P-V (both flagged) | P-B (neither) | P-R (reversed) |
|---|---:|---:|---:|---:|---:|
| any_security_finding | 420 | 3 | 16 | 401 | 0 |
| cwe_matched | 169 | 2 | 7 | 160 | 0 |

In the CWE-matched view, 251 pairs have a CWE CodeGhost has no rule for and are not scored.

## Limits

- Juliet and OWASP Benchmark are synthetic. SecBench.js has only vulnerable packages, so it measures recall, not false positives.
- Juliet scoring is per function region (a finding inside `bad*` vs `good*` methods, or `OMITBAD` vs `OMITGOOD` blocks). A finding
  outside both (for example in a helper) is not counted either way.
- The mapping from categories and CWEs to rule classes is a judgement made before the run. A different but defensible mapping
  (for example counting `CPP_UNSAFE_FUNCTION` for CWE-78) would change some rows; any such change will be a new mapping version
  with these v1 numbers kept.
- Reproduce: `python -m evaluation.independent_benchmark <owasp-python|secbench-js|juliet-java|juliet-c|primevul> --data <datasets>/raw --splits <datasets>/splits`.
  SecBench.js downloads each package from npm.
