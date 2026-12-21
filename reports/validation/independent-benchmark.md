# Independent detection benchmark (held-out data)

Date: 2026-12-21. CodeGhost 1.0.0, rules only, no model, scan only. Scorer and mappings: `evaluation/independent_benchmark.py`,
mapping v1, committed in 1f3c7f5 **before** CodeGhost was run on any held-out case. The only change after that is a PrimeVul
pairing fix (275202f) made after the first PrimeVul run stopped with an error before scanning anything. The Juliet Java row
was re-measured once after the taint-aware sink change (tuned on dev only); the first numbers are kept below.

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
| Juliet Java 1.3 | 7704 | 2698 cases in 22 of 96 CWEs | 50.5% | 13.8% | +0.37 |
| Juliet C/C++ 1.3 | 19187 | 9604 cases in 24 of 116 CWEs | 5.7% | 6.2% | -0.01 |
| SecBench.js (real npm packages) | 180 scored (5 gone from npm) | 92 in 3 of 5 classes | 65.2% at the labelled sink | no safe cases | n/a |
| PrimeVul paired test (real C/C++ CVE fixes) | 420 pairs | any security rule | 3/420 pairs correct (0.7%) | 16 pairs flagged on both versions | n/a |

Recall and false-positive rate above are over the cases CodeGhost has a rule for. Over all cases (uncovered categories count
as misses): OWASP Python TPR 38.1% / FPR 12.0%; Juliet Java 17.7% / 4.8%;
Juliet C/C++ 2.8% / 3.1%; SecBench.js sink recall 33.3%.

## Re-measurement after taint-aware sinks (Java)

The Java analyzer now proves, per sink, that every value reaching it is known and clean (a constant, a sanitised or
numeric value, or what all callers pass) and withdraws the pattern finding only then; anything it cannot see (a parameter
with no known caller, an unknown library call, a field of another class, a Properties file) blocks the proof. It was tuned
only on the dev 70% of Juliet Java and on OWASP BenchmarkJava. The held-out 30% was then measured **once**, with the same
mapping v1 scorer. Earlier results are kept in `independent-juliet-java-before-taint.json`.

| Juliet Java held-out, covered CWEs | TPR | FPR | Score |
|---|---:|---:|---:|
| Before (mapping v1, first run) | 49.4% | 46.2% | +0.03 |
| After taint-aware sinks | 50.5% | 13.8% | +0.37 |
| Dev 70% before (for comparison) | 49.9% | 46.4% | +0.03 |
| Dev 70% after | 50.4% | 12.9% | +0.37 |

| CWE (held-out) | Bad flagged before → after | Good flagged before → after |
|---|---|---|
| CWE-23 | 139 → 139 of 144 | 139 → 28 of 144 |
| CWE-36 | 32 → 32 of 135 | 21 → 15 of 135 |
| CWE-78 | 118 → 119 of 124 | 104 → 18 of 124 |
| CWE-80 | 184 → 184 of 186 | 184 → 72 of 186 |
| CWE-83 | 95 → 95 of 97 | 95 → 35 of 97 |
| CWE-89 | 647 → 647 of 669 | 638 → 135 of 669 |
| CWE-90 | 15 → 29 of 158 | 0 → 0 of 158 |
| CWE-601 | 63 → 63 of 102 | 47 → 36 of 102 |
| CWE-643 | 9 → 24 of 137 | 9 → 24 of 137 |

- No held-out bad function that was flagged before is missed now. LDAP (CWE-90) and XPath (CWE-643) find more because calls
  through `new X().m()` now resolve; XPath also flags more good functions by the same amount, so its score stays 0.
- OWASP Python, SecBench.js, Juliet C/C++ and PrimeVul were re-run in the same pass and are identical (the change is Java only).
- Other checks on the same code: OWASP BenchmarkJava 100% TPR / 0.1% FPR (one new XSS false positive, BenchmarkTest01771,
  where a call into an inner class is now followed); Semgrep rule tests unchanged (748 TP / 87 FP); CodeQL query tests 1138
  TP (was 1139: `TaintedEnvironment.java` uses a stub `source()` that returns `null`, which the analyzer now proves clean);
  false-negative suites unchanged.

## What the numbers say

1. **Java: taint-aware sinks fixed most of the Juliet false positives; other languages still flag sinks regardless of taint.**
   On Juliet each case has a vulnerable function and a fixed twin that uses the same sink with safe data. Mapping v1 first
   measured Java at 49.4% of bad functions flagged and 46.2% of good ones (score +0.03): the rules reported string-built
   queries whether or not the string came from the user. After the taint-aware sink change (tuned on dev only, see
   below) the same held-out cases give 50.5% / 13.8% (score +0.37). SQL injection (CWE-89) went from 95.4% of good
   functions flagged to 20.2%, with the same 96.7% of bad ones. XSS (CWE-80/83) and XPath (CWE-643) are still weak.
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
| CWE-23 | 144 | 96.5% | 19.4% | +0.77 |
| CWE-36 | 135 | 23.7% | 11.1% | +0.13 |
| CWE-78 | 124 | 96.0% | 14.5% | +0.81 |
| CWE-80 | 186 | 98.9% | 38.7% | +0.60 |
| CWE-81 | 101 | 0.0% | 0.0% | +0.00 |
| CWE-83 | 97 | 97.9% | 36.1% | +0.62 |
| CWE-89 | 669 | 96.7% | 20.2% | +0.77 |
| CWE-90 | 158 | 18.4% | 0.0% | +0.18 |
| CWE-134 | 199 | 0.0% | 0.0% | +0.00 |
| CWE-259 | 39 | 0.0% | 0.0% | +0.00 |
| CWE-321 | 10 | 0.0% | 0.0% | +0.00 |
| CWE-327 | 10 | 100.0% | 100.0% | +0.00 |
| CWE-328 | 10 | 100.0% | 0.0% | +1.00 |
| CWE-338 | 7 | 28.6% | 0.0% | +0.29 |
| CWE-369 | 534 | 0.0% | 0.0% | +0.00 |
| CWE-390 | 9 | 0.0% | 0.0% | +0.00 |
| CWE-396 | 12 | 0.0% | 0.0% | +0.00 |
| CWE-601 | 102 | 61.8% | 35.3% | +0.26 |
| CWE-614 | 9 | 100.0% | 0.0% | +1.00 |
| CWE-643 | 137 | 17.5% | 17.5% | +0.00 |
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

## Mapping v2 (pre-registered for the taint phase, not yet run on held-out data)

Committed before any held-out run of the taint phase (Python taint, PR 5; C/C++ data flow, PR 6). Select it with
`--mapping 2`; v1 stays the default so the results above reproduce.

- **Rules**: every v1 rule set, plus the new ids. CWE-22/23/36 add `C_TAINT_PATH_TRAVERSAL`, 78 adds
  `C_TAINT_COMMAND_INJECTION`, 89 `C_TAINT_SQL_INJECTION`, 90 `C_TAINT_LDAP_INJECTION`, 134 `C_TAINT_FORMAT_STRING`,
  415 `C_FLOW_DOUBLE_FREE`, 416 (new) `C_USE_AFTER_FREE` and `C_FLOW_USE_AFTER_FREE`, 369 `C_DIVIDE_BY_ZERO`. The
  memory CWEs (119, 120, 121, 122, 124, 125, 126, 127, 131, 680, 787, 805, 806, and new 129 and 789) add `C_BUFFER_OVERFLOW`,
  `C_BUFFER_UNDERWRITE`, `C_BUFFER_OVERREAD`, `C_BUFFER_UNDERREAD`, `C_TAINT_BUFFER_ACCESS` and `C_ALLOC_SIZE`. OWASP
  Python `codeinj` adds `TAINT_TEMPLATE_INJECTION`. PrimeVul's "any security finding" set adds all of the new C ids.
  No rule is removed.
- **Views**: the primary number is the v2 union (what a user of the scanner sees). The same scan is also scored with the v1
  rules only (`views.v1_rules`) and with the new rules only (`views.new_rules_only`), on the same cases.
- **Rates**: v2 also reports precision, recall, specificity and F1 next to TPR/FPR.
- **Juliet C/C++ input**: v2 copies each case's `.h` files too (v1 copied `.c`/`.cpp` only, so multi-file cases lost their
  shared declarations), scans 50 cases per folder, and switches the C analysis time budget off
  (`CODEGHOST_C_TIME_BUDGET_S=0`) so results do not depend on machine speed.
- **Plan**: each dataset's held-out slice is scored once with v2 and the outputs are written as
  `independent-<dataset>-v2.json`. Anything changed after that must be tuned on dev and recorded as a new run.

Dev-split plumbing check (synthetic Juliet, dev only, not results): CWE-121 120 cases TPR 94% / FPR 0% (v1 rules 0%/0%);
CWE-134 80 cases TPR 100% / FPR 91%, all of the false positives from the old `C_FORMAT_STRING` pattern rule, which
the v2 union keeps.
