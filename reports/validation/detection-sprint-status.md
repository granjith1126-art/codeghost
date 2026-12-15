# Detection Intelligence Sprint: status (in progress)

Updated 2026-12-15 19:50 IST. **No detection rule has been added or changed yet, and no improvement is claimed.**

## Done (pushed to `main` and `codeghost-v2`, commit c7943c9 and this note)
- **Baseline frozen.** `external-semgrep-v1.json` and `-v2.json` are untouched. `external-semgrep-v3-baseline.json` is a new run of the same unchanged corpus with per-partition numbers.
  - Overall: recall 393/1412 = 27.8%, specificity 752/845 = 89.0%, 93 false positives, 1019 false negatives.
  - Dev partition: recall 29.3% (340 TP / 821 FN), specificity 89.5% (66 FP).
  - Held-out partition: recall 21.1% (53 TP / 198 FN), specificity 87.4% (27 FP).
- **Held-out partition fixed before any rule work.** About 30% of Semgrep rule ids are held out by hash, and 35 ids I had already looked at count as dev (`benchmarks/external/mapping.py`). The held-out files are never read while writing rules.
- **Second independent test set pre-registered.** CodeQL's labelled query tests (javascript, python, java, go; commit 19129901) are mapped in `benchmarks/external/mapping_codeql.py`, with the runner `scripts/run_external_codeql.py`. Only labelled sites were counted. The set has not been scanned and will be run once, after rule development, with no tuning.
- **Highest-impact dev misses identified.** Spring/JDBC/Turbine SQL sinks, Go formatted queries, hardcoded JWT secrets, `jwt.decode` without verify, CORS headers in Java filters, cookie flags, template and XSS sinks.

## Pending
1. A shared statement/def-use helper (multi-line calls, variable provenance, parameters, safe operands).
2. Rules for SQL injection, XSS, JWT (hardcoded secret, unverified decode, `none`, ignored claims), cookies and CORS (credentialed wildcard, origin reflection), each with positive and negative tests, look-alikes and evidence text.
3. False-positive reduction: parameterized SQL, escaped output, validated JWT config, secure cookie defaults, restricted CORS origins.
4. Re-run Semgrep (dev and held-out reported separately), run CodeQL once, and report every regression.
5. Full tests, Linux and Windows CI, SARIF, CLI, Action and fix-compatibility checks, and confirmation that AI repair stays suggestion-only.
6. Docs: README, rule documentation, benchmark reports, production-readiness, CHANGELOG, plus a before/after table and the list of unresolved gaps.

No release, tag or PyPI publish has been done or will be done without your approval.
