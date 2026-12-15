# False-negative benchmark

**Executed:** 2026-12-15 with `python scripts/run_fn_benchmark.py` (main set) and `--set heldout`. Raw per-case results:
`reports/validation/fn-results-before.json` (first run), `fn-results.json` (after fixes), `fn-results-heldout.json`.

## What this measures, and what it does not

- 196 small seeded cases (138 vulnerable, 58 safe look-alikes) plus a 49-case held-out set (39 vulnerable, 10 safe). Each case is written into its own
  repository and scanned with the real scanner, so dependency, CI and container rules run as well.
- **The ground truth is mine.** The cases are written by the same author as the scanner, from CWE descriptions and common idioms, in the
  styles people use (f-strings, `%`, `.format`, concatenation, aliased imports, multi-line calls). No finding was taken from a scanner,
  a vendor report or an unverified claim, and no case asserts an exploit; a case is "vulnerable" only when the pattern is a textbook weakness.
  This is **not an independent benchmark**, and the numbers are probably higher than what a stranger's code would give.
- A positive case counts as *detected* when a finding with a rule id from the class map (`benchmarks/false_negatives/classes.py`, written
  before the first run and not changed afterwards) is reported at any severity. The second column also shows "any error or warning", so a
  hit under a rule id the map missed is visible. A negative case passes only when no error or warning is reported.
- Recall is per class and per language, with 95% Wilson intervals. With 2 to 47 cases per language, the per-language numbers are rough:
  a language with 5 cases cannot show better than a very wide interval.
- Negatives are included: 58 + 10 safe cases, such as parameterised queries, `yaml.safe_load`, argument-list subprocess calls, escaped output and an allow-listed table name.

## Results


| Run | Positives | Recall, rule in the pre-registered class map | Recall, any error/warning finding | Specificity (negatives with no error/warning) |
|---|---|---|---|---|
| Before (first run) | 138 | 108/138 (78.3%, CI 70.7–84.3) | 113/138 (81.9%, CI 74.6–87.4) | 56/58 (96.6%) |
| After the new Python rules (same cases: tuned on) | 138 | 121/138 (87.7%, CI 81.2–92.2) | 125/138 (90.6%, CI 84.5–94.4) | 57/58 (98.3%) |
| Held-out set (written after the fixes) | 39 | 35/39 (89.7%, CI 76.4–95.9) | 36/39 (92.3%, CI 79.7–97.3) | 10/10 (100.0%) |

**By language (positives detected / positives)**

| Language / file type | Before | After |
|---|---|---|
| c | 7/9 | 7/9 |
| config-files | 2/2 | 2/2 |
| dependencies | 1/1 | 1/1 |
| dockerfile | 5/5 | 5/5 |
| github-actions | 2/2 | 2/2 |
| go | 8/12 | 8/12 |
| java | 13/14 | 13/14 |
| javascript | 19/22 | 19/22 |
| kubernetes | 2/2 | 2/2 |
| php | 10/10 | 10/10 |
| python | 32/47 | 45/47 |
| rust | 2/5 | 2/5 |
| shell | 1/2 | 1/2 |
| terraform | 3/3 | 3/3 |
| typescript | 1/2 | 1/2 |

**By vulnerability class**

| Class | Before | After |
|---|---|---|
| bare_except | 3/4 | 3/4 |
| ci_injection | 2/2 | 2/2 |
| code_injection | 7/8 | 7/8 |
| command_injection | 9/12 | 12/12 |
| container_privileged | 2/2 | 2/2 |
| container_root | 2/2 | 2/2 |
| cors_wildcard | 1/2 | 2/2 |
| data_race_or_async | 1/2 | 1/2 |
| debug_enabled | 2/3 | 3/3 |
| deserialization | 6/8 | 7/8 |
| destructive_shell | 0/1 | 0/1 |
| division_by_zero | 3/4 | 3/4 |
| hardcoded_secret | 11/11 | 11/11 |
| iac_public_exposure | 2/2 | 2/2 |
| image_unpinned | 1/1 | 1/1 |
| insecure_cookie | 1/2 | 1/2 |
| jwt_none | 1/2 | 1/2 |
| missing_auth | 1/1 | 1/1 |
| mutable_default | 1/1 | 1/1 |
| open_redirect | 3/4 | 3/4 |
| path_traversal | 5/6 | 5/6 |
| sql_injection | 9/12 | 11/12 |
| ssrf | 3/4 | 3/4 |
| supply_chain_pipe | 2/2 | 2/2 |
| syntax_error | 1/1 | 1/1 |
| tls_verification_off | 4/6 | 6/6 |
| unreachable_code | 1/1 | 1/1 |
| unsafe_memory | 6/8 | 6/8 |
| vulnerable_dependency | 1/1 | 1/1 |
| weak_hash | 5/7 | 7/7 |
| weak_random | 3/6 | 4/6 |
| xss | 8/9 | 8/9 |
| xxe | 1/1 | 1/1 |


Reading the table:

- **Before the fixes: 78.3% recall (108/138) and 96.6% specificity.** Python was the weakest of the big groups (32/47). Several common checks did not exist at all.
- **After:** 87.7% on the same cases. **That increase was tuned on these cases, so it is the optimistic number.** The held-out set is the better estimate of what the fixes do on new code: 89.7% (35/39, CI 76–96), 92.3% (36/39) when two hits under rule ids the class map did not list are counted
  (`C_UNBOUNDED_SCANF`; and one more is a miss). With 39 cases the interval is wide.
- Specificity: 57/58 on the main set (the remaining false alarm is the allow-listed table name, which the scanner reports as a warning on SQL built by concatenation; I labelled it "arguable"), 10/10 on the held-out set (only 10 cases, CI 72–100).

## What was missed, and why (main set, after the fixes: 17 of 138)

| Case | Class | Root cause |
|---|---|---|
| py-des-06 `shelve.open` | deserialization | No rule. Shelve is pickle underneath; it is an arguable case. |
| py-cfg-05 `SESSION_COOKIE_SECURE = False` | insecure cookie | The Django-settings rule only runs on files it recognises as Django settings (it looks for markers such as `INSTALLED_APPS`); a bare `settings.py` is not recognised. |
| js-rand-01 `Math.random()` in `function token()` | weak random | The rule only runs on files that look like Node (`require`, `express`...), to avoid noise in browser code. A Node file without those markers is skipped. |
| js-jwt-02 `jwt.decode()` used for authorization | JWT | No rule for decode-without-verify. |
| js-proto-01 recursive merge | prototype pollution | No rule. |
| ts-sql-01 Prisma `$queryRawUnsafe` | SQL injection | The SQL rule knows `query/execute/all/get/run/raw`, not ORM-specific raw APIs. |
| java-redir-01 `sendRedirect(req.getParameter("next"))` | open redirect | The rule matches `sendRedirect(variable)`; a call expression as the argument is not matched. (Assigning to a variable first is detected.) |
| go-path-01, go-ssrf-01, go-xss-01 | path, SSRF, XSS | No Go data-flow analysis: sources like `r.URL.Query().Get(...)` are not tracked, only pattern rules exist. |
| go-bug-02 unsynchronised goroutine counter | data race | No concurrency analysis for Go. |
| c-mem-03 `printf(user)`, rs-unsafe-01 `get_unchecked`, rs-unwrap-01 `unwrap()` | memory, panic | **Not misses by the scanner**: it reported `C_FORMAT_STRING`, `RUST_UNCHECKED_ACCESS` and `RUST_UNCHECKED_UNWRAP`, which my class map did not list. They are counted as misses under the pre-registered map and are real detections. |
| c-rand-01 `rand()` as a token | weak random | No rule for C `rand()` in a security role. |
| rs-bug-01 `a / 0` | division by zero | No Rust rule, and none is needed for a literal: `rustc` rejects it at compile time. Scoring it as a miss is a flaw in my case. |
| sh-01 `rm -rf $DIR/*` | destructive shell | The rule only recognises a literal `rm -rf /`, not an unquoted variable root. |

Held-out misses (4): `.html(msg)` (jQuery) and a string `setTimeout("...")` (no rules), `String.format` SQL in Java (not recognised as SQL construction), and `scanf("%s")` (reported as `C_UNBOUNDED_SCANF`: a class-map omission, so a real hit).

## What was changed because of the misses

New file `backend/analysis/py_security.py` (AST rules that follow import aliases) and two small fixes. All have tests in `tests/test_py_security.py`:
`os.system`/`os.popen` with a built command, `shell=True` through an aliased `subprocess`; `hashlib.md5/sha1` (warning only near password, token or secret code, otherwise info; `usedforsecurity=False` is respected);
`verify=False`, `check_hostname = False`, `CERT_NONE`; `random.*` used for tokens and passwords; Flask `debug=True`; wildcard CORS with and without credentials; `marshal.load(s)`;
the SQL rule no longer misses an f-string containing a single quote (a regular-expression bug) and now follows a SQL string built in a variable and executed on the next lines;
a Java `new ProcessBuilder("ping", "-c", "1", host)` (program and separate arguments, no shell) is no longer reported as command injection (the benchmark's one real false alarm).
The new rules for weak hash, weak random, TLS and CORS are marked "needs a person's decision" for the fixer, so the local model never rewrites them on its own.

**Cost of the new rules on real code.** Scanned against the 17 repositories of the false-positive study, the new rules report 13 more findings:
3 Flask `debug=True` servers in `awesome-compose` samples (correct but examples), 5 `sha1` uses (WebSocket handshake, HTTP digest authentication and Flask's session-signing default,
all mandated by a protocol: four are reported as info and one, in aiohttp's digest-auth code, as a warning) and 2 `ssl.CERT_NONE`/`check_hostname = False` lines in aiohttp's connector (the library implementing the user's own opt-out).
By my reading none of the 7 weak-hash and TLS findings is a bug to fix. The new rules therefore trade recall for noise; this is why the weak-hash rule is mostly info, and why none of them is auto-fixed.

## Not measured

- Recall on code not written by me. The only independent check would be a labelled public benchmark (OWASP Benchmark, Juliet, real CVE commits), which was not run.
- Anything on languages and frameworks that have no cases (Kotlin, C#, Ruby, Swift, Scala), or Terraform/Kubernetes beyond a few rules.
- Reachability and exploitability: a detection means a pattern was present, not that it can be exploited.
- Per-rule recall for rules with a single case. The per-class table has 1 or 2 cases for many classes; read it as a checklist of which classes exist, not as a rate.
