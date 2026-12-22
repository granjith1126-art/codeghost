# Failure analysis (taint phase)

Everything here comes from **dev** cases, or from held-out results reported after their single run. Nothing was tuned
on held-out.

## Harmful repairs found on real projects (dev bugs), all fixed

| Rule | What went wrong | Found on | Fix |
|---|---|---|---|
| (pipeline) | `fix` copied the repository without keeping symlinks; a dangling link aborted the whole run, and fixes could write through a link to a file outside the repository | BugsInPy black/1 | copies keep links; the fixer never reads or writes through one |
| `C_ALLOC_OVERFLOW` | `ds->dec->malloc(n * size)` (a struct's allocator function pointer) became `ds->dec->calloc(n, size)`, which does not compile | BugsInPy pandas/1 | detector and fixer only match libc `malloc` |
| `JAVA_SSRF_URL` | a guard doing a DNS lookup and rejecting private hosts was added to `new URL(rel)` in jsoup's `absUrl`, which only builds a string; 4 tests failed | Defects4J Jsoup-1 | the guard is only added where the URL is opened in the same method |
| `JAVA_HARDCODED_SECRET_CONSTANT` | `"@@commit@@"` log-format delimiters were replaced by `System.getenv(...)`, which is null; Mockito's build failed | Defects4J Mockito-1 | a literal is moved to the environment only if it looks like a credential (length 8+, entropy 3+ bits/char) |
| `JAVA_XSS_RAW_HTML` | `System.out.println` was treated as an HTTP response and console text got HTML-escaped | Defects4J Mockito-1 | `System.out` / `System.err` are not response writers |

What they share: a rule matched a **shape** (a call named `malloc`, a `new URL`, a variable named `*Token`, a call named
`println`) without checking what the code means. The pre-existing verification ("the finding is gone, no new finding,
it compiles") passed for all of them except the `->calloc` one. Only the project's own tests caught them. That is the
case for running the repair benchmark on real projects, not synthetic cases.

## Detection misses on real C/C++ CVEs (held-out, reported after the single run)

From `reports/validation/cve-repo-c.md`, 171 CVEs at function level. A CVE can have several reasons.

| Reason | CVEs | What it points to |
|---|---|---|
| no security finding in the files the fix changed | 100 | the flaw class has no rule or source/sink model (logic errors, integer issues, state machines) |
| the changed function is called from another changed function | 99 | interprocedural: bounds or ownership established by the caller, checked or broken in the callee |
| no caller in the changed files | 43 | library boundary: API parameters of library entry points are not treated as untrusted |
| fix outside any function | 9 | macro, table or header fixes |

Classes never detected: use-after-free (CWE-416, 15 CVEs) and divide-by-zero (CWE-369, 8 CVEs). On Juliet held-out the
same rules catch 80.9% (CWE-416) and 93.0% (CWE-369). So the rules exist, and the gap is in how real code is shaped.
The likely causes are frees through struct fields and callbacks, and divisors that come from parsed input; this
hypothesis has not yet been checked case by case.

The larger problem is separation: 17 of the 20 vulnerable functions that are flagged are still flagged after the fix.
The flagged pattern is usually near the bug, not the bug itself.

## Detection misses on real Python CVEs (held-out, 314 CVEs)

Recall 21.3%, precision 63.2%. The dominant miss (dev diagnosis) is again the library boundary. Most PyPI advisories
are in libraries whose public functions receive the attacker's data as parameters, and the taint engine starts only
from framework request objects.
