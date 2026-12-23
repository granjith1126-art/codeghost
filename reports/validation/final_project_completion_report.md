# CodeGhost completion programme: final report

Status: **final for this programme** (2026-12-23). Every number below links to the file it comes from. Nothing was merged to
`main`, tagged, released or published. All work is on feature branches with open pull requests.

## Summary: three conclusions

1. **CodeGhost has substantial analysis and repair infrastructure.** It has a multi-language scanner with Python, Java, JavaScript and
   C/C++ taint and data-flow analysis, interprocedural C analysis, dependency, CI, container and IaC rules, and deterministic
   repairs that are re-scanned (and compiled, for Java) before they are kept. It has opt-in test verification and benchmark
   harnesses for synthetic, real-CVE, real-world and repair evaluation. It ran on 19 large real repositories without crashing.
2. **Its effectiveness on independent real-world vulnerability and repair benchmarks is not yet adequately demonstrated.**
   On the once-only C/C++ CVE reserve, function-level recall is 2.3% (1 of 43). On the C dev set, every detection also fires
   on the fixed version (MCC 0.0). About half of the hand-checked real-world findings are false positives. On the complete
   Defects4J held-out set (249 bugs), the deterministic repair rules produced no plausible repair.
3. **The BugsInPy result is partial and cannot support a complete claim about Python repair effectiveness.** Only 77 of the
   166 held-out bugs were evaluated, and 89 were not. On the evaluated cases, the tested deterministic repair rules
   produced no successful repair. That does not show that every possible CodeGhost repair fails. The AI-repair arm was never
   measured, and the rules target security and quality findings, not functional bugs.

## 1. Commits, branches and pull requests

| PR | Branch → base | Head | What |
|---|---|---|---|
| [5](https://github.com/granjith1126-art/codeghost/pull/5) | feat/python-taint → main | 11d16e1 | Python taint (sanitizers, guards, cross-file) |
| [6](https://github.com/granjith1126-art/codeghost/pull/6) | feat/c-taint → feat/python-taint | 4537f7f | C/C++ data flow and memory safety |
| [7](https://github.com/granjith1126-art/codeghost/pull/7) | bench/independent-v2 → feat/c-taint | de89377 | Independent benchmark v2, real-CVE pairs, CVEfixes repository-level |
| [8](https://github.com/granjith1126-art/codeghost/pull/8) | bench/repair-v2 → bench/independent-v2 | 08ad9f3 | Repair benchmark (Defects4J, BugsInPy) |
| [9](https://github.com/granjith1126-art/codeghost/pull/9) | feat/c-interproc → main | 66f839d | C interprocedural lifetime, API contracts, integer safety |
| [10](https://github.com/granjith1126-art/codeghost/pull/10) | docs/readme-refresh → main | af3b0df | README refresh, assistant-specific files removed |
| [11](https://github.com/granjith1126-art/codeghost/pull/11) | rc/completion → feat/c-interproc | see PR | This programme: real-world validation and hardening, docs, evaluation |

Key commits on `rc/completion`:

- **77fc12b**: analyzer freeze (real-world rescan, dev regression checks).
- **6eb76cb**: harness only, per-side snapshot cache.
- **6df05f2**: re-freeze with an output-identical C speed fix; reserve v3 and dev rc2 run here.

`main` = `codeghost-v2` = 683ee38. History was rewritten once, with approval, to remove assistant attribution; the old to
new map is in `reports/validation/commit-map.md` (PR 10).

## 2. Tests

Full suite on the freeze commit: 681 passed, 6 skipped, 1 failure that needs huggingface.co (not reachable here), 4
deselected network tests. CI on 77fc12b and 6df05f2: all checks green. New regression tests in this programme:

- `tests/test_real_world_regressions.py` (26): one per false-positive or crash class found on real repositories.
- `tests/test_eval_metrics.py`: MCC and the metrics helpers.
- `tests/test_cve_repo_resume.py`: a snapshot resumes after an interruption.

## 3. Detection benchmarks (independent, held-out, scored once)

Held-out sets were split by commit or CVE before any tuning and scored once at a frozen commit. They have never been
rescored. Source files: `reports/validation/independent-*-v2.json`, `cve-pairs-python.json`, `cve-repo-c.json`.

| Set | Level | Result |
|---|---|---|
| OWASP BenchmarkPython (held-out) | test case | TPR 60.3%, FPR 12.3% |
| Juliet C/C++ (held-out) | test case | TPR 81.4%, FPR 6.1% (dev 97.2%, so synthetic overfit) |
| PrimeVul (held-out pairs) | function pair | 3 pairs correct of 420 |
| Python real-CVE pairs (314 CVEs) | file | recall 21.3%, precision 63.2%, specificity 87.6% |
| CVEfixes C/C++ (171 CVEs scored, 127 repos) | repository | recall 84.8%, precision 50.2%, specificity 15.8% |
| | file | recall 31.0%, precision 51.5% |
| | function | recall 11.7%, precision 54.1%, specificity 90.1% |
| DiverseVul reserve v3 (43 of 49 CVEs in scope) | repository | recall 69.8%, precision 50.8%, specificity 32.6%, MCC 0.03 |
| | file | recall 16.3%, precision 53.8%, specificity 86.1%, MCC 0.03 |
| | function | recall 2.3% (1 of 43), precision 100%, specificity 100%, MCC 0.11 |

Reserve v3 was frozen (list SHA-256 fa038234…) before any scoring and scored once at 6df05f2 (`independent/cve-repo-c-reserve-v3.md`).
Its function-level recall (2.3%) is far below the earlier CVEfixes held-out figure (11.7%), so C/C++ detection of real
vulnerabilities should be treated as weak. Juliet Java and CodeQL query tests are no longer independent (each was looked at more than once). Synthetic results are
never reported as independent.

## 3b. Dev regression checks for this programme's changes

`detection/dev-regression-checks.md`: these compare before (b88e0dc) and after (77fc12b), on dev splits only.

- False-negative suite: unchanged.
- OWASP Python dev: identical.
- Juliet C dev: same recall, false positives 12 to 8.
- Juliet Java dev: 13 CWEs identical.
- Python real-CVE dev: recall 21.6% on both, one fewer false positive.
- SecBench.js dev: identical.
- C/C++ repository-level CVE dev (37 CVEs, 33 in scope; before f12f9d6, after 6df05f2, time budget off on both sides):
  every level scores the same. Repository recall 84.8% at specificity 15.2%, file 36.4%, function 18.2%,
  function-or-call-path 21.2%, MCC 0.0 at every level (each hit flags the fixed version too). Raw findings fell from 10,847
  to 10,137 (fewer in 19 CVEs, more in 6) and total scan time from 12,443 s to 10,816 s. Files:
  `detection/cve-repo-c-dev-base-f12f9d6.json`, `detection/cve-repo-c-dev-rc2-6df05f2.json`.

## 4. Real-world repositories

19 public projects at pinned commits, scanned at 77fc12b. 144 sampled error and warning findings were read by hand: 14 true,
65 false, 54 correct but by design, 11 unclear, so the **observed false-positive rate is 49% of the decided findings**. The
main false-positive classes are:

- C range analysis misses bounds set by an enclosing condition or by an allocation on the line before.
- JavaScript taint treats `req.user` and application-owned data as request input.
- Django validation (`url_has_allowed_host_and_scheme`) and server-side session values are not recognised.
- `CPP_UNSAFE_FUNCTION` matches function names inside string literals.
- Grammars older than the code report syntax errors.

Details: `reports/validation/real_world/README.md`, `labels.json`. No crash in any repository after the fixes in this
programme.

## 5. Repair

Deterministic rule repairs only. No model was available (huggingface.co is blocked), so there is no AI-repair result, and
none is claimed. Held-out runs are frozen at e49098e / c069818 (= 5c6a3b8 / 6c49caa after the rewrite):

**Defects4J: complete.** All 249 held-out bugs were evaluated once.

| Defects4J (249 held-out, complete) | Bugs |
|---|---|
| plausible (bug fixed, no regression) | 0 |
| incorrect, bug remains | 215 |
| incorrect, breaks tests | 1 (Mockito-30, `JUnitFailureHackerTest::shouldReplaceException`) |
| abstained | 33 |

No Defects4J patch matches the human fix or touches a line that the human fix touches.

**BugsInPy: partial, not a complete benchmark.** The run was stopped on request after **77 of 166** held-out bugs; the
remaining **89 were not evaluated** (34 pandas, 16 youtube-dl, 14 scrapy, 11 thefuck, 8 tornado, 6 others). The list is
run in a fixed order, so the evaluated subset is not a random sample and contains no bug from those projects.

| BugsInPy (77 of 166 evaluated) | Bugs |
|---|---|
| plausible (bug fixed, no regression) | 0 |
| incorrect, bug remains | 47 |
| incorrect, breaks tests | 8 |
| abstained | 5 |
| patch made, bug did not reproduce here (cannot be judged) | 17 |
| not evaluated | 89 |

What this shows: the tested deterministic repair rules demonstrated no successful repair on Defects4J or on the evaluated
BugsInPy cases. It does not show that every possible CodeGhost repair fails. Only the deterministic rules were measured (no model was available), the rules target
security and quality findings rather than functional bugs, and 89 BugsInPy bugs are unmeasured. The rule repairs broke
tests in 1 Defects4J and 8 BugsInPy cases, which `--verify-tests` would undo.

The BugsInPy run can be resumed from the same commit; it skips the 77 recorded bugs. Details, rows and the resume command:
`reports/validation/repair_benchmark/README.md` on `bench/repair-v2` (PR 8, commits 2b1b053 and 357e901).

## 6. Performance

`reports/validation/performance/README.md`: 26,785 files across 19 repositories in 1,243 s cold. Warm scans are 5 to 13
times faster on unchanged trees. Incremental C scans are close to cold scans (known limitation). A scaling bug was found
and fixed (FreeRDP snapshot: over 37 min to 245 s, identical output).

## 7. Security of CodeGhost itself

`reports/validation/security/self-security.md` and `tests/test_self_security.py` cover symlinks, hostile file names, zip
slip, zip bombs, deep nesting and unsafe YAML. One crash class was found and fixed (deep JSON). Code execution modes
(`--verify-tests`, `--run-tests`) are opt-in. Host mode is not a security boundary. `--sandbox docker` drops capabilities
but still has network access, and the docs say so.

## 8. Limitations and risks

`reports/validation/reliability/risk-register.md` lists 14 risks. The open ones that matter most:

- Recall is low on real vulnerabilities, above all in library code and C/C++.
- The false-positive rate on real code is about half of the error and warning findings sampled.
- The deterministic repair rules demonstrated no successful functional-bug repair (Defects4J complete; BugsInPy partial, 77 of
  166 evaluated).
- There are no AI results.
- Rust and PHP have no data flow.

## 9. Release readiness

**Not ready for a release that claims security effectiveness.** rc/completion (PR 11) is a reproducible release
candidate in the build sense: CI is green, the full suite passes apart from two tests that need huggingface.co, and every
number here can be re-run from `reproducibility/README.md`. No tag, release or package was made, and none should be without
Ranjith's approval.

What blocks a claim of effectiveness, from the evidence above:

1. Held-out C/C++ CVE detection at function level is 2.3% (reserve v3), and on the C dev set every hit also fires on the
   fixed version (MCC 0.0).
2. About half of the sampled real-world error and warning findings are false positives.
3. The deterministic repair rules repaired none of the 249 Defects4J held-out bugs, nor any of the 77 BugsInPy held-out bugs
   evaluated (89 not evaluated, so BugsInPy is partial).
4. The AI-repair arm has never been measured, because no model could be downloaded here.

What can be said honestly: CodeGhost is a working multi-language scanner with conservative, verified rule fixes for the
security and quality patterns it targets, it does not crash on 19 large real repositories, and its weaknesses are measured
and written down.

Suggested order before a release: fix the real-world false-positive classes in section 4 (each has labelled examples), add
library-boundary sources for C, measure the model arm on the dev splits once a model is available, then build a new
held-out set for the next once-only score, because reserve v3 is now used up.
