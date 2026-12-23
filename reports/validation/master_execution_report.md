# CodeGhost taint phase: master execution report

Baseline: `de4a3a8` (main = codeghost-v2). Nothing in this phase was merged into main, tagged, released or published.
Pull requests, each stacked on the one before:

| PR | Branch | What | State |
|---|---|---|---|
| #5 | feat/python-taint | Python taint-aware detection | open |
| #6 | feat/c-taint | C/C++ data-flow and memory-safety analysis | open |
| #7 | bench/independent-v2 | independent detection benchmark v2, real-CVE pairs, repository-level CVEfixes C/C++ | ready for review |
| #8 | bench/repair-v2 | repair benchmark (BugsInPy, Defects4J), five harmful-repair fixes | draft until held-out results land |

## Rules followed

- Held-out partitions (30%, by commit or canonical CVE across overlapping datasets) were fixed before this work. Each
  held-out set below was scored **once**, at a recorded commit, with a mapping or harness pre-registered first.
- All tuning and diagnosis used dev cases only. Harnesses refuse to pick held-out cases one by one.
- Synthetic suites (Juliet, OWASP Benchmark) are reported, but not as evidence about real code.
- Zero-detection cases stay in every denominator. No case was excluded after seeing results.
- Deterministic and AI repair are reported separately. The AI arm could not run (no model can be downloaded here), so
  no AI numbers exist.
- A patch counts only by the project's own tests. "Plausible" (the tests pass) is not "correct".

## Detection results (held-out, scored once)

| Set | Kind | Result |
|---|---|---|
| OWASP BenchmarkPython, covered CWEs | synthetic | TPR 60.3%, FPR 12.3% (v1 46.8 / 14.9) |
| Juliet C/C++ | synthetic | TPR 81.4%, FPR 6.1% (dev 97.2%) |
| PrimeVul function pairs (420) | real | 3 pairs flagged only before the fix |
| Python real-CVE pairs (314 CVEs, OSV/GHSA PyPI) | real | recall 21.3%, precision 63.2%, specificity 87.6% (baseline 19.75 / 62.0 / 87.9) |
| CVEfixes C/C++, repository level (171 CVEs) | real | changed function: recall 11.7%, specificity 90.1%; only 3 CVEs flagged before the fix and not after |

The pattern across sets: synthetic suites overstate real-world detection by a wide margin. Juliet C reaches 81.4%,
while the same rules find 11.7% of real C CVE functions. On real code, most flagged functions stay flagged after the
fix. Reports: `independent-benchmark.md`, `cve-repo-c.md`, `cve-pairs-python.json`.

## Repair results

Pending: the Defects4J (249 bugs) and BugsInPy (166 bugs) held-out runs are in progress, frozen at e49098e (CodeGhost
code). On 51 dev bugs, deterministic repair made no bug's tests pass. Five kinds of harmful patch were found and fixed;
see `failure_analysis/README.md`.

## Product changes in this phase

- Python taint: sanitizers by sink kind, guards, constants, containers, cross-file flows (#5).
- C/C++ analysis on tree-sitter: buffers, allocation sizes, double free / use after free, divide by zero, taint from
  input functions. It also copes with real code (K&R, macros, `#ifdef`, ERROR nodes, structs, `noreturn`, unsigned)
  (#6, #7).
- Repair safety: the five fixes in `failure_analysis/README.md` (#8).

## Blocked or not done

| Item | Why |
|---|---|
| AI repair arm, model comparison | huggingface.co unreachable; no model available |
| CVEfixes repair arm | not started: CVEfixes has no tests to judge a security patch with, so a test-based arm needs PoC exploits that the dataset doesn't ship |
| Library-boundary sources (C and Python) | the largest measured gap; not started. Any analyzer change after 249ac20 needs a new untouched CVE set before comparing |
| Performance, production hardening | not started in this phase |
| Release / PyPI | needs explicit approval; not done |

## Where things are

- `benchmark_results/`: index of every result file.
- `failure_analysis/`: harmful repairs and detection misses.
- `repair_benchmark/`: repair methodology, licences, environment, results.
- `reproducibility/`: commands, tools, versions.
- `execution_state.json`: machine-readable state.
