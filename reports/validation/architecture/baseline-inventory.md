# Baseline inventory (2026-12-22)

Starting point for the completion programme. Hashes are after the 2026-12-22 history rewrite
(old ones: [`commit-map.md`](../commit-map.md) on the docs branch).

## Branches and pull requests

| PR | Branch | Base | What | State |
|---|---|---|---|---|
| 2, 3, 4 | fix/stabilization-defects, bench/independent-detection, feat/taint-aware-sinks | main | stabilization, independent benchmark v1, Java taint-aware sinks | merged (main `683ee38`) |
| 5 | feat/python-taint | main | Python taint refinement | open |
| 6 | feat/c-taint | feat/python-taint | C/C++ data flow and memory safety | open |
| 7 | bench/independent-v2 | feat/c-taint | mapping v2, real-CVE pair harnesses, CVEfixes repository-level held-out (scored once) | open |
| 8 | bench/repair-v2 | bench/independent-v2 | BugsInPy / Defects4J deterministic repair benchmark; held-out runs in progress | open |
| 9 | feat/c-interproc | main (stacked on 8 in content) | C/C++ summaries, contracts, memory lifetime, integer checks | open |
| 10 | docs/readme-refresh | main | README to current results, assistant-file removal, commit map | open |
| — | rc/completion | feat/c-interproc | this programme | new |

## Source tree (codeghost_core, Python lines)

| Package | Lines | Role | Integration note |
|---|---:|---|---|
| analysis | 13.6k | universal scanner, Python/Java/C taint, secrets, IaC, dependencies, OSV | the default `scan`/`fix` path |
| healing | 5.2k | rule fixes, local-model fallback, verification | default `fix` path |
| risk | 3.5k | bug-risk model | web app and `risk` features |
| engine | 3.2k | AST IR, CFG, PDG, interprocedural and cross-language tracer (Python, JS/TS, Java, Go) | used by `investigation`, `verification` and wired into the scanner for Go/Java; a **second** Python taint implementation beside `analysis/taint.py` |
| api + frontend | 1.5k + React | optional website | only for `serve` |
| ingestion, history, retrieval | 3.3k | clone, git history, embeddings | retrieval needs a model download (blocked here) |
| intelligence, investigation, reasoning, agents, verification | 2.6k | investigate / review / verify pipeline | `investigate` command |
| autofix, pr, testing, monitoring | 1.5k | patch export, PR publishing, test selection, feedback store | `monitoring.feedback` is only reached from tests |

Duplicated or disconnected parts, to be handled with care (removing them risks breaking working features):
- Two Python taint engines (`analysis/taint.py` in the scanner, `engine/` in investigate/verify). Findings use different
  objects (`FileErrorRecord` vs `DataFlowFinding`).
- `monitoring/feedback.py` (FeedbackStore, PSI drift) is not reached from any command.
- C/C++ has its own analyzer (`analysis/c_taint.py`) outside `engine/`.

## Tests and benchmarks

- 83 test files; full suite on feat/c-interproc: 646 passed, 6 skipped, 1 failed (needs huggingface.co, not reachable
  here), 4 deselected (`tests/test_retriever.py`, same reason).
- Benchmarks: self-authored false-negative suite, Semgrep/CodeQL rule tests (dev), OWASP Python/Java, Juliet Java/C,
  SecBench.js, PrimeVul, CVEfixes repository-level, Python real-CVE pairs, BugsInPy, Defects4J.
- Held-out sets already scored (frozen as historical evidence): OWASP Python, Juliet C, PrimeVul, Python CVE pairs,
  CVEfixes C/C++ (171 CVEs), Juliet Java (twice). New untouched set: reserve v3 (49 DiverseVul commits, not scored).

## Documented limitations carried forward

- C/C++ separates vulnerable from fixed code poorly on real CVEs (function recall 11.7%, 17 of 20 hits persist).
- Python real-CVE recall 21.3%; misses are mostly library code.
- No repair model can be downloaded here; every repair result is deterministic.
- Sandbox: `--sandbox docker` isolates; the default test runner executes repository code with host privileges.
