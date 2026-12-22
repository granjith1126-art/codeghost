# Supported languages: what each one actually gets

The depth of analysis is **not** the same across languages. This table says what runs for each language and what has
been measured. "Measured" means an independent held-out benchmark or a real-repository run; dev-only numbers are marked.

| Language | Parsing | Data flow (taint) | Cross-function / cross-file | Memory / arithmetic | Fixes | Evidence |
|---|---|---|---|---|---|---|
| Python | `ast` | yes: sources, sinks, sanitizers, guards (`analysis/taint.py`) | cross-function and cross-file (project pass, up to 3,000 files; a larger project gets an `ANALYSIS_LIMITATION`) | n/a | rules + verified fixes | OWASP Python held-out TPR 60.3% / FPR 12.3%; 314 real CVE pairs: recall 21.3%, precision 63.2% (PR 7) |
| Java | Tree-sitter + `javac` for fixes | yes (`analysis/java_taint.py`, `engine/`), taint-aware sinks | cross-function and cross-file via `engine/interprocedural.py` | n/a | rules, compile-checked | Juliet Java held-out 50.5% / 13.8% (measured twice, so no longer fully independent) |
| C / C++ | Tree-sitter, no preprocessor (object-like macros, K&R, declaration macros and body `#if` branches handled) | yes (`analysis/c_taint.py`): sources, API contracts with confidence, sinks | inlining to depth 6, call summaries, recursion, struct function pointers, cross-file; incomplete call graphs lower confidence | use-after-free, double/invalid free, mismatch, return of local, NULL, file lifetime, integer overflow / underflow / truncation, divide by zero, bounds | a few rule fixes | Juliet C held-out 81.4% / 6.1%; CVEfixes repository-level held-out function recall 11.7% (17 of 20 hits persist after the fix) at the frozen analyzer; later changes are dev-only until the reserve set is scored |
| JavaScript / TypeScript | Tree-sitter | yes (`engine/`) | cross-function and cross-file (`engine/interprocedural.py`) | n/a | rules | SecBench.js held-out: 65% of code, command and path injection sinks found; no prototype pollution or ReDoS rules |
| Go | Tree-sitter | yes (`engine/`) | cross-function and cross-file | n/a | rules | rule tests only (dev) |
| Rust | Tree-sitter | **no**: pattern rules only (`unsafe`, `transmute`, unchecked access, shell/SQL `format!`) | no | no | few | rule tests only (dev) |
| PHP | regex rules | **no** | no | n/a | rules (escapeshellarg, `random_int`, ...) | DVWA counts only (not an accuracy measure) |
| Config / IaC / CI / Docker / dependencies | YAML/JSON/TOML/HCL parsers | n/a | n/a | n/a | rules | self-authored false-negative suite; vulnerable dependencies from the offline OSV database |

## Limitations every language shares

- No full preprocessor, type checker, or build system. Code that only makes sense after a build step (generated code,
  macros that define functions) can be missed. For C/C++, regions the parser cannot read are reported per file as
  `C_PARSE_LIMITATION` (info).
- A finding is static evidence, not proof of exploitability. Severity and confidence are heuristics.
- Analyses that cannot run (size limits, a checker failure) produce `ANALYSIS_LIMITATION` findings instead of silently
  reporting nothing.

Real-repository behaviour per language (scan time, findings, parse limitations, hand-checked samples) is in
[`../real_world/`](../real_world/).
