# Milestone 0 — Architecture Audit & Implementation Roadmap

**Date:** 2026-12-15  
**Base Commit:** `16d89e9` on `codeghost-v2` (plus local uncommitted Detection Intelligence Sprint changes in working tree)  
**Scope:** Full repository inspection prior to incremental evolution into a unified autonomous AI security engineering platform.

---

## 1. Current Architecture Map

```
codeghost.py                      # Root CLI launcher -> codeghost_core.cli:main
codeghost_core/
├── cli.py / main.py / config.py / hook.py / sbom.py
├── pipeline.py                   # Headless scan + deterministic/model fix + diff/zip/SARIF export
├── ask_cli.py                    # Interactive finding approval (--ask / --ask-all)
├── review.py / review_cli.py     # PR diff-line scanner + GitHub suggestion comment poster
├── pr_publish.py / pr/           # Branch push / fork fallback / PR creation & updates
├── monitor.py                    # Fingerprint-based open/new/resolved tracking + HTML/MD/JSON trend
├── ingestion/
│   ├── repo.py, language.py      # Repo walker & extension mapping (Python, JS/TS, Go, Java, Rust, C/C++)
│   ├── ast_parser.py             # Tree-sitter parser manager & CodeUnit extractor
│   └── extractor.py              # Ingestion function extraction orchestrator
├── analysis/
│   ├── universal_scanner.py      # Monolithic (1,634 LOC) polyglot scanner + polyglot function risk fallback
│   ├── provenance.py             # Multi-line comment/string masker, balanced call extractor & scope provenance
│   ├── taint.py                  # Python AST intraprocedural + same-file summary taint engine
│   ├── java_taint.py             # Token/AST-based Java abstract interpreter with RepoIndex cross-file support
│   ├── py_security.py            # Python AST security rules (alias-aware)
│   ├── langrules.py              # JS/TS, Go, C/C++, Django, Python SQL, Spring properties rules
│   ├── langrules_ext.py          # PHP, Go, C, Rust, TS, Python async, Spring/Java provenance rules
│   ├── security_ext.py           # Dockerfile, OpenAPI, missing-auth heuristics (MANUAL)
│   ├── iac_rules.py              # GitHub Workflows, Kubernetes, Terraform, docker-compose
│   ├── secrets.py                # Entropy, credential naming, git --history scanning, redaction
│   ├── containers.py             # Archives (.zip/.jar/.whl), PDF/Office docs, SQLite, binary strings
│   ├── dependency_vulns.py / osv.py # Offline table + OSV bulk DB lookup for manifests & lockfiles
│   └── codegraph.py              # Python AST + regex JS/TS/Go/Java/PHP/Rust/C import & call graph
├── history/                      # Git bug mining, semantic_diff.py, bug_detector.py, commit_miner.py
├── retrieval/                    # FastEmbed + Qdrant + BM25 precedent indexing & hybrid retrieval
├── risk/                         # Risk v2 logistic regression (216k snapshots), snapshot_dataset, scoring, pr_review
├── reasoning/                    # Deterministic / optional Gemini RiskExplanation synthesizer
├── autofix/                      # Early pattern hardening suggestions (generator, sandbox)
├── healing/                      # Production deterministic + local GGUF fixer (findings_fix, langfix*, test_gate, local_model, patch_review, runner)
├── testing/                      # Change-based test selection (select.py), flaky pattern + opt-in rerun (flaky.py)
├── agents/                       # Multi-step CLI `investigate` pipeline (orchestrator, investigator, reviewer, verifier)
├── api/                          # FastAPI server (app.py, scan_service.py, export.py, report.py)
└── data/                         # Bundled risk_v2.joblib, baseline_model.joblib, Qdrant store, web scan state
frontend/                         # React 19 + TypeScript + Vite 8 + Tailwind v4 UI (Landing, Overview, FunctionDetail, History, HealPanel, Diff)
benchmarks/ / evaluation/         # Self-authored FN suite, Semgrep/CodeQL runners, OWASP BenchmarkJava evaluator
scripts/                          # Benchmarks, model download, OSV refresh, install_smoke.py
tests/                            # 58 pytest test modules (481 passing with CI deselections)
reports/validation/               # Frozen benchmark JSONs, Semgrep v3->v4, CodeQL, repair quality, PR validation
backend/ (untracked)              # Pre-rename runtime data artifacts (`backend/data/...`); preserved untouched
```

---

## 2. Existing Capability Inventory

| Capability | Status | Details & Evidence |
|---|---|---|
| **Multi-file & polyglot scanning** | Working | Tree-sitter grammars for 7 language families (`py`, `js`, `ts`/`tsx`, `java`, `go`, `rust`, `cpp`); text/config/IaC/secret/container/dependency scanning in `universal_scanner.py` + `containers.py`. |
| **Static rules & provenance** | Working | Python AST (`taint.py`, `py_security.py`), Java cross-file abstract interpreter (`java_taint.py`), shared multi-line statement/variable provenance (`provenance.py`), plus `langrules.py`/`langrules_ext.py`/`iac_rules.py`. |
| **Dependency & OSV / SBOM** | Working | Parses Maven `pom.xml`, Python `requirements*.txt`, JS `package.json`, `go.mod`, lockfiles; offline table + `update-db` OSV SQLite cache; CycloneDX `sbom.cdx.json`. |
| **Deterministic repair & verification** | Working | Verified rules in `findings_fix.py`, `langfix.py`, `langfix_ext.py`; patch boundary, AST/compiler (`javac`), re-scan, `agents/reviewer.py`, `test_gate.py` (`--verify-tests`, Docker sandbox). |
| **Local LLM repair** | Suggestion-only | GGUF Qwen2.5-Coder (1.5B/3B/7B via `llama-cpp-python`), self-consistency voting, `patch_review.py` semantic vetoes (`model-comparison.md` & `repair-quality.md`). |
| **Code graph & `investigate`** | Partial / Working | Python AST + regex multi-lang `codegraph.py`; `investigate` ranks findings by dependents, computes exposure (`Investigator`), reviews, verifies patches. |
| **Git history & Risk v2** | Working | Chronological & leave-one-repo-out validated logistic regression (`ROC-AUC 0.78` backtest, `0.74` LORO) on Python; heuristic fallback for polyglot functions. |
| **GitHub CI / PR / Monitor** | Working | CLI (`scan`, `fix`, `review`, `monitor`, `graph`, `tests`, `investigate`), SARIF 2.1.0, GitHub Action (`report`, `review`, `pr`, `monitor`), fingerprint tracking (`monitor.py`). |
| **Web UI** | Working (v1 scope) | FastAPI + React pages (`Landing`, `Overview`, `FunctionDetail`, `History`, `HealPanel`) focused on Risk v2 + findings + heal diff approval. |

---

## 3. Missing Capability Matrix

| Platform Pillar | Current State | Target State | Gap |
|---|---|---|---|
| **1. Repository Intelligence** | Scattered across `language.py`, `universal_scanner.py`, `dependency_vulns.py`, `codegraph.py`, `investigator.py`. No C#/Ruby/Kotlin/Swift adapters; no unified framework/auth/trust-boundary model. | Unified `RepositoryProfile` modeling languages (with honest capability tiers), frameworks, dependencies, entry points, auth boundaries, DB/sensitive sinks, trust boundaries, excluding generated code cleanly. | Build `codeghost_core/intelligence/` + Tree-sitter/syntax adapters & tests for new languages where grammars/parsers exist. |
| **2. Advanced AST, CFG & Semantic Analysis** | Python uses stdlib `ast` (`taint.py`); Java uses token-based `java_taint.py`; JS/TS/Go/PHP/Rust/C use regex + `provenance.py`. No generalized Tree-sitter CFG/scope/SSA layer. | Unified AST + CFG + semantic symbol/scope/reachability IR over Tree-sitter ASTs (Python, JS/TS, Java, Go first), uniform sanitizer/framework modeling. | Build modular `codeghost_core/engine/` (AST normalizer, CFG with branch/loop/exception/early-return/reachability, symbol scopes, framework semantics). |
| **3. Interprocedural & Cross-Language Dataflow** | Cross-file taint exists only in Java (`RepoIndex`); same-file in Python (`taint.py`); single-scope in JS/TS/Go (`provenance.py`). No frontend-to-backend API contract tracing. | Interprocedural call-graph taint summaries across modules for Python, JS/TS, Go, Java; callback/async propagation; cross-language API endpoint <-> client call & DB operation linking. | Build unified interprocedural summary solver + cross-language HTTP/API contract edge linker. |
| **4. Complete Vulnerability Intelligence** | Semgrep `v4` recall 45.0% (28.3% held-out); CodeQL 24.0%. Zero/low recall on XXE (`0%`), SSRF (`11.7%` CodeQL), path traversal (`12.4%`), CWE-117 log injection, NoSQL/LDAP/XPath/EL injection, IDOR/broken access control, missing security headers, ReDoS. | Systematic source/sink/sanitizer specs across all required classes (Injection, Web, Auth/Authz, Config, XXE, Crypto, Memory, Concurrency, IaC/Supply-chain) with strict FP guards & positive/negative/look-alike tests. | Implement structured rule/taint specs per vulnerability family and eliminate CodeQL Python negative FPs (`30.5%` spec -> target `>90%`). |
| **5. AI Investigation Engine** | `agents/investigator.py` only collects graph metrics (callers, entry reachability, git blame). `retrieval/` (FastEmbed+Qdrant) and `reasoning/` are separate and used only for Risk v2 function explanations. | Unified `SecurityInvestigator`: grounds static + taint evidence with code context, RAG historical bug patterns, exploitability trace, missing validation analysis, FP likelihood scoring, calibrated confidence, and strict abstention. Optional local GGUF reasoning without external APIs. | Bridge `retrieval/`, `engine/`, and `agents/investigator.py` with structured `InvestigationReport` & strict anti-hallucination verification. |
| **6. Autonomous Repair Pipeline** | Dual paths exist (`autofix/` defensive templates vs `healing/` rule+local-LLM loop). Deterministic fixes cover a narrow subset; type-checking (`mypy`/`tsc`) missing; candidate ranking basic. | Unified safe repair pipeline over all verified rules + constrained multi-candidate local model suggestions, strict boundary/syntax/type/test-suite/sandbox/rescan gates, confidence calibration, suggestion-only default for AI patches. | Consolidate repair orchestration cleanly while preserving `findings_fix` APIs and CLI compatibility. |
| **7. Independent Verification Engine** | Split across `agents/verifier.py`, `agents/reviewer.py`, `healing/patch_review.py`, `healing/test_gate.py`. Checks patch syntax/rescan/AST rules, doesn't re-verify tainted source-to-sink path elimination independently or verify behavioral equivalence systematically. | Dedicated `codeghost_core/verification/` subsystem completely decoupled from detector and patch generator: re-validates source-to-sink paths, sanitizer presence, diff locality, regression tests, pre/post behavior checks, and security regressions. | Build independent path & patch verifier consuming only `(before_artifact, patch, after_artifact, contract)` — no shared generator state. |
| **8. Continuous GitHub Security Intelligence** | Supports `scan`, `review`, `pr`, `monitor` CLI & Action. Missing historical vulnerability recurrence per module, regression pattern mining, dependency-diff risk alerts, and unified API persistence across runs. | Historical security intelligence store tracking recurring CWEs/files, regression hotspots, remediation velocity, dependency diffs, and trend APIs for UI + CI. | Extend `monitor.py` + add historical intelligence index + REST endpoints. |
| **9. Enterprise Dashboard & UI** | Clean React UI covering scan overview, function risk, file errors, heal panel, scan history. Lacks dependency/attack-path graph, evidence/taint trace explorer, AI investigation report view, benchmark/verification status, severity/trend heatmaps. | Evolved React + FastAPI console adding vulnerability breakdown, severity & risk heatmap, interactive dependency & source-to-sink viewer, investigation report drawer, repair/patch verification matrix, and continuous monitor trends. | Evolve existing Vite/React pages & add clean typed FastAPI endpoints reusing backend models. |
| **10. Benchmarking & Hardening** | Semgrep v4 (`45.0%`), CodeQL (`24.0%`), OWASP BenchmarkJava (dev set), self-authored FN (`88.4%`), 481 tests passing. | Full M1–M10 benchmark tracking (recall, precision, specificity, latency, repair correctness, regression rate), CI matrix across Linux & Windows, resource bounds & sandbox hardening. | Continuous per-milestone regression gates + final M10 hardening run (no held-out tuning). |

---

## 4. Technical Debt Assessment

1. **Monolithic `universal_scanner.py` (1,634 LOC)**: mixes file walking, encoding/secret checks, Python AST visitor (`_check_python`), JSON/YAML/HTML/INI/CSS/SQL/Shell parsers, inline Java/JS/Go/Rust/C regex loops, and polyglot function risk scoring. *Plan*: keep `detect_file_errors` and `scan_repository_all_files` stable as facades while delegating language/semantic passes cleanly to modular adapters.
2. **Duplicate repair subsystems (`autofix/` vs `healing/`)**: `codeghost_core/autofix/generator.py` explicitly notes it contains regex defensive wrappers (`d[k] -> d.get(k)`) superseded by `codeghost_core/healing/`. Must unify or keep `autofix/` cleanly integrated/scoped without creating a third competing fixer.
3. **Regex-only non-Python graph (`codegraph.py`) & line-based `langrules_ext.py` checks**: regexes miss dynamic/aliased imports, shadowed scopes, and multi-hop calls; migrating graph & rule queries onto shared Tree-sitter AST/CFG utilities removes brittle regex heuristics.
4. **Disconnected RAG / Reasoning (`retrieval/`, `reasoning/`, `history/`) vs Security Investigation (`agents/`)**: vector search currently indexes bug-fix commit pairs (`codeghost_bug_history`) for risk prediction only, not security finding triage or patch precedent retrieval.
5. **High Python False Positives on CodeQL (`30.5%` specificity, `41 FP / 18 TN`) & XSS/Cookie Semgrep FP regressions**: naive pattern checks in `py_security.py` / `universal_scanner.py` (e.g., `jinja2.Environment`, regex patterns, unvalidated command/path sinks) trigger on sanitized/validated paths that CFG + taint sanitization tracking will clear.
6. **Silent broad `except Exception` in several API/pipeline boundaries & untested Windows model setup**: `scan_service.py` uses background threads with JSON files on disk; adding typed schemas, structured logging, bounded caches, and strict error reporting hardens enterprise reliability.

---

## 5. Benchmark & Test Baseline (Verified on Current Tree)

- **Pytest CI Suite** (`tests -q --deselect test_cli_mode_scan_execution --deselect test_real_bge_embedding_and_retrieval`, `NO_PROXY=127.0.0.1,localhost`): **481 passed, 6 skipped, 2 deselected** (1 `PytestCollectionWarning`).
- **Windows Install Smoke** (`scripts/install_smoke.py`): **14/14 checks passed**.
- **Semgrep External Benchmark** (`semgrep/semgrep-rules` @ `bcee624`, mapped classes):
  - **Overall mapped**: `45.0%` recall (`635 TP`, `777 FN`), `91.2%` specificity (`74 FP`, `771 TN`), `89.6%` precision, `68.3%` file-level upper bound, `21.4%` incl. 1,561 unmapped (`v3` baseline was `27.8%` rec / `89.0%` spec).
  - **Dev**: `48.6%` recall (`564/1,161`), `90.2%` specificity (`62 FP`).
  - **Held-out** (untouched): `28.3%` recall (`71/251`), `94.4%` specificity (`12 FP`).
- **CodeQL External Benchmark** (`github/codeql` @ `19129901de`, one-shot untuned):
  - **Overall mapped**: `24.0%` recall (`832 TP`, `2,633 FN`), `80.2%` specificity (`115 FP`, `467 TN`), `87.9%` precision, `42.8%` file-level upper bound, `11.0%` incl. 4,121 unmapped CWEs.
  - **Per-language**: Python `49.0%` rec / `30.5%` spec; JS `31.8%` rec / `76.9%` spec; Java `11.5%` rec / `84.1%` spec; Go `7.8%` rec / `97.7%` spec.
- **Self-Authored FN Suite**: `88.4%` (`122/138`) main, `94.9%` (`37/39`) held-out, `98.3%`/`100.0%` specificity.
- **Risk v2**: `0.78` chronological ROC-AUC / `32.2%` bugs in top 20% LOC; `0.74` LORO mean ROC-AUC.

---

## 6. Milestone Dependency Graph

```
[M0 Audit & Roadmap]
        │
        ▼
[M1 Unified Repository Intelligence] ──────────────────────────────────┐
        │                                                              │
        ▼                                                              │
[M2 AST, CFG & Semantic IR Engine]                                     │
        │                                                              │
        ▼                                                              │
[M3 Interprocedural & Cross-Language Taint]                            │
        │                                                              │
        ├──────────────────────────────┐                               │
        ▼                              ▼                               │
[M4 Complete Vulnerability Intel]   [M5 AI Investigation Engine]       │
        │                              │                               │
        └──────────────┬───────────────┘                               │
                       ▼                                               │
            [M6 Autonomous Repair Pipeline]                            │
                       │                                               │
                       ▼                                               │
            [M7 Independent Verification Engine]                       │
                       │                                               │
        ┌──────────────┴───────────────┐                               │
        ▼                              ▼                               ▼
[M8 Continuous GitHub Intel]   [M9 Enterprise UI & Reporting] ◄────────┘
        │                              │
        └──────────────┬───────────────┘
                       ▼
[M10 Independent Benchmarking, Performance & Production Hardening]
```

---

## 7. Detailed Implementation Plan (Milestones 1–10)

### Milestone 1 — Unified Repository Intelligence (`codeghost_core/intelligence/`)
- Build typed `RepositoryProfile` models (`LanguageSummary`, `DependencySpec`, `FrameworkSignal`, `EntryPoint`, `AuthBoundary`, `TrustBoundary`, `SensitiveSinkSite`).
- Parse dependency manifests & lockfiles across Python, JS/TS, Java/Maven/Gradle, Go, Rust, PHP, Ruby, C#.
- Detect frameworks (Django, Flask, FastAPI, Spring, Turbine, Express, Next.js, NestJS, Gin/Echo/GORM, Laravel, etc.), HTTP/CLI/Serverless/CI entry points, auth guards, and trust boundaries while cleanly classifying generated/vendored artifacts.
- Add language capability registry distinguishing `full_ast` vs `rules_and_universal` vs `inventory_only` (expand with Ruby/C#/Kotlin adapters only when backed by parsers + rules + tests).
- Integrate CLI (`codeghost intel`) and `ScanService` metadata cleanly without breaking existing `RepoScanReport` schemas.

### Milestone 2 — Advanced AST, CFG & Semantic Engine (`codeghost_core/engine/`)
- Build unified Tree-sitter AST adapter & symbol/scope tables for Python, JS/TS, Java, Go (with optional C/C++/Rust/PHP adapters).
- Build Control Flow Graph (CFG) builder handling `if/elif/else`, `switch/match`, `for/while`, `try/except/finally`, early `return`/`raise`/`throw`/`break`/`continue`, and unreachable block pruning.
- Integrate constant propagation, value-range / predicate guards (`isinstance`, `isdigit`, `startsWith`, `.contains`), and uniform framework sanitizer/encoder registry across languages.

### Milestone 3 — Interprocedural & Cross-Language Data Flow
- Implement topological / fixed-point interprocedural function summaries (param-to-sink, param-to-return, side-effect/container mutation) across modules via resolved call graph (`codegraph` upgraded with Tree-sitter symbol edges).
- Support callbacks, lambdas, async/await (`Promise`/goroutine/`asyncio`), and middleware chains (Express `(req, res, next)`, Spring Filters/Interceptors, FastAPI `Depends()`).
- Implement cross-language API contract linker: match frontend `fetch`/`axios` calls & OpenAPI specs against backend route paths/parameters and backend queries/DB schemas.

### Milestone 4 — Complete Vulnerability Intelligence
- Close gaps systematically across Injection (SQLi, NoSQLi, CMDi, LDAP, XPath, SSTI, SpEL/OGNL EL), Web (XSS, CSRF, SSRF, Open Redirect, Path Traversal, File Inclusion, Deserialization, Request Smuggling cues), Auth/Authz (JWT, Weak Auth, Missing Auth / BOLA / IDOR, Privilege Escalation, Session, Secrets, Weak Password Hash), Config (Cookies, CORS, Security Headers, TLS, Debug, Defaults), XXE (Node `libxmljs`/Java StAX/SAX/DOM/Python `xml.etree`/`lxml`), Crypto/Memory/Concurrency/CI/IaC/Log Injection (`CWE-117`)/ReDoS (`CWE-400`).
- Refactor `universal_scanner.py` delegates cleanly so rules remain modular, deterministic, evidence-backed, and covered by positive/negative/look-alike unit tests.

### Milestone 5 — AI Security Investigation Engine (`codeghost_core/investigation/`)
- Upgrade `agents/investigator.py` + `reasoning/` + `retrieval/` into an evidence-grounded `SecurityInvestigator`:
  - Traces full AST/CFG/taint attack path, inspects callers/middleware/validators, retrieves semantically similar historical fixes/patterns via FastEmbed/BM25, evaluates false-positive indicators, and produces calibrated confidence + remediation plan.
  - Supports optional local GGUF summarization strictly grounded in retrieved spans (refuses fabricated lines/symbols and abstains on insufficient evidence; never self-approves).

### Milestone 6 — Autonomous Repair Pipeline (`codeghost_core/healing/` + unified `autofix`)
- Unify candidate generation across deterministic rules and bounded multi-candidate local GGUF generation, enforcing patch-boundary checks, language syntax & type checks (`py_compile`/`ast`, `node --check`/`tsc` where installed, `javac`, `gofmt`), isolated sandbox execution, regression test gating (`test_gate.py`), and post-patch security rescan.
- Keep AI patches strictly suggestion-only until independently verified & approved.

### Milestone 7 — Independent Verification Engine (`codeghost_core/verification/`)
- Build an independent verifier interface completely separated from detector/repair internals:
  - Re-runs independent CFG/taint source-to-sink checks on touched paths before & after patching, verifies sanitizer semantics, checks AST/type invariants & guard preservation, runs tests, rejects incomplete/noisy/regressing patches, and outputs signed structured verification reports.

### Milestone 8 — Continuous GitHub Security Intelligence
- Expand `monitor.py`, `review.py`, `pr_publish.py`, and `action.yml` with historical vulnerability intelligence store (recurring CWEs per module, regression pattern mining, remediation latency, dependency manifest diff alerts, hotspot scoring across commits), strictly honoring branch protection and token permissions.

### Milestone 9 — Enterprise Dashboard & UI (`frontend/` + `codeghost_core/api/`)
- Extend FastAPI routes and existing React UI (`Overview`, `FunctionDetail`, `History`, new tabs/drawers) cleanly: add Repository Intelligence profile, Severity/Module Risk Heatmap, Interactive Dependency & Source-to-Sink Attack Path view, Investigation Report panel, Patch Comparison & Independent Verification matrix, and Continuous Monitoring trend views.

### Milestone 10 — Independent Benchmarking, Performance & Production Hardening
- Run full Semgrep (`dev` vs `heldout`), CodeQL, OWASP BenchmarkJava, self-authored FN, repair quality, and real-world repo latency/memory benchmarks cleanly without held-out tuning.
- Add incremental file caching, resource limits, Windows/Linux CI verification, and full updated documentation (`README.md`, `CHANGELOG.md`, benchmark & production-readiness reports).

---

## 8. Risk Register

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| **Benchmark overfitting / data leakage** | Medium | High | Strict dev vs held-out Semgrep isolation; freeze CodeQL evaluation to final milestone verification; report regressions candidly. |
| **Specificity drop while chasing recall** (as seen in Python CodeQL `30.5%`) | High | High | Require CFG guard & sanitizer checks plus negative/look-alike unit tests for every new rule before integrating. |
| **Performance degradation on large repos** | Medium | Medium | Single-pass AST parsing with file content hashing/cache, lazy interprocedural summary building, strict size/timeout bounds. |
| **Breaking existing CLI / Action / API contracts** | Medium | High | Preserve `codeghost_core` namespace, `RepoScanReport` schema, `findings_fix` APIs, and run full 481+ pytest suite after every milestone. |
| **Overclaiming AI verification / unsafe auto-fixes** | Low | High | Independent `verification/` module cannot share state with repair/LLM; AI patches stay suggestion-only by default. |

---

## 9. Acceptance Criteria per Milestone

- **M0 (Current)**: Complete architecture map, capability/gap matrices, technical debt audit, verified benchmark baseline, dependency graph, implementation plan, risk register, acceptance criteria documented. *(Passed upon verification below.)*
- **M1**: `codeghost_core.intelligence.build_repository_profile` accurately detects languages (with capability tiers), dependencies across all major ecosystems, frameworks, entry points, auth boundaries, and trust boundaries on polyglot fixtures; CLI & API expose profile cleanly; unit + integration tests + full existing suite pass.
- **M2**: Unified Tree-sitter AST + CFG + scope/guard IR passes unit tests across Python, JS/TS, Java, Go (branches, loops, exceptions, early returns, unreachable code, constant/sanitizer guards) with zero regressions on existing tests.
- **M3**: Cross-file/interprocedural taint tracks sources across module boundaries, async/callbacks, and frontend->backend API contracts with positive/negative/sanitized tests passing.
- **M4**: Coverage added across Injection, Web, Auth/Authz, Config, XXE, Crypto/Memory/Concurrency/Log-injection/ReDoS classes with positive/negative/look-alike tests and measured dev Semgrep / CodeQL-python-FP improvements.
- **M5**: `SecurityInvestigator` produces evidence-grounded, RAG-backed `InvestigationReport`s with calibrated confidence and explicit abstention when evidence is missing; unit tests verify zero fabricated lines/claims.
- **M6**: Unified repair pipeline validates syntax, patch boundaries, types/compilers (where available), sandbox execution, tests, and post-fix rescans; AI remains suggestion-only.
- **M7**: Independent `VerificationEngine` validates path elimination, sanitization, behavioral equivalence tests, and regression prevention independently of detector/fixer state.
- **M8**: `monitor.py` + historical security store tracks recurring CWEs, regression patterns, dependency deltas, and exposes CLI/API outputs without violating branch protection.
- **M9**: Frontend (`tsc -b`, `vite build`, lint) + FastAPI API tests pass cleanly; all new security intelligence, attack paths, investigation, patch verification, and monitoring views render real backend data.
- **M10**: Full Linux/Windows CI test suite passes, Semgrep/CodeQL/OWASP/FN benchmarks re-measured and documented honestly with unresolved gaps, and package smoke tests pass without errors.
