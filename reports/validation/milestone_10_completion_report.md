# CodeGhost Platform Evolution (Milestones 0–10) — Final Completion Report

**Date**: 2026-12-16
**Baseline commit**: `16d89e9` (`codeghost-v2` / `main`)
**Intermediate milestone commit pushed**: `9576d31`
**Working tree**: Milestone 10 benchmarks, documentation, and `provenance.py` performance fix (`extract_braced_scopes` $O(N)$ linear pass) ready for final review.

---

## 1. Completed Milestones (0–10)

| Milestone | Scope Implemented | Primary Artifacts | Status |
|---|---|---|---|
| **M0** — Architecture Audit & Roadmap | Architecture map, capability matrix, technical debt, dependency graph, risk register, acceptance gates | `reports/architecture/milestone_0_audit_and_roadmap.md` | **Completed** |
| **M1** — Unified Repository Intelligence | Honest language support tiers, multi-ecosystem manifests (`PyPI`, `npm`, `Maven`, `Gradle`, `Go`, `Cargo`, `RubyGems`, `Composer`, `NuGet`), frameworks, entry points, auth/trust boundaries, infra assets, CLI `intel`, `GET /api/scans/{id}/intel` | `codeghost_core/intelligence/` | **Completed** |
| **M2** — AST, CFG & Semantic IR | Python `ast` + Tree-sitter (JS/TS/TSX/Java/Go) CFGs, reachability pruning, early-exit/branch predicate guards, CWE-scoped sanitizers | `codeghost_core/engine/{ir,cfg,ast_ir,semantics}.py` | **Completed** |
| **M3** — Interprocedural & Cross-Language Flow | Project-wide `FunctionSummary` fixed point (`param_to_sink`, `param_to_return`, `returns_taint`), Express callback chains, frontend `fetch`/`axios` → backend route → sink tracing | `codeghost_core/engine/{interprocedural,cross_lang}.py` | **Completed** |
| **M4** — Vulnerability Intelligence & Precision | NoSQLi, LDAP, XPath, SSTI/SpEL/OGNL, CSRF, CORS Origin reflection, HTTP request smuggling, Open Redirect, unverified JWT decode, weak password hashes, insecure cookies, weak crypto/TLS, XXE, ReDoS, TOCTOU, log injection, heuristic IDOR + Python `taint.py` & `py_security.py` FP guards | `codeghost_core/analysis/vuln_intel.py`, `provenance.py` | **Completed** |
| **M5** — AI Security Investigation Engine | Evidence-grounded `SecurityInvestigator`: source snippet verification, CFG reachability/guard lookup, M1 boundary context, relevance-filtered RAG precedents, calibrated confidence, explicit abstention | `codeghost_core/investigation/` | **Completed** |
| **M6** — Safe Autonomous Repair Pipeline | Candidate synthesis (legacy `findings_fix` rules + M4 security rules + optional local GGUF gated strictly `suggestion_only` unless approved), sandboxed evaluation with zero mutations to original repo | `codeghost_core/healing/repair_pipeline.py` | **Completed** |
| **M7** — Independent Verification Engine | Decoupled `VerificationEngine`: diff boundary & anti-suppression checks, Python/Tree-sitter syntax checks, target-finding elimination & non-regression check, optional isolated pytest execution | `codeghost_core/verification/` | **Completed** |
| **M8** — Continuous GitHub Intelligence | `monitor.py` historical regression (`reopened`) tracking, module hotspots, recurring rules, cumulative resolutions; `pr_publish.py` default/protected-branch push guard | `codeghost_core/monitor.py`, `codeghost_core/pr_publish.py` | **Completed** |
| **M9** — Enterprise Dashboard & Platform API | `/api/scans/{id}/intel`, `/security-intelligence`, `/investigate`, `/repair-preview` endpoints + React `SecurityIntelPanel` component in `Overview.tsx` | `codeghost_core/api/app.py`, `frontend/src/components/SecurityIntelPanel.tsx` | **Completed** |
| **M10** — Benchmarking & Hardening | `provenance.py` $O(N^2)$ brace-loop & regex backtracking fix (CodeQL runtime reduced from >300s hang to 27s); Semgrep, CodeQL, self-authored FN, CLI install smoke, frontend build & pytest regression verified | `reports/validation/external-{semgrep,codeql}-m10.json`, `fn-results-m10.json` | **Completed** |

---

## 2. Verification Results

- **Pytest suite**: Clean post-edit run of `.\.venv\Scripts\python -m pytest tests -q --deselect tests/test_e2e_full_pipeline.py::test_cli_mode_scan_execution --deselect tests/test_retriever.py::test_real_bge_embedding_and_retrieval` (with `NO_PROXY=127.0.0.1,localhost`): **505 passed, 6 skipped, 2 deselected** (1 `PytestCollectionWarning` on `TestFailure` dataclass in `codeghost_core/healing/runner.py`).
- **CLI Install Smoke (`scripts/install_smoke.py .\.venv\Scripts\codeghost.exe`)**: **14/14 checks passed** (`--version`, `doctor`, `fix`, `corrected-repo`, `patch`, `zip`, `original untouched`, `sarif`, `--strict`, exit codes).
- **Frontend Production Build (`cd frontend && npm run build`)**: **`tsc -b && vite build` succeeded with 0 errors** (`33 modules transformed`, built in `322ms`).

### External & Internal Detection Benchmarks (M10 vs Pre-Sprint / v4)

| Benchmark | Metric | Pre-M10 (`v4` / prior) | Milestone 10 (`m10`) |
|---|---|---|---|
| **Semgrep (`bcee624`) — Overall Mapped (1,412 pos / 845 neg)** | Recall / Specificity / Precision | 45.0% (`635 TP`) / 91.2% (`74 FP`) / 89.6% | **45.7%** (`645 TP`) / 90.2% (`83 FP`) / 88.6% |
| **Semgrep (`bcee624`) — Dev Split (1,161 pos / 630 neg)** | Recall / Specificity | 48.6% / 90.2% | **49.4%** (`573 TP`) / 88.7% (`71 FP`) |
| **Semgrep (`bcee624`) — Held-Out Split (251 pos / 215 neg)** | Recall / Specificity | 28.3% (`71 TP`) / **94.4%** (`12 FP`) | **28.7%** (`72 TP`) / **94.4%** (`12 FP`) |
| **CodeQL (`19129901de`, untuned, 3,465 mapped pos / 582 neg)** | Recall / File-UB / Specificity | 24.0% (`832 TP`) / 42.8% / 80.2% (`115 FP`) | **24.4%** (`844 TP`) / **45.7%** / **80.4%** (`114 FP`) |
| **CodeQL — Python** | Recall / Specificity | 49.0% / 30.5% | 47.9% / **39.0%** (`36 FP / 23 TN`) |
| **CodeQL — JavaScript / Java / Go** | Recall | 31.8% / 11.5% / 7.8% | **32.0% / 12.3% / 8.4%** |
| **Self-authored FN suite (138 pos / 58 neg)** | Strict Recall / Any Warning+ / Spec | — | **88.4%** (`122/138`) / **91.3%** (`126/138`) / **98.3%** (`57/58`) |

---

## 3. Known Limitations (Honest Scope)

1. **Multi-file AST/CFG engine vs legacy CLI `scan` path**: `codeghost_core/engine/` (M2/M3 interprocedural + cross-language IR) is wired into `GET /api/scans/{id}/security-intelligence`, `SecurityInvestigator`, and `VerificationEngine`; the standalone file-by-file `run_external_benchmark.py` / `detect_file_errors()` pipeline still uses single-file rules, `taint.py`, `provenance.py`, and `vuln_intel.py`, which explains why multi-file CodeQL Go/Java recall remains low (`8.4%` / `12.3%`).
2. **External XXE Recall**: On single-file `external-codeql-m10.json`, XXE recall remains `0/134` (`3.0%` file-level upper bound) because CodeQL Java/JS XXE tests split parser setup and `parse()` calls or use library variants not matched by the single-file `vuln_intel.py` factory pattern.
3. **Python CodeQL Negative Specificity**: Improved from `30.5%` to `39.0%` (`36 FP / 23 TN`), but still noisy on complex library wrappers.
4. **Honest Support Tiers**: C#, Ruby, Kotlin, and Swift are strictly `inventory_only` in `codeghost_core/intelligence/` (no language parsers/rules are claimed).
5. **AI Repair Guardrails**: Local GGUF model patches remain strictly `suggestion_only` unless explicitly authorized; rule-based fixes handle scoped deterministic patterns cleanly.
6. **Release**: No release tag (`v1.0.0`) or PyPI upload has been performed without maintainer approval.
