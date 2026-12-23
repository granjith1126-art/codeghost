# Architecture audit and consolidated roadmap

Audit date: 2026-12-23. Code audited: `rc/completion` at `8ee5f85` (69 commits ahead of `main`).

This is a report only. No source code was changed, no benchmark was rerun and no model was trained. **Nothing in the
roadmap starts until the owner approves it.** It replaces `reports/architecture/milestone_0_audit_and_roadmap.md`, which
described a much older base.

How to read the evidence: *observed* means it was run or read for this audit; *reported* means the number comes from a
committed report under `reports/validation/` and was not recomputed.

## 1. Summary

1. **The scan-and-fix core works and is well tested.** 685 of 693 tests pass, coverage is 84%, and the rules-only
   command line runs with no network at all.
2. **Its effectiveness is not proven.** On independent data it repaired none of the 249 held-out Defects4J bugs and none
   of the 77 BugsInPy bugs evaluated (partial run, 89 not evaluated). In 19 real projects, 49% of the findings that could be
   decided were false positives. More features on top will not change those numbers by themselves.
3. **There is no central brain.** Three separate product surfaces (command line, website, legacy `main.py`) each call their
   own pipeline. The former `PhaseRunner` and `LocalEvidenceReviewer` were deleted on 2026-12-12 and were
   scripted milestone runners, not a decision layer.
4. **The research engine, experiment lab, comparison engine and Intelligence Lab do not exist.** Some useful parts do:
   history mining, embeddings, sandboxing, evaluation harnesses and a promotion gate.
5. **Several defects should be fixed before anything is built on top**: the "corrected repository" is not a complete copy,
   a missing dependency is reported as a software failure, tests run with the user's real home folder, and one repair
   path labels behaviour-breaking edits `VERIFIED_FIX`.
6. **The directives' milestone lists overlap heavily.** They reduce to ten ordered stages (section 12).

## 2. Status at a glance

| Area | Status | What that rests on |
|---|---|---|
| Scanning, dependency, secrets, IaC and CI rules | Complete, accuracy limited | Tests and independent benchmarks |
| Rule-based repair with re-scan | Complete, effectiveness unproven | Works on supported findings; 0 plausible fixes on independent bugs |
| Local-model repair | Implemented, awaiting validation | Hand review of one repository only: 1 of 13 "verified" patches correct |
| Repository analysis (graphs, impact, inventory) | Mostly complete | 17 languages inventoried; deep analysis for fewer (section 5) |
| Repository ranking | Missing | Only files inside one repository are ranked, by dependents and risk |
| Discovery engine | Missing | No GitHub search, queue or repository catalogue |
| Experimentation lab | Missing as a product | Sandbox and benchmark harnesses are reusable |
| Model training | Partial | Risk models are trained; the repair-model scripts exist, no fine-tuned model has been produced |
| Autonomous agent | Partial | `investigate` runs five fixed steps in order; no planning, memory or retry |
| Central brain | Missing | Section 6 |
| Website | Partial | Scan, heal, risk and history work; no Intelligence Lab |
| External reference comparison | Not ready | No export/import, blinding, scoring or fresh held-out set |
| Universal environments (UEIE) | Missing in product | A narrow version lives in `evaluation/repair_bugsinpy.py` |
| Offline operation | Core complete | Verified with the network removed; model and vulnerability database need a one-time download |
| Continuous learning | Implemented but not wired | `monitoring/feedback.py` is reachable from no command |

## 3. Architecture today

About 60,800 lines of Python in the repository (tests and evaluation included) and 1,700 lines of React/TypeScript.

```mermaid
flowchart TD
  CLI["codeghost_core.cli"] --> PIPE["pipeline.run_fix"]
  CLI --> AG["agents.orchestrator (investigate)"]
  AG --> PIPE
  PIPE --> SCAN["analysis.universal_scanner"]
  PIPE --> FIX["healing.FindingsFixer"]
  PIPE --> GATE["healing.test_gate"]
  SCAN --> ENG["engine: call graph, taint, summaries"]
  WEB["Website: api + frontend"] --> SCAN
  WEB --> FIX
  WEB --> RISK["risk v2"]
  WEB --> INV["investigation.SecurityInvestigator"]
  WEB --> ARP["healing.AutonomousRepairPipeline"]
  ARP --> VER["verification.engine"]
  LEG["Legacy: main.py --mode"] --> RET["retrieval: Qdrant, FastEmbed, BM25"]
  LEG --> HIST["history mining"]
  LEG --> REAS["reasoning, autofix, pr"]
  ORPH["Not reachable from any command: engine.pdg, monitoring.feedback, risk v3"]
```

| Surface | Reaches | Does not reach |
|---|---|---|
| Command line | scanner, fixer, test gate, review, monitor, graph, `investigate` | risk scoring, retrieval, the website's investigator and repair pipeline |
| Website | scanner, fixer, risk v2, investigator, repair pipeline | retrieval, history mining, `investigate` agents |
| Legacy `main.py --mode` | ingestion, history, retrieval, explanations, `autofix`, `pr` | the current fix path |

So Qdrant, FastEmbed, the explainer and the original sandbox still exist, but **the current fix path uses none of them**.

### Dependency map

| Package | Lines | Depends on |
|---|---|---|
| `analysis` | 14,158 | config, engine, ingestion, models, risk |
| `healing` | 5,236 | analysis, ingestion, investigation, models, risk, verification |
| top level (`cli`, `main`, `pipeline`, `monitor`, `review`, ...) | 3,566 | most packages |
| `risk` | 3,523 | history, ingestion, models, retrieval |
| `engine` | 3,274 | analysis, ingestion, intelligence |
| `api` | 1,457 | analysis, engine, healing, intelligence, investigation, risk |
| `ingestion` | 1,373 | models |
| `history` | 1,122 | ingestion, models |
| `retrieval` | 818 | models |
| `intelligence` | 762 | analysis |
| `reasoning` | 565 | risk |
| `agents` | 537 | analysis, healing, pipeline |
| `autofix` | 536 | reasoning |
| `testing` | 472 | analysis, healing |
| `investigation` | 396 | analysis, engine, healing, intelligence, retrieval |
| `pr` | 376 | autofix, reasoning |
| `verification` | 365 | analysis, engine, healing, ingestion |
| `models`, `monitoring` | 297 | none |

- **Import cycles**: one of ten modules (`intelligence.detector`, `engine.interprocedural` and eight in `analysis`), plus
  `langfix`/`langfix_ext` and `risk.evaluator`/`baseline_model`. `pipeline` also imports from `api`, which is upside down.
- **Hubs**: `universal_scanner` and `models.schemas`, each imported by 16 modules. Change them with care.
- **External**: Git, Tree-sitter grammars, GitPython; optional llama.cpp, FastEmbed/Qdrant, FastAPI, Docker, JDK/Maven, Node, Go.
- **Network calls in the product**: vulnerability database update, model download, pull-request publishing, review
  comments, GitHub Actions pin lookup, and an optional Gemini explainer in legacy `main.py`. The Gemini option sends code
  to a third party; it is off by default. `openai` is still listed in `requirements.txt` but never used.

## 4. Implementation state

### Fully implemented (leave the behaviour alone)
- Scanner, taint analysers for Python, Java and C/C++, secrets, dependency (OSV), container, CI, Kubernetes and Terraform rules.
- Rule-based fixes with re-scan, patch, zip, Markdown, SARIF and JSON output. The original folder stayed untouched in every probe.
- Test gate for pytest, npm, Go and Maven, including undoing a fix that breaks tests.
- PR review mode, monitoring, baselines, SBOM, import/call graph, test impact selection.
- PR publishing safeguards: never pushes to the default branch or overwrites a branch it did not make.
- Risk model v2 (Python only).

### Partially implemented
- **Autonomy**: fixed order Predict, Investigate, Repair, Review, Verify; the repair runs before evidence is collected.
- **False-positive handling**: two investigators with simple guards (section 7).
- **Test repair**: Python and Java only, and needs the local model to be useful.
- **Repository reconstruction**: outputs exist but the copy is lossy (section 7).
- **Repository intelligence**: good graphs, but split across `intelligence`, `engine`, `analysis` and `retrieval`.
- **Training**: scripts, configuration and a dataset of 3,888 pairs from 10 projects (statistics only in the repository).
  `train_lora.py --dry-run` reports success even with no training file.

### Implemented but not tested or validated
- Local-model repair on independent benchmarks.
- Fork-based pull requests against real GitHub.
- Retrieval end to end in this audit: the embedding model host is blocked here. The code has tests; one needs the download.
- Docker `run_tests(use_docker=True)`: broken and wired to no option (section 7).
- The website frontend: it builds, but has no automated tests.
- Weakly covered code: `main.py` 26%, `risk/features_v3` 48%, `java_runner` 51%, `agents/verifier` 52%, `cli.py` 56%.

### Missing
- Central brain, natural-language requests, task planning, shared memory of past work.
- Toolchain detection and provisioning; runners for Gradle, Cargo, CMake, Ruby, PHP and .NET.
- Bug reproduction, root-cause analysis and test generation.
- Rollback command, repair manifest.
- Discovery, repository ranking, licence and provenance tracking, experiment records.
- External comparison, Intelligence Lab, job queue with pause and resume.

## 5. Language coverage

Observed with the same command-injection example written in 18 languages:

| Result | Languages |
|---|---|
| Found | C, C++, Go, JavaScript, TypeScript, Java, PHP, Python, Rust |
| Not found | C#, Kotlin, Swift, Dart, Scala, R, Ruby, Objective-C, shell |

Finding one example does not show good recall. "Universal" currently means every file is read, not that every language is
understood. Parsers (Tree-sitter) exist for Python, JavaScript, TypeScript, Go, Java, Rust, C and C++.

## 6. Central brain assessment

No component receives a request, decides what to do, chooses tools and judges the evidence. The user does that by picking a
subcommand.

`PhaseRunner`, a planner, a state store and `LocalEvidenceReviewer` were in `backend/orchestration/` and were removed in
`15a8ba8`. The runner executed hard-coded validation phases with the report text built in, and the reviewer's own
documentation said it was deterministic and did not claim to reason. **Do not restore them.** Two ideas are worth reusing:
persistent run state with resume, and the plan, act, test, review loop.

| Pipeline need | Today | Gap |
|---|---|---|
| Understand the request, classify the task | Subcommand chosen by the user | Missing |
| Inspect repository, find relevant code | Inventory, graphs, scanner; retrieval unused | Connect them |
| Detect and prepare the environment | Narrow, in an evaluation script | Missing in product |
| Reproduce, find root cause | None; investigators collect evidence for findings only | Missing |
| Plan, compare options | `--candidates N` for model patches only | Mostly missing |
| Apply safely | Copy, patch, re-scan | Reuse |
| Test, review, retry | Test gate and reviewer; no loop back | Partial |
| Deliver with evidence | Reports, patch, zip, PR | Fix completeness |
| Learn from outcomes | Unwired feedback store | Wire later, behind a gate |

### Six verification states

The code has at least five unrelated status vocabularies. "Healed" and `VERIFIED` can mean only that a finding vanished on
re-scan, with no test run. A shared result type should replace them:

| State | Proposed minimum evidence | Closest today |
|---|---|---|
| Proposed | A patch exists and has not been applied | `SUGGESTION_ONLY` |
| Applied | It applies cleanly to the working copy | none explicit |
| Tested | Tests ran; result recorded, whatever it was | `tests_ok` set |
| Verified | The problem was reproduced before, is gone after, and relevant tests pass | none; today's `VERIFIED` is weaker |
| Partially verified | Some checks passed and the missing ones are listed | today's `accepted`, `healed` |
| Unverified | No check could run, with the reason | `skipped`, `ABSTAINED` |

The same type should carry the finding classification the directive asks for. `CONFIRMED_RISK` is presently the default
when no contrary evidence is found, which is the wrong way round.

## 7. Weaknesses

### Fix first (observed in this audit)

| # | Problem | Effect | Where |
|---|---|---|---|
| 1 | `corrected-repo` loses symlinks, executable bits, empty folders, `build`/`dist`/`target` folders and `export-ignore` files | The delivered repository may not work. Nothing is delivered when there are no changes | `pipeline.prepare_workdir`, `git archive` use |
| 2 | `AutonomousRepairPipeline` returned `VERIFIED_FIX`, no approval needed and no tests run, for `eval` to `literal_eval`, `pickle` to `json`, and `mktemp` to `mkstemp` (returns a tuple) | Behaviour-breaking edits called verified. Website preview only; the command line did not make them | `healing/repair_pipeline.py` |
| 3 | A missing dependency is counted as a failing test; missing Node is reported as "no test suite" | Environment problems look like software bugs | `healing` runners, `test_gate` |
| 4 | `--run-tests` and `--verify-tests` run with the real home folder and open network | Repository code can read the user's files. `self-security.md` says the home folder is replaced; that is true only in `verification/engine` | `test_gate._env`, `runner._scrubbed_env` |
| 5 | `if q.startswith("a")` before a shell command is judged `LIKELY_FALSE_POSITIVE` (0.82) | A real injection is dismissed, while a safe `isalnum` guard is not recognised | investigator guards |
| 6 | Without Git installed the command line crashes with a traceback | Bad first run | GitPython import |
| 7 | `run_tests(use_docker=True)` disables the network, then tries to install pytest | Always fails | `healing/runner.py` |
| 8 | The 3B model option is described as Apache-2.0; [it has a research licence](https://qwenlm.github.io/blog/qwen2.5-coder-family/) | Licence risk for users | `model_download.py` |

### Architectural
- Duplicates: two Python taint engines, two investigators, at least three verifiers, three repair paths, two PR publishers, three
  language tables, four test runners and several risk models.
- Very large files: `c_taint.py` (3,279 lines), `universal_scanner.py` (2,408), `findings_fix.py` (1,550).
- Legacy state (Qdrant, processed data) is written inside the source package, and embedded Qdrant allows one process at a time.

### Performance
- Reported: 26,785 files in 1,243 s cold across 19 repositories, about 65 s per repository.
- Observed: a warm scan spends about half its time in `engine/interprocedural.py`, which is recalculated on
  every scan because it has no cache (the C/C++ analysis does). This explains the unprofiled 138 s warm Django scan.
- Scanning uses one process. Scanning this repository (513 files) took 164 s.

### Security
- Item 4 above is the main one. Docker mode exists but keeps the network on.
- The website has no sign-in and is suitable for local use only. Repository code must not run there for untrusted projects.
- Secrets in environment variables are removed before tests run (checked).
- Broad exception handlers, roughly 40 or more, can hide failures.

### Integration
- Three surfaces give different answers for the same repository.
- Website scans run in threads with JSON files as state; a restart marks a scan failed instead of resuming it.
- PRs 5 to 11 are open and stacked, so work built now depends on seven unmerged branches.

### Needs refactoring
One result type, one investigator, one verifier, one repair path, one runner registry and one language table; break the import
cycles; split the three largest files only when a stage has to change them; retire legacy `main.py` after its useful
parts (retrieval, history) are connected.

### Should remain untouched
Rule and taint behaviour with its regression tests, risk v2, test-gate bisection, PR safeguards, OSV/SBOM/IaC/secret
modules, the scan cache design, every evaluation harness, and all frozen or used-up benchmark reports.

## 8. Tests

| Check | Result |
|---|---|
| Full suite | 685 passed, 2 failed, 6 skipped in 210 s |
| The 2 failures | Both need an embedding model from a host blocked here. CI deselects them for the same reason |
| Skips | 3 need `lightgbm`; the others were not itemised in that run |
| Docker isolation tests, with a daemon started | 2 failed: pytest could not be installed inside the container behind this environment's proxy. A Docker run with pytest preinstalled passed |
| Coverage of `codeghost_core` | 84%; lowest packages: top level 62%, `verification` 76% |
| Frontend | Builds; lint shows warnings only; no tests |
| Offline (network removed) | scan, fix, investigate, graph, tests, monitor and intel all finish |
| Test gate by ecosystem | pytest, npm and Go pass; Maven is supported in code; Rust, Gradle, CMake, Ruby, PHP and C# are skipped |

## 9. Benchmark baseline (reported, not rerun)

Sources: [`reports/validation/`](../reports/validation/) and PR 8 for repair.

| Benchmark | Result |
|---|---|
| OWASP Python, held out | TPR 60.3%, FPR 12.3% |
| Juliet C, held out | TPR 81.4%, FPR 6.1% (synthetic) |
| Juliet Java | TPR 50.5%, FPR 13.8% (seen twice) |
| Python CVE pairs (314) | Recall 21.3%, precision 63.2% |
| C/C++ CVEs (171) | Function recall 11.7% |
| C/C++ reserve set (43 in scope) | Function recall 2.3%, file 16.3%, repository 69.8% at 32.6% specificity |
| PrimeVul | 3 of 420 pairs |
| 19 real repositories, 144 labelled findings | 14 true, 65 false, 54 by design, 11 unclear |
| Defects4J repair (249) | 0 plausible, 215 bug remains, 1 breaks tests, 33 abstained |
| BugsInPy repair (**partial**, 77 of 166) | 0 plausible, 47 bug remains, 8 break tests, 5 abstained, 17 not reproducible |
| Risk v2, 19 unseen projects | ROC-AUC 0.737; 44.0% of bugs in 20% of the code |
| Local model, one repository, hand reviewed | 1.5B: 0 of 7 "verified" correct; 3B: 1 of 6 |

**The held-out sets are used up.** They remain a historical baseline, but a before/after learning claim needs a new held-out set,
frozen before any learning starts. The OWASP Java result (100%/0.1%) is a development set and is not evidence.

## 10. Gap analysis against milestones 9 to 20

| Milestone | State | Reuse | Decision |
|---|---|---|---|
| 9 Universal environments | Missing | Inventory, BugsInPy harness | Merge with 10 |
| 10 Toolchain provisioning | Missing | Virtual environments and compiler setup in the harness | Merge with 9 |
| 11 Repository intelligence | Mostly complete | `intelligence`, `engine`, graph, retrieval | Reduce to consolidation and caching |
| 12 False-positive elimination | Partial | 144 labelled findings, investigators | Keep; needs new labels for validation |
| 13 Reproduction | Missing | Test gate, sandbox | Merge 13, 14 and 15 |
| 14 Root cause | Missing | Call graph, taint paths, history | Merge 13, 14 and 15 |
| 15 Repair and regression checks | Partial, unproven | Fixer, test gate | Merge 13, 14 and 15 |
| 16 Reconstruction and delivery | Mostly complete | Outputs, PR publishing | Reduce to completeness, manifest, rollback |
| 17 Specialised models | Partial | Risk v2, training scripts | Keep; after data and evaluation |
| 18 Offline system | Core complete | Rules-only path | Turn into a standing test plus packaging |
| 19 Continuous learning | Unwired | Feedback store and promotion gate | Keep; late |
| 20 Complete platform | Missing | n/a | Split: thin brain moves to the front, final validation stays last |

## 11. The research, learning and comparison directives

The research directive received for this audit stops at section 17. Anything after that is not covered here.

### Research engine

| Need | Exists | Missing |
|---|---|---|
| Discovery | Nothing | GitHub search, query slicing, catalogue, deduplication |
| Ingestion | Clone, parse, size limits | Pinned queue, statuses from `DISCOVERED` to `BLOCKED`, resume, cleanup |
| Knowledge extraction | Bug-fix history mining, graphs, embeddings | Provenance and licence on every record |
| Ranking | None across repositories | Scoring into the seven classes, with reasons |
| Experiment lab | Sandbox, frozen harnesses, model comparison script | Experiment records, baselines, resource limits, repeatability |
| Integration | Promotion gate (unwired) | Measured improvement, regression proof, owner approval |

Its lab is stage 3's environments plus the sandbox, and its agent is the same brain. Neither should be built twice.

### External reference comparison

**Not ready.** It needs a frozen task set, written scoring rules, blinded grading, and an export/import format so the owner
can run the external assistant. Paid APIs are not needed and will not be used without approval. A missing result must read
"not run"; it must never be estimated. Two rules matter:

- The assistant that helps build CodeGhost may also be the reference. Tasks must be frozen first, solved in separate
  sessions, and graded by tests where possible.
- Reference answers must never enter training data. Provider terms commonly restrict that; the owner should check the
  current terms before any other use.

### Intelligence Lab website
The existing React app, API and scan pages can host it. Missing: job store, experiment and dataset records, charts,
pause/resume, sign-in. Build it on real records and show empty states until there are any.

### How the lists line up

| Research and learning milestones | Covered by |
|---|---|
| Audit and baseline | This document |
| Brain, agent reasoning | Stage 2 |
| Experiment lab, sandbox, environment setup | Stages 3 and 7 |
| Discovery, analysis, extraction, ranking | Stage 7 |
| Comparison engine, experiment runner, website | Stage 8 |
| Datasets, training, before/after evaluation | Stage 9 |
| Scale-up, continuous learning, final validation | Stage 10 |

### Conflicts between directives

| Conflict | Recommendation |
|---|---|
| "Do not stop at planning" against "audit first, then wait" | The final directive wins: wait |
| 500 against 1,000 to 10,000 or more repositories | One queue with gates: 50, 500, 1,000, 3,000, 5,000, 10,000 |
| Three milestone numberings | Use only the stages below |
| Brain first, or at milestone 20 | A thin brain early, more capability with each stage |
| Offline-first against automatic toolchain installs | Offline by default; downloads need consent and are cached |
| Independence against open-weight base models | Say "runs locally on third-party open weights"; do not call it a proprietary model |
| More autonomy against weak verification | No unattended repair until stage 4 passes |
| Automatic integration against no pushes without approval | Integration ends in a local branch and report |

### Realistic limits

| Resource | Limit | Consequence |
|---|---|---|
| GitHub | [1,000 results per search](https://docs.github.com/en/rest/search/search); 30 searches a minute; [5,000 requests an hour](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api) with a personal token | Slice searches by topic, stars and date; clone instead of reading files through the API |
| Compute | About 65 s per repository, one process | Rough estimate: 1,000 repositories take 18 hours and 10,000 take 7.5 days, for scanning only. Tests and experiments take much longer |
| Storage | 146 GB free on the laptop's data drive | Shallow clone, extract, delete. Never keep 10,000 clones |
| Laptop | Ryzen 5 7520U with integrated graphics; total memory not confirmed | Small CPU models are fine. Fine-tuning a 1.5B to 7B model is not realistic there |
| Cloud session | 4 cores, 15 GB memory, no GPU, model host blocked, stops when idle | Unsuitable for unattended long jobs |
| Training | Needs an external GPU; a Colab notebook exists | Cost and account are the owner's decision |
| Licences | Public does not mean reusable. No licence check exists today | Unlicensed code: metadata only, never copied or used for training |
| Evidence | 0 plausible repairs in the independent evaluations | Repository count is not success; measured change on new held-out data is |

## 12. Recommended roadmap

```mermaid
flowchart LR
  S0["0 Approve, merge, new held-out set"] --> S1["1 Truth and safety"]
  S1 --> S2["2 Thin brain"]
  S2 --> S3["3 Environments"]
  S3 --> S4["4 Reproduce, diagnose, repair"]
  S2 --> S5["5 False positives, repo intelligence"]
  S1 --> S6["6 Delivery"]
  S3 --> S7["7 Research pilot to 1,000"]
  S4 --> S8["8 Evaluation, comparison, website lab"]
  S5 --> S8
  S6 --> S8
  S7 --> S8
  S8 --> S9["9 Specialised models"]
  S9 --> S10["10 Learning, scale-up, final validation"]
```

One stage at a time, each with tests, a regression run and the owner's go-ahead for the next.

| Stage | Content | Replaces | Depends on | Done when |
|---|---|---|---|---|
| 0 Agree the base | Owner decides on PRs 5 to 11; reserve and freeze a new held-out set | n/a | Approval | One base branch; held-out set recorded and unseen |
| 1 Truth and safety | The eight defects in section 7; six states; one result type | Part of 15, 16 | 0 | Each defect has a regression test; benchmark behaviour unchanged unless explained |
| 2 Thin brain | Task model, classifier, planner, tool registry over existing modules, saved run state, evidence log, retry limits. Rules first, local model later | Front half of 20; research agent | 1 | Command line and website use the same path; a stopped run resumes |
| 3 Environments | Detect, provision in isolation, run. Python, Node and Java first; then Go, Rust and C/C++ | 9, 10 | 2 | Pinned sample of real repositories: setup success rate published, environment failures separated |
| 4 Repair loop | Reproduce, find the cause, generate a test, repair, regression check, retry | 13, 14, 15 | 3 | More than 0 plausible fixes on new held-out bugs, with harm rate published |
| 5 Precision | Investigator rules, evidence-based classes, one repository model, cached interprocedural analysis | 11, 12 | 2 | False-positive rate falls on newly labelled repositories with recall not lower |
| 6 Delivery | Complete copy checks, manifest, rollback | 16 | 1 | File-by-file comparison shows only intended changes |
| 7 Research | Discovery, licence filter, queue, extraction, ranking, isolated experiments: 50, then 500, then 1,000 | Research milestones | 3 | A stopped run resumes; every record has source commit and licence |
| 8 Evaluation lab | Experiment records, reference export/import, Intelligence Lab pages | Comparison and website milestones | 4 to 7 | Every number on the site links to a stored run |
| 9 Models | Licensed datasets split by repository; small CPU models first; fine-tuning if a GPU is approved | 17 | 8 | Beats the rules-only baseline on the held-out set, or is not shipped |
| 10 Mature | Gated learning, 3,000 to 10,000 repositories, offline package, final validation | 18, 19, 20 | 9 | Final held-out evaluation published whatever the result |

Stage 6 is small and can follow stage 1 directly. Stage 5 does not need to wait for stages 3 or 4. The offline run becomes a regular
test from stage 1. If effort is limited, stages 1, 3 and 4 matter most, because they address the zero-repair result.

### Reusable modules

| Module | Reuse in |
|---|---|
| Scanner, graphs, inventory | 2, 5, 7 |
| `FindingsFixer`, `test_gate`, `isolation` | 1, 3, 4 |
| `evaluation/repair_bugsinpy.py` environment logic | 3 |
| `history`, `retrieval` | 4, 7 |
| `evaluation/*`, `scripts/compare_models.py` | 4, 8 |
| `training/*`, risk v2 | 9 |
| `monitoring/feedback.py` | 10 |
| React app and API | 8 |

## 13. Decisions needed from the owner

1. Approve, reorder or change the ten stages.
2. Which of PRs 5 to 11 to merge before stage 1.
3. Later, not now: the external comparison method, GPU use, and each increase in repository count.

## 14. Limits of this audit

- The local model was not run: its file is not available in the audit environment.
- Retrieval, real fork PRs, Windows and macOS were not exercised here.
- Defects 1 to 8 come from small probes. They show that a problem exists, not how often it occurs.
- Scale estimates extend a 19-repository sample that contains several large projects.
