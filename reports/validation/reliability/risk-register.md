# Risk register (release candidate)

Likelihood and impact: H high, M medium, L low. "Evidence" points to the test or measurement behind the status.

| # | Risk | L | I | Mitigation in place | Status | Evidence |
|---|---|---|---|---|---|---|
| 1 | A repository's code runs with the user's rights (`--verify-tests`, `--run-tests`, `tests --rerun`, website heal) | M | H | Opt-in flags; allow-listed environment; HOME/temp in a copy; escaping symlinks removed; process-tree timeout; `--sandbox docker` (caps dropped, no-new-privileges, memory/pids limits); website: off on public binds | Open: no network isolation, host mode is not a security boundary | `security/self-security.md`, `tests/test_isolation.py` |
| 2 | Hostile repository crashes or hangs a scan (deep nesting, zip bomb, symlink loops, huge files) | M | M | Per-file isolation (`ANALYSIS_LIMITATION`), size limits, symlinks not followed, zip entries not extracted | Mitigated | `tests/test_self_security.py` (8 tests) |
| 3 | False positives bury real findings on real code | H | M | 50+ real-repository fixes with regression tests; docs/examples/tests/vendored code ranked lower; parse gaps reported as one info per file | Partly mitigated; observed FP rate per repository in `real_world/` | `tests/test_real_world_regressions.py` |
| 4 | Low recall on real vulnerabilities (library code, C/C++) | H | H | Taint across functions/files; C contracts and inferred entry points; honest per-language matrix | Open: Python real-CVE recall 21.3%, C repository-level function recall 11.7% (held-out) | `architecture/language-matrix.md`, PR 7 |
| 5 | Benchmark leakage overstates accuracy | M | H | 30% held-out split by commit/CVE, scored once at a frozen commit; mapping committed first; reserve v3 untouched; dev numbers labelled | Mitigated; Juliet Java and CodeQL marked no longer independent | `docs/benchmarks.md` |
| 6 | An automatic fix changes behaviour | M | H | Rule fixes deterministic; every patch re-scanned, parsed, Java compiled; `--verify-tests` undoes fixes that break tests; risky families go to manual review; reports never say "correct" | Open: semantic correctness not provable; repair benchmark results per bug in PR 8 | `docs/repair.md` |
| 7 | AI repair claims without a model | L | H | Model arm reported as not run when no model is available | Mitigated: no model results published from this environment | `repair_benchmark/` |
| 8 | Token or secret leaks through output | L | H | Tokens never printed; secrets redacted in findings; env secrets not in output | Mitigated | `tests/test_self_security.py::test_env_secret_not_in_output` |
| 9 | Public website abused (no login, SSRF, disk) | M | M | GitHub-only URLs, rate limit, repo size cap, retention, recent list hidden, CSP and headers | Open: no authentication; single worker | `DEPLOYMENT.md` |
| 10 | Stale vulnerability data | M | M | `update-db`; cache keyed on the database | Open: offline table ages between updates | `docs/cli.md` |
| 11 | Parser grammars older than the code (TypeScript, Go 1.26) | M | L | One warning per file that names the cause; no per-line errors | Mitigated (reported, not hidden) | real-world: hono, gin |
| 12 | Whole-program C analysis too slow on large projects | M | M | 120 s budget with a stated limitation; project cache (zlib 16.1 s cold → 3.4 s warm); 30 MB source cap | Partly mitigated | `real_world/` timings |
| 13 | Release supply chain (unpinned actions, unsigned artifacts) | L | M | No tag, release or PyPI publish without the owner's approval | Open until a release is approved | `.github/workflows/release.yml` |
| 14 | Old commits with assistant attribution remain visible on merged PRs 2–4 | L | L | History rewritten on every branch; GitHub keeps `refs/pull/*` | Open: needs GitHub Support on a paid plan | `commit-map.md` |
