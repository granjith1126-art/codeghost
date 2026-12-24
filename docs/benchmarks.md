# How accuracy is measured

## Rules that keep the numbers honest

- **Held-out data is never tuned on.** Each dataset is split by `sha256("<namespace>:<key>") % 100 < 30` into a 30%
  held-out part and a 70% development part. The key is the commit or the canonical CVE id, so the same bug lands on the
  same side in every dataset that contains it.
- **A held-out set is scored once**, with the analyzer frozen at a recorded commit and the category/CWE mapping committed
  first (mapping v1 in `1f3c7f5`, v2 in `5fd0ac4`, v3 with reserve v3). A later analyzer is not rescored on the same set;
  new held-out numbers need a new, untouched set.
- **Development numbers are labelled dev.** Synthetic suites (Juliet, OWASP Benchmark) are not real-world accuracy; the
  gap between Juliet C dev (97.2%) and held-out (81.4%) is the measured cost of tuning on synthetic code.
- **Zero-detection results are kept.** A benchmark where CodeGhost finds nothing is reported, not dropped.
- **Sets that stopped being independent are marked.** The CodeQL query tests were rerun and targeted, and Juliet Java
  held-out was measured twice; both are now treated as development data. OWASP BenchmarkJava was used while building the
  Java rules and is not independent.
- **Datasets are never committed.** The manifest, split lists and fetch script are kept outside the repository; the
  harnesses take `--data` and `--splits` folders.

## Metrics

Detection: TP, FP, FN, TN, precision, recall (TPR), specificity, false-positive rate, F1 and, where both classes exist,
MCC, reported overall, per CWE and per language. Function-pair benchmarks (PrimeVul, real CVE pairs) also report the
PrimeVul pair outcomes: P-C (vulnerable flagged, fixed not: the only correct one), P-V (both), P-B (neither), P-R (only the
fixed one). Repository-level CVE benchmarks report repository, file, function and CWE levels and whether a hit persists after
the fix.

Repair: correct (the developer's failing tests pass, no passing test breaks), incorrect, rejected by the verifier,
abstained, regression, each counted separately.

Real repositories (no ground truth): wall time and CPU for cold, warm (cache) and incremental scans, peak memory (an upper
bound), findings by rule and severity, parse limitations, and a hand-labelled sample per repository giving an observed
false-positive rate with its sample size.

## Harnesses

| Harness | Data | Notes |
|---|---|---|
| `evaluation/independent_benchmark.py` | OWASP Python, SecBench.js, Juliet Java, Juliet C, PrimeVul | `--split dev|heldout`, `--mapping 1|2|3` |
| `evaluation/cve_pairs.py` | OSV/GHSA PyPI advisories with fix commits; CVEfixes C/C++ | function pairs before/after the fix |
| `evaluation/cve_repo.py` | CVEfixes C/C++ | whole repository before/after the fix; C source ≤ 30 MB, ≤ 3 CVEs per repository |
| `evaluation/holdout_reserve.py` | reserve v3 (49 advisories, 38 repositories) | built after the last held-out run; untouched until scored once |
| `evaluation/bench.py` (uses `repair_defects4j.py`, `repair_bugsinpy.py`) | Defects4J, BugsInPy | deterministic repair on development bugs; see "Repair benchmark" below |
| `evaluation/real_world.py` + `real_world_manifest.json` | 19 public repositories at pinned commits | `pin`, `run`, `sample` |
| `scripts/run_fn_benchmark.py` | self-authored false-negative suite | regression check, not an accuracy claim |

## Repair benchmark

Linux on x86-64, root (or `CAP_SYS_ADMIN`) for tests without network, about 6 GB for the setup plus scratch space.

```bash
python -m evaluation.bench setup --root /data/bench                                 # tools and datasets, a few minutes
python -m evaluation.bench run --root /data/bench --bugs repeat --out runs/a        # 40 development bugs
python -m evaluation.bench run --root /data/bench --bugs baseline --out runs/base   # 200 development bugs, includes the 40
python -m evaluation.bench compare runs/a runs/b                                    # exit code 1 when anything differs
```

- **What is fixed**: `evaluation/bench_env/` pins both datasets (commit), Java, Ant, gcc and every Python (package lists with
  checksums), the downloaded archives (SHA-256) and the date after which newer Python packages are ignored. Perl modules for the
  Defects4J command line come from `apt`; their versions are recorded, not pinned.
- **What a run records** (`run.json`, `results.json`): CodeGhost commit, setup, dataset commits, bug list hash, model (none),
  harness version, whether tests had network, and the machine. A stopped run resumes with the same command and refuses to
  continue under other conditions.
- **Which bugs**: `dev-bugs.json`, chosen by a fixed rule (`bench.pick`): development bugs only, one project after the other, in
  SHA-256 order. Held-out bugs cannot be run with this command.
- **Safety**: `run` executes other projects' code. It gets no tokens or keys from your environment and its tests get no
  network, but it can read your user's files. Use a throwaway machine.

## Dataset provenance

| Dataset | Source | Pinned at | Licence |
|---|---|---|---|
| OWASP Benchmark Python | github.com/OWASP-Benchmark/BenchmarkPython | `f1291485` | GPL-3.0 |
| OWASP Benchmark Java | github.com/OWASP-Benchmark/BenchmarkJava | `86d670ff` | GPL-2.0 |
| SecBench.js | github.com/cristianstaicu/SecBench.js | `5d362353` | none stated: research use |
| Juliet Java 1.3 | github.com/UnitTestBot/juliet-java-test-suite | `8b5b9d6e` | public domain |
| Juliet C/C++ 1.3 | github.com/arichardson/juliet-test-suite-c | `f88433e3` | public domain |
| BugsInPy | github.com/soarsmu/BugsInPy | `11c5f1ee` | none stated: research use |
| Defects4J | github.com/rjust/defects4j | `8c16da82` (+ defects4j-repos-v3) | MIT (framework) |
| GitHub Advisory Database | github.com/github/advisory-database | `71fa0aee` | CC-BY-4.0 |
| OSV | osv-vulnerabilities.storage.googleapis.com | not pinnable; fetched 2026-12-21 | CC-BY-4.0 |
| CVEfixes v1.0.8 | zenodo.org record 13118970 | md5 `4586a358…` | CC-BY-4.0 |
| PrimeVul v0.1 | github.com/DLVulDet/PrimeVul | `6f54687c` | per its README |
| DiverseVul | github.com/wagner-group/diversevul | `50a2c18b` | per its README |
| Real-world repositories | see `evaluation/real_world_manifest.json` | commit per repository | each project's own |
