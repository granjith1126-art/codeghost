# Reproducing the release-candidate evidence

Everything below runs headless with rules only (`--no-model`); no result in this programme depends on a language model,
because no model file could be downloaded in the build environment (huggingface.co was unreachable).

## Environment used

- Linux container, 4 cores shared with other jobs (wall-clock times are upper bounds), Python 3.13 in a virtualenv,
  `pip install -e .[dev]` from the commit being measured. Git 2.x. JDK 11 (conda-forge) for Defects4J; Python 3.6/3.7 built
  with micromamba for old BugsInPy projects; gcc 9 for pandas builds.
- Analyzer frozen at **77fc12b** (`rc/completion`). CI on that commit: 30 of 30 checks green.

## Datasets

Datasets are never committed. `docs/benchmarks.md` (section "Dataset provenance") lists each source, its pinned commit or
archive, the licence and the dev / held-out split rule. Split lists are by commit or canonical CVE so the same bug never sits
on both sides. The reserve v3 advisory list is identified by its SHA-256 (`RESERVE_V3_SHA256` in `evaluation/cve_repo.py`);
the harness refuses to score a file with another hash and refuses to run twice.

## Commands

| Result | Command (from the repository root) |
|---|---|
| Unit and integration tests | `python -m pytest tests -q` |
| False-negative suite | `python scripts/run_fn_benchmark.py --set main` |
| OWASP Python / Juliet Java / SecBench.js (dev) | `python -m evaluation.independent_benchmark <dataset> --data RAW --splits SPLITS --split dev --mapping 2` |
| Juliet C/C++ dev | `python -m evaluation.juliet_c_dev --data RAW --splits SPLITS --set v2` (and `--set new`) |
| Python real-CVE pairs | `python -m evaluation.cve_pairs score --lang python --cache CACHE --splits SPLITS --split dev` |
| C/C++ repository-level CVEs | `python -m evaluation.cve_repo run --cache CACHE --repo-cache REPOS --splits SPLITS --split dev` |
| Reserve v3 (once only) | `CODEGHOST_C_MAPPING=3 python -m evaluation.cve_repo run ... --reserve reserve-v3.json` |
| Real-world suite | `python -m evaluation.real_world run --manifest evaluation/real_world_manifest.json --work W --out reports/validation/real_world` then `sample --seed 1 --per-repo 10` and `python -m evaluation.real_world_report` |
| Repair (Defects4J / BugsInPy), development bugs | `python -m evaluation.bench setup / run / compare` (see `docs/benchmarks.md`) |
| Repair, the once-only held-out runs | the commands in `../repair_benchmark/README.md`, at the commit named there |
| MCC for stored results | `python -m evaluation.metrics <result.json>` |

Each result JSON records the CodeGhost commit, the command and the wall time in its `meta` block, so a number can be traced
to the code that produced it. Scans are deterministic for a given commit and input (no randomness outside the seeded
real-world sampler).

## Known non-reproducible parts

- The C/C++ data-flow analysis stops at a wall-clock budget (120 s per repository by default; functions not reached in
  time are not analysed as roots). Plain `scan` / `fix` results on large C code can therefore differ with machine load. The
  benchmark harnesses set `CODEGHOST_C_TIME_BUDGET_S=0` (no limit, step-bounded instead) so their results do not; the
  real-world suite runs the CLI with the default budget, like a user would. Example: jq takes 147 s with the budget and
  501 s without it, with the same 99 findings.
- Wall-clock times depend on machine load.
- Vulnerable-dependency findings depend on the offline vulnerability database snapshot (`codeghost update-db` refreshes it).
- Tree-sitter grammar versions decide which newer syntax is reported as a parse limitation.
