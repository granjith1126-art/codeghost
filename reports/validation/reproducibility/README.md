# Reproducing the taint-phase results

Nothing here needs a model or an external API. Datasets are never committed to this repository. Their sources, versions,
licences and the held-out split lists live outside it, in the project's `datasets/` folder (`MANIFEST.json`, `splits/`,
`fetch.sh`). Every result JSON records the CodeGhost commit, the sha256 of the split list it used, and the exact command.

## Splits

`sha256("<namespace>:<key>") % 100 < 30` puts a case in held-out. Keys are commits or canonical CVE ids, and
overlapping datasets share a namespace, so the same fix commit is on the same side everywhere. For example, CVEfixes
held-out commits are a subset of PrimeVul held-out. Held-out cases are never inspected one by one, and every harness
refuses `--bugs` / `--keys` on held-out.

## Detection (branch `bench/independent-v2`, PR 7)

| Result | Commit | Command |
|---|---|---|
| OWASP Python, PrimeVul, Juliet C (mapping v2) | c2b9da6 | `python evaluation/independent_benchmark.py {owasp-python,primevul,juliet-c} --data <ds>/raw --splits <ds>/splits --mapping 2` (held-out is the default; exact line in each JSON's `meta.command`) |
| Python real-CVE pairs | c2b9da6 | `python -m evaluation.cve_pairs score --lang python --cache <ds>/raw/cve-pairs --splits <ds>/splits --split heldout --workers 3` |
| CVEfixes C/C++ repository level | analyzer 249ac20, pre-registration 8291b6b | `python -m evaluation.cve_repo run --cache <ds>/raw/cve-pairs-c --repo-cache <ds>/raw/cve-repo-c --splits <ds>/splits --split heldout --workers 3` |

Python 3.13 venv with `requirements.txt` plus `tree_sitter_cpp` for the C analyzer.

## Repair (branch `bench/repair-v2`, PR 8)

See `reports/validation/repair_benchmark/README.md` for the full environment. Tools not in the default image:

| Tool | Where from | Why |
|---|---|---|
| uv | astral (already installed) | per-bug venvs, Python 3.8 to 3.11 |
| Python 3.6, 3.7 | conda-forge via micromamba (`micromamba create -p <tools>/py3.7 -c conda-forge python=3.7 pip`) | uv cannot download them here |
| gcc 9 + libxcrypt | conda-forge (`gcc=9 gxx=9 libxcrypt`) | pandas' C extensions fail `-Werror` on gcc 13 |
| OpenJDK 11 | conda-forge (`openjdk=11`) | Defects4J requires Java 11 |
| Apache Ant 1.10.14 + JUnit 4.12 | archive.apache.org | stands in for Major's bundled Ant |
| svn, Perl DBI/DBD::CSV/JSON/URI/String::Interpolate | apt | Defects4J |

Defects4J is initialised with its own `init.sh`, minus the Major download (mutation-testing.org is unreachable here).

## What can't be reproduced here

- AI repair: no model can be downloaded (huggingface.co unreachable). The deterministic arm is the whole result.
- Docker-sandboxed test runs: docker in this container can't reach PyPI over TLS.
