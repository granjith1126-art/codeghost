# Benchmark results index (taint phase)

| File | Set | Split | Commit | Scored |
|---|---|---|---|---|
| `../independent-owasp-python-v2.json` | OWASP BenchmarkPython, mapping v2 | held-out | c2b9da6 | once |
| `../independent-juliet-c-v2.json` | Juliet C/C++, mapping v2 | held-out | c2b9da6 | once |
| `../independent-primevul-v2.json` | PrimeVul pairs, mapping v2 | held-out | c2b9da6 | once |
| `../cve-pairs-python.json` | OSV/GHSA PyPI real-CVE pairs (314) | held-out | c2b9da6 | once, immutable |
| `../cve-pairs-python-baseline-de4a3a8.json` | same set, baseline analyzer | held-out | de4a3a8 | once (comparison) |
| `../cve-repo-c.json`, `../cve-repo-c.md` | CVEfixes C/C++ repository level (171 CVEs); on branch bench/independent-v2 | held-out | 8291b6b (analyzer 249ac20) | once |
| `../cve-repo-c-dev.json`, `../juliet-c-dev-final.json` | dev diagnostics | dev | various | n/a |
| `../repair_benchmark/defects4j-heldout.json` | Defects4J repair (249 bugs) | held-out | e49098e | running |
| `../repair_benchmark/bugsinpy-heldout.json` | BugsInPy repair (166 bugs) | held-out | c069818 (CodeGhost code = e49098e) | running |

Held-out sets already used up for this analyzer generation: OWASP Python v2, Juliet C v2, PrimeVul v2, Python
real-CVE pairs, CVEfixes C/C++ repository level, and Juliet Java (scored twice before this phase). Untouched still:
DiverseVul.
