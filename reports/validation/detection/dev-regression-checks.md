# Dev-split regression checks for the real-world false-positive fixes

The real-world triage (commits 6e1897e to a1dc751 on `rc/completion`) changed analyzer rules. Before freezing the analyzer
at 77fc12b, each change was checked on **dev splits only** (never on held-out data). "Old" is b88e0dc (before the fixes),
"new" is a1dc751 / 77fc12b (the analyzer code of the two commits is identical: `git diff a1dc751 77fc12b -- codeghost_core` is empty).

| Check | Old | New | Result |
|---|---|---|---|
| False-negative suite (`scripts/run_fn_benchmark.py --set main`) | 12 missed, 2 false alarms | 12 missed, 2 false alarms | unchanged |
| OWASP BenchmarkPython dev, mapping 2 | per-category counts | identical | unchanged |
| Juliet C/C++ dev, earlier rule set (`juliet_c_dev.py --set v2`) | TP 22,666 / FN 662 / FP 12 / TN 23,316 (c2b9da6, `juliet-c-dev-final.json`) | TP 22,666 / FN 662 / FP 8 / TN 23,320 | recall same, 4 fewer false positives (C guard handling) |
| Juliet C/C++ dev, newer CWEs (`--set new`) | not measured before | TP 5,104 / FN 7,823 / FP 10 / TN 12,917 (recall 39.5%, precision 99.8%) | first measurement; integer CWEs 190/191/195/196/197/681 are 0% |
| Juliet Java dev, mapping 2, 13 CWEs (15, 23, 36, 78, 80, 81, 83, 89, 90, 113, 114, 129, 134) | per-CWE TP/FN/FP/TN | identical on every CWE | unchanged; remaining CWEs were not run (the job hit its 1-hour limit) |
| SecBench.js dev, mapping 2 (403 cases scored) | identical | sink recall 31.8%, package recall 35.7% | unchanged (every field except run metadata identical) |
| Python real-CVE pairs dev (765 advisories, 960 commits), per advisory | TP 165 / FP 104 / FN 600 / TN 661 | TP 165 / FP 103 / FN 600 / TN 662 (recall 21.6%, precision 61.6%, MCC 0.107) | recall same, one fewer false positive (CWE-22) |

Files: `juliet-c-dev-v2-rc.json`, `juliet-c-dev-newrules-rc.json`, `cve-pairs-python-dev-before-b88e0dc.json`,
`cve-pairs-python-dev-freeze-77fc12b.json`, `secbench-js-dev-freeze-77fc12b.json`. All Juliet numbers are synthetic dev numbers, not
independent results.
