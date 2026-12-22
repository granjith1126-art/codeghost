# C/C++ data-flow and memory-safety analysis: development results

Branch `feat/c-taint`, stacked on `feat/python-taint` (PR 5). **Every number here is from development data.** No held-out
slice was scored. The held-out run happens once, in the evaluation PR, with mapping v2 frozen before it.

## What it is

`codeghost_core/analysis/c_taint.py` is a tree-sitter based abstract interpreter for C and C++. The scanner runs it on
all C/C++ files of a repository together (`_merge_c_dataflow`). These are the new rule ids:

| rule | what |
|---|---|
| `C_TAINT_COMMAND_INJECTION` | external data reaches `system`/`popen`/`exec*`/`spawn*` (CWE-78) |
| `C_TAINT_FORMAT_STRING` | external data is the format of a `printf`-family call (CWE-134) |
| `C_TAINT_PATH_TRAVERSAL` | external data names a file (`fopen`, `open`, `CreateFile`, C++ file streams) (CWE-22/23/36) |
| `C_TAINT_LDAP_INJECTION`, `C_TAINT_SQL_INJECTION` | LDAP filter / SQL text from external data (CWE-90/89) |
| `C_TAINT_BUFFER_ACCESS` | external index or copy length without both bounds checked (CWE-129/787) |
| `C_ALLOC_SIZE` | allocation size from external data with no upper bound, or a size computation that overflows (CWE-789/680) |
| `C_BUFFER_OVERFLOW` / `C_BUFFER_UNDERWRITE` | write past the end / before the start of a buffer of known size (CWE-121/122/124/787) |
| `C_BUFFER_OVERREAD` / `C_BUFFER_UNDERREAD` | read past the end / before the start (CWE-126/127/125) |
| `C_FLOW_DOUBLE_FREE` / `C_FLOW_USE_AFTER_FREE` | second free / use after free on the same path (CWE-415/416) |
| `C_DIVIDE_BY_ZERO` | divisor zero on the path, or external and not checked (CWE-369) |

The older pattern rules (`C_FORMAT_STRING`, `C_DOUBLE_FREE`, `C_USE_AFTER_FREE`, ...) are unchanged. The new rules use
their own ids, so the two can be scored and compared separately.

This is what the analysis tracks:
* **Sources:** `fgets`/`gets`/`fread`/`read`/`recv`/`getline`/`scanf` family, `getenv`, `rand`. Command-line `argv`
  counts for shell commands and format strings only, because a file or size named on a tool's own command line is the
  user's choice.
* **Values:** constants (folded, including `#define` object macros, never-written globals, functions that only return a
  constant, `INT_MAX` and similar), so branches that cannot run are skipped. It also tracks pointers into objects with byte
  offsets, object sizes and string lengths, pointers that may point to one of several buffers after a branch, struct and
  union fields, array slots, C++ references, `&x` out-parameters, function pointers, and containers (`vector`, `list`,
  `map`).
* **Calls:** functions defined in the repository are analysed with the caller's values, across files. Entry points go
  6 calls deep and other functions 1 deep. This includes C++ constructors, destructors (also at scope end for stack
  objects) and virtual calls on objects of known class. A call that is not followed forgets what it could have changed.
* **Loops:** run a bounded number of times, with values the body changes widened. `for (i = a; i < b; i++)` loops
  keep the counter's range.
* **Macros:** a name defined differently in two places (other build configurations), or only in another `.c` file, is
  unknown. Code under `_WIN32` is skipped.
* **Limits:** each run is capped at 120 s per repository and a step budget per function. A file over 400 KB is skipped,
  and so is a repository with over 30 MB of C/C++.

## Results (dev only)

### Juliet C/C++ 1.3, dev split, all dev cases of the mapped CWEs (`evaluation/juliet_c_dev.py`)

Juliet is generated from templates, and this analysis was built while looking at the dev cases. These numbers show that
it handles the templates, **not** how it does on real code.

| CWE | TP | FN | FP | TN | TPR | FPR |
|---|---|---|---|---|---|---|
| 23 / 36 path | 3392 | 0 | 0 | 3392 | 1.00 | 0.00 |
| 78 command | 3352 | 0 | 0 | 3352 | 1.00 | 0.00 |
| 90 LDAP | 336 | 0 | 0 | 336 | 1.00 | 0.00 |
| 134 format string | 1996 | 0 | 0 | 1996 | 1.00 | 0.00 |
| 121 stack overflow | 3321 | 176 | 1 | 3496 | 0.95 | 0.0003 |
| 122 heap overflow | 3789 | 322 | 3 | 4108 | 0.92 | 0.0007 |
| 124 underwrite | 1464 | 14 | 1 | 1477 | 0.99 | 0.0007 |
| 126 overread | 927 | 82 | 2 | 1007 | 0.92 | 0.002 |
| 127 underread | 1457 | 16 | 1 | 1472 | 0.99 | 0.0007 |
| 369 divide by zero | 589 | 3 | 4 | 588 | 0.99 | 0.007 |
| 415 double free | 655 | 15 | 0 | 670 | 0.98 | 0.00 |
| 416 use after free | 296 | 32 | 0 | 328 | 0.90 | 0.00 |
| 680 / 789 allocation size | 1092 | 2 | 0 | 1094 | 1.00 | 0.00 |
| **overall** | **22666** | **662** | **12** | **23316** | **0.972** | **0.0005** |

For reference, the baseline (`de4a3a8`, pattern rules, mapping v1, no headers) on the same dev split had 5.8% TPR and
6.4% FPR in covered CWEs. The two runs are not directly comparable, because the rule mapping and the files given to the
scanner differ. Mapping v2 will make the comparison like for like on the held-out slice.

### Real code

* **PrimeVul `valid_paired`, dev commits (300 function pairs, each function on its own):** P-C 0, P-V 3, P-B 297, P-R 0.
  A single function has no sources and no callers, so the analysis finds almost nothing. A repository-level real-CVE
  benchmark (CVEfixes C/C++) is part of the evaluation PR.
* **False-positive check on two real repositories:** zlib (79 files) took 8 s and jq (81 files) took 30 s, with no
  findings in either. Before the macro, widening and argv fixes, zlib had 19 findings and jq had 13, all false.

### Tests

`tests/test_c_taint.py` has 17 synthetic rule tests. They are not benchmark results. The full suite with the CI deselects
gives 607 passed and 6 skipped.

## Reproduce

```bash
python -m evaluation.juliet_c_dev --data datasets/raw --splits datasets/splits --out juliet-c-dev.json
```

This takes about 2 minutes. It reads only cases in `juliet-c-cpp/dev.txt` and skips anything in `heldout.txt`.
