# Real-world repositories

Public projects at pinned commits, scanned with rules only (no model). No ground truth exists for these, so accuracy is estimated by hand-labelling a sample of the error and warning findings. CodeGhost commit(s): 77fc12b. Manifest: `evaluation/real_world_manifest.json`.

Times are wall-clock seconds on a shared 4-core container (other benchmarks ran at the same time, so they are upper bounds). Warm = second run with `--cache-dir`; incremental = warm run after a comment was appended to one source file. Memory is the peak resident size of the process tree (upper bound).

| Repository | Language | Commit | Files | Cold s | Warm s | Incr. s | Peak MB | Findings | error / warning / info | Parse limits | Sample | TP | FP | by design | unclear | Observed FP rate |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| curl | c | `9fd1c2a` | 4666 | 169.6 | 5.2 | 4.8 | 366 | 490 | 43 / 43 / 404 | 366 | 10 | 0 | 6 | 1 | 3 | 86% (n=7) |
| jq | c | `9ec6309` | 410 | 141.4 | 6.8 | 140.0 | 186 | 99 | 38 / 5 / 56 | 25 | 10 | 0 | 10 | 0 | 0 | 100% (n=10) |
| libpng | c | `cd08bc1` | 508 | 142.8 | 3.7 | 135.7 | 176 | 201 | 85 / 58 / 58 | 56 | 10 | 0 | 8 | 1 | 1 | 89% (n=9) |
| openssl | c | `6bff038` | 5686 | 294.1 | 22.4 | 190.8 | 980 | 2302 | 50 / 1165 / 1087 | 991 | 10 | 0 | 3 | 4 | 3 | 43% (n=7) |
| sqlite | c | `aa57340` | 2292 | 94.9 | 24.6 | 31.5 | 361 | 415 | 28 / 105 / 282 | 229 | 10 | 1 | 5 | 2 | 2 | 62% (n=8) |
| zlib | c | `3a4e515` | 218 | 25.9 | 3.1 | 18.6 | 186 | 113 | 19 / 17 / 77 | 60 | 10 | 0 | 9 | 1 | 0 | 90% (n=10) |
| gin | go | `fb80bbd` | 130 | 6.7 | 2.1 | 2.6 | 128 | 8 | 1 / 7 / 0 | 1 | 8 | 1 | 1 | 6 | 0 | 12% (n=8) |
| commons-io | java | `126ac97` | 721 | 38.0 | 14.9 | 33.6 | 186 | 3 | 1 / 2 / 0 | 0 | 3 | 0 | 0 | 3 | 0 | 0% (n=3) |
| commons-text | java | `a346c30` | 273 | 16.2 | 6.5 | 15.5 | 128 | 12 | 4 / 5 / 3 | 2 | 9 | 0 | 4 | 3 | 2 | 57% (n=7) |
| spring-petclinic | java | `3be767b` | 120 | 3.6 | 2.0 | 2.3 | 128 | 4 | 2 / 1 / 1 | 0 | 3 | 3 | 0 | 0 | 0 | 0% (n=3) |
| express | javascript | `43fca52` | 216 | 5.2 | 1.9 | 1.6 | 128 | 29 | 7 / 12 / 10 | 0 | 10 | 1 | 9 | 0 | 0 | 90% (n=10) |
| koa | javascript | `87a1107` | 127 | 2.9 | 1.7 | 1.8 | 128 | 2 | 0 / 2 / 0 | 0 | 2 | 2 | 0 | 0 | 0 | 0% (n=2) |
| slim | php | `ac00f5b` | 144 | 2.5 | 1.3 | 1.1 | 128 | 3 | 0 / 0 / 3 | 0 | 0 | 0 | 0 | 0 | 0 | - |
| django | python | `75c3564` | 6936 | 201.8 | 137.7 | 146.2 | 285 | 305 | 56 / 132 / 117 | 5 | 10 | 0 | 6 | 4 | 0 | 60% (n=10) |
| fastapi | python | `2d6a884` | 3300 | 56.9 | 11.9 | 13.1 | 186 | 175 | 2 / 36 / 137 | 0 | 10 | 0 | 0 | 10 | 0 | 0% (n=10) |
| flask | python | `49943b5` | 229 | 10.0 | 3.3 | 4.3 | 128 | 10 | 2 / 2 / 6 | 0 | 4 | 1 | 0 | 3 | 0 | 0% (n=4) |
| requests | python | `76dfda3` | 117 | 5.6 | 3.2 | 3.7 | 128 | 5 | 0 / 5 / 0 | 0 | 5 | 0 | 0 | 5 | 0 | 0% (n=5) |
| hyper | rust | `c8161f4` | 142 | 5.9 | 2.0 | 1.9 | 128 | 186 | 0 / 33 / 153 | 1 | 10 | 4 | 0 | 6 | 0 | 0% (n=10) |
| hono | typescript | `f740898` | 550 | 18.9 | 4.3 | 5.0 | 186 | 201 | 0 / 76 / 125 | 10 | 10 | 1 | 4 | 5 | 0 | 40% (n=10) |

Across all labelled samples: 144 findings, 14 true, 65 false, 54 by design, 11 unclear; observed false-positive rate 49% of 133 decided.

## Notes per repository

- **fp_classes**: ['JS taint treats req.user and app-owned data as request input (express)', 'tree-sitter grammars older than the code report syntax errors (TS 5, Go 1.26)', 'C unsafe-function fallbacks behind #ifdef NO_snprintf', 'non-UTF-8 legacy source files reported at error severity', 'SecureDocumentBuilderFactory wrapper not recognised', 'C range analysis misses bounds established by an enclosing condition or an allocation on the previous line (jq, libpng)', "Python taint does not recognise Django's url_has_allowed_host_and_scheme validation or server-side session values", 'CPP_UNSAFE_FUNCTION matches function names inside string literals (gets(, system()) (openssl, sqlite)']
- **method**: Up to 10 error/warning findings per repository, drawn with real_world.py sample --seed 1 (per-repo stream). Each read in the source by hand. tp = real issue a maintainer would act on; fp = wrong; by_design = correct observation of intended behaviour (library APIs, test fixtures); unclear = needs maintainer knowledge.

Findings: `findings/<repo>.json`. Labels with a reason for each: `labels.json`. Each false-positive class found here was fixed and has a regression test in `tests/test_real_world_regressions.py`.
