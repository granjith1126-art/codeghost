# Python taint-aware detection: development results

Branch `feat/python-taint`, baseline `de4a3a8` (main = codeghost-v2). **Every number here is from development data.**
No held-out slice was scored for this change; the held-out run happens once, in the evaluation PR, with mapping v2
frozen before it.

## What changed

`codeghost_core/analysis/taint.py` was rewritten as a source-to-sink analysis:

* **Labels with cleared kinds.** A value carries where its taint came from and which sink kinds a sanitizer has already
  made it safe for. `os.path.basename` clears only file paths, `shlex.quote` only shell commands, `html.escape` only
  HTML, `url_for` only redirects/SSRF, `int()` everything. An `unquote`/`unescape` is never a sanitizer.
* **Guards.** `if ".." in p: abort()`, `if x not in ALLOWED`, `commonpath(...) == base`, `resolved.is_relative_to(base)`,
  `startswith` on a resolved path, `isdigit()`, `re.fullmatch`, an allow-listed `urlparse(u).hostname`, `isinstance(x, int)`
  make the guarded branch safe for the matching kinds only.
* **Constant folding.** Conditions and values made only of constants are evaluated (single-assignment names,
  string/tuple indexing, `split`, `in`, `match` on a constant), so code that cannot run carries nothing.
* **Containers and objects.** Dict entries with constant keys, list elements (append/insert/pop, indexing), `self` fields
  and mutating methods are tracked separately.
* **Interprocedural.** Function summaries within a file, and cross-file summaries at repository level
  (`find_project_taint_flows`; the finding says "the flow passes through a function in another file").
* **Sources.** Flask/Django/FastAPI/Tornado/Twisted request objects and aliases, route parameters, Django view URL
  parameters (only in modules that import Django), `sys.argv`, `input()`, `sys.stdin`, socket reads, AWS Lambda `event`.
* **Sinks** for SQL (DB-API, SQLAlchemy `text`, Django `raw`/`RawSQL`, pandas), commands (subprocess with `shell=True`, shell
  wrappers `["sh", "-c", x]`, program name), paths (open, `os.*`, `shutil`, `pathlib`, `FileResponse`, archives), SSRF
  (requests, httpx, urllib, sockets, client objects), redirects, code, deserialisation, templates and Flask returned HTML.
* **Proof of safety.** Where this analysis proves only clean values reach a sink, the older string-based engine's finding
  on that line is dropped (`_PY_SAFE_SINKS`).
* A data-flow finding on the same line as the pattern rule for the same call confirms that rule's finding instead of
  reporting the call twice.

## Results (dev only)

### Real CVE fix pairs, Python (new harness `evaluation/cve_pairs.py`)

OSV/GHSA PyPI advisories with a GitHub fix commit, **dev** split (`datasets/splits/osv-PyPI`, split list sha256
`d8dcf3ea…6da3d`, OSV `PyPI.zip` sha256 `ea69d1cc9d21fd5b…`). Each advisory counts once; positive = the functions the fix
changed, before the fix; negative = the same functions after it. A finding counts only if its rule maps to the advisory's
CWE (mapping v1 classes) and lies inside a changed function. 822 advisories scored (81 had no changed function, 150 changed
no non-test source file, 32 commits could not be fetched).

| | TP | FP | FN | TN | precision | recall | specificity | F1 |
|---|---|---|---|---|---|---|---|---|
| baseline `de4a3a8` | 160 | 103 | 662 | 719 | 0.608 | 0.195 | 0.875 | 0.295 |
| this branch | 173 | 110 | 649 | 712 | 0.611 | 0.211 | 0.866 | 0.313 |

Pair view (PrimeVul style): baseline P-C 61, P-V 99, P-B 658, P-R 4; this branch P-C 67, P-V 106, P-B 645, P-R 4.
Largest per-CWE change: CWE-601 open redirect TP 7 → 15 (FP 6 → 12). Most real advisories are still missed: the
vulnerable code is usually library code whose input arrives through a public API, not a web request, and the analysis
does not treat library parameters as untrusted.

### OWASP Benchmark Python, dev split (833 cases, mapping v1)

| category | baseline TP | baseline FP | this branch TP | this branch FP |
|---|---|---|---|---|
| cmdi | 4/13 | 3/6 | 11/13 | 1/6 |
| pathtraver | 11/41 | 20/66 | 28/41 | 3/66 |
| redirect | 4/10 | 3/13 | 8/10 | 1/13 |
| sqli | 2/3 | 0/5 | 3/3 | 0/5 |
| xss | 0/23 | 0/44 | 20/23 | 1/44 |
| other covered categories | unchanged | unchanged | | |
| **covered total** | **TPR 44.8%** | **FPR 15.1%** | **TPR 65.2%** | **FPR 10.3%** |

OWASP Benchmark Python is synthetic and was looked at while developing this change (dev split only), so it shows the
analysis handles those patterns, not how it does on real code.

### Tests

`python -m pytest tests -q` (CI deselects): 607 passed, 6 skipped. New: `tests/test_taint_python_v2.py` (synthetic unit
tests of the rules; they are not benchmark results).

## Reproduce

```bash
# fetch the fix commits (blobless git fetch, cached; needs network to github.com)
python -m evaluation.cve_pairs fetch --lang python --osv datasets/raw/osv/PyPI.zip --splits datasets/splits \
    --cache datasets/raw/cve-pairs --split dev --workers 8
# score (each commit side is scanned as its own repository)
python -m evaluation.cve_pairs score --lang python --cache datasets/raw/cve-pairs --splits datasets/splits --split dev \
    --out out --workers 2
python -m evaluation.independent_benchmark owasp-python --data datasets/raw --splits datasets/splits --split dev --out out
```

Scoring the dev pairs takes about 40 minutes with 2 workers, almost all of it in the older string-based engine
(`engine/interprocedural.py`, about 19 s for a 270 KB file). That cost predates this change.

## Known limits

* Library code: parameters of public functions are not sources, so most real advisories (P-B 645 of 822) are not found.
* Sanitizers are recognised by name; a project's own validation function is understood only when it raises/aborts or
  returns a checked value in a way the guard rules cover.
* Code injection on OWASP (`codeinj`) still flags every case, safe or not (an older pattern rule); not changed here.
