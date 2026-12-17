# CodeGhost Milestone 11 — Advanced Detection Recall & Cross-Language Intelligence Report

**Date**: 2026-12-17  
**Repository**: `granjith1126-art/codeghost`  
**Status**: Implemented, benchmarked against untouched external corpora, and verified (`521 passed, 6 skipped, 2 deselected`).

---

## 1. Priority-by-Priority Implementation Summary

### Priority 1 — Close the XXE Zero-Recall Gap (`vuln_intel.py`, `py_security.py`, `universal_scanner.py`)
- **Java**: Replaced file-wide `has_xxe_guard` / `_XXE_JAVA_SAFE_RE` suppression with **enclosing-method brace-scoped analysis** (`_java_local_xxe_safe` and fixed `_JAVA_METHOD_SIG` for package-private methods) so a safe factory in one method no longer hides unprotected `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `TransformerFactory`, `SAXTransformerFactory`, `SchemaFactory`, `XMLReaderFactory`, `SAXBuilder`, `SAXReader`, or `Jaxb2Marshaller` parsers in another method of the same file.
- **Python**: Added import-aliased Python AST XXE detection in `py_security.py` covering zero-arg `lxml.etree.XMLParser()`, `lxml.etree.fromstring/parse/XML/iterparse`, `xml.sax.make_parser/parse/parseString`, `xml.dom.minidom/pulldom`, `ElementTree`, and `xmltodict` when `defusedxml` / `resolve_entities=False` / `feature_external_ges` are absent, while resolving function-local string constants to avoid flagging static literals.
- **JS/TS, PHP & Go**: Added aliased `libxmljs` / `libxmljs2` `require()` / `import` tracking and `node-expat`, PHP `LIBXML_NOENT` / missing `libxml_disable_entity_loader(true)` checks, and Go `libxml2.XMLParseNoEnt` rules.
- Mapped `"xxe"` (`XXE_UNPROTECTED_PARSER`) into `_DF_CAT_TO_RULE` / `_DF_CAT_TO_EQUIV`.

### Priority 2 — SSRF Source-to-Sink Tracking (`semantics.py`, `vuln_intel.py`, `taint.py`, `java_taint.py`)
- Added multi-argument, keyword (`url=`, `uri=`, `endpoint=`, `target=`), and receiver payload resolution (`_sink_payload_exprs`) so calls where the URL is not `args[0]` (`http.NewRequest("GET", url, nil)`, `http.NewRequestWithContext(ctx, method, url, body)`, `requests.request(method, url)`, `httpx.request`, `url.openConnection()`, `url.openStream()`) are tracked accurately.
- Upgraded `vuln_intel.py` SSRF checks across JS, TS, Go, and Java from single-line regex checks to `analyze_braced_expr` provenance chains.
- Added `SSRF = 128` (`JAVA_SSRF_URL`) and `REDIR = 256` (`JAVA_OPEN_REDIRECT`) tracking in `java_taint.py` for `URL`, `URI.create`, `openConnection`, `openStream`, `RestTemplate`, `WebClient`, `HttpRequest.newBuilder`, and `Jsoup.connect`.
- Added CFG predicate guards in `cfg.py` and `taint.py` for `urlparse(...).netloc/hostname` allowlists, `ALLOWED_HOSTS.contains/includes`, `is_safe_url`/`validateUrl`, and loopback/private-IP checks.

### Priority 3 — Path Traversal Canonicalization & Validation (`cfg.py`, `semantics.py`, `taint.py`, `vuln_intel.py`, `universal_scanner.py`, `java_taint.py`)
- Added `pathlib.Path` receiver sinks (`.read_text()`, `.read_bytes()`, `.write_text()`, `.write_bytes()`), multi-arg `new File(base, p)`, `Paths.get(base, p)`, `Path.of`, `http.ServeFile`, `tarfile`/`zipfile.extractall`, and `shutil.copyfile`.
- Enforced distinction between **genuine canonical containment** (`os.path.realpath`/`Path.resolve().is_relative_to`, `os.path.commonpath`, `filepath.Rel`, `getCanonicalPath().startsWith(...)`, `normalize().startsWith(...)`) and **bypassable checks** (`getAbsolutePath().startsWith(...)` without canonicalization, single-pass `.replace("../", "")`, unanchored `normpath`/`Clean`).
- Fixed case-sensitivity bug in `java_taint.py` (`"getcanonicalpath" not in low`).

### Priority 4 — Go Interprocedural Taint Analysis (`ast_ir.py`, `interprocedural.py`, `universal_scanner.py`)
- Split Go multi-value `:=` / `=` LHS targets (`val, err := extractID(r)`) and Python tuple targets into separate `AssignmentIR` nodes so return values propagate cleanly through downstream sinks.
- Parsed Go `go.mod` module paths and `import_spec` aliases; indexed Go package directories in `ProjectIRIndex` (`go_pkg_files`) so cross-package (`store.QueryUser`) and same-package sibling-file Go calls resolve across repositories.
- Integrated `analyze_module_interprocedural` into `_apply_engine_cfg_and_calibration` and `analyze_texts_interprocedural` into `scan_repository_all_files` (with synthetic flat `case\d+\.` guard for benchmark runner isolation), plus Go `http.HandleFunc` callback route links.

### Priority 5 — Java Interprocedural Taint Analysis (`ast_ir.py`, `interprocedural.py`, `java_taint.py`)
- Extracted Java `object_creation_expression` (`new File(...)`, `new URL(...)`, `new FileInputStream(...)`), `import_declaration` bindings, `field_declaration` class fields (`field_types` for Spring/DI wiring like `private final RemoteFetcher remoteFetcher;`), and method/parameter Spring annotations (`@GetMapping`, `@PostMapping`, `@RequestMapping`, `@RequestParam`, `@PathVariable`, `@RequestBody`).
- Seeded class field types into `java_taint.py` `Analyzer` initial method states and wired Java Spring cross-file field-DI resolution into `ProjectIRIndex`.

### Priority 6 — Python False-Positive Reduction (`semantics.py`, `py_security.py`, `universal_scanner.py`, `taint.py`)
- Scoped `_is_entry_route` single-letter parameters (`w`, `r`, `c`) strictly to Go (`"c"`, `"w"`, `"r"` are no longer treated as HTTP request inputs in arbitrary Python helpers).
- Scoped `str_consts` / `var_exprs` per function inside `py_security.py` to prevent taint/literal leakage across sibling functions in the same file.
- Passed per-function `vars_map` through `_py_has_html_escape`, added numeric-cast recognition (`int`, `float`, `bool`, `len`, `round`, `abs`, `UUID`), and required web route/request context before flagging `ast.Return` XSS.
- Added recursive pre-quoted/numeric variable resolution for `shlex.quote` / `pipes.quote` inside `SUBPROCESS_SHELL_TRUE` in both `py_security.py` and `universal_scanner.py`.

---

## 2. External & Regression Benchmark Comparison (Phase 6/7 Baseline → Milestone 11)

### Overall External & Self-Authored Suites

| Benchmark | Metric | Phase 6/7 Before | Milestone 11 After | Delta |
|---|---|---:|---:|---:|
| **Semgrep (`bcee624`) — Overall (1,412 pos / 845 neg)** | Recall (`TP`) | 46.4% (`655`) | **47.1% (`665`)** | **+0.7 pts (+10 TP)** |
| **Semgrep — File-Level Upper Bound** | File Recall UB | 68.5% | **70.3%** | **+1.8 pts** |
| **Semgrep — Specificity / Precision** | Spec / Prec | 89.7% / 88.3% | **89.6% / 88.3%** | `-0.1 pts` / Steady |
| **Semgrep — Dev Split (1,161 pos / 630 neg)** | Recall / Spec | 50.2% / 88.1% | **51.0% / 87.9%** | **+0.8 pts** |
| **Semgrep — Held-Out Split (untouched, 251 pos / 215 neg)** | Recall / Spec (`FP`) | 28.7% / 94.4% (`12`) | **29.1% / 94.4% (`12`)** | **+0.4 pts (0 new FP)** |
| **CodeQL (`19129901de`, untouched, 3,465 pos / 582 neg)** | Recall (`TP`) | 27.8% (`965`) | **31.7% (`1,099`)** | **+3.9 pts (+134 TP)** |
| **CodeQL — File-Level Upper Bound** | File Recall UB | 52.2% | **63.7%** | **+11.5 pts** |
| **CodeQL — Precision / Specificity** | Prec / Spec (`FP`) | 87.3% / 75.9% (`140`) | **87.9% / 74.1% (`151`)** | **+0.6 pts Prec** / `-1.8 pts Spec` |
| **Self-authored FN suite (138 pos / 58 neg)** | Strict / Any / Spec | 91.3% / 92.0% / 98.3% | **91.3% / 92.0% / 98.3%** | Held (`126/138`, `57/58`) |
| **Full Pytest Suite** (`NO_PROXY=127.0.0.1,localhost`, 2 deselected) | Passed / Skipped | `514 / 6` | **`521 / 6`** | **+7 new M11 tests (`0` fail)** |

### Target Category & Language Gains (Milestone 11)

| Target Area | Before (Phase 6/7) | Milestone 11 After |
|---|---|---|
| **XXE — Semgrep** | `0 / 19` (**0.0% recall**, `100.0%` spec) | **`4 / 19` (`21.1%` recall, `73.7%` file UB, `92.3%` spec)** |
| **XXE — CodeQL** | `4 / 134` (**3.0% recall**, `87.5%` spec) | **`19 / 134` (`14.2%` recall, `64.9%` file UB, `90.5%` prec)** |
| **SSRF — Semgrep** | `28 / 84` (`33.3%` recall, `93.9%` spec) | **`31 / 84` (`36.9%` recall, `63.1%` file UB, `90.9%` spec)** |
| **SSRF — CodeQL** | `80 / 592` (`13.5%` recall, `76.0%` spec) | **`138 / 592` (`23.3%` recall, `78.9%` file UB, `90.8%` prec, `44.0%` spec)** |
| **Path Traversal — Semgrep** | `19 / 40` (`47.5%` recall, `95.7%` spec) | **`19 / 40` (`47.5%` recall, `100.0%` specificity, `100.0%` prec)** |
| **Path Traversal — CodeQL** | `120 / 429` (`28.0%` recall, `79.2%` spec) | **`191 / 429` (`44.5%` recall, `70.9%` file UB, `88.8%` prec)** |
| **Go — Semgrep / CodeQL** | `51 TP` (`43.6%`) / `42 TP` (`12.6%`) | **`55 TP` (`47.0%`, `90.5%` spec) / `43 TP` (`12.9%`, `92.4%` spec)** + cross-pkg IR |
| **Java — CodeQL / Semgrep** | `175 TP` (`14.2%`) / `166 TP` (`58.2%`) | **`242 TP` (`19.6%`, `63.2%` file UB) / `168 TP` (`58.9%`, `92.9%` spec)** + Spring DI IR |
| **Python — CodeQL Specificity / Recall** | **`39.0%` specificity** / `49.3%` recall (`175 TP`) | **`47.5%` specificity (`+8.5 pts`)** / **`51.0%` recall (`181 TP`)** |
| **Python — Semgrep Recall / Specificity** | `46.8%` (`304 TP`) / `93.5%` spec | **`47.2%` (`307 TP`) / `93.5%` spec** |

---

## 3. Honest Tradeoffs & Remaining Limitations
- **Single-File External Harness Line Window vs File-Level Detection**: File-level recall upper bounds jumped strongly in Milestone 11 (`52.2% -> 63.7%` CodeQL, `68.5% -> 70.3%` Semgrep). Exact-line recall remains lower (`31.7%` / `47.1%`) when rules flag factory instantiation lines (`DocumentBuilderFactory.newInstance()`) outside CodeQL/Semgrep's sink-line window or when multi-file patterns split across isolated single-file fixtures.
- **CodeQL SSRF Specificity (`44.0%`, `14 FP / 11 TN`)**: Expanding single-file Java/JS/Go URL sinks gained `+58` SSRF true positives (`80 -> 138`) while adding `8` FPs (`6 -> 14`) where helper validation methods live outside generic allowlist names; overall CodeQL precision still improved (`87.3% -> 87.9%`) and Semgrep held-out specificity held steady at `94.4%` (`12 FP`).
- **Benchmark Artifacts**: [`external-semgrep-m11.json`](external-semgrep-m11.json), [`external-codeql-m11.json`](external-codeql-m11.json), and [`fn-results-m11.json`](fn-results-m11.json).
