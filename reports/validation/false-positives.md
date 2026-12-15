# False-positive study of the new heuristic rules (CodeGhost 1.1 work)

**What was measured.** The rules added in the 2.0 roadmap (Python/JS route authorization, Dockerfile, OpenAPI, Go, C, PHP,
Rust, TypeScript, Spring) were run on 17 public repositories (fastapi, flask, aiohttp, express, gin, ripgrep, jq,
spring-petclinic, laravel, swagger-petstore, OpenAPI-Specification, awesome-compose, microservices-demo, hackathon-starter,
node-express-realworld-example-app, microblog, full-stack-fastapi-template). They produced **248 findings**. Up to 12 findings
per rule were sampled (round-robin over repositories so one repo cannot dominate) and I read the code around each of the **88
sampled findings**.

**Two questions per finding**
- *condition true*: does the code really have what the message says (a free followed by a use, a COPY of a credential file,...)?
- *actionable*: is it also deployed, hand-written, un-suppressed code where a maintainer would plausibly change something?
  Tutorial/example/test/fixture code, generated files, lines already marked `#nosec`, and endpoints that are public by design
  (sign-up, order placement) count as *not actionable*.

**Read this before trusting the numbers**
- One rater (me, Claude), no second opinion. Labels are judgement calls; the label file is in `reports/validation/fp-labels.json`
  so you can disagree line by line.
- Sampling is capped per rule, so the "all rules" row is not the precision of the 248 findings. Per-rule rows with 1-4 samples
  have intervals so wide (e.g. 0-79%) that they only mean "no evidence yet".
- This measures **precision only**. It says nothing about false negatives (bugs the rules miss). For that the only evidence in
  this repository is the OWASP Benchmark run in the README; one miss was found while doing this study (below).
- The sample was drawn **before** the fixes in the next section.

## Precision on the sample (95% Wilson intervals, percent)

| rule | sampled | condition true | precision (95% CI) | actionable | actionable precision (95% CI) |
|---|---|---|---|---|---|
| C_DOUBLE_FREE (C) | 1 | 0 | 0% (0-79) | 0 | 0% (0-79) |
| C_USE_AFTER_FREE (C) | 1 | 0 | 0% (0-79) | 0 | 0% (0-79) |
| DOCKER_COPY_SECRETS (Dockerfile) | 10 | 0 | 0% (0-28) | 0 | 0% (0-28) |
| DOCKER_FROM_UNPINNED (Dockerfile) | 4 | 4 | 100% (51-100) | 4 | 100% (51-100) |
| DOCKER_PIPE_TO_SHELL (Dockerfile) | 3 | 3 | 100% (44-100) | 3 | 100% (44-100) |
| DOCKER_RUN_AS_ROOT (Dockerfile) | 12 | 12 | 100% (76-100) | 7 | 58% (32-81) |
| GO_SERVER_NO_TIMEOUT (Go) | 6 | 6 | 100% (61-100) | 1 | 17% (3-56) |
| JS_ROUTE_NO_AUTH (JS/TS) | 3 | 3 | 100% (44-100) | 0 | 0% (0-56) |
| TS_ANY_CAST (JS/TS) | 11 | 11 | 100% (74-100) | 1 | 9% (2-38) |
| TS_NON_NULL_ASSERTION (JS/TS) | 3 | 3 | 100% (44-100) | 1 | 33% (6-79) |
| TS_TYPE_CHECK_OFF (JS/TS) | 4 | 4 | 100% (51-100) | 3 | 75% (30-95) |
| TS_UNVALIDATED_JSON (JS/TS) | 1 | 1 | 100% (21-100) | 0 | 0% (0-79) |
| SPRING_ANY_HTTP_METHOD (Java) | 1 | 0 | 0% (0-79) | 0 | 0% (0-79) |
| OPENAPI_HTTP_SERVER (OpenAPI) | 1 | 1 | 100% (21-100) | 0 | 0% (0-79) |
| OPENAPI_NO_AUTH_DEFINED (OpenAPI) | 6 | 6 | 100% (61-100) | 0 | 0% (0-39) |
| OPENAPI_OAUTH_IMPLICIT (OpenAPI) | 1 | 1 | 100% (21-100) | 1 | 100% (21-100) |
| OPENAPI_OPERATION_NO_AUTH (OpenAPI) | 6 | 6 | 100% (61-100) | 4 | 67% (30-90) |
| PHP_FILE_INCLUSION (PHP) | 1 | 0 | 0% (0-79) | 0 | 0% (0-79) |
| PY_ROUTE_NO_AUTH (Python) | 12 | 10 | 83% (55-95) | 1 | 8% (1-35) |
| PY_TASK_NOT_KEPT (Python) | 1 | 1 | 100% (21-100) | 1 | 100% (21-100) |

| language | sampled | condition true | precision (95% CI) | actionable | actionable precision (95% CI) |
|---|---|---|---|---|---|
| C | 2 | 0 | 0% (0-66) | 0 | 0% (0-66) |
| Dockerfile | 29 | 19 | 66% (47-80) | 14 | 48% (31-66) |
| Go | 6 | 6 | 100% (61-100) | 1 | 17% (3-56) |
| JS/TS | 22 | 22 | 100% (85-100) | 5 | 23% (10-43) |
| Java | 1 | 0 | 0% (0-79) | 0 | 0% (0-79) |
| OpenAPI | 14 | 14 | 100% (78-100) | 5 | 36% (16-61) |
| PHP | 1 | 0 | 0% (0-79) | 0 | 0% (0-79) |
| Python | 13 | 11 | 85% (58-96) | 2 | 15% (4-42) |
| **all rules (sample)** | 88 | 72 | 82% (72-88) | 27 | 31% (22-41) |


## What the labelling found, and what changed

| Finding | Evidence | Fix |
|---|---|---|
| `PY_ROUTE_NO_AUTH` ignored `dependencies=[Depends(get_current_active_superuser)]` written inside the route decorator, `APIRouter(..., dependencies=[...])` on a multi-line call, and `user: CurrentUser` parameters | 2 of 3 findings in full-stack-fastapi-template were guarded routes | the three forms now count as guarded |
| `DOCKER_COPY_SECRETS` treated `.npmrc` as a credential file | all 10 findings are `COPY .npmrc .`; all 11 `.npmrc` files in awesome-compose contain no `_authToken` | `.npmrc` is now an *info* note (`DOCKER_COPY_NPMRC`); `.env`, keys, `.netrc`, `.pypirc` stay errors |
| `C_USE_AFTER_FREE` / `C_DOUBLE_FREE` reported code after a `free` on a branch that exits | jq `src/main.c`: both findings false | tracking stops when the block ends in return/goto/break/exit before the pointer is touched again (a real use-after-free is still found) |
| `PHP_FILE_INCLUSION` on `require $maintenance` where `$maintenance = __DIR__.'/...'` | Laravel `public/index.php` | constant-path includes are skipped |
| `SPRING_ANY_HTTP_METHOD` on a class-level `@RequestMapping("/owners/{id}")` | petclinic `PetController` (methods use `@GetMapping`/`@PostMapping`) | class/interface-level annotations are skipped |
| TypeScript rules fired inside generated files | 10 of 11 `TS_ANY_CAST`, plus the `TS_TYPE_CHECK_OFF` and `TS_UNVALIDATED_JSON` samples, are `*.gen.ts` | files whose first lines say "auto-generated / do not edit" are skipped by the TS rules |
| `GO_SERVER_NO_TIMEOUT` ignored `// #nosec G112` | gin `gin.go` | `#nosec`, `nolint`, `NOSONAR`, `nosemgrep` on the line or the line above suppress it |
| Heuristics about deployed code fired on tutorials | 127 of 136 `PY_ROUTE_NO_AUTH` are in FastAPI's `docs_src/`; 6 OpenAPI findings are schema test fixtures | those rules are reported as **info** under docs/examples/tests/fixtures/devcontainer paths (listed in `CONTEXT_SENSITIVE_RULES`) |
| **False negative:** `yaml.load(x)`, `yaml.load(x, Loader=yaml.Loader)` and `yaml.unsafe_load(x)` were not detected | found while debugging the CI monitor job | new `UNSAFE_DESERIALIZATION` check with an automatic fix to `yaml.safe_load` |

Re-running the same 17 repositories after the fixes: **248 findings -> 230** (20 removed: 2 guarded routes, the 2 jq C findings,
1 PHP, 1 Spring, 1 `#nosec` Go server, and 13 in generated TypeScript; 2 added by the new yaml check). Every removed finding was
one I had labelled false, generated or already suppressed. Of the 230, **156 are now info** (tutorial/example/fixture paths and
the `.npmrc` note) and 74 remain warning/error, mostly `DOCKER_RUN_AS_ROOT` (44). The 2 new yaml findings are fastapi's
`scripts/docs.py` calling `yaml.unsafe_load` on the project's own config files: true, but trusted input.

## Still open
- "Public by design" cannot be detected: sign-up, login and webhook routes are reported unless a comment/name hints at it.
  (`PUBLIC_PATH` covers login/health/docs-style names only.)
- `DOCKER_RUN_AS_ROOT` is true for every sampled Dockerfile but only 7 of 12 were deployed images; use `.codeghost.yml`
  ignores for dev/test images.
- A second reviewer, and a larger sample for the rules with fewer than 10 labels, would tighten these numbers.

Reproduce: `python scripts/fp_precision.py` (tables above); labels in `reports/validation/fp-labels.json`.
