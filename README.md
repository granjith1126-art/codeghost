# 👻 CodeGhost

**Find the bugs before they find you.** CodeGhost learns from a repository's own Git history which functions are likely to need a bug fix soon, explains why, and repairs failing tests with a code model that runs on your machine (no API keys).

![Repository overview](docs/screenshots/overview.png)

- **Risk forecasting**: every function gets a calibrated probability of needing a bug-fix commit in the next 6 months, plus the exact factors behind it.
- **PR review bot**: a GitHub Action comments on pull requests with the riskiest changed functions.
- **Self-healing**: runs your tests, localizes failures, patches them with rules and a built-in local model, and keeps a patch only if the failing test passes and **nothing else breaks**.
- **Web app**: scan any public GitHub repo, then drill into the risk map, the code, and its fix history.

## Fix your repository: command line and AI coding agents

No website, no server, no API key. Give CodeGhost a repository link; it scans **every file** (any language, config, CI, Docker,
Terraform, dependency files), fixes what it can with built-in rules and a small model that runs on your machine, checks each
fix, and writes the **corrected repository**.

```bash
git clone https://github.com/granjith1126-art/codeghost && cd codeghost
pip install -r requirements-cli.txt        # scanner + fixer
python codeghost.py setup                  # one time: local fix model (~1.1 GB). Skip it and the rules still work
python codeghost.py fix https://github.com/you/your-repo        # or  owner/repo  or  ./a-local-folder
```

You get, in `codeghost-out/<repo>/`: `corrected-repo/` (and `.zip`) with the fixes applied, `codeghost-fixes.patch`
(`git apply` it to your checkout), `report.md` / `report.sarif` listing every finding, and `summary.json`. Your original is
never touched unless you pass `--in-place` on a folder. `--pr` opens a pull request instead (needs `GITHUB_TOKEN`; forks the
repo if you cannot push). `python codeghost.py scan <repo>` only lists problems. Vulnerable dependencies are bumped only within the same
major version unless you add `--allow-major-upgrades`; unpinned GitHub Actions are pinned to the latest release commit; Java string-built SQL becomes `PreparedStatement`. Private repo: set `GITHUB_TOKEN`.

**With an AI coding agent** (any agent that can run shell commands): tell it

> Clone https://github.com/granjith1126-art/codeghost, follow its AGENTS.md, and run it on https://github.com/you/your-repo.
> Give me the corrected repository.

`AGENTS.md` and `GEMINI.md` tell the agent exactly what to run. It
never starts the website unless you ask: `python codeghost.py serve` is the only thing that does.

## Results

Risk model v2, benchmarked on **10 Python projects** (flask, click, werkzeug, jinja, requests, httpx, rich, black, attrs, marshmallow): **216,137 function snapshots**. Each label says whether the function got a bug-fix commit in the following 180 days. Features use only data from before each snapshot. Full report: [`reports/risk_v2/`](reports/risk_v2/README.md).

**Chronological backtest** (train on older snapshots, test on the newest 25%, with a 6-month gap):

| Ranking | ROC-AUC | Bugs caught reviewing 20% of code |
|---|---|---|
| Random order | 0.50 | 20.3% |
| Largest functions first | 0.77 | 18.7% |
| Most changed last year | 0.72 | 25.3% |
| **CodeGhost (logistic regression)** | **0.78** | **32.2%** |

**Unseen projects** (leave-one-repository-out): mean ROC-AUC **0.74**, and **38.5%** of future bug fixes caught in the riskiest 20% of code, against 32.0% for the best simple baseline. Per project it beats every baseline on 5 of 10 repos and loses on jinja, werkzeug, black, rich and attrs, so it is a useful prior, not an oracle.

Ablation: process and history features together beat code-complexity features alone (28.6% vs 22.9%), and combining all of them is best (32.2%). Probabilities are well calibrated (slightly high on the newest data, see `calibration.png`).

**Limitations, stated plainly**
- Bug-fix commits are detected from commit messages (keyword rules, with typo/lint/docs/test "fixes" excluded), so labels are noisy.
- Functions are identified by file + qualified name; a renamed function starts a new history.
- Python only; tests, docs and examples are excluded from scoring.
- The self-healing loop is tested end to end with a scripted model. The fine-tuned model's numbers come from the Colab notebook and are not in this README yet.

## Run it on any project

CodeGhost is not tied to one repository. Give it any GitHub link, `owner/repo`, or a folder on your machine:

```bash
python codeghost.py scan  owner/repo                 # only list problems, change nothing
python codeghost.py fix   owner/repo --out out       # fix and write the corrected repo to ./out
python codeghost.py fix   C:\path\to\folder --out out
```

Private repository: set `GITHUB_TOKEN` or clone it first and pass the folder. Add `--no-model` for fast, rules-only fixes, or `--model-path models/<file>.gguf --candidates 3` to let a local model try the rest.

**Which files are read.** CodeGhost opens every file in the repository, whatever the extension: source code, config, CI workflows, Dockerfiles, Terraform, Kubernetes, `.env`, lockfiles and dependency manifests. Text-based files get the full checks.

**Inside archives, documents, databases and compiled files** it looks for leaked secrets (cloud and API key formats, hard-coded credentials, and long random-looking strings in non-compiled content):
- archives: `.zip`, `.jar`, `.war`, `.ear`, `.whl`, `.egg`, `.apk` and similar, including one archive inside another (two levels);
- documents: `.docx`, `.xlsx`, `.pptx` and `.pdf` (text only; a scanned PDF with no text layer has nothing to read);
- databases: SQLite (`.sqlite`, `.sqlite3`, `.db`), read-only, text columns of the first rows of each table;
- compiled files: `.exe`, `.dll`, `.so`, `.class`, `.pyc` and similar, by extracting the readable strings.

A finding inside such a file is reported as `SECRET_IN_ARCHIVE` with a path like `app.jar!/config/db.properties`. It always needs a human: the file cannot be edited in place, so rotate the secret, remove it from the source and rebuild the file. Source-code checks (syntax, injection and so on) need source code, so they run on the files inside an archive only when you scan the unpacked project.

**Not read:** pictures, audio, video, fonts and machine-learning weight files; encrypted or password-protected archives and PDFs; files over 1.5 MB (limits also apply to archive size, entry count and database rows, so a huge or malicious file cannot hang a scan). Git internals and dependency or build folders (`.git`, `node_modules` and similar) are skipped.

The depth of checking depends on the language: Python and Java get data-flow analysis and verified fixes, the other supported languages get rules, and a language without rules (PHP, for example) still gets the general checks for secrets, config and dependencies.

## Findings that need your decision: ask first, then fix

Some findings have no automatic fix because the safe change depends on you: which secret name to use, which network range to allow, which query to parameterise. CodeGhost does not skip these. It builds a proposed fix (a rule where one exists, otherwise the local model), checks it the same way as every other fix (the finding is gone, nothing new appeared, Java still compiles), and applies it **only if you say yes**.

**In the terminal:**

```bash
python codeghost.py fix owner/repo --out out --ask
```

For each open finding you see the diff, who proposed it and how confident it is. Answer `y` to apply, `n` to skip, `a` to apply this and every remaining proposal, `q` to stop, or `e` to choose the environment-variable name when a hard-coded secret is moved out of the code. Plain `--ask` runs the automatic pass first (safe rule fixes such as moving a secret to an environment variable go into the corrected copy without a question) and asks only about what is left. If you want **every** change to wait for your yes, use `--ask-all`. `--ask` and `--ask-all` need an interactive terminal (an AI coding agent without one should report the open findings to you instead). Your repository is never changed: approved fixes go into the corrected copy and the patch, as always.

**In the website:** after healing, the panel lists "Needs your decision". **Propose a fix** builds one for that finding (for secrets you can type the variable name first). It appears in the fix list marked "proposed: tick to approve", unticked. Only the fixes you tick are in the downloaded zip or patch (use the selected-fixes download buttons; the plain "Download corrected repo" holds only the automatic fixes). The automatic fixes start ticked, so reject one by unticking it. If you tick a fix that builds on one you left unticked, the panel warns you and the download is refused with an explanation instead of giving you an empty file. Validation run and findings: [`reports/validation/approval-workflow.md`](reports/validation/approval-workflow.md).

What it cannot do, even with your approval: edit a secret inside an archive, document, database or compiled file (it tells you to rotate the secret and rebuild the file), rotate a leaked key, rewrite git history, or regenerate a lockfile. For those the guidance is shown instead of a fix. A model-written proposal can still be wrong, so read the diff before you tick it.

## Test results on four other projects (rules only, no model)

`codeghost fix <repo> --no-model` on the latest version of four public, deliberately vulnerable projects (shallow clones, December 2026). Times are from a 2-core machine with all four runs at the same time.

| Project | Language | Files read | Findings | Fixed and verified | Needs a human | Not fixed | Time |
|---|---|---:|---:|---:|---:|---:|---:|
| [WebGoat](https://github.com/WebGoat/WebGoat) | Java | 1,652 | 129 | 66 | 15 | 48 | 114 s |
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) | TypeScript/JS | 1,500 | 156 | 33 | 49 | 74 | 54 s |
| [pygoat](https://github.com/adeyosemanputra/pygoat) | Python/Django | 463 | 127 | 76 | 36 | 15 | 8 s |
| [DVWA](https://github.com/digininja/DVWA) | PHP | 259 | 16 | 4 | 0 | 12 | 3 s |

The most common findings were hard-coded credentials and JWT secrets, vulnerable dependencies (51 in pygoat), SQL injection in Java and JS, XSS through `innerHTML`, open-to-the-world Terraform rules, and TypeScript syntax errors.

**What these numbers do not tell you**
- They count findings, not correct findings. I did not check each one by hand. Many "secrets" in projects built to be vulnerable are fake test values, so treat the counts as what the tool reports, not as a precision measure.
- "Fixed" means the finding is gone and no new one appeared (and Java still compiles). It does not prove the program still works, so read the diff, or use `--verify-tests`.
- DVWA is PHP. The row above is from before the PHP rules existed (general checks only). With the roadmap-phase-2 PHP rules the same run (rules only, no model) reports 78 findings, fixes 19 (shell arguments escaped, `random_int`, `display_errors` off, `===` on hashes, `innerHTML` to `textContent`) and leaves 46 for a person (SQL injection, file inclusion, `eval`, open redirect and uploads need a design decision) and 13 unfixed. These are rule-based counts on a deliberately vulnerable app, not an accuracy measurement.
- No local model was used in these runs. The 1.5B and 3B models were compared separately on one repository: see [`model-comparison.md`](reports/validation/model-comparison.md) and [`repair-quality.md`](reports/validation/repair-quality.md). Neither is recommended as a fixer. To compare them on your own code, run the same command with `--model-path models/<file>.gguf` for each and read the diffs, not only `findings_fixed`.

Reproduce: `git clone --depth 1 <project>` then `python codeghost.py fix <folder> --out out --no-model`.

## Accuracy on independent data (held-out, never tuned on)

The numbers further down come from datasets CodeGhost was built against. The numbers here come from public datasets it was
**not** built against: only a 30% held-out slice is scored, with a scorer and mapping committed before the run, and each
held-out slice is scored once ([`independent-benchmark.md`](reports/validation/independent-benchmark.md)).

**On `main` (merged pull requests 2, 3 and 4):** OWASP Benchmark Python TPR 46.8% / FPR 14.9% on covered categories;
SecBench.js (real npm packages) 65% of code, command and path injection sinks found, no rule for prototype pollution or
ReDoS; Juliet Java 50.5% / 13.8% (score +0.37; 49.4% / 46.2% before Java sinks became taint-aware, tuned on the dev slice
only); Juliet C/C++ 5.7% / 6.2%; PrimeVul paired real C/C++ CVE fixes 3 of 420 told apart.

**In open pull requests (not merged yet, measured once with mapping v2):**

| Benchmark | Result | What it means |
|---|---|---|
| OWASP Benchmark Python | TPR 60.3% / FPR 12.3% | Python taint analysis ([#5](https://github.com/granjith1126-art/codeghost/pull/5)) |
| Real Python CVE fix pairs (314 CVEs) | recall 21.3%, precision 63.2%, specificity 87.6% | Most misses are library code, where function parameters are the input |
| Juliet C/C++ | TPR 81.4% / FPR 6.1% | C/C++ data-flow analysis ([#6](https://github.com/granjith1126-art/codeghost/pull/6)); dev was 97.2%, so part of it is fitted to the synthetic suite |
| PrimeVul real C/C++ pairs | 3 of 420 told apart | Unchanged |
| CVEfixes C/C++, whole repository before and after each fix (171 CVEs) | function recall 11.7%, but 17 of the 20 hits are still flagged after the fix; only 3 CVEs are flagged before the fix and not after | [#7](https://github.com/granjith1126-art/codeghost/pull/7), [`cve-repo-c.md`](https://github.com/granjith1126-art/codeghost/blob/bench/independent-v2/reports/validation/cve-repo-c.md) |

**C/C++ limits, stated plainly.** On real C/C++ code the detector barely separates vulnerable from fixed code. Synthetic
Juliet results (81.4%) do not transfer to real CVEs (11.7%). The main reasons for misses: no security finding in the fixed
files at all, flaws that span a call into the changed function, and library code whose callers are elsewhere. Use-after-free
and divide-by-zero CVEs were never detected in that run. Work on these (cross-function memory lifetime, API contracts for
library entry points, integer checks) is in [#9](https://github.com/granjith1126-art/codeghost/pull/9) with development-set
results only; it will be measured on a new untouched CVE set, not on the one above.

**Repair on real bugs:** a deterministic (rules only, no model) repair benchmark on held-out BugsInPy and Defects4J bugs is
running ([#8](https://github.com/granjith1126-art/codeghost/pull/8)); results will report correct, incorrect, rejected,
abstained and regressions separately. No repair model is recommended.

Read the BenchmarkJava 100% below with all of this in mind.

## Accuracy: OWASP BenchmarkJava (Java security rules, no model)

The Java rules and the data-flow (taint) analyzer are scored on [OWASP BenchmarkJava](https://github.com/OWASP-Benchmark/BenchmarkJava): 2,740 servlet test cases (1,415 really vulnerable, 1,325 safe look-alikes) in 11 categories. A case counts as found only when CodeGhost reports a finding of that case's own category on that file. Score = true-positive rate minus false-positive rate (0 is guessing, 1 is perfect).

| | Found (TPR) | False alarms (FPR) | Score |
|---|---:|---:|---:|
| Line rules only (before taint analysis) | 25.7% | 17.8% | +0.08 |
| **With taint analysis** | **100.0%** | **0.1%** | **+1.00** |

Per-category table: [`evaluation/results/owasp_benchmark.md`](evaluation/results/owasp_benchmark.md). Scan time on 2 CPU cores: 48 s for the whole benchmark.

**Fixing, same benchmark, rules only (no model):** 1,494 findings, **370 fixed and verified (25%)**: weak randomness 218/218, insecure cookies 36/36, weak hashes 113/153. Full table: [`evaluation/results/owasp_fix_rate.md`](evaluation/results/owasp_fix_rate.md). SQL, command and path injection and XSS have no fixer without the local model: a safe fix depends on what the author meant, so they are listed for review. The same applies to weak ciphers, LDAP/XPath injection and trust-boundary findings.

**Independent check (Semgrep's labelled rule tests, never used while writing the rules):** 27.8% of the labelled positives CodeGhost has a rule class for were reported on the labelled line (55.7% anywhere in the right file), 13.2% of all labelled positives, with 89% specificity on the "must not report" lines. Report: [`reports/validation/external-benchmark.md`](reports/validation/external-benchmark.md). **Treat this, not the 100% above, as the realistic detection figure.**

**Read these numbers with care**
- BenchmarkJava is synthetic, and I wrote and tuned the analyzer while reading its code patterns. 100% / 0.1% is therefore a best case on a development set, not a prediction for your code. The OWASP project itself warns that tools can be tuned to it.
- Real-code checks are only sanity checks, not measurements. Spring PetClinic: 0 Java findings. WebGoat (deliberately vulnerable): 79 Java findings, the 13 SQL-injection ones all in its SQL-injection lessons. The weak-randomness rule is the least precise: it needs sensitive-looking words in the file, which is a heuristic.
- None of this involves the language model. Fixes the model writes are checked the same way (finding gone, nothing new, Java still compiles) but have no published accuracy number yet.
- "Fixed" means the specific finding no longer appears and nothing new appears. It is not a proof that the code is correct, so read the diff.

Reproduce:

```bash
git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava /tmp/BenchmarkJava
python -m evaluation.owasp_benchmark /tmp/BenchmarkJava          # writes evaluation/results/
python codeghost.py fix /tmp/BenchmarkJava --out /tmp/bj-out --no-model --quiet   # fix rate (about 12 min)
```

## Bug-risk prediction: evidence, including a negative result

CodeGhost ranks functions and files by how likely they are to get a bug fix in the next 180 days (`codeghost_core/risk/`). The default
model is a logistic regression on code metrics and change history. In the 2.0 work I tried a stronger one: LightGBM, developer
history (ownership, newcomers, change size), past defect density, an import/call graph with risk spreading to neighbours,
calibration and per-function explanations (`codeghost_core/risk/features_v3.py`, `v3_model.py`).

I tested it on **38 Python projects (1.4 million function snapshots)**. The projects were split in half at random. Models were
compared on the first half only, one was locked by a rule written down beforehand, and it was then scored once on the other 19
projects, each predicted by a model that had never seen that project. Full tables, per-project numbers and the code are in
[`reports/risk_v3/README.md`](reports/risk_v3/README.md); rerun with `scripts/build_risk_dataset.py` and `scripts/run_risk_v3.py`.

| on 19 unseen projects | ROC-AUC | bugs caught at 20% of code | ROC-AUC on code unchanged for a year |
|---|---|---|---|
| random | 0.499 | 0.292 | 0.497 |
| biggest function first | 0.688 | 0.208 | 0.664 |
| most changed last year | 0.691 | 0.326 | 0.664 |
| **logistic regression (default)** | **0.737** | **0.440** | 0.701 |
| logistic + LightGBM blend (locked candidate) | 0.738 | 0.418 | 0.705 |

Paired against the default, the blend is +0.001 ROC-AUC (95% interval -0.006 to +0.009) and
-0.022 on bugs caught at 20% of code. **It is not better, so the default stays the logistic regression.** The
boosted model stays in the repository as an optional model that can say why a function is risky. Calibration of the default is
already good (predicted 3.9% vs observed 3.8%). What the numbers do support: the ranking beats "most changed last year" and the
size baseline, and it still works on code that was not touched for a year, so it is not only a churn detector. What they do not
show: any gain from gradient boosting or the graph features. Only Python projects were used; other languages are untested.

## Install as a package, pre-commit hook, Docker image

```bash
pip install "git+https://github.com/granjith1126-art/codeghost@main"      # a release tag (v1.0.0) will be offered once one exists; PyPI is not published yet
pip install "codeghost[model]"        # adds the local model engine; then:  codeghost setup   (downloads the model to ~/.codeghost/models)
codeghost fix owner/repo --out codeghost-out
```

Pre-commit (scans only the files in the commit, blocks on error-level findings, never edits files):

```yaml
repos:
  - repo: https://github.com/granjith1126-art/codeghost
    rev: main            # pin to a release tag such as v1.0.0 once one is published
    hooks:
      - id: codeghost
```

Docker (command line only, rules-only by default; built and pushed to GHCR by `.github/workflows/release.yml` when a `v*` tag is pushed):

```bash
docker run --rm -v "$PWD:/repo" ghcr.io/granjith1126-art/codeghost:latest scan /repo --strict
```

Uploading to PyPI needs your own PyPI account and token, so it is not automated here: `python -m build && twine upload dist/*`.

## Quick start

```bash
pip install -r requirements.txt

# Web app (http://127.0.0.1:8000), optional
# (or: python codeghost.py serve)
cd frontend && npm install && npm run build && cd ..
python -m codeghost_core.api

# CLI on a local clone (full history needed: git clone without --depth)
python -m codeghost_core.main --mode score  path/to/repo                       # riskiest functions today
python -m codeghost_core.main --mode review path/to/repo --base origin/main    # functions changed by your branch
python -m codeghost_core.main --mode heal   path/to/project                    # show verified fixes
python -m codeghost_core.main --mode heal   path/to/project --in-place         # apply them
```

### PR review bot

```yaml
# .github/workflows/codeghost.yml
on: pull_request
permissions: { contents: read, pull-requests: write }
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - uses: granjith1126-art/codeghost@main
```

It needs only `requirements-core.txt` (pandas, scikit-learn) and keeps one comment per PR updated.

### The built-in repair model (no API)

```bash
pip install -r requirements-model.txt
python scripts/download_model.py            # Qwen2.5-Coder-1.5B GGUF, ~1.1 GB, runs on CPU
python scripts/download_model.py --size 3b  # ~2 GB, needs ~4 GB free RAM; non-commercial licence
python scripts/download_model.py --size 7b  # better fixes, ~8 GB RAM
# CodeGhost uses the largest of these found in models/ that fits in free RAM (7B, then 3B, then 1.5B).
# to force one:  python codeghost.py fix <repo> --model-path models/qwen2.5-coder-3b-instruct-q4_k_m.gguf
python scripts/model_benchmark.py           # compare the models you have on 9 bugs that only the model can fix
```

On that benchmark (Ryzen 5, CPU only) the 1.5B and 3B models each fixed 9 of 9; 3B took about 1.7x longer (58 s vs 34 s for the set). Every model answer is checked before it is kept: the file must still parse, the finding must disappear, no new finding may appear, and a Python fix may not use a name it never imported. The 7B model has not been measured here.

**Comparing models on a real repository.** The 9-bug benchmark above is small and synthetic. To compare models on the same repository snapshot and the same findings:

```bash
python scripts/compare_models.py https://github.com/owner/repo --models models/<1.5b>.gguf models/<3b>.gguf --out compare-out --max-findings 40
```

It runs a no-model baseline and then each model in its own process, and writes `compare.md`, `compare.json`, a per-model `.diff` and `review-sheet.csv`. The table reports findings before and fixed, the fix rate, how many findings the model was asked about, verified model fixes and the model fix rate, invalid or incomplete answers, regressions CodeGhost caught, and the average seconds per finding. A *verified* patch only means it passed CodeGhost's own checks, so `review-sheet.csv` puts the diffs side by side for a person to mark correct or wrong, and `--verify-tests` additionally runs the repository's own tests (this executes its code) to count fixes that break them. The script is tested with a no-model run and a fake model; **no real 1.5B-versus-3B comparison on a real repository has been published yet**, so choose a default model from your own run, not from the 9-bug benchmark.

**What the website scans and fixes.** Paste any GitHub URL: every text file is read (Python, Java, JS/TS, Go, Rust, C/C++, YAML, JSON, TOML, XML, SQL, shell, Dockerfile, ...). Findings include syntax errors, hardcoded secrets, injection and unsafe-deserialization patterns, weak crypto, risky config, and known-vulnerable dependencies in `pom.xml`, `requirements.txt` and `package.json` (offline table, no network). Fixes run on a temporary copy; a patch is kept only if its finding disappears and no new one appears (Java patches must also compile). Risky changes such as major-version upgrades are listed as "manual review". It also checks GitHub Actions workflows, Kubernetes manifests, docker-compose files and Terraform for risky settings (privileged containers, public buckets, script injection, open firewalls), and safe settings are flipped automatically. After a fix run, download the corrected repository (zip) or a `git apply` patch from the heal panel, and export the findings as SARIF (GitHub code scanning) or Markdown. Hosting it publicly? Read [DEPLOYMENT.md](DEPLOYMENT.md) first. For Java repos, the heal step needs a JDK and Maven on the machine; if the project's own build fails, the log is shown on the heal panel.

**Make it yours**: [`training/repair/finetune_repair_colab.ipynb`](training/repair/finetune_repair_colab.ipynb) fine-tunes the model (QLoRA, free Colab T4) on **3,888 real buggy→fixed function pairs** mined from the 10 projects (3,494 train / 394 held out by date). It then exports one `.gguf` file for CodeGhost. Compare base and fine-tuned offline with `training/repair/eval_repair.py`.

## Use CodeGhost as a GitHub Action (any repository, with the owner's permission)

Anyone can add CodeGhost to their own repository. They copy [`examples/codeghost-workflow.yml`](examples/codeghost-workflow.yml) to `.github/workflows/codeghost.yml`. The workflow's `permissions:` block is exactly what they allow it to do.

```yaml
permissions: { contents: write, pull-requests: write }
steps:
  - uses: actions/checkout@v4
  - uses: granjith1126-art/codeghost@main
    with: { mode: pr, model: 1.5b }     # mode: report = only attach the corrected repo as a download
```

- `mode: report` changes nothing in the repository: the corrected repo, patch and report are attached to the run.
- `mode: pr` opens a pull request with the fixes. The repository setting **Settings, Actions, General, "Allow GitHub Actions to create and approve pull requests"** must be on.
- The model runs on the GitHub runner (downloaded once, cached); nothing is sent to an AI service. `model: none` uses the built-in rules only.
- Outputs: `findings-before`, `findings-fixed`, `findings-remaining`, `pull-request`. Set `fail-on-findings: true` to make a job fail when findings remain.

## How a fix is chosen and checked

For each finding CodeGhost first tries a built-in rule (deterministic, confidence 0.95). If none applies, the local model is asked up to `--candidates` times (default 3) with different temperatures. Only answers that pass every check count: the file still parses, the finding is gone, nothing new appears, no unimported name is used, a division is guarded and not deleted, and Java still compiles. Two identical verified answers stop the search; otherwise the most agreed answer wins, and on a tie the smallest change. `summary.json` and `report.md` list every fix with a confidence (a heuristic 0 to 1 for which fixes to read first, not a probability) and a one-line explanation.

## Data-flow (taint) analysis

For Python, CodeGhost follows user-controlled input (`request.*`, `input()`, `sys.argv`, route-handler parameters) through assignments, string building, containers and helper functions in the same file, and reports `TAINT_*` findings only when it reaches a dangerous call (shell, `eval`, SQL `execute`, file paths, outgoing requests, redirects, deserialization, templates, HTML). It stops at sanitizers (`int()`, `shlex.quote`, `html.escape`, `os.path.basename`, ...) and ignores parameterized SQL. Pattern rules that fire on a call whose argument is a fixed literal (`eval("1+1")`) are no longer reported, and a pattern finding the data flow confirms is upgraded to an error. Limits: one file at a time, no object attributes, and `if x.isdigit():` guards are not understood.

## Checking fixes against your own tests

`python codeghost.py fix . --verify-tests` runs the project's tests (pytest, `npm test`, `go test` or Maven) before the fixes and again after. If a test that used to pass now fails, the fixes in the culprit files are searched out by halves and undone, and those findings are listed as unfixed. Without a working baseline (the tests do not run on the original code) the check is skipped and says why. **This executes the repository's code**, so it is opt-in: it runs in a closed container without network, your files or your tokens, after its packages were downloaded once (`prepare`). Without Docker the tests are not run; `--sandbox none` runs them as your user. See [docs/docker.md](docs/docker.md#running-a-repositorys-tests-in-a-container). Fixes are kept or undone per file.

## Configuration, suppression and baseline

Put a `.codeghost.yml` in the repository root (every key is optional):

```yaml
ignore_paths: ["tests/fixtures/**", "vendor/**", "*.min.js"]
ignore_rules: [UNGUARDED_DIVISION]
min_severity: warning        # info (default) | warning | error
baseline: .codeghost-baseline.json
```

- **Inline:** `# codeghost:ignore RULE_ID` (or `// codeghost:ignore`) on the flagged line or the line above hides it. `codeghost:ignore-file` in the first 5 lines skips the file.
- **Baseline:** `python codeghost.py scan . --update-baseline` records every current finding. Later runs show only new ones. A finding is remembered by its file, rule and line text, not its line number, so moving code does not bring it back.

## Review a pull request (only what the change introduced)

```bash
python codeghost.py review . --base origin/main              # list findings on the changed lines only
python codeghost.py review . --base origin/main --post --pr-number 12   # comment on the pull request (needs GITHUB_TOKEN)
```

Findings on lines you did not touch are ignored, so an old codebase does not drown the review. Where a verified fix replaces one
line, the comment carries a GitHub *suggestion* block (one click to accept). A comment that was already posted by an earlier run is
not repeated, and at most `--max-comments` (50) are sent. `--strict` exits with 10 when an error-level finding is on a changed line.

In a workflow (the job needs `pull-requests: write`; add `security-events: write` and `sarif: true` to also fill the code-scanning tab):

```yaml
on: pull_request
permissions: { contents: read, pull-requests: write }
jobs:
  codeghost:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: granjith1126-art/codeghost@main
        with: { mode: review }
```

Pull requests from forks get a read-only token: the review is then in the job summary and the uploaded `review.md` instead.

## Language and framework rules (with automatic fixes)

Besides Python, Java and Rust, CodeGhost has rules for JavaScript/TypeScript (Node and Express), Go, C/C++, Django and Spring.
Most have a deterministic fix that is verified like every other fix (the finding must disappear and nothing new may appear);
the rest go to the local model or to you.

| Area | Found | Fixed automatically |
|---|---|---|
| JS / TS, Node, Express | TLS verification off, MD5/SHA-1, `Math.random()` for tokens, multi-line/template SQLi, path traversal, open redirect, insecure cookie flags, CORS `*` / Origin reflection, JWT hardcoded secrets / `none` / unverified `decode` / `ignoreExpiration`, command injection, reflected/template/jQuery/DOM XSS (skipping `DOMPurify`/`sanitize`) | all except command injection, hardcoded JWT secrets, `ignoreExpiration`, and XSS (model / human) |
| Go | `InsecureSkipVerify`, MD5/SHA-1, multi-line/variable `Sprintf`/`+` into `Query`/`Exec`/`sqlx`/`pg`/`gorm`, shell command lines, `template.HTML`/`JS`/`URL` & writer XSS, hardcoded JWT `SignedString`, CORS `*` | `InsecureSkipVerify`, MD5/SHA-1, single-line `Sprintf` SQL (placeholders `?` or `$1` chosen from the driver) |
| C / C++ | `gets`, `strcpy`, `strcat`, `sprintf`, `printf(var)`, `scanf("%s")` | when the destination is a real `char buf[N]` array (a pointer's `sizeof` is never guessed) |
| Django | `DEBUG = True`, `ALLOWED_HOSTS = ['*']`, insecure cookie flags, `mark_safe(var)`, `@csrf_exempt` | all but `csrf_exempt` (a decision) |
| Python SQL | `execute`/`executemany`/`raw`/`extra` and `pg8000`/`aiopg`/`sqlalchemy.text` with multi-line/variable provenance (excluding bound params and `int(...)` casts); Jinja2 `autoescape=False`/missing; Flask/Django `set_cookie` flags & `make_response` XSS; hardcoded JWT secrets & unverified decode | `execute`/`raw` rewritten to query parameters (`?` for sqlite3, `%s` otherwise); cookie flags |
| Spring / Java | H2 console on, stack traces in responses, health details, `csrf().disable()`, `anyRequest().permitAll()`, multi-line `@Query`/`JdbcTemplate`/`PreparedStatementCreatorFactory`/JDBC/Hibernate/Apache Turbine SQLi, `ResponseEntity`/writer XSS, servlet/filter CORS (`*`/`Null`/Origin reflection), cookie flags, JWT HMAC secrets & unsigned `parse()` | settings and single-line JDBC; Spring security/CORS/JWT/multi-line queries go to human review |

**Multi-line statement and variable provenance (`codeghost_core/analysis/provenance.py`):** Java, JS/TS, Go, and Python rules trace expressions across multi-line calls, variable assignments (`=`, `+=`, `append`), format calls (`String.format`, `fmt.Sprintf`, f-strings, `%`), parameters, numeric casts, and HTML sanitizers (`DOMPurify.sanitize`, `HtmlUtils.htmlEscape`, `Encode.forHtml`, `html.EscapeString`), filtering parameterized queries and escaped outputs to reduce false positives. A table or column name cannot be a query parameter, so such queries are reported but never rewritten.

**Added in roadmap phase 2** (`codeghost_core/analysis/langrules_ext.py`; each rule has a positive and a look-alike test in `tests/test_langrules_ext.py`).
These are pattern and block checks, not compilers, so expect some false positives; the Python async checks use the real `ast`.

| Area | Found | Fixed automatically |
|---|---|---|
| PHP | SQL built from variables, XSS from `$_GET`/`$_POST`, shell commands, file inclusion, `eval`, `unserialize`, MD5/SHA-1 passwords, `rand()` for tokens, `display_errors`, `extract($_POST)`, loose `==` on hashes, unchecked uploads, SSRF/path, open redirect | `htmlspecialchars` around request values, `allowed_classes => false`, `random_int`, `display_errors` off, `===`, `escapeshellarg` on concatenated values |
| Go | goroutine capturing a loop variable, `ListenAndServe` / `http.Server` without timeouts, ignored errors, `math/rand` for tokens | loop variable copy (`v := v`) |
| C | `malloc(a * b)` overflow, unchecked `malloc`, use after `free`, double `free`, `sizeof(pointer)`, `system(var)` | `calloc(a, b)` |
| Rust | `static mut`, uninitialised memory, `transmute`, unchecked access, shell command lines, SQL with `format!`, TLS checks off | TLS checks back on |
| TypeScript / JS | `@ts-ignore`, `as any`, `JSON.parse(...) as T`, `!` non-null assertions, `document.write` (`eval` and `innerHTML`/`dangerouslySetInnerHTML` are reported by the earlier JS rules) | none (each needs a decision) |
| Python async | blocking calls (`time.sleep`, `requests`, `subprocess`) inside `async def`, coroutine never awaited, task created and dropped | `await asyncio.sleep(...)`, `await` added |
| Spring Boot | JPQL/SQL built from strings, `@RequestBody` without `@Valid`, `@RequestMapping` for every verb | none (each needs a decision) |

## Code graph: who depends on whom, and how far a bug spreads

```bash
python codeghost.py graph <repo> --impact src/app/db.py     # every file a change to db.py can reach
python codeghost.py graph <repo> --cycles                   # files that import each other in a loop
python codeghost.py graph <repo> --rank                     # findings ranked by (severity) x (number of dependents)
python codeghost.py graph <repo> --out graph.json           # files, functions, import edges, call edges
```

Python is parsed with `ast`. JavaScript/TypeScript, Go, Java, PHP, Rust and C/C++ are read with regular expressions: file-to-file
edges are reliable where the language names the file (relative imports, `#include "x.h"`, `require 'x.php'`, Java imports, Go module
paths, Rust `mod`), function-to-function edges are a best effort and are marked `low` confidence when the only evidence is that
the function name is unique in the repository. Nothing is executed. A real language server or compiler would be more exact.

## Investigate, repair, review, verify (`investigate`)

```bash
python codeghost.py investigate <repo-or-link> --out agent-out [--no-model] [--max-cases 30]
```

For each finding the pipeline does five steps and writes the result to `agent-out/`:

1. **Predict**: findings are ranked by severity x number of files that depend on the file (the code graph above).
2. **Investigate**: for the top cases it records evidence: is the file reachable from an entry point (route, `main`, PHP page, CLI), do tests exist for it, when was it last changed, how exposed is it.
3. **Repair**: the normal rule fixes, with the local model as fallback (`--no-model` for rules only).
4. **Review**: a second pass over every proposed patch. It rejects a patch that adds a suppression comment, `eval`/`exec`, `verify=False`, `shell=True`, `chmod 777`, a hard-coded secret or a swallowed exception, or that deletes a function. It asks a human when the patch is large, far from the finding, drops a guard, or changes a signature.
5. **Verify**: the combined patch is applied to a fresh copy, every changed file is syntax-checked (Python, JSON, YAML, XML, TOML, PHP, JS, Go, shell) and the repository is re-scanned for new findings.

Outputs: `cases.json` (one entry per finding: status, evidence, advice), `agent-report.md`, `agent-approved.patch`. Nothing is applied to your
repository, committed, pushed or turned into a pull request. Run `fix --ask` if you want to approve findings that need a decision one by one.

What this is and is not: the "agents" are rules plus the optional local model, not separate AI models, and nothing here runs your tests
(`--verify-tests` stays opt-in). On DVWA, pygoat and WebGoat the status counts equal the fixer's own summary (15/48/15, 76/37/15,
66/15/48 fixed/manual/unfixed, rules only). The reviewer vetoed **none** of those patches, so its veto is only shown by unit tests, not by real data.

## Testing intelligence: which tests a change can affect, flaky tests, untested code

```bash
python codeghost.py tests <repo> --base origin/main            # tests that import, or are named after, the files changed since origin/main
python codeghost.py tests <repo> --files src/db.py src/api.py   # same, for files you name
python codeghost.py tests <repo> --untested                     # source files no test reaches, most depended-on first
python codeghost.py tests <repo> --flaky                        # test files with patterns that tend to make tests flaky
python codeghost.py tests <repo> --base origin/main --rerun 10  # RUNS the selected tests 10 times; reports tests whose result changed
```

* **Selection** uses the code graph above: a test is a candidate when it imports a changed file directly or through other files (`import`), or is
  named after it (`test_x.py`, `x.test.ts`, `x_test.go`, `XTest.java`; `name`). It prints a ready command (`pytest <files>`, `jest --findRelatedTests`,
  `go test <dirs>`, `mvn -Dtest=...`) and does not run it. Tests that reach code through reflection, plugins or dynamic imports are invisible, so keep
  running the full suite before a release.
* **Flaky patterns** are a static check of test files only: real sleeps, unseeded randomness, wall-clock reads, calls to remote servers, fixed `/tmp` paths,
  process-wide state changes, `retry`/`flaky` markers, `.only`. A hit is a *risk*, not proof that a test is flaky.
* **`--rerun N`** is the only part that executes anything: it runs the tests N times on a throwaway copy (pytest and Go give per-test results) and lists tests that
  passed in some runs and failed in others. It runs the repository's code, so it is opt-in and runs in the closed container.

**Coupled projects: `--focus` and `--top N`.** Listing every test that can reach a change is safe but, in a project where almost everything imports one core module, it is nearly the whole suite. `--focus` keeps, per changed file, only the strongest evidence: tests that mention a function or class the change touched (Python, from `git diff` line ranges), else tests that import the file directly or are named after it, else the nearest ones by import distance. `--top N` is a budget: the N best-ranked tests. The full list stays in `--json`.

Replaying the last 60 commits of three projects (`scripts/measure_test_selection.py`, current graph, so renamed files are not followed). "Edited tests found" is a proxy: of the test files the author edited in the same commit, how many the selection contained. It is not a failure-detection rate, which has not been measured.

| Project (test files) | commits | full list, median share of suite | focused list, median share | edited tests found: full / focused / top 25% / top 50% |
|---|---|---|---|---|
| Click (59) | 40 | 95% | 8.5% | 99% / 54% / 59% / 78% |
| Flask (48) | 28 | 38% | 6.2% | 90% / 60% / 80% / 90% |
| Requests (15) | 22 | 47% | 27% | 100% / 100% / 86% / 100% |

So on Click the focused list runs about a tenth of the suite but contains only about half of the tests the author touched; use it for a fast first run and run the full list (or the whole suite) before merging. Small samples (7 to 32 commits that edited tests per project) and one proxy: treat the percentages as rough.

**Mutation benchmark (does the selection catch real breakage?).** `scripts/mutation_test_selection.py` plants small bugs (flipped comparisons, `and`/`or`, constants, operators, return values) one at a time into the source, runs the whole suite, and keeps the mutants the suite kills. It then asks whether each selection still contains a test that fails. Results (full table, method and limits in [`reports/validation/test-selection.md`](reports/validation/test-selection.md)):

| Selection | Click (29 killed mutants) | Flask (48 killed mutants) |
|---|---|---|
| full candidate list | 29/29 caught, but saves only about 4% of the time | 48/48 caught, saves nothing (the whole suite) |
| `--focus` | 25/29 (86%) | 33/48 (69%) |
| `--top 25` | 29/29, but about 80% of the full-suite time | 48/48, about 97% of the time |
| `--top 10` | 29/29 at about 28% of the time | 44/48 (92%) at about 75% of the time |

Read this as: `--focus` is a quick-feedback tool and **not a safe merge gate** (it missed a quarter of the planted bugs overall); run the candidate list or `--top 25` before merging (on these two coupled projects that is close to the whole suite, so the time saved is small), and the whole suite before a release. The benchmark found and fixed three selector defects (import edges for ambiguous module names, support files such as `conftest.py` listed as tests, tests outside the configured `testpaths`). Limits: two projects whose suites run in seconds, simple mutation operators, one run, Python only, no flakiness.

Test generation is not part of CodeGhost: `--untested` only tells you where tests are missing.

## Exposure checks: Dockerfile, OpenAPI and missing authorization

These look at how a service is exposed rather than at one dangerous call. They are heuristics that read the file in front of them, so each finding says what was or was
not seen. A login check done by a gateway, a router-level dependency or a middleware registered in another file is invisible, and none of them has an automatic fix; each goes to
the "needs your decision" list (`fix --ask`, or the web panel).

| Where | What is reported |
|---|---|
| Dockerfile | final image runs as root, base image with no tag, `ADD` of a URL without a checksum, a literal secret in `ENV`/`ARG`, `.env`/keys/`.pem` copied in, `curl \| sh`, port 22 exposed (plus the earlier `:latest` and `chmod 777` checks) |
| OpenAPI / Swagger (`.yaml`, `.json`) | no security scheme defined, write operations with no security or `security: []` (public-looking paths such as login are skipped), plain-`http` servers, API key in the query string, basic auth, OAuth implicit flow |
| Python (Flask, FastAPI) | POST/PUT/PATCH/DELETE or admin-looking route with no auth decorator, dependency or user check (CWE-862); record looked up by an id from the URL with nothing tying it to the signed-in user (CWE-639) |
| JavaScript/TypeScript (Express) | POST/PUT/PATCH/DELETE route with no auth middleware and a handler that never looks at the user |

Checked on four deliberately vulnerable or real projects (counts of new findings, not accuracy): DVWA 7 (its OpenAPI file has write operations with no security requirement, and the
container runs as root), pygoat 53 (27 routes with no auth check, mostly in lab apps that are *about* broken authentication, 25 Dockerfiles that run as root, 1 secret in an `ENV`), juice-shop 3, WebGoat 0.
**Measured false positives:** on 17 real repositories 88 findings from the new rules were read by hand (one reviewer, so treat it as an estimate): in 82% (72/88) the stated condition was true, but only 31% (27/88, interval 22-41%) were in deployed, hand-written, un-suppressed code that a maintainer would plausibly change; the rest were in tutorials, tests, generated files, or were public by design. The study found and fixed seven rule bugs (e.g. `.npmrc` treated as a credential, a guarded FastAPI route reported as open, C free-then-exit paths) and one missed bug class (`yaml.load`), and findings in example/test/fixture folders are now `info`. Per-rule table, labels and limits: [`reports/validation/false-positives.md`](reports/validation/false-positives.md). False negatives were measured later on a hand-built benchmark, see "Roadmap status". Not covered: scanning a built container image for vulnerable OS packages (that needs a registry and a vulnerability feed
this tool does not download), Django URL-conf permissions, and Spring beyond the earlier rules. Dependency vulnerabilities and the CycloneDX SBOM already exist (see "Vulnerable dependencies" below).

## Continuous monitoring: what is new, what was fixed, what has been open for months

```bash
python codeghost.py monitor <repo-or-link> --state codeghost-monitor.json --out codeghost-monitor [--fail-on-new error]
```

Each run scans the repository (nothing is fixed or written to it), compares with the previous run, and writes `monitor.html` (a self-contained page with
a trend chart and tables, no scripts), `monitor.md` and `monitor.json`. A finding keeps its identity when its line moves (it is identified by file, rule and the text
of the line), so "new", "resolved" and "open since" mean what they say. The history lives in one JSON file that you keep (commit it, or let CI cache it). `--fail-on-new error|warning|any`
exits with code 10 when a new finding of that severity appears; the first run only records the starting point. `--no-record` compares without updating the history.

As a scheduled GitHub Action (the history is kept with `actions/cache`, the dashboard is uploaded as an artifact):

```yaml
on:
  schedule: [{cron: "0 6 * * 1"}]
  workflow_dispatch:
jobs:
  monitor:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: granjith1126-art/codeghost@main
        with: {mode: monitor, fail-on-new: error}
```

Limits: GitHub may evict a cache that has not been used for 7 days, which restarts the history (the next run is a "first run" again); for a permanent record commit
`codeghost-monitor.json` yourself. The monitor reports the scanner's findings, including the heuristic ones above, so a rule that is noisy for your project shows up as noise here
too: silence it in `.codeghost.yml`. The Action's artifact step has been run on GitHub and its contents inspected ([`github-action.md`](reports/validation/github-action.md)); the model-cache step has not been exercised with a real model download on GitHub.

## Secrets: formats, entropy and git history

- Known formats (AWS, GitHub, GitLab, Slack, Stripe, npm, PyPI, Hugging Face, JWT, webhooks, private keys, database URLs...)
  are matched exactly.
- `SECRET_HARDCODED_CREDENTIAL`: a variable whose *name* says password / token / api key / secret, assigned a random-looking
  literal. Words, placeholders (`changeme`, `<your key>`), environment lookups and ids are ignored. It is fixed automatically by
  reading the value from the environment (`os.environ.get("PASSWORD", "")`, `process.env.API_KEY`).
- `SECRET_HIGH_ENTROPY`: a long random-looking string with no telling name (hashes, UUIDs, slugs and checksums are filtered out).
  Reported only: CodeGhost cannot know it is not a cache key. Findings in test folders are downgraded to `info`.
- `--history` also searches every commit on every branch (`SECRET_IN_HISTORY`): secrets that were committed and then deleted are
  still exposed in the history. They are listed with commit and date (the secret itself is never printed); rotate them, then
  purge history with `git filter-repo`. The Action needs `fetch-depth: 0` for this (`history: true`).

## Vulnerable dependencies: offline OSV database, lockfiles, SBOM

By default CodeGhost knows a small built-in table of dangerous library versions. Run `python codeghost.py update-db` once
(about a minute; `--ecosystems PyPI npm` for a subset) to download the open [OSV](https://osv.dev) database of PyPI, npm, Maven,
Go and crates.io advisories into `~/.codeghost/osv.sqlite`. After that scanning is fully offline and checks every
`requirements.txt`, `package.json`, `pom.xml` and `go.mod` against all known advisories.

- Lockfiles are read too (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Pipfile.lock`, `Cargo.lock`,
  `go.sum`), so vulnerable *transitive* packages are reported (`DEPENDENCY_VULNERABLE_LOCKED`; a lockfile has to be regenerated
  by your package manager, so these are listed for a human with the command to run).
- Manifest pins are bumped automatically to the lowest version that clears **every** advisory (CodeGhost climbs until no
  advisory still matches). Major-version jumps need `--allow-major-upgrades`.
- `--sbom` writes `sbom.cdx.json`, a CycloneDX 1.5 bill of materials with the known vulnerabilities attached.
- In the GitHub Action: `vuln-db: true` and `sbom: true`.

## Review each fix in the web app, and scan history

Start the site with `python codeghost.py serve`, scan a repository and press **Run tests & heal**. Every verified fix then
appears as its own card with the file and line, the rule, the confidence, a one-line explanation and its diff. Tick the ones you
want (fixes under 50% confidence start unticked) and download exactly those as a `.zip` or a `git apply` patch.
A fix that only applies on top of one you left out is reported as skipped instead of being forced in.

The **History** page lists every finished scan per repository with the number of findings that are new or resolved since
the scan before it. The same data is available at `GET /api/scans/{id}/heal/fixes`, `POST /api/scans/{id}/heal/preview`,
`GET /api/scans/{id}/heal/patch?ids=1,3` and `GET /api/history`.

## Roadmap status (what exists, and what does not)

| Roadmap phase | State | Where |
|---|---|---|
| 1. Better bug-risk prediction | Built and evaluated on 38 projects; **not better** than the simple model, which stays the default | "Bug-risk prediction" |
| 2. Language-aware engines | Rules for PHP, Go, C, Rust, TypeScript, Python async, Spring; code graph for 7 language families. Regex/block based, not compilers or language servers | "Language and framework rules", "Code graph" |
| 3. Investigate / repair / review / verify | `investigate` command. The "agents" are rules plus the optional local model, not separate AI models; the reviewer has only unit-test evidence of vetoes | "Investigate, repair, review, verify" |
| 4. Testing intelligence | Test selection (mutation-benchmarked on Click and Flask), untested files, flaky-test patterns, opt-in reruns. **Not built:** generating new tests | "Testing intelligence" |
| 5. Security intelligence | Dockerfile, OpenAPI, missing-authorization checks; dependencies, SBOM and IaC existed already. **Not built:** scanning built container images for OS packages | "Exposure checks", "Vulnerable dependencies" |
| 6. Continuous monitoring | `monitor` command, trend dashboard, scheduled Action mode. **Not built:** a hosted service or GitHub App that watches repositories for you | "Continuous monitoring" |

### Validation status (final validation milestone)

Each row says what was actually executed. Reports are in [`reports/validation/`](reports/validation/).

**Current numbers (2026-12-21, [`stabilization-report.md`](reports/validation/stabilization-report.md)).** The only
detection number from data that was never looked at is the Semgrep held-out partition: **34.3% recall (86 of 251),
93.5% specificity**. Semgrep overall: 53.0% recall (748 of 1,412), 89.7% specificity, 87 false positives (74 at `v4`).
CodeQL: 32.9% recall (1,139 of 3,465), 74.6% specificity; it was pre-registered as a one-shot test (24.0%) but has been
re-run and targeted since, so treat it as a development set. Repair results (23 + 15 + 24 cases) come from cases written
together with the fixes they test. The rows below are the history; where a row's numbers differ, these are current.

| Validation | Executed | Result | Not covered |
|---|---|---|---|
| Real 1.5B vs 3B repair comparison ([`model-comparison.md`](reports/validation/model-comparison.md)) | Yes, both GGUF models, one snapshot of aiohttp, 18 findings (15 distinct) | Both models "verified" 6 to 7 model fixes, but by hand review **1.5B: 0 of 7 correct, 3B: 1 of 6 correct**. Verification alone overstated quality; a locality guard and scanner fixes came out of the review. After the fixes neither model passed the guard on its stored answers. **No model is recommended as a fixer**; the rule-based fixes are the reliable part | One repository, one reviewer, project tests not run, one machine |
| False-negative benchmark ([`false-negatives.md`](reports/validation/false-negatives.md)) | Yes, 138 known-bad cases plus 58 look-alike cases that must give no finding, 11 languages/formats | Strict recall 78.3% before, 87.7% after adding Python rules (tuned on the same cases, so optimistic); **89.7% (35/39) on 49 held-out cases** written afterwards; specificity 57/58 and 10/10. Every miss has a documented cause | Ground truth is self-authored, not an independent corpus; per-class numbers are small |
| GitHub PR mode ([`github-action.md`](reports/validation/github-action.md)) | Yes, on a disposable private repository: real PR creation, rerun, foreign-branch protection, failure exit codes, Action `report` (artifact contents inspected) and `pr` modes (new PR with the repository setting on, clear failure with it off) | `--pr` creates one PR, a rerun returns the same PR, a branch CodeGhost did not create is never overwritten, `main` is untouched. The real Action run found and fixed a bug (the workflow token reports no permissions, so CodeGhost wrongly tried to fork) | The fork path on GitHub (covered by unit tests only) |
| Test selection ([`test-selection.md`](reports/validation/test-selection.md)) | Yes, mutation benchmark on Click and Flask against full-suite runs | Coupled projects: the candidate list is safe but almost the whole suite; `--focus` caught 75% of planted bugs, `--top 25` caught 100% | Small, fast suites; Python only |
| Independent detection benchmark ([`external-benchmark.md`](reports/validation/external-benchmark.md)) | Yes: Semgrep labelled tests (`bcee624`, dev/held-out split) and CodeQL labelled tests (`19129901de`, one-shot untuned), re-measured in Milestone 10 (`external-semgrep-m10.json`, `external-codeql-m10.json`) | Semgrep `v4`: **45.0% recall** (28.3% held-out, 91.2% spec); **M10**: see [`milestone_10_completion_report.md`](reports/validation/milestone_10_completion_report.md) for current Semgrep & CodeQL M10 metrics. Self-authored FN recall is **88.4% strict** / **91.3% any warning+** (`98.3%` spec) | Interprocedural cross-file taint outside Python/JS/TS/Java/Go AST modules (`codeghost_core/engine/` is separate from single-file `scan` default path unless invoked via security-intelligence/interprocedural APIs), XXE on single-file JS/Java fixtures |
| Performance improvement program ([`final_validation_report.md`](reports/performance/final_validation_report.md)) | Yes: Phases 0–7 reproduced and verified after AST precompute, CFG calibration, XXE/SSRF/Path fixes, risk model comparison, and AST repair synthesis | Semgrep: **46.4% recall** (`655/1412`, `88.3%` precision, `89.7%` spec); CodeQL: **27.8% recall** (`965/3465`, Python `49.3%`); FN suite: **91.3% strict** (`126/138`, `98.3%` spec); Repair oracle: **20/23 (`87.0%`)** oracle-correct, `0` regressions | `3` repaired `subprocess` list-split cases fail isolated sandbox test execution on Windows where POSIX `ls`/`cat`/`wc` binaries are absent; single-repo `v3`/`hgb` risk candidates did not beat pretrained `risk_v2.joblib` |
| Milestone 11: Recall & Cross-Language Intel ([`milestone_11_report.md`](reports/performance/milestone_11_report.md)) | Yes: XXE closure, SSRF/Path provenance + canonicalization, Go & Java interprocedural taint wired into `scan_repository_all_files`, and Python FP reduction; verified on full suite (`521 passed, 6 skipped, 2 deselected`) | Semgrep: **47.1% recall** (`665/1412`, `70.3%` file UB, `89.6%` spec; held-out **29.1%** / `94.4%` spec); CodeQL: **31.7% recall** (`1,099/3,465`, `63.7%` file UB, **+134 TP**); Python CodeQL spec **39.0% → 47.5%**, XXE **14.2%**, SSRF **23.3%**, Path **44.5%** | Single-file external harness flags factory instantiation vs sink line windows conservatively; CodeQL SSRF specificity (`44.0%`, `14 FP`) reflects custom host-validator helpers |
| CodeGhost 2.0 Max Performance ([`final_codeghost_2_report.md`](reports/max_opt/final_codeghost_2_report.md)) | Yes: PDG slicing, shared Python AST, dirty-callee worklist, `IncrementalScanCache`, expanded multi-lang rules, 15 extended Repair Oracle cases, and `FeedbackStore`+PSI drift; verified (`526 passed, 6 skipped, 2 deselected`, CLI `14/14`) | Semgrep: **52.4% recall** (`740/1412`, `77.3%` file UB, held-out **33.5%**); CodeQL: **32.1% recall** (`1,113/3,465`, `65.9%` file UB, `88.1%` prec); Extended Repair Oracle: **15/15 (100.0%)**, combined **35/38 (92.1%)**; Warm cache **2.09x** | Aspirational `95%+` recall requires per-library cross-file harnesses (`BugsInPy`/`Defects4J`/GGUF weights unavailable offline on host); `3` legacy `ls`/`cat`/`wc` POSIX repair fixtures require Unix binaries |
| Cycle 2 External Precision & Repair ([`cycle_2_final_report.md`](reports/max_opt/cycle_2_final_report.md)) | Yes: string-literal masking in `_eval_expr_taint`, Python import-alias resolution, Java/Go XXE sink tracking, RFC 3986 fixed-host SSRF & relative-redirect guards, JS regex/XSS precision fixes, SQL/cookie repair fixes, and 24-scenario real-world repair + abstention suite; verified **`528 passed, 6 skipped, 2 deselected`** on Windows (on Linux and in CI one oracle failed until the stabilization fix), wheel smoke **`14/14`** | Semgrep: **53.0% recall** (`748/1412`, `88.6%` spec/prec, `F1=0.6631`, dev **57.0%**, held-out **34.3%** / `92.6%` spec); CodeQL: **32.9% recall** (`1,139/3,465`, `88.5%` prec, **XXE `14.7% → 38.8%`**); FN Held-Out **94.9% strict** (`100.0%` spec); Real-world repair **16/16 verified (`100%` oracle, `0%` reg, `6/6` abstention)** | CodeQL SSRF specificity (`44.0%`, `14 FP / 11 TN`) & SQLi (`12.2%`) involve custom cross-file wrappers; `mutable_default` (`0/48`) flags `def` signature while Semgrep labels body mutations |
| Unified security platform (`intel`, `engine`, `investigation`, `verification`, `repair_pipeline`) | Yes: Milestones 1–9 implemented and covered by unit/integration tests + React UI `SecurityIntelPanel` | Repo intelligence (`codeghost intel`), Tree-sitter/Python AST+CFG+predicate guards, interprocedural & frontend→backend flow tracing, evidence-grounded `SecurityInvestigator`, sandboxed `AutonomousRepairPipeline`, and decoupled `VerificationEngine` | AST/CFG cross-language tracer covers Python, JS, TS, TSX, Java, and Go; C#/Ruby/Kotlin/Swift remain `inventory_only` |
| Repair-quality investigation ([`repair-quality.md`](reports/validation/repair-quality.md)) | Yes: failure taxonomy of the 13 reviewed patches, replay through new checks, same-snapshot rerun, 23-case oracle benchmark | 11 of 13 patches targeted non-bugs; abstention, boundary check and an independent reviewer now refuse all 12 wrong ones; each model then has 2 verified patches, both correct (n = 2). **No model promoted** | One repository, one reviewer; the oracle cases were used while tuning the checks |
| Clean-machine install ([`release-preparation.md`](reports/validation/release-preparation.md)) | Yes, in CI: wheel built, installed in a fresh venv and run on a sample project on Linux and Windows, Python 3.10 and 3.12; full tests on Windows | All pass. Found and fixed a Windows folder-path crash | The local model engine on Windows; PyPI upload and tag not done (need your approval) |

Overall assessment with evidence: [`production-readiness.md`](reports/validation/production-readiness.md).

Still missing evidence: a real-world repair benchmark (running, see above), the fork path on GitHub, a second repository and a second reviewer for the model comparison, `--verify-tests` on a real project, and deeper interprocedural taint for Go/JS/Java. Treat every automatic fix as a suggestion to review. For release history see [`CHANGELOG.md`](CHANGELOG.md).

## How it works

```
git history ──► history_miner ──► function change & bug-fix events
                                         │
          snapshots every 90 days ◄──────┘
          features from the past · label from the next 180 days
                                         │
                         risk model v2 (logistic regression, exact per-factor explanations)
                     ┌───────────────────┼──────────────────────┐
                 score (CLI/web)    review (PR bot)      heal: tests ─► localize (stack + risk prior)
                                                              ─► rules ─► local model patch
                                                              ─► full re-run: accept only if fixed & no regressions
```

| Path | What |
|---|---|
| `codeghost_core/risk/history_miner.py` | One-pass `git log -p` mining of function-level changes and bug fixes |
| `codeghost_core/risk/snapshot_dataset.py` | Leakage-free snapshot dataset (process, history and code features) |
| `codeghost_core/risk/v2_model.py` | Models, effort-aware metrics, chronological and cross-project protocols |
| `codeghost_core/risk/scoring.py`, `pr_review.py` | Scoring today's code and pull requests |
| `codeghost_core/intelligence/` | Unified repository intelligence (`codeghost intel`: languages & support tiers, manifests, frameworks, entry points, auth/trust boundaries) |
| `codeghost_core/engine/` | Unified AST/CFG/predicate-guard IR, interprocedural summaries, and frontend→backend cross-language tracer |
| `codeghost_core/investigation/`, `verification/` | Evidence-grounded `SecurityInvestigator` and independent `VerificationEngine` |
| `codeghost_core/healing/` | Test runner, localization, deterministic rules, local model, safe sandboxed `repair_pipeline.py` |
| `codeghost_core/api/`, `frontend/` | FastAPI service and React + Tailwind UI (including `SecurityIntelPanel`) |
| `scripts/run_risk_benchmark.py` | Reproduces every number above |
| `training/repair/` | Repair dataset builder, Colab fine-tuning, offline eval |

The earlier retrieval pipeline (Tree-sitter ingestion, Qdrant/BM25 search over past fixes, `--mode ingest|history|index|retrieve|explain`) is still available and unchanged.

## Development

```bash
python -m pytest tests -q
python scripts/run_risk_benchmark.py --repos-dir ../clones   # ~5 min with 10 full clones
cd frontend && npm run dev         # UI with hot reload (proxies /api to :8000)
```

## License

MIT, see [LICENSE](LICENSE). The default repair model (Qwen2.5-Coder 1.5B) and the 7B one are Apache-2.0 and are downloaded separately. **The optional 3B model is not**: its [Qwen Research License](https://huggingface.co/Qwen/Qwen2.5-Coder-3B-Instruct/blob/main/LICENSE) allows non-commercial use only.
