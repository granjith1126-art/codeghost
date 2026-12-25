# Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `doctor` shows `[!!]` for the model | No `.gguf` file in `models/`. Run `python codeghost.py setup`, or use `--no-model` (rules only) |
| Model download fails | The host serving the model is blocked on your network. Download the file elsewhere and pass `--model-path` |
| `llama-cpp-python` fails to install | Needs a C compiler (Linux) or Visual C++ / a prebuilt wheel (Windows). CPUs without AVX2 crash on load |
| "not found or private" | Private repository: set `GITHUB_TOKEN` or clone it and pass the folder |
| Many `C_PARSE_LIMITATION` findings | The C/C++ parser does not run the preprocessor; macro-heavy files have regions it cannot read. They are info-level and say how many regions were skipped |
| `TYPESCRIPT_SYNTAX_ERROR` / `GO_SYNTAX_ERROR` on code that builds | The bundled grammar is older than the syntax (for example Go 1.26 `new(expr)`); one warning per file says so |
| `ANALYSIS_LIMITATION` | An analysis was skipped (file too deep to parse, C source over 30 MB, Python project over 3,000 files, a checker crash). The rest of the scan still ran |
| A finding in docs, examples or tests is lower than expected | By design: those folders drop one severity level |
| A finding is wrong | Suppress it with `# codeghost:ignore RULE_ID`, add the rule to `ignore_rules`, or record it in the baseline. Please report it with the code snippet |
| Java fixes are not compile-checked | No JDK/Maven on the machine; patches are still produced and checked for the finding |
| `--verify-tests` says the baseline could not run | The project's tests fail or cannot start on the original code; the message says why. `python codeghost.py prepare <repo> --run-tests` shows it in full |
| "Docker is not installed" or "not running" | Install and start Docker. The tests of a repository run only in a closed container, unless you choose `--sandbox none` |
| "This machine is not fully set up for the project" | A package, program or version the tests need is missing. It is not a bug in the project. Use the default container, or install what is named |
| Tests pass normally but fail under `--verify-tests` | In the closed container there is no internet, database or browser, and these tests need one. With `--sandbox none` they run with an empty, temporary home folder, so settings in your own (`~/.m2/settings.xml`, `pip.conf`, `.npmrc`) are not visible. Install the dependencies first |
| "git is not installed" | Install git and open a new terminal; every command except `doctor`, `setup` and `update-db` needs it |
| Scans are slow on large C projects | The whole-program C analysis has a 120 s budget (`CODEGHOST_C_TIME_BUDGET_S`); use `--cache-dir` so unchanged repositories reuse it |
| Exit code 10 | `--strict` and findings remain; not a crash |
