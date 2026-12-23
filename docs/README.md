# CodeGhost documentation

| Guide | What it covers |
|---|---|
| [cli.md](cli.md) | Every command, flag and exit code |
| [configuration.md](configuration.md) | `.codeghost.yml`, inline suppression, baselines, environment variables |
| [repair.md](repair.md) | How fixes are made and checked, deterministic rules versus the local model, what "verified" means |
| [web-api.md](web-api.md) | The optional website and its HTTP API, and the safeguards for hosting it |
| [docker.md](docker.md) | The command-line and website images |
| [github.md](github.md) | GitHub Action, pull-request review, SARIF upload, pre-commit hook |
| [benchmarks.md](benchmarks.md) | How accuracy is measured, which data is held out, dataset provenance |
| [architecture-audit.md](architecture-audit.md) | How the system is built today, known gaps and the proposed roadmap (awaiting approval) |
| [languages.md](languages.md) | What each language gets, with the evidence behind it |
| [troubleshooting.md](troubleshooting.md) | Common problems and what to do |
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | Development setup, tests, the rules for benchmark data |

Measured results live under [`reports/validation/`](../reports/validation/); the README's "Accuracy on independent data"
section summarises them. Numbers in these guides are only repeated where a guide needs them.
