# GitHub integration

## GitHub Action

Copy [`examples/codeghost-workflow.yml`](../examples/codeghost-workflow.yml) to `.github/workflows/codeghost.yml`. The
workflow's `permissions:` block is exactly what CodeGhost may do in that repository.

| `mode` | What it does | Needs |
|---|---|---|
| `report` (default) | Scan and fix on the runner, upload the corrected repo, patch and report as an artifact; changes nothing | `contents: read` |
| `pr` | Also open a pull request with the fixes | `contents: write`, `pull-requests: write`, and "Allow GitHub Actions to create and approve pull requests" |
| `review` | On `pull_request`: comment on changed lines only, with suggestions | `pull-requests: write`, `fetch-depth: 0` |
| `monitor` | Scan only, compare with the previous run (kept with `actions/cache`), upload a trend dashboard | `contents: read` |

Other inputs: `sarif: true` (upload to code scanning; needs `security-events: write`), `model: none | 1.5b | 3b`,
`vuln-db`, `history`, `sbom`, `allow-major-upgrades`, `fail-on-findings`, `fail-on-new`. Outputs: `findings-before`,
`findings-fixed`, `findings-remaining`, `pull-request`. The model, when used, runs on the runner; nothing is sent to an AI
service.

## Pull-request review from the command line

```bash
python codeghost.py review . --base origin/main          # only what this branch introduced
```

## SARIF

`fix` and `scan` write `report.sarif`. Upload it with `github/codeql-action/upload-sarif` or the action's `sarif: true`.

## Pre-commit hook

```yaml
repos:
  - repo: https://github.com/granjith1126-art/codeghost
    rev: main            # pin a release tag once one exists
    hooks:
      - id: codeghost
```

The hook (`codeghost-hook`) scans only the staged files, blocks on error-level findings and never edits a file. It
respects `.codeghost.yml` and the baseline.

## Opening pull requests from the command line

`python codeghost.py fix owner/repo --pr` needs `GITHUB_TOKEN`. When the token cannot push to the repository, CodeGhost
forks it first and opens the pull request from the fork. Only do this on repositories whose owner agrees.
