# Configuration

## `.codeghost.yml` (repository root, all keys optional)

```yaml
ignore_paths: ["tests/fixtures/**", "vendor/**", "*.min.js"]   # fnmatch patterns
ignore_rules: [UNGUARDED_DIVISION]                             # rule ids
min_severity: warning                                          # info (default) | warning | error
baseline: .codeghost-baseline.json
c_contracts:                                                   # C/C++ untrusted inputs
  infer: medium            # off | medium (default) | low
  functions:
    - name: "pkt_parse*"
      params: {data: untrusted_buffer, len: untrusted_length}
      confidence: high
      evidence: "called by the network layer with packet bytes"
  callbacks:
    - register: "net_set_handler"
      arg: 1
      params: {0: untrusted_buffer, 1: untrusted_length}
  trusted: ["internal_*"]
```

`c_contracts` tells the C/C++ analysis which function parameters carry attacker-controlled data. Without it, library entry
points are inferred (`infer: medium`) from parsing-style names and header declarations, with a lower confidence than an
explicit contract. Parameter kinds: `untrusted_buffer`, `untrusted_length`, `untrusted_value`, `untrusted_string`.

## Inline suppression

On the flagged line or the line above it:

```python
password = os.environ["PW"]    # codeghost:ignore SECRET_HARDCODED_CONFIG
```
```c
// codeghost:ignore            (every rule, next line)
```
`codeghost:ignore-file` in the first five lines skips the file.

## Baseline

`--update-baseline` records a fingerprint for every current finding (file, rule and the text of the line, not its number).
Later runs with that baseline report only new findings. The default file is `.codeghost-baseline.json`.

## Environment variables

| Variable | Used by | Meaning |
|---|---|---|
| `GITHUB_TOKEN` | `scan`, `fix`, `--pr`, `review` | Token for private repositories and pull requests; never printed or stored |
| `CODEGHOST_MODEL_PATH`, `CODEGHOST_MODEL_DIR` | `fix` | A model file, or the folder searched for models |
| `CODEGHOST_ALLOW_MAJOR_UPGRADES` | `fix` | Same as `--allow-major-upgrades` |
| `CODEGHOST_OSV_DB` | scanner | Path of the offline OSV database |
| `CODEGHOST_C_TIME_BUDGET_S` | C/C++ analysis | Whole-repository time budget in seconds (default 120; 0 = none). Functions not reached in time are not analysed as roots, and the scan says so |
| `CODEGHOST_DOCKER_IMAGE_<KIND>` | Closed container | Image for a test suite kind, e.g. `CODEGHOST_DOCKER_IMAGE_PYTEST` |
| `CODEGHOST_SANDBOX` | Everything that runs tests | `docker` (default) or `none`: run them as your user, without a container |
| `CODEGHOST_OFFLINE` | Closed container | `1`: never download packages; use only what is prepared |
| `CODEGHOST_ENVIRONMENTS` | Closed container | Folder with the records of prepared projects (default `~/.codeghost/environments`) |
| `CODEGHOST_MAVEN_MIRROR`, `CODEGHOST_NPM_MIRROR`, `CODEGHOST_GO_MIRROR` | Closed container | Your own copy of the registry, e.g. when the public one limits your address |
| `HOST`, `PORT` | `serve` | Bind address (default `127.0.0.1`) and port |
| `CODEGHOST_ALLOW_TEST_EXECUTION` | `serve` | `1` lets the website run repositories' tests. Default: on only for loopback binds |
| `CODEGHOST_RATE_LIMIT`, `CODEGHOST_MAX_HEALS`, `CODEGHOST_MAX_REPO_MB`, `CODEGHOST_RETENTION_HOURS`, `CODEGHOST_DATA_DIR`, `CODEGHOST_CORS`, `CODEGHOST_TRUST_PROXY`, `CODEGHOST_SHOW_RECENT`, `CODEGHOST_ALLOW_LOCAL` | `serve` | Hosting limits; see [../DEPLOYMENT.md](../DEPLOYMENT.md) |
| `CODEGHOST_REPO_URL`, `CODEGHOST_PR_NUMBER`, `CODEGHOST_HEAD_SHA`, `CODEGHOST_GITHUB_API` | GitHub Action | Set by the action; not needed by hand |
