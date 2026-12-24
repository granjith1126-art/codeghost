# Website and HTTP API

`python codeghost.py serve` (or `python -m codeghost_core.api`) starts one FastAPI process that serves the built React app
and the API on `http://127.0.0.1:8000`. Scans and fixes run as background jobs that the page polls.

## Endpoints

| Method and path | Purpose |
|---|---|
| `GET /api/health` | Liveness |
| `POST /api/scans` `{"repo_url": "https://github.com/owner/repo"}` | Start a scan (202). Rate limited |
| `GET /api/scans`, `GET /api/history` | Recent scans (hidden on public binds unless `CODEGHOST_SHOW_RECENT=1`) |
| `GET /api/scans/{id}` | Scan status and summary |
| `GET /api/scans/{id}/errors`, `/files`, `/functions`, `/functions/{fid}` | Findings, files, risk-ranked functions |
| `GET /api/scans/{id}/intel`, `/security-intelligence` | Repository intelligence |
| `GET /api/scans/{id}/report.sarif`, `/report.md` | Exports |
| `POST /api/scans/{id}/heal`, `GET /api/scans/{id}/heal` | Start a fix run and read its state |
| `GET /api/scans/{id}/heal/fixes`, `POST /heal/propose`, `POST /heal/preview` | Review fixes one by one |
| `GET /api/scans/{id}/heal/patch`, `/heal/download` | Download the patch or the corrected repository |
| `POST /api/scans/{id}/investigate`, `/repair-preview` | Investigation cases and a repair preview |
| `GET /api/benchmark` | Bundled benchmark summary |

The website and the command line give the same patch for the same commit and options. The website therefore follows the
repository's `.codeghost.yml` and its list of known findings: `summary.hidden` counts what they hide. Settings that cannot be
read are ignored, with a note in `summary.settings_note`. Fixes carry a result state ([brain.md](brain.md)).

The interactive schema is at `/docs` while the server runs.

## Safety

There is no login. Scan ids are random but anyone with a link can read that scan. On a non-loopback bind, running a
repository's tests is off unless `CODEGHOST_ALLOW_TEST_EXECUTION=1`, only `https://github.com/<owner>/<repo>` URLs are
accepted, and the recent-scans list is hidden. Read [../DEPLOYMENT.md](../DEPLOYMENT.md) before hosting it.
