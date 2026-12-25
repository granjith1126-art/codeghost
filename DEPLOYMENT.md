# Deploying CodeGhost (backend + frontend)

CodeGhost is one FastAPI process that serves the built React app and the `/api` routes. Local use needs nothing
below. Read this before putting it on the internet: a public scanner has problems a laptop does not.

## Quick deploy

```bash
docker build -t codeghost .                                   # scan + static fixes
docker build -t codeghost --build-arg WITH_JAVA=1 --build-arg WITH_MODEL=1 .   # + Java compile gate + local model
docker run -p 8000:8000 -v codeghost-data:/data codeghost
```

Or `docker compose up --build`. GitHub Actions builds the image and checks `/api/health` on every push
(`.github/workflows/cli-and-docker.yml`). The `WITH_JAVA` and `WITH_MODEL` build variants are not built in CI.

Without Docker: `pip install -r requirements-web.txt`, `cd frontend && npm ci && npm run build`, then
`HOST=0.0.0.0 PORT=8000 python -m codeghost_core.api` behind a reverse proxy with HTTPS.

## What will go wrong, and what is already handled

### 1. Security (the serious ones)

| Problem | What happens | Handled? |
|---|---|---|
| **Running other people's tests** | The heal step runs a repository's own test suite (pytest, Maven). A hostile repo can run any code on your server. | **Off by default on a public bind** (`HOST` other than loopback). `CODEGHOST_ALLOW_TEST_EXECUTION=1` turns it on: do that only inside a throw-away container/VM with no secrets, no network to your internal systems, CPU/memory/time limits. Static findings and fixes never execute repo code. |
| **Abuse of the free scanner** | Anyone can start unlimited clones and fixes. | Per-client rate limit (`CODEGHOST_RATE_LIMIT`, default 30 per hour), max concurrent scans (2) and heals (`CODEGHOST_MAX_HEALS`, default 1). Add a CDN/WAF for real DDoS protection. |
| **Fake client IPs** | Behind a proxy every request looks like one IP, or a client forges `X-Forwarded-For`. | `CODEGHOST_TRUST_PROXY=1` only when a proxy you control sets the header. |
| **SSRF / local file reads through the URL** | A URL like `file:///etc` or an internal host. | Only `https://github.com/<owner>/<repo>` is accepted; local paths need `CODEGHOST_ALLOW_LOCAL=1` (never set on a server). |
| **Credential prompts / private repos** | `git` waits for a password and the scan hangs. | `GIT_TERMINAL_PROMPT=0`; the scan fails fast with "not found or private". Private repos are not supported on purpose: a token would need storing. |
| **Huge repos** | Disk and RAM exhausted, scan runs for hours. | Clone timeout (10 min) and `CODEGHOST_MAX_REPO_MB` (default 500). |
| **One user sees another's scans** | The "recent scans" list is global. | Hidden on public binds (`CODEGHOST_SHOW_RECENT=1` to show it). Scan IDs are random but are not a login: anyone with a link can read that scan. Put the site behind auth (Cloudflare Access, OAuth proxy) if results are sensitive. |
| **No login on the API** | Everyone can call everything. | Not built in. Use a reverse-proxy auth layer for private deployments. |
| **Browser protections** | Clickjacking, MIME sniffing. | `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and a Content-Security-Policy on pages. |
| **HTTPS** | Mixed content, cookies, WebSockets. | Terminate TLS at the proxy. The frontend picks `wss://` automatically. |

### 2. Hosting and resources

* **Single worker only.** Scan/heal state is held in memory and written to `/data`. Do not run `uvicorn --workers 4` or several replicas: a scan started on one would be unknown to another. Scale up the machine instead, or move state to Redis/Postgres first.
* **Persistent disk.** Mount `/data` (`CODEGHOST_DATA_DIR`). Without a volume, every redeploy forgets all scans, and downloads of fixed repos stop working. On free tiers (Render free, Heroku, Cloud Run) the disk is wiped on restart.
* **Disk fills up.** Each scan keeps a full clone. Set `CODEGHOST_RETENTION_HOURS` (the Docker image uses 24) so old clones, fixes and results are deleted.
* **Memory.** About 1 GB for the app on mid-size repos; +1.5 GB when the repair model is loaded (one shared copy). 512 MB free tiers will be killed. Use at least 2 GB, 4 GB with the model. Cap with `mem_limit`.
* **CPU speed.** The model runs on CPU: expect 2-5 minutes per model-assisted fix on a small server, and fixes are queued one at a time. Rule-based fixes take milliseconds. A GPU image is a different build of `llama-cpp-python`.
* **Request timeouts.** Platforms cut HTTP requests at 30-100 s. Scans and heals are background jobs the page polls, so this is fine; do not turn them into one long request. WebSockets must be allowed (`Upgrade` headers), otherwise the page falls back to polling.
* **Cold starts / serverless.** Cloud Run, Lambda and Vercel functions scale to zero and lose memory state and the background threads mid-scan. Use an always-on container/VM.
* **Large downloads.** Fixed-repo zips are built on demand; very large repos take seconds and memory. Put a size limit at the proxy (`client_max_body_size` is irrelevant here, responses are what is big).

### 3. Toolchain inside the container

* `git` must exist, otherwise every scan fails ("git not found").
* **Java repos** need a JDK and Maven (`WITH_JAVA=1`, +400 MB). Without them Java patches are still produced but are not compile-checked, and tests cannot run. Maven also needs outbound network to Maven Central, or a mirror; air-gapped servers fail the build. Old projects need an old JDK or old Lombok: the build log is shown in the heal panel.
* **Python repos** need their own dependencies installed before their tests can run. The server does not install them (that would run arbitrary `setup.py`). Expect "tests could not run" for most real projects; static findings still work.
* **`llama-cpp-python`** is the usual install failure: on Windows it needs Visual C++ or a prebuilt wheel, and on Linux a compiler. The Dockerfile uses the prebuilt CPU wheel index. CPUs without AVX2 (old servers, some emulated VMs) crash on load.
* **Model file.** 1.1 GB (1.5B) to 4.7 GB (7B). Download it into the `/models` volume once; do not commit it to git (GitHub's limit is 100 MB per file).
* **Antivirus / Smart App Control** on Windows can block the model's DLLs or the generated `.bat`/`.exe` files. Not an issue on Linux.

### 4. Frontend

* **Same origin (default).** The API serves the UI, so no CORS setup and no base URL.
* **Separate hosts** (frontend on Netlify/Vercel/GitHub Pages, backend elsewhere): build with `VITE_API_BASE=https://api.example.com npm run build`, and set `CODEGHOST_CORS=https://your-frontend.example` on the backend. Cookies are not used, so no credentials setup is needed. The WebSocket and download links follow `VITE_API_BASE`.
* **Single-page-app routes.** Deep links like `/scans/<id>` must fall back to `index.html`. The backend does this; a static host needs a rewrite rule (`/* /index.html 200`).
* **GitHub Pages / artifact preview** can only host the static demo (`VITE_DEMO`), not scanning. The demo shows pre-computed repositories.
* **Fonts** load from Google Fonts; the CSP allows exactly that. Self-host them to stay fully offline.

### 5. Operations

* **Health check:** `GET /api/health` returns the active safety switches (`test_execution`, `rate_limit_per_hour`, `multi_user`). Use it for load-balancer probes.
* **Restarts** mark running scans/heals as failed ("Server restarted") instead of leaving them spinning.
* **Logs** are on stdout; ship them with the platform's log driver. They contain repository names and client IPs.
* **Legal / policy.** You are cloning and storing other people's code. State a retention period, honour deletion requests, and respect repository licences when you offer fixed copies for download.
* **GitHub rate limits.** Anonymous clones are generous, but a busy server can get throttled. A read-only token via a `git` credential store on the server (never in the URL) raises the limit.
* **Accuracy disclaimer.** Findings come from rules and a curated, offline dependency table (about 40 libraries). It is not a replacement for a full SCA/SAST product; review every patch before merging.

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `HOST` / `PORT` | `127.0.0.1` / `8000` | Bind address. Anything but loopback switches on the public-server defaults. |
| `CODEGHOST_DATA_DIR` | `codeghost_core/data/web` | Scans, clones, fixes. Mount a volume here. |
| `CODEGHOST_MODEL_DIR` / `CODEGHOST_MODEL_PATH` | `models/` | Folder / exact file of the GGUF model. |
| `CODEGHOST_ALLOW_TEST_EXECUTION` | on for loopback, off otherwise | Run a repo's own tests during heal. |
| `CODEGHOST_RATE_LIMIT` | `30` | Scans + heals per client per hour (`0` disables). |
| `CODEGHOST_TRUST_PROXY` | `0` | Read the client IP from `X-Forwarded-For`. |
| `CODEGHOST_MAX_REPO_MB` | `500` | Refuse bigger clones. |
| `CODEGHOST_RETENTION_HOURS` | `0` (keep) | Delete scans older than this. |
| `CODEGHOST_MAX_HEALS` | `1` | Concurrent heal runs. |
| `CODEGHOST_SHOW_RECENT` | off on public binds | Show the global recent-scans list. |
| `CODEGHOST_CORS` | `http://localhost:5173` | Allowed browser origins (comma separated). |
| `CODEGHOST_ALLOW_LOCAL` | off | Allow scanning local folders (never on a server). |

## Pre-launch checklist

1. `docker build` succeeds and `/api/health` answers.
2. `CODEGHOST_ALLOW_TEST_EXECUTION` is `0`. To allow it, the server needs Docker (each test run gets its own closed container). Set
   `CODEGHOST_SANDBOX=none` only when the server itself is a throwaway machine with no secrets.
3. `/data` is a persistent volume and `CODEGHOST_RETENTION_HOURS` is set.
4. HTTPS in front, WebSocket upgrade allowed, `CODEGHOST_TRUST_PROXY=1` only if the proxy is yours.
5. A single worker/replica.
6. Scan a small public repo end to end, then a repo that does not exist (expect a clear error), then one over the size limit.
7. Decide whether the site needs a login.
