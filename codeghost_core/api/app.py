"""CodeGhost web API.

    uvicorn codeghost_core.api.app:app --reload        # dev, with the Vite dev server on :5173
    python -m codeghost_core.api                        # serves the built UI from frontend/dist
"""

from __future__ import annotations

import asyncio
import collections
import os
import time
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from codeghost_core.api.scan_service import LOOPBACK_HOSTS, MAX_REPO_MB, ScanError, ScanService, load_benchmark, test_execution_allowed

app = FastAPI(title="CodeGhost", version="2.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=os.environ.get("CODEGHOST_CORS", "http://localhost:5173").split(","),
    allow_methods=["*"],
    allow_headers=["*"],
)
service: Optional[ScanService] = None

# ------------------------------------------------------------------ hosting safeguards
RATE_SCANS_PER_HOUR = int(os.environ.get("CODEGHOST_RATE_LIMIT", "30"))        # scans + heals per client per hour, 0 = off
TRUST_PROXY = os.environ.get("CODEGHOST_TRUST_PROXY") == "1"                   # behind nginx/Cloudflare: use X-Forwarded-For
MULTI_USER = os.environ.get("HOST", "127.0.0.1") not in LOOPBACK_HOSTS
_hits: "collections.defaultdict[str, collections.deque]" = collections.defaultdict(collections.deque)
CSP = ("default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; "
       "img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'self'")


def client_ip(request: Request) -> str:
    if TRUST_PROXY:
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def rate_limit(request: Request) -> None:
    """Sliding one-hour window per client for the expensive endpoints (clone + scan, heal)."""
    if RATE_SCANS_PER_HOUR <= 0:
        return
    now, q = time.time(), _hits[client_ip(request)]
    while q and q[0] < now - 3600:
        q.popleft()
    if len(q) >= RATE_SCANS_PER_HOUR:
        raise HTTPException(429, f"Rate limit reached ({RATE_SCANS_PER_HOUR} scans or fixes per hour). Try again later.")
    q.append(now)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    if not request.url.path.startswith("/api/"):
        response.headers.setdefault("Content-Security-Policy", CSP)
    return response


def svc() -> ScanService:
    global service
    if service is None:
        service = ScanService()
    return service


class ScanRequest(BaseModel):
    repo_url: str = Field(..., max_length=300)


@app.get("/api/health")
def health():
    """Liveness for load balancers, plus the switches that change behaviour on a hosted server."""
    return {"ok": True, "test_execution": test_execution_allowed(), "max_repo_mb": MAX_REPO_MB,
            "rate_limit_per_hour": RATE_SCANS_PER_HOUR, "multi_user": MULTI_USER}


@app.get("/api/benchmark")
def benchmark():
    return load_benchmark()


@app.post("/api/scans", status_code=202)
def create_scan(req: ScanRequest, request: Request):
    rate_limit(request)
    try:
        return svc().start(req.repo_url).public(with_results=False)
    except ScanError as exc:
        raise HTTPException(400, str(exc))


@app.get("/api/scans")
def list_scans():
    if MULTI_USER and os.environ.get("CODEGHOST_SHOW_RECENT") != "1":       # on a shared server, other people's scans stay private
        return []
    return [s.public(with_results=False) for s in svc().list()[:20]]


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str):
    try:
        return svc().get(scan_id).public()
    except KeyError:
        raise HTTPException(404, "scan not found")


@app.get("/api/scans/{scan_id}/functions")
def list_functions(scan_id: str, q: str = "", limit: int = 50, has_history: bool = False):
    try:
        scan = svc().get(scan_id)
    except KeyError:
        raise HTTPException(404, "scan not found")
    items = scan.functions
    if q:
        ql = q.lower()
        items = [f for f in items if ql in f["function"].lower() or ql in f["file_path"].lower()]
    if has_history:
        items = [f for f in items if f["past_fixes"] > 0]
    return {"total": len(items), "items": items[: max(1, min(limit, 500))]}


@app.get("/api/scans/{scan_id}/functions/{fid}")
def function_detail(scan_id: str, fid: int):
    try:
        return svc().function_detail(scan_id, fid)
    except KeyError:
        raise HTTPException(404, "function not found")


@app.get("/api/scans/{scan_id}/errors")
def list_scan_errors(
    scan_id: str,
    severity: str = "",
    file_type: str = "",
    q: str = "",
    limit: int = 200,
):
    try:
        scan = svc().get(scan_id)
    except KeyError:
        raise HTTPException(404, "scan not found")
    items = scan.file_errors or []
    if severity:
        sev_low = severity.lower()
        items = [e for e in items if str(e.get("severity", "")).lower() == sev_low]
    if file_type:
        ft_low = file_type.lower()
        items = [e for e in items if str(e.get("file_type", "")).lower() == ft_low]
    if q:
        ql = q.lower()
        items = [
            e for e in items
            if ql in str(e.get("file_path", "")).lower()
            or ql in str(e.get("message", "")).lower()
            or ql in str(e.get("rule_id", "")).lower()
        ]
    return {"total": len(items), "items": items[: max(1, min(limit, 1000))]}


@app.get("/api/scans/{scan_id}/files")
def list_scan_files(
    scan_id: str,
    file_type: str = "",
    only_errors: bool = False,
    q: str = "",
    limit: int = 500,
):
    try:
        scan = svc().get(scan_id)
    except KeyError:
        raise HTTPException(404, "scan not found")
    items = scan.all_files or []
    if file_type:
        ft_low = file_type.lower()
        items = [f for f in items if str(f.get("file_type", "")).lower() == ft_low]
    if only_errors:
        items = [f for f in items if (f.get("error_count", 0) or f.get("warning_count", 0))]
    if q:
        ql = q.lower()
        items = [f for f in items if ql in str(f.get("file_path", "")).lower()]
    return {"total": len(items), "items": items[: max(1, min(limit, 2000))]}


@app.post("/api/scans/{scan_id}/heal", status_code=202)
def start_heal(scan_id: str, request: Request):
    rate_limit(request)
    try:
        return svc().start_heal(scan_id)
    except KeyError:
        raise HTTPException(404, "scan not found")
    except ScanError as exc:
        raise HTTPException(409, str(exc))


@app.get("/api/scans/{scan_id}/heal")
def get_heal(scan_id: str):
    try:
        return svc().get(scan_id).heal or {"status": "not_started"}
    except KeyError:
        raise HTTPException(404, "scan not found")


def _done_scan(scan_id: str) -> dict:
    try:
        scan = svc().get(scan_id)
    except KeyError:
        raise HTTPException(404, "scan not found")
    if scan.status != "done":
        raise HTTPException(409, "the scan has not finished yet")
    return scan.public()


@app.get("/api/scans/{scan_id}/report.sarif")
def report_sarif(scan_id: str):
    """SARIF 2.1.0: upload to GitHub code scanning or open in VS Code's SARIF viewer."""
    from codeghost_core.api.report import to_sarif
    import json as _json
    return PlainTextResponse(_json.dumps(to_sarif(_done_scan(scan_id)), indent=1), media_type="application/sarif+json",
                             headers={"Content-Disposition": 'attachment; filename="codeghost.sarif"'})


@app.get("/api/scans/{scan_id}/report.md")
def report_markdown(scan_id: str):
    from codeghost_core.api.report import to_markdown
    return PlainTextResponse(to_markdown(_done_scan(scan_id)), media_type="text/markdown; charset=utf-8",
                             headers={"Content-Disposition": 'attachment; filename="codeghost-report.md"'})


def _fix_dir(scan_id: str) -> Path:
    s = svc()
    try:
        s.get(scan_id)
    except KeyError:
        raise HTTPException(404, "scan not found")
    d = s.data_dir / "fixed" / scan_id
    if not ((d / "files.json").is_file() or (d / "fixes.json").is_file()):
        raise HTTPException(404, "no verified fix to download yet: run the heal step first")
    return d


def _ids(ids: str) -> list:
    try:
        return [int(x) for x in ids.split(",") if x.strip()]
    except ValueError:
        raise HTTPException(400, "ids must be comma-separated numbers")


@app.get("/api/scans/{scan_id}/intel")
def scan_intel(scan_id: str):
    """Unified repository intelligence profile (languages, support tiers, manifests, frameworks, entry points, auth & trust boundaries)."""
    import json as _json
    _done_scan(scan_id)
    scan = svc().get(scan_id)
    cache_dir = svc().data_dir / "intel"
    cache_file = cache_dir / f"{scan_id}.json"
    if cache_file.is_file():
        try:
            return _json.loads(cache_file.read_text(encoding="utf-8"))
        except Exception:
            pass
    repo = svc().clone_dir(scan)
    if not repo.is_dir():
        raise HTTPException(409, "repository snapshot is not available for intelligence inspection")
    from codeghost_core.intelligence import build_repository_profile
    data = build_repository_profile(repo).to_dict()
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        cache_file.write_text(_json.dumps(data), encoding="utf-8")
    except Exception:
        pass
    return data


@app.get("/api/scans/{scan_id}/security-intelligence")
def scan_security_intelligence(scan_id: str):
    """M3 interprocedural + cross-language data-flow findings & severity heatmap for a finished scan."""
    import json as _json
    from collections import Counter
    _done_scan(scan_id)
    scan = svc().get(scan_id)
    cache_dir = svc().data_dir / "secintel"
    cache_file = cache_dir / f"{scan_id}.json"
    if cache_file.is_file():
        try:
            return _json.loads(cache_file.read_text(encoding="utf-8"))
        except Exception:
            pass
    repo = svc().clone_dir(scan)
    if not repo.is_dir():
        raise HTTPException(409, "repository snapshot is not available for deep analysis")
    from codeghost_core.engine import trace_cross_language_flows
    idx, fe_calls, be_entries, xlang_flows, ip_findings = trace_cross_language_flows(repo)
    cat_counts = dict(Counter(f.category for f in ip_findings))
    data = {
        "modules_indexed": len(idx.modules),
        "functions_indexed": len(idx.functions),
        "frontend_api_calls": len(fe_calls),
        "backend_entry_points": len(be_entries),
        "dataflow_findings": [f.to_dict() for f in ip_findings[:200]],
        "cross_language_flows": [fl.to_dict() for fl in xlang_flows[:100]],
        "category_counts": cat_counts,
    }
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        cache_file.write_text(_json.dumps(data), encoding="utf-8")
    except Exception:
        pass
    return data


class FindingRequestBody(BaseModel):
    file_path: str
    line: int
    rule_id: str
    severity: str = "warning"
    message: str = ""


@app.post("/api/scans/{scan_id}/investigate")
def scan_investigate_finding(scan_id: str, body: FindingRequestBody, request: Request):
    """Run M5 evidence-grounded SecurityInvestigator on one finding."""
    rate_limit(request)
    _done_scan(scan_id)
    repo = svc().clone_dir(svc().get(scan_id))
    if not repo.is_dir():
        raise HTTPException(409, "repository snapshot is not available")
    from codeghost_core.investigation import SecurityInvestigator
    return SecurityInvestigator().investigate(repo, body.model_dump()).to_dict()


@app.post("/api/scans/{scan_id}/repair-preview")
def scan_repair_preview(scan_id: str, body: FindingRequestBody, request: Request):
    """Synthesize and independently verify (M6+M7) a candidate repair without mutating the snapshot."""
    rate_limit(request)
    _done_scan(scan_id)
    repo = svc().clone_dir(svc().get(scan_id))
    if not repo.is_dir():
        raise HTTPException(409, "repository snapshot is not available")
    from codeghost_core.healing.repair_pipeline import AutonomousRepairPipeline
    out = AutonomousRepairPipeline(use_local_model=False).repair_finding(repo, body.model_dump()).to_dict()
    return {**out, "state": "proposed" if out.get("patch_diff") else None}          # a preview is never in the corrected copy


@app.get("/api/history")
def scan_history():
    """Finished scans grouped by repository with what is new / resolved between consecutive scans."""
    if MULTI_USER and os.environ.get("CODEGHOST_SHOW_RECENT") != "1":
        return []
    return svc().history()


@app.get("/api/scans/{scan_id}/heal/fixes")
def heal_fixes(scan_id: str):
    """Every verified fix on its own (with its diff, confidence and explanation) so each can be accepted or rejected."""
    try:
        return svc().fix_list(scan_id)
    except KeyError:
        raise HTTPException(404, "scan not found")


class ProposeBody(BaseModel):
    file_path: str
    line: int
    rule_id: str
    env: str | None = None


@app.post("/api/scans/{scan_id}/heal/propose")
def heal_propose(scan_id: str, body: ProposeBody, request: Request):
    """Build a fix for one finding that needs a person's decision. It is only added to the list: nothing is applied until it is ticked."""
    import re as _re
    rate_limit(request)
    if body.env is not None and not _re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", body.env):
        raise HTTPException(400, "the variable name may only contain letters, digits and underscores")
    try:
        return svc().propose(scan_id, body.file_path, body.line, body.rule_id, body.env)
    except KeyError:
        raise HTTPException(404, "scan not found")
    except ScanError as exc:
        raise HTTPException(409, str(exc))


class Selection(BaseModel):
    ids: list[int]


@app.post("/api/scans/{scan_id}/heal/preview")
def heal_preview(scan_id: str, sel: Selection):
    """The patch you would get from exactly these fixes, and which of them cannot be applied without a rejected neighbour."""
    from codeghost_core.api.export import build_patch
    try:
        rev, changed, skipped = svc().selected_changes(scan_id, sel.ids)
        return {"files_changed": len(changed), "skipped": skipped, "diff": build_patch(svc().clone_dir(svc().get(scan_id)), changed, rev)}
    except KeyError:
        raise HTTPException(404, "scan not found")
    except ScanError as exc:
        raise HTTPException(409, str(exc))


def _skip_note(ids: list, changed: dict, skipped: list) -> dict:
    """Headers for a download of a selection. An empty result for a non-empty selection is an error, never an empty file."""
    if skipped and not changed:
        raise HTTPException(409, "None of the ticked fixes can be applied on their own: "
                                 + ", ".join(f"#{i}" for i in skipped) + " build on a fix you left out. Tick that one too, or preview the selection first.")
    return {"X-CodeGhost-Skipped": ",".join(str(i) for i in skipped)} if skipped else {}


@app.get("/api/scans/{scan_id}/heal/patch")
def download_patch(scan_id: str, ids: str | None = None):
    """Unified diff of every verified fix (or of ``ids`` only): ``git apply codeghost-fixes.patch`` in a checkout."""
    d = _fix_dir(scan_id)
    if ids is not None:
        from codeghost_core.api.export import build_patch
        try:
            rev, changed, skipped = svc().selected_changes(scan_id, _ids(ids))
        except ScanError as exc:
            raise HTTPException(409, str(exc))
        extra = _skip_note(_ids(ids), changed, skipped) if _ids(ids) else {}
        patch = build_patch(svc().clone_dir(svc().get(scan_id)), changed, rev)
        return PlainTextResponse(patch, media_type="text/x-diff", headers={"Content-Disposition": 'attachment; filename="codeghost-fixes.patch"', **extra})
    if not (d / "codeghost-fixes.patch").is_file():
        raise HTTPException(404, "no automatic fix was made: tick the proposed fixes you want and download the selection")
    return PlainTextResponse((d / "codeghost-fixes.patch").read_bytes(), media_type="text/x-diff",
                             headers={"Content-Disposition": 'attachment; filename="codeghost-fixes.patch"'})


@app.get("/api/scans/{scan_id}/heal/download")
def download_fixed_repo(scan_id: str, ids: str | None = None):
    """The whole repository with the verified fixes (or only ``ids``) applied, as a zip (one top-level folder)."""
    from codeghost_core.api.export import load_fix_meta, write_fixed_zip
    d = _fix_dir(scan_id)
    scan = svc().get(scan_id)
    name = scan.name.replace("/", "__") + "-fixed"
    dest = d / f"{name}.zip"
    if ids is not None:
        try:
            rev, changed, skipped = svc().selected_changes(scan_id, _ids(ids))
        except ScanError as exc:
            raise HTTPException(409, str(exc))
        skip_headers = _skip_note(_ids(ids), changed, skipped) if _ids(ids) else {}
        dest = d / f"{name}-selected.zip"
    else:
        rev, changed = load_fix_meta(d)
        if not changed:
            raise HTTPException(404, "no automatic fix was made: tick the proposed fixes you want and download the selection")
    write_fixed_zip(svc().clone_dir(scan), changed, dest, scan.name.split("/")[-1], rev)
    return FileResponse(dest, media_type="application/zip", filename=f"{name}.zip", headers=skip_headers if ids is not None else None)


@app.websocket("/api/scans/{scan_id}/ws")
async def scan_progress(ws: WebSocket, scan_id: str):
    """Pushes {status, progress, message} until the scan finishes."""
    await ws.accept()
    try:
        last = None
        while True:
            try:
                scan = svc().get(scan_id)
            except KeyError:
                await ws.send_json({"status": "failed", "progress": 0, "message": "scan not found"})
                break
            state = {"status": scan.status, "progress": scan.progress, "message": scan.message}
            if state != last:
                await ws.send_json(state)
                last = state
            if scan.status in ("done", "failed"):
                break
            await asyncio.sleep(0.4)
    except WebSocketDisconnect:
        return
    await ws.close()


DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if DIST.exists():
    app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        candidate = (DIST / path).resolve()
        if path and candidate.is_file() and DIST in candidate.parents:
            return FileResponse(candidate, headers={"Cache-Control": "no-cache"})
        # Never let a browser keep an old index.html: it points at the JS bundle, so a stale
        # copy would keep showing an older UI after an update.
        return FileResponse(DIST / "index.html", headers={"Cache-Control": "no-cache"})
