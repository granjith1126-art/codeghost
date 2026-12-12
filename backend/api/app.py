"""CodeGhost web API.

    uvicorn backend.api.app:app --reload        # dev, with the Vite dev server on :5173
    python -m backend.api                        # serves the built UI from frontend/dist
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from backend.api.scan_service import ScanError, ScanService, load_benchmark

app = FastAPI(title="CodeGhost", version="2.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=os.environ.get("CODEGHOST_CORS", "http://localhost:5173").split(","),
    allow_methods=["*"],
    allow_headers=["*"],
)
service: Optional[ScanService] = None


def svc() -> ScanService:
    global service
    if service is None:
        service = ScanService()
    return service


class ScanRequest(BaseModel):
    repo_url: str = Field(..., max_length=300)


@app.get("/api/health")
def health():
    return {"ok": True}


@app.get("/api/benchmark")
def benchmark():
    return load_benchmark()


@app.post("/api/scans", status_code=202)
def create_scan(req: ScanRequest):
    try:
        return svc().start(req.repo_url).public(with_results=False)
    except ScanError as exc:
        raise HTTPException(400, str(exc))


@app.get("/api/scans")
def list_scans():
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
def start_heal(scan_id: str):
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
            return FileResponse(candidate)
        return FileResponse(DIST / "index.html")
