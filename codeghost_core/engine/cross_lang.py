"""Milestone 3: Cross-language frontend <-> backend API contract & taint tracer.

Connects:
1. Frontend JS/TS/TSX network calls (``fetch``, ``axios``, XMLHttpRequest/API wrappers)
   with path parameter normalization (``/api/users/${id}`` <-> ``/api/users/<id>`` / ``{id}`` / ``:id``).
2. Backend HTTP entry points (FastAPI, Flask, Django, Express, Spring, Go net/http/Gin/Echo).
3. Interprocedural backend function summaries & sink findings -> full end-to-end
   Browser -> HTTP API -> Backend Service -> Database/Shell/FS/SSRF attack path!
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Dict, List, Optional, Tuple

from codeghost_core.engine.interprocedural import (
    FunctionSummary,
    ProjectIRIndex,
    analyze_project_interprocedural,
)
from codeghost_core.engine.ir import DataFlowFinding

if TYPE_CHECKING:
    from codeghost_core.intelligence.models import EntryPoint

_FETCH_RE = re.compile(
    r"""\bfetch\s*\(\s*(?:`([^`]+)`|['"]([^'"]+)['"])(?:\s*,\s*\{([^}]*)\})?""",
    re.S,
)
_AXIOS_RE = re.compile(
    r"""\baxios\.(get|post|put|delete|patch|request)\s*\(\s*(?:`([^`]+)`|['"]([^'"]+)['"])""",
    re.I,
)
_DOM_SOURCE_RE = re.compile(
    r"\b(?:window\.location|document\.(?:location|URL|cookie)|location\.(?:search|hash|href)|useSearchParams|useParams|input\.value|e\.target\.value|formData)\b"
)


@dataclass(frozen=True)
class FrontendAPICall:
    file_path: str
    line: int
    method: str
    raw_url: str
    normalized_path: str
    has_dom_source_nearby: bool
    evidence: str


@dataclass(frozen=True)
class CrossLanguageFlow:
    flow_id: str
    frontend_file: str
    frontend_line: int
    http_method: str
    endpoint: str
    backend_file: str
    backend_handler: str
    backend_line: int
    sink_category: str
    cwe: str
    severity: str
    sink_file: str
    sink_line: int
    path_steps: Tuple[str, ...]
    summary: str
    confidence: float

    def to_dict(self) -> Dict:
        return asdict(self)


def normalize_api_path(raw: str) -> str:
    """Normalize ``/api/items/${id}?a=1``, ``/api/items/:id``, ``/api/items/<int:id>`` -> ``/api/items/{param}``."""
    url = (raw or "").strip()
    url = re.sub(r"^https?://[^/]+", "", url, flags=re.I)
    url = url.split("?", 1)[0].split("#", 1)[0]
    url = re.sub(r"\$\{[^}]+\}", "{param}", url)
    url = re.sub(r"<[^>]+>", "{param}", url)
    url = re.sub(r"\{[^}]+\}", "{param}", url)
    url = re.sub(r":[A-Za-z_][A-Za-z0-9_]*", "{param}", url)
    if not url.startswith("/"):
        url = "/" + url
    return url.rstrip("/") or "/"


def extract_frontend_api_calls(idx: ProjectIRIndex) -> List[FrontendAPICall]:
    calls: List[FrontendAPICall] = []
    for rel, mod in idx.modules.items():
        if mod.language not in ("javascript", "typescript", "tsx"):
            continue
        src = (idx.root / rel).read_text(encoding="utf-8", errors="replace")
        has_dom = bool(_DOM_SOURCE_RE.search(src))
        lines = src.splitlines()

        for m in _FETCH_RE.finditer(src):
            raw_url = m.group(1) or m.group(2) or ""
            opts = m.group(3) or ""
            ln = src.count("\n", 0, m.start()) + 1
            meth_m = re.search(r"""method\s*:\s*['"]([A-Za-z]+)['"]""", opts, re.I)
            method = meth_m.group(1).upper() if meth_m else "GET"
            calls.append(FrontendAPICall(
                file_path=rel,
                line=ln,
                method=method,
                raw_url=raw_url,
                normalized_path=normalize_api_path(raw_url),
                has_dom_source_nearby=has_dom or "${" in raw_url,
                evidence=lines[ln - 1].strip()[:120] if 1 <= ln <= len(lines) else raw_url,
            ))

        for m in _AXIOS_RE.finditer(src):
            method = m.group(1).upper()
            raw_url = m.group(2) or m.group(3) or ""
            ln = src.count("\n", 0, m.start()) + 1
            calls.append(FrontendAPICall(
                file_path=rel,
                line=ln,
                method=method if method != "REQUEST" else "ANY",
                raw_url=raw_url,
                normalized_path=normalize_api_path(raw_url),
                has_dom_source_nearby=has_dom or "${" in raw_url,
                evidence=lines[ln - 1].strip()[:120] if 1 <= ln <= len(lines) else raw_url,
            ))
    return calls


def _methods_compatible(fe_method: str, be_method: str) -> bool:
    if not fe_method or not be_method or fe_method == "ANY" or be_method == "ANY" or be_method == "REQUEST":
        return True
    return fe_method.upper() == be_method.upper()


def trace_cross_language_flows(
    repo: Path,
    *,
    max_files: int = 4000,
) -> Tuple[ProjectIRIndex, List[FrontendAPICall], List[EntryPoint], List[CrossLanguageFlow], List[DataFlowFinding]]:
    """Trace end-to-end Frontend -> HTTP API -> Backend Interprocedural Sink flows."""
    idx, summaries, ip_findings = analyze_project_interprocedural(repo, max_files=max_files)
    fe_calls = extract_frontend_api_calls(idx)

    # Collect backend HTTP entry points across indexed modules
    from codeghost_core.intelligence.detector import detect_entry_points
    be_entries: List[EntryPoint] = []
    for rel, mod in idx.modules.items():
        text = (idx.root / rel).read_text(encoding="utf-8", errors="replace")
        for ep in detect_entry_points(rel, mod.language, text):
            if ep.kind == "http_route":
                be_entries.append(ep)

    # Map findings to their enclosing/originating file+function for quick lookup
    flows: List[CrossLanguageFlow] = []
    seen = set()

    for fe in fe_calls:
        for ep in be_entries:
            if normalize_api_path(ep.route_or_target) != fe.normalized_path:
                continue
            if not _methods_compatible(fe.method, ep.method):
                continue

            # Find matching backend handler function summary or interprocedural finding in that route file/handler
            ep_fid = f"{ep.file_path}::{ep.name}"
            matched_findings: List[DataFlowFinding] = []
            for f in ip_findings:
                ev_caller = f.evidence.get("caller_file") if isinstance(f.evidence, dict) else ""
                if (
                    (f.file_path == ep.file_path and ep.name in f.function_name)
                    or (ev_caller == ep.file_path and ep.name in f.function_name)
                    or (ep.route_or_target and ep.route_or_target in str(f.source_expr))
                ):
                    matched_findings.append(f)

            for f in matched_findings:
                key = (fe.file_path, fe.line, ep.file_path, ep.line, f.file_path, f.line, f.cwe)
                if key in seen:
                    continue
                seen.add(key)
                flows.append(CrossLanguageFlow(
                    flow_id=f"xlang:{fe.file_path}:{fe.line}->{f.file_path}:{f.line}:{f.cwe}",
                    frontend_file=fe.file_path,
                    frontend_line=fe.line,
                    http_method=fe.method,
                    endpoint=fe.normalized_path,
                    backend_file=ep.file_path,
                    backend_handler=ep.name,
                    backend_line=ep.line,
                    sink_category=f.category,
                    cwe=f.cwe,
                    severity=f.severity,
                    sink_file=f.file_path,
                    sink_line=f.line,
                    path_steps=(
                        f"frontend:{fe.file_path}:{fe.line} {fe.method} {fe.raw_url}",
                        f"route:{ep.file_path}:{ep.line} {ep.method} {ep.route_or_target} ({ep.name})",
                    ) + f.path_steps,
                    summary=(
                        f"Cross-language {f.category} ({f.cwe}): {fe.file_path}:{fe.line} calls "
                        f"{fe.method} {fe.raw_url} -> {ep.file_path}:{ep.line} {ep.name}() -> "
                        f"{f.file_path}:{f.line}"
                    ),
                    confidence=round(min(0.96, f.confidence + (0.04 if fe.has_dom_source_nearby else 0.0)), 2),
                ))

    return idx, fe_calls, be_entries, flows, ip_findings
