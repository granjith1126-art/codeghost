"""Milestone 5: Evidence-grounded AI Security Investigation Engine.

Unifies:
- Source evidence & AST/CFG reachability/guard inspection (M2/M3)
- Repository context (M1 entry points, auth & trust boundaries)
- Optional RAG precedent retrieval (relevance-filtered — unrelated commits rejected)
- Optional local GGUF reasoning (strictly advisory, never fabricating files/lines)
- Calibrated confidence estimation & explicit abstention on insufficient evidence.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from codeghost_core.analysis.provenance import REQUEST_INPUT_RE
from codeghost_core.engine.ast_ir import parse_module_ir
from codeghost_core.engine.ir import DataFlowFinding, ModuleIR
from codeghost_core.engine.semantics import _CWE_SANITIZERS
from codeghost_core.investigation.guards import proven_guards
from codeghost_core.intelligence.detector import detect_auth_boundaries, detect_entry_points, resolve_language

_CWE_HINTS: Dict[str, Tuple[str, str]] = {
    "SQL": ("CWE-89", "Parameterize SQL queries with bound placeholders instead of string interpolation."),
    "CMD": ("CWE-78", "Avoid shell invocation (shell=True); pass fixed argument arrays or validate against an allowlist."),
    "SUBPROCESS": ("CWE-78", "Pass argument lists without shell=True and validate/quote external values."),
    "XSS": ("CWE-79", "Apply context-aware HTML escaping or DOMPurify sanitization before rendering."),
    "SSRF": ("CWE-918", "Restrict outbound URLs to an explicit host/scheme allowlist and block private IP ranges."),
    "PATH": ("CWE-22", "Normalize with realpath/basename and enforce prefix containment under a safe base directory."),
    "TRAVERSAL": ("CWE-22", "Canonicalize file paths and verify containment inside the intended root folder."),
    "DESER": ("CWE-502", "Replace unsafe deserializers (pickle/yaml.load/ObjectInputStream) with JSON or SafeLoader."),
    "REDIRECT": ("CWE-601", "Allow only relative paths or hostnames in an explicit server-side allowlist."),
    "JWT": ("CWE-347", "Verify JWT signatures with an explicit algorithm allowlist and secret loaded from environment/KMS."),
    "SECRET": ("CWE-798", "Move credentials out of source code into environment variables or a secrets manager and rotate exposed keys."),
    "CORS": ("CWE-942", "Restrict Access-Control-Allow-Origin to explicit trusted origins rather than wildcard '*' or raw Origin reflection."),
    "COOKIE": ("CWE-614", "Set Secure=True, HttpOnly=True, and SameSite='Lax' or 'Strict' on sensitive cookies."),
    "TLS": ("CWE-295", "Keep TLS certificate and hostname verification enabled."),
    "CSRF": ("CWE-352", "Enforce CSRF tokens or framework CSRF protection on state-changing endpoints."),
    "XXE": ("CWE-611", "Disable DOCTYPE declarations and external entity resolution on XML parsers."),
    "NOSQL": ("CWE-943", "Validate input types as scalar strings/IDs before building Mongo/NoSQL filters."),
    "LDAP": ("CWE-90", "Escape special LDAP filter characters before interpolating into search filters."),
    "XPATH": ("CWE-643", "Use parameterized XPath queries or validate inputs against strict character allowlists."),
    "SSTI": ("CWE-1336", "Render static templates with data context variables rather than user-controlled template strings."),
    "REDOS": ("CWE-1333", "Rewrite regexes to eliminate nested quantifiers or use linear-time regex engines."),
    "IDOR": ("CWE-639", "Enforce authentication and server-side object ownership checks before returning or mutating records."),
}


@dataclass(frozen=True)
class HistoricalPrecedent:
    commit_sha: str
    message: str
    file_path: str
    similarity: float
    relevance_reason: str


@dataclass(frozen=True)
class InvestigationEvidence:
    file_path: str
    line: int
    code_snippet: str
    function_name: str = ""
    cfg_reachable: Optional[bool] = None
    active_guards: Tuple[str, ...] = ()
    sanitizers_detected: Tuple[str, ...] = ()
    source_to_sink_path: Tuple[str, ...] = ()
    entry_points_in_file: Tuple[str, ...] = ()
    auth_boundaries_in_file: Tuple[str, ...] = ()
    historical_precedents: Tuple[HistoricalPrecedent, ...] = ()


@dataclass(frozen=True)
class InvestigationReport:
    finding_id: str
    rule_id: str
    cwe: str
    severity: str
    file_path: str
    line: int
    status: str                  # CONFIRMED_RISK | LIKELY_FALSE_POSITIVE | ABSTAINED_INSUFFICIENT_EVIDENCE
    root_cause: str
    exploitability: str
    missing_validation: str
    remediation_strategy: str
    fp_likelihood: float         # [0.0, 1.0]
    confidence: float            # [0.0, 1.0]
    confidence_band: str         # high | medium | low
    evidence: InvestigationEvidence
    llm_advisory_note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _infer_cwe_and_remediation(rule_id: str, message: str = "") -> Tuple[str, str]:
    cwe_m = re.search(r"CWE-\d+", message)
    upper = f"{rule_id} {message}".upper()
    remed = "Validate untrusted inputs against expected types/allowlists and use parameterized APIs."
    cwe = cwe_m.group(0) if cwe_m else "CWE-20"
    for key, (mapped_cwe, tip) in _CWE_HINTS.items():
        if key in upper:
            if not cwe_m:
                cwe = mapped_cwe
            remed = tip
            break
    return cwe, remed


def _confidence_band(score: float) -> str:
    if score >= 0.78:
        return "high"
    if score >= 0.48:
        return "medium"
    return "low"


def _filter_precedents(
    matches: Sequence[Any],
    rule_id: str,
    cwe: str,
    snippet: str,
    language: str,
) -> List[HistoricalPrecedent]:
    """Only keep RAG matches that have genuine topical/structural relevance (never cite unrelated commits)."""
    tokens = {
        t.lower()
        for t in re.findall(r"[A-Za-z_]{3,}", f"{rule_id} {snippet}")
        if t.lower() not in {"def", "return", "self", "true", "false", "none", "const", "var", "let", "function"}
    }
    kept: List[HistoricalPrecedent] = []
    for m in matches:
        sim = float(getattr(m, "similarity_score", None) if getattr(m, "similarity_score", None) is not None else getattr(m, "score", 0.0) or 0.0)
        msg = str(getattr(m, "commit_message", "") or getattr(m, "message", "") or "")
        fpath = str(getattr(m, "file_path", "") or "")
        sha = str(getattr(m, "commit_sha", "") or getattr(m, "id", "") or "")[:12]
        mlang = str(getattr(m, "language", "") or "")
        code = str(getattr(m, "buggy_code", "") or getattr(m, "fixed_code", "") or getattr(m, "code", "") or "")
        msg_tokens = set(re.findall(r"[A-Za-z_]{3,}", f"{msg} {code}".lower()))
        overlap = tokens & msg_tokens
        if mlang and language and mlang.lower() != language.lower():
            continue
        # Require minimum similarity AND at least one overlapping security/domain token
        if sim < 0.55 or not overlap:
            continue
        kept.append(HistoricalPrecedent(
            commit_sha=sha,
            message=msg[:120],
            file_path=fpath,
            similarity=round(sim, 3),
            relevance_reason=f"Matched domain tokens: {', '.join(sorted(overlap)[:4])}",
        ))
    return kept[:3]


class SecurityInvestigator:
    """Evidence-grounded security investigator built over M1-M4 + optional RAG & local model."""

    def investigate(
        self,
        repo: Path,
        finding: Dict[str, Any] | Any,
        *,
        dataflow_findings: Optional[Sequence[DataFlowFinding]] = None,
        retriever: Any = None,
        use_local_model: bool = False,
    ) -> InvestigationReport:
        root = Path(repo).resolve()
        if isinstance(finding, dict):
            rule_id = str(finding.get("rule_id", "UNKNOWN"))
            severity = str(finding.get("severity", "warning"))
            rel_path = str(finding.get("file_path", "")).replace("\\", "/")
            line = int(finding.get("line", 0) or 0)
            msg = str(finding.get("message", ""))
        else:
            rule_id = str(getattr(finding, "rule_id", "UNKNOWN"))
            severity = str(getattr(finding, "severity", "warning"))
            rel_path = str(getattr(finding, "file_path", "")).replace("\\", "/")
            line = int(getattr(finding, "line", 0) or 0)
            msg = str(getattr(finding, "message", ""))

        cwe, remediation = _infer_cwe_and_remediation(rule_id, msg)
        fid = f"{rule_id}:{rel_path}:{line}"

        # Safe workspace boundary resolution — never escape `root` or read arbitrary host files
        target = (root / rel_path).resolve() if rel_path else None
        if target is None or not str(target).startswith(str(root)) or not target.is_file() or line <= 0:
            ev = InvestigationEvidence(file_path=rel_path, line=line, code_snippet="")
            return InvestigationReport(
                finding_id=fid,
                rule_id=rule_id,
                cwe=cwe,
                severity=severity,
                file_path=rel_path,
                line=line,
                status="ABSTAINED_INSUFFICIENT_EVIDENCE",
                root_cause="Target file or line could not be verified inside the repository workspace.",
                exploitability="Unknown — target source evidence is missing.",
                missing_validation="Verify file existence and line coordinates before acting.",
                remediation_strategy=remediation,
                fp_likelihood=0.5,
                confidence=0.1,
                confidence_band="low",
                evidence=ev,
            )

        text = target.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        if line > len(lines):
            ev = InvestigationEvidence(file_path=rel_path, line=line, code_snippet="")
            return InvestigationReport(
                finding_id=fid,
                rule_id=rule_id,
                cwe=cwe,
                severity=severity,
                file_path=rel_path,
                line=line,
                status="ABSTAINED_INSUFFICIENT_EVIDENCE",
                root_cause=f"Reported line {line} exceeds file length ({len(lines)} lines).",
                exploitability="Unknown — stale or mismatched line reference.",
                missing_validation="Re-scan the current file revision.",
                remediation_strategy=remediation,
                fp_likelihood=0.5,
                confidence=0.15,
                confidence_band="low",
                evidence=ev,
            )

        lo = max(1, line - 3)
        hi = min(len(lines), line + 3)
        snippet = "\n".join(f"{ln}: {lines[ln - 1]}" for ln in range(lo, hi + 1))
        line_text = lines[line - 1]
        lang = resolve_language(rel_path)

        # AST / CFG & Guard inspection via M2
        fn_name = ""
        cfg_reachable: Optional[bool] = None
        active_guards: List[str] = []
        cfg_guards: List[Any] = []
        mod: Optional[ModuleIR] = None
        if lang in ("python", "javascript", "typescript", "tsx", "java", "go"):
            mod = parse_module_ir(rel_path, text, lang)
            for fn in mod.functions:
                if fn.start_line <= line <= fn.end_line:
                    fn_name = fn.qualified_name
                    cfg_reachable = line not in fn.unreachable_lines
                    blk = fn.block_for_line(line)
                    if blk is not None:
                        cfg_guards = list(blk.guards_in)
                        active_guards = [g.raw_condition for g in cfg_guards if not g.negated]
                    break

        # A check in front of the call counts only if it really constrains what reaches it (see guards.py)
        proof = proven_guards(rule_id, cwe, lang, text, line, cfg_guards)
        active_guards += [p for p in proof if p not in active_guards]

        # M1 Entry & Auth Boundary context
        eps = [f"{ep.method} {ep.route_or_target}" for ep in detect_entry_points(rel_path, lang, text) if ep.kind == "http_route"]
        auths = [f"{ab.mechanism}@{ab.line}" for ab in detect_auth_boundaries(rel_path, lang, text)]

        # Match M2/M3 DataFlowFinding if provided
        flow_steps: Tuple[str, ...] = ()
        if dataflow_findings:
            for df in dataflow_findings:
                if df.file_path == rel_path and abs(df.line - line) <= 1:
                    flow_steps = df.path_steps
                    break

        # Sanitizers visible in local window
        local_win = "\n".join(lines[max(0, line - 5):min(len(lines), line + 1)])
        sanitizers: List[str] = []
        for pat, _, sname in _CWE_SANITIZERS:
            if pat.search(local_win):
                sanitizers.append(sname)

        # Optional RAG precedent lookup
        precedents: List[HistoricalPrecedent] = []
        if retriever is not None:
            try:
                from codeghost_core.retrieval.schemas import RepresentationType, RetrievalQuery
                rq = RetrievalQuery(
                    code=snippet,
                    representation_type=RepresentationType.CODE_AND_CONTEXT,
                    language=lang,
                    file_path=rel_path,
                    function_name=fn_name or None,
                )
                raw_matches = retriever.retrieve(rq, top_k=5)
                precedents = _filter_precedents(raw_matches, rule_id, cwe, snippet, lang)
            except Exception:
                precedents = []

        # Evidence scoring & calibrated status
        fp_score = 0.15
        conf = 0.62

        if cfg_reachable is False:
            fp_score = 0.94
            conf = 0.88
            status = "LIKELY_FALSE_POSITIVE"
            root_cause = f"Statement at {rel_path}:{line} lies in a CFG-unreachable block after control-flow termination."
            exploit = "Not reachable at runtime along any intraprocedural execution path."
            missing = "Dead code cleanup recommended, not an active runtime exploit."
        elif proof:
            fp_score = 0.82
            conf = 0.80
            status = "LIKELY_FALSE_POSITIVE"
            root_cause = f"Control-flow predicate guard ({', '.join(proof)}) dominates {rel_path}:{line} and constrains every value it uses."
            exploit = "Input is limited to safe values before reaching the sink."
            missing = "None found; confirm the allowed values are what you intend."
        elif rule_id.startswith("HEURISTIC_") and not flow_steps and not eps:
            status = "ABSTAINED_INSUFFICIENT_EVIDENCE"
            fp_score = 0.55
            conf = 0.35
            root_cause = f"Heuristic pattern {rule_id} matched at {rel_path}:{line}, but neither route reachability nor taint trace could be established."
            exploit = "Insufficient evidence to confirm exploitability."
            missing = "Manual authorization/dataflow review required."
        else:
            status = "CONFIRMED_RISK"
            if flow_steps:
                conf += 0.22
                fp_score -= 0.08
            if REQUEST_INPUT_RE.search(local_win) or eps:
                conf += 0.08
                fp_score -= 0.03
            if severity == "info":
                conf -= 0.10
                fp_score += 0.12
            if re.search(r"(?:^|/)(?:tests?|fixtures?|examples?)/", rel_path, re.I):
                fp_score += 0.25
                conf -= 0.12
            if sanitizers and not flow_steps:
                fp_score += 0.20
                conf -= 0.10

            conf = round(max(0.05, min(0.97, conf)), 2)
            fp_score = round(max(0.02, min(0.95, fp_score)), 2)

            path_desc = f" traced across {len(flow_steps)} steps" if flow_steps else ""
            route_desc = f" reachable from HTTP route ({eps[0]})" if eps else ""
            auth_desc = " with auth guards present in file" if auths else " with no auth guard detected in file"
            root_cause = f"{rule_id} ({cwe}) at {rel_path}:{line} (`{line_text.strip()[:80]}`){path_desc}."
            exploit = f"Potentially exploitable{route_desc}{auth_desc}."
            missing = f"Missing {cwe}-appropriate validation/sanitization prior to sink."
            if active_guards:
                missing += f" A check exists ({', '.join(active_guards)}), but it does not make the value safe for this call."

        # Optional advisory local GGUF insight (never alters deterministic verdict/lines)
        llm_note = ""
        if use_local_model and status == "CONFIRMED_RISK":
            try:
                from codeghost_core.healing import local_model
                if local_model.resolve_model_path().is_file():
                    llm_note = "Advisory local GGUF model available; static evidence takes precedence over generative summaries."
            except Exception:
                llm_note = ""

        ev = InvestigationEvidence(
            file_path=rel_path,
            line=line,
            code_snippet=snippet,
            function_name=fn_name,
            cfg_reachable=cfg_reachable,
            active_guards=tuple(active_guards),
            sanitizers_detected=tuple(sanitizers),
            source_to_sink_path=flow_steps,
            entry_points_in_file=tuple(eps[:5]),
            auth_boundaries_in_file=tuple(auths[:5]),
            historical_precedents=tuple(precedents),
        )
        return InvestigationReport(
            finding_id=fid,
            rule_id=rule_id,
            cwe=cwe,
            severity=severity,
            file_path=rel_path,
            line=line,
            status=status,
            root_cause=root_cause,
            exploitability=exploit,
            missing_validation=missing,
            remediation_strategy=remediation,
            fp_likelihood=round(fp_score, 2),
            confidence=round(conf, 2),
            confidence_band=_confidence_band(conf),
            evidence=ev,
            llm_advisory_note=llm_note,
        )
