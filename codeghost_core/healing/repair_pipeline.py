"""Milestone 6: Safe Unified Autonomous Repair Pipeline.

Orchestrates:
1. Finding & root-cause evidence acquisition via Milestone 5 ``SecurityInvestigator``.
2. Multi-candidate patch synthesis:
   - Existing deterministic rewriters from ``findings_fix._rule_edit``
   - Additional M4 security rule deterministic rewriters
   - Optional local GGUF candidate generation (always flagged ``suggestion_only`` unless
     explicitly permitted and independently verified).
3. Patch-boundary, syntax, AST, re-scan, non-regression, and optional sandboxed test
   verification exclusively via the independent Milestone 7 ``VerificationEngine``.
4. Zero mutations to the original repository on disk.
"""

from __future__ import annotations

import difflib
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from codeghost_core.analysis.universal_scanner import classify_file_type
from codeghost_core.healing import findings_fix as _ff
from codeghost_core.investigation import InvestigationReport, SecurityInvestigator
from codeghost_core.verification import VerificationEngine, VerificationVerdict


@dataclass(frozen=True)
class CandidatePatch:
    source: str                # deterministic:<name> | model:<name>
    is_ai_generated: bool
    suggestion_only: bool
    after_text: str
    diff: str
    verification: VerificationVerdict


@dataclass(frozen=True)
class RepairReport:
    finding_id: str
    rule_id: str
    file_path: str
    line: int
    status: str                # VERIFIED_FIX | SUGGESTION_ONLY | REJECTED | UNFIXABLE | ABSTAINED
    requires_human_approval: bool
    original_untouched: bool
    patch_diff: str
    proposed_text: Optional[str]
    investigation: InvestigationReport
    winning_candidate: Optional[CandidatePatch] = None
    rejected_candidates: Tuple[CandidatePatch, ...] = ()
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _unified_diff(rel_path: str, before: str, after: str) -> str:
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
        )
    )


def _extra_security_rule_candidates(rel_path: str, file_type: str, text: str, line_no: int, rule_id: str) -> List[Tuple[str, str]]:
    """Deterministic scoped security patch candidates for M4 rules not covered by legacy findings_fix rules."""
    lines = text.splitlines()
    if line_no <= 0 or line_no > len(lines):
        return []
    idx = line_no - 1
    orig = lines[idx]
    candidates: List[Tuple[str, str]] = []

    if rule_id in ("TLS_VERIFICATION_DISABLED", "PY_TLS_VERIFY_OFF"):
        if "verify=False" in orig:
            new_l = re.sub(r"\bverify\s*=\s*False\b", "verify=True", orig)
            if new_l != orig:
                nl = list(lines); nl[idx] = new_l
                candidates.append(("deterministic:enable_tls_verify", "\n".join(nl) + ("\n" if text.endswith("\n") else "")))
        elif "rejectUnauthorized: false" in orig or "rejectUnauthorized:false" in orig:
            new_l = re.sub(r"rejectUnauthorized\s*:\s*false", "rejectUnauthorized: true", orig)
            nl = list(lines); nl[idx] = new_l
            candidates.append(("deterministic:enable_tls_verify_js", "\n".join(nl) + ("\n" if text.endswith("\n") else "")))
        elif "InsecureSkipVerify: true" in orig or "InsecureSkipVerify:true" in orig:
            new_l = re.sub(r"InsecureSkipVerify\s*:\s*true", "InsecureSkipVerify: false", orig)
            nl = list(lines); nl[idx] = new_l
            candidates.append(("deterministic:enable_tls_verify_go", "\n".join(nl) + ("\n" if text.endswith("\n") else "")))

    elif rule_id == "INSECURE_COOKIE_FLAGS":
        if "httpOnly: false" in orig or "secure: false" in orig:
            new_l = re.sub(r"httpOnly\s*:\s*false", "httpOnly: true", orig)
            new_l = re.sub(r"secure\s*:\s*false", "secure: true", new_l)
            if new_l != orig:
                nl = list(lines); nl[idx] = new_l
                candidates.append(("deterministic:harden_cookie_flags_js", "\n".join(nl) + ("\n" if text.endswith("\n") else "")))

    elif rule_id == "JWT_UNVERIFIED_DECODE" and file_type in ("javascript", "typescript", "tsx"):
        m = re.search(r"\b(jwt|jsonwebtoken)\.decode\s*\(([^,)]+)\)", orig)
        if m:
            lib = m.group(1)
            tok = m.group(2).strip()
            new_l = orig[:m.start()] + f"{lib}.verify({tok}, process.env.JWT_SECRET)" + orig[m.end():]
            nl = list(lines); nl[idx] = new_l
            candidates.append(("deterministic:jwt_verify_js", "\n".join(nl) + ("\n" if text.endswith("\n") else "")))

    elif rule_id == "TOCTOU_RACE_CONDITION" and "tempfile.mktemp(" in orig:
        new_l = orig.replace("tempfile.mktemp(", "tempfile.mkstemp(")
        nl = list(lines); nl[idx] = new_l
        candidates.append(("deterministic:tempfile_mkstemp", "\n".join(nl) + ("\n" if text.endswith("\n") else "")))

    return candidates


class AutonomousRepairPipeline:
    """Safe, sandboxed, verification-gated autonomous repair pipeline (M6)."""

    def __init__(
        self,
        *,
        investigator: Optional[SecurityInvestigator] = None,
        verifier: Optional[VerificationEngine] = None,
        use_local_model: bool = False,
        model: Any = None,
        allow_auto_apply_ai: bool = False,
    ) -> None:
        self.investigator = investigator or SecurityInvestigator()
        self.verifier = verifier or VerificationEngine()
        self.use_local_model = use_local_model
        self.model = model
        # AI-generated patches remain suggestion-only by default
        self.allow_auto_apply_ai = allow_auto_apply_ai

    def repair_finding(
        self,
        repo: Path,
        finding: Dict[str, Any] | Any,
        *,
        run_tests: bool = False,
        retriever: Any = None,
    ) -> RepairReport:
        root = Path(repo).resolve()
        if isinstance(finding, dict):
            f_dict = dict(finding)
        else:
            f_dict = {
                "rule_id": getattr(finding, "rule_id", "UNKNOWN"),
                "severity": getattr(finding, "severity", "warning"),
                "file_path": getattr(finding, "file_path", ""),
                "line": int(getattr(finding, "line", 0) or 0),
                "message": getattr(finding, "message", ""),
            }
        rel_path = str(f_dict.get("file_path", "")).replace("\\", "/")
        rule_id = str(f_dict.get("rule_id", "UNKNOWN"))
        line_no = int(f_dict.get("line", 0) or 0)
        fid = f"{rule_id}:{rel_path}:{line_no}"

        # Stage 1 & 2: Investigate root cause first
        inv = self.investigator.investigate(root, f_dict, retriever=retriever, use_local_model=self.use_local_model)
        if inv.status == "ABSTAINED_INSUFFICIENT_EVIDENCE":
            return RepairReport(
                finding_id=fid,
                rule_id=rule_id,
                file_path=rel_path,
                line=line_no,
                status="ABSTAINED",
                requires_human_approval=True,
                original_untouched=True,
                patch_diff="",
                proposed_text=None,
                investigation=inv,
                notes="Abstained before patching: insufficient verified evidence.",
            )

        target = (root / rel_path).resolve()
        before_text = target.read_text(encoding="utf-8", errors="replace")
        ftype = classify_file_type(rel_path)

        # Stage 3: Candidate generation (deterministic first; AI second if enabled & non-manual)
        raw_candidates: List[Tuple[str, bool, str]] = []  # (label, is_ai, after_text)

        # 3a. Legacy deterministic rules from findings_fix
        lines_no_nl = before_text.split("\n")
        if 1 <= line_no <= len(lines_no_nl):
            try:
                rname, edited_lines = _ff._rule_edit(lines_no_nl, line_no - 1, f_dict, ftype)
                if edited_lines is not None:
                    matched = _ff._match_eol(lines_no_nl, edited_lines)
                    raw_candidates.append((f"deterministic:{rname}", False, "\n".join(matched)))
            except Exception:
                pass

        # 3b. Additional M4 security rule deterministic patchers
        for label, after in _extra_security_rule_candidates(rel_path, ftype, before_text, line_no, rule_id):
            if after != before_text:
                raw_candidates.append((label, False, after))

        # 3c. Optional local model candidate generation (never for manual-only rules)
        if (self.model is not None or self.use_local_model) and rule_id not in getattr(_ff, "MANUAL_RULES", ()):
            try:
                from codeghost_core.healing import local_model
                mdl = self.model
                if mdl is None and local_model.resolve_model_path().is_file():
                    mdl = local_model.load_shared_model()
                if mdl is not None:
                    prompt = (
                        f"Fix {rule_id} at line {line_no} of {rel_path}: {f_dict.get('message', '')}\n\n"
                        f"```{ftype}\n{before_text}\n```\n"
                    )
                    reply = mdl.generate(prompt)
                    m_blk = re.search(r"```[A-Za-z0-9_+-]*\r?\n(.*?)```", reply, re.S)
                    suggestion = m_blk.group(1) if m_blk else reply
                    if suggestion.strip() and suggestion != before_text:
                        raw_candidates.append((f"model:{getattr(mdl, 'name', 'local')}", True, suggestion))
            except Exception:
                pass

        if not raw_candidates:
            return RepairReport(
                finding_id=fid,
                rule_id=rule_id,
                file_path=rel_path,
                line=line_no,
                status="UNFIXABLE",
                requires_human_approval=True,
                original_untouched=True,
                patch_diff="",
                proposed_text=None,
                investigation=inv,
                notes=_ff.guidance_for(rule_id),
            )

        # Stage 4-9: Independently verify every candidate inside isolated sandbox (original repo untouched)
        accepted: List[CandidatePatch] = []
        rejected: List[CandidatePatch] = []
        for label, is_ai, after_text in raw_candidates:
            verdict = self.verifier.verify_patch(
                file_path=rel_path,
                before_text=before_text,
                after_text=after_text,
                target_rule_id=rule_id,
                target_line=line_no,
                repo_root=root,
                run_tests=run_tests,
            )
            diff = _unified_diff(rel_path, before_text, after_text)
            cand = CandidatePatch(
                source=label,
                is_ai_generated=is_ai,
                suggestion_only=(is_ai and not self.allow_auto_apply_ai),
                after_text=after_text,
                diff=diff,
                verification=verdict,
            )
            if verdict.approved:
                accepted.append(cand)
            else:
                rejected.append(cand)

        if not accepted:
            return RepairReport(
                finding_id=fid,
                rule_id=rule_id,
                file_path=rel_path,
                line=line_no,
                status="REJECTED",
                requires_human_approval=True,
                original_untouched=True,
                patch_diff="",
                proposed_text=None,
                investigation=inv,
                rejected_candidates=tuple(rejected),
                notes="; ".join(rejected[0].verification.reasons) if rejected else "All candidate patches rejected by verification.",
            )

        # Prefer verified deterministic fix over verified AI suggestion
        winner = sorted(accepted, key=lambda c: (c.is_ai_generated, len(c.diff)))[0]
        if winner.suggestion_only:
            return RepairReport(
                finding_id=fid,
                rule_id=rule_id,
                file_path=rel_path,
                line=line_no,
                status="SUGGESTION_ONLY",
                requires_human_approval=True,
                original_untouched=True,
                patch_diff=winner.diff,
                proposed_text=winner.after_text,
                investigation=inv,
                winning_candidate=winner,
                rejected_candidates=tuple(rejected),
                notes="AI-generated candidate passed verification but stays suggestion-only pending human review.",
            )

        return RepairReport(
            finding_id=fid,
            rule_id=rule_id,
            file_path=rel_path,
            line=line_no,
            status="VERIFIED_FIX",
            requires_human_approval=False,
            original_untouched=True,
            patch_diff=winner.diff,
            proposed_text=winner.after_text,
            investigation=inv,
            winning_candidate=winner,
            rejected_candidates=tuple(rejected),
            notes=f"Candidate {winner.source} passed independent boundary, syntax, security re-scan, and non-regression checks.",
        )
