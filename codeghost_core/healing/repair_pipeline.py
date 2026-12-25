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

import ast
import difflib
import re
import shlex
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from codeghost_core.analysis.universal_scanner import classify_file_type
from codeghost_core.healing import findings_fix as _ff
from codeghost_core.healing.yaml_use import is_yaml_load, needs_full_loader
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
    quality_score: float = 0.0


def score_candidate_patch(cand_source: str, is_ai: bool, diff: str, verdict: VerificationVerdict) -> float:
    """Compute a [0.0, 1.0] quality score prioritizing verified, localized, regression-free patches."""
    if not verdict.approved:
        return 0.0
    score = 1.0
    changed_count = max(1, len(verdict.changed_lines))
    score -= min(0.25, max(0, changed_count - 1) * 0.02)
    if is_ai:
        score -= 0.22
    if verdict.tests_ok is True:
        score = min(1.0, score + 0.05)
    return round(max(0.05, min(1.0, score)), 3)


# Rewrites that keep what the program does for valid input. Everything else (another parser, another function, a stricter
# setting) can change results, so a person must agree to it even when the tests pass: tests may not cover that line.
_KEEPS_BEHAVIOUR = {"deterministic:ast_mutable_default_none", "deterministic:ast_sql_parameterize", "deterministic:py_sql_format"}


@dataclass(frozen=True)
class RepairReport:
    finding_id: str
    rule_id: str
    file_path: str
    line: int
    status: str                # VERIFIED_FIX (the project's tests ran and pass) | SUGGESTION_ONLY | REJECTED | UNFIXABLE | ABSTAINED
    requires_human_approval: bool
    original_untouched: bool
    patch_diff: str
    proposed_text: Optional[str]
    investigation: InvestigationReport
    winning_candidate: Optional[CandidatePatch] = None
    rejected_candidates: Tuple[CandidatePatch, ...] = ()
    notes: str = ""
    verification_state: str = "unverified"     # verified | partially_verified (finding gone, tests did not run) | unverified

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


def _extra_security_rule_candidates(rel_path: str, file_type: str, text: str, line_no: int, rule_id: str,
                                    repo_root: Optional[Path] = None) -> List[Tuple[str, str]]:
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

    elif rule_id == "XXE_UNPROTECTED_PARSER":
        if file_type == "java" and "DocumentBuilderFactory.newInstance()" in orig and "disallow-doctype-decl" not in text:
            m_var = re.search(r"([A-Za-z_]\w*)\s*=\s*DocumentBuilderFactory\.newInstance\(\)", orig)
            if m_var:
                indent = orig[: len(orig) - len(orig.lstrip())]
                nl = list(lines)
                nl.insert(idx + 1, f'{indent}{m_var.group(1)}.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);')
                candidates.append(("deterministic:java_xxe_disallow_doctype", "\n".join(nl) + ("\n" if text.endswith("\n") else "")))
        elif file_type == "python":
            candidates.extend(_ast_python_xxe_candidates(text, line_no))

    if file_type == "python":
        candidates.extend(_ast_python_repair_candidates(text, line_no, rule_id, repo_root=repo_root))

    return candidates


def _ensure_python_import(text: str, module_name: str) -> str:
    if re.search(rf"^\s*(?:import\s+{re.escape(module_name)}\b|from\s+{re.escape(module_name)}\s+import\b)", text, re.M):
        return text
    lines = text.splitlines(keepends=True)
    ins_at = 0
    for idx, ln in enumerate(lines):
        s = ln.strip()
        if idx == 0 and s.startswith("#!"):
            ins_at = idx + 1
            continue
        if s.startswith(("import ", "from ")):
            ins_at = idx
            break
        if s and not s.startswith(("#", '"""', "'''")):
            ins_at = idx
            break
    eol = "\r\n" if "\r\n" in text else "\n"
    lines.insert(ins_at, f"import {module_name}{eol}")
    return "".join(lines)


def _line_col_to_offset(text: str, line: int, col: int) -> int:
    pos = 0
    for cur, ln in enumerate(text.splitlines(keepends=True), 1):
        if cur == line:
            return pos + col
        pos += len(ln)
    return len(text)


def _ast_python_xxe_candidates(text: str, line_no: int) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    if "defusedxml" not in text and re.search(r"\bxml\.(?:etree\.ElementTree|dom\.minidom|sax)\b", text):
        replaced = re.sub(r"\bfrom\s+xml\.(etree|dom|sax)\s+import\b", r"from defusedxml.\1 import", text)
        replaced = re.sub(r"\bimport\s+xml\.etree\.ElementTree\s+as\b", "import defusedxml.ElementTree as", replaced)
        if replaced != text:
            out.append(("deterministic:py_defusedxml", replaced))
    return out


def _ast_python_repair_candidates(text: str, line_no: int, rule_id: str, repo_root: Optional[Path] = None) -> List[Tuple[str, str]]:
    """General AST-based deterministic repairs preserving semantics on Python code."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    out: List[Tuple[str, str]] = []

    if rule_id == "TOCTOU_RACE_CONDITION":
        # mktemp returns a path; mkstemp returns (handle, path), so swapping the name alone breaks every caller.
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and node.lineno == line_no and ast.unparse(node.func) == "tempfile.mktemp" and len(node.args) <= 3 \
                    and not any(isinstance(a, ast.Starred) for a in node.args) and all(k.arg for k in node.keywords):
                args = [f"{n}={ast.unparse(a)}" for n, a in zip(("suffix", "prefix", "dir"), node.args)] + \
                    [f"{k.arg}={ast.unparse(k.value)}" for k in node.keywords] + ["delete=False"]
                s_off = _line_col_to_offset(text, node.lineno, node.col_offset)
                e_off = _line_col_to_offset(text, node.end_lineno, node.end_col_offset)
                out.append(("deterministic:named_temporary_file", text[:s_off] + f"tempfile.NamedTemporaryFile({', '.join(args)}).name" + text[e_off:]))
                break

    elif rule_id == "MUTABLE_DEFAULT_ARG":
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            pos_defaults = list(node.args.defaults)
            pos_args = list(node.args.posonlyargs) + list(node.args.args)
            offset = len(pos_args) - len(pos_defaults)
            pairs: List[Tuple[str, ast.AST]] = []
            for idx, d in enumerate(pos_defaults):
                arg = pos_args[offset + idx]
                if isinstance(d, (ast.List, ast.Dict, ast.Set)) or (isinstance(d, ast.Call) and getattr(d.func, "id", "") == "set" and not d.args):
                    if node.lineno <= line_no <= getattr(node, "end_lineno", node.lineno):
                        pairs.append((arg.arg, d))
            for kw_arg, d in zip(node.args.kwonlyargs, node.args.kw_defaults):
                if d is not None and (isinstance(d, (ast.List, ast.Dict, ast.Set)) or (isinstance(d, ast.Call) and getattr(d.func, "id", "") == "set" and not d.args)):
                    if node.lineno <= line_no <= getattr(node, "end_lineno", node.lineno):
                        pairs.append((kw_arg.arg, d))
            if not pairs:
                continue

            # Replace defaults from right to left using exact AST spans
            patched = text
            inits: List[Tuple[str, str]] = []
            spans = []
            for name, dnode in pairs:
                s_off = _line_col_to_offset(text, dnode.lineno, dnode.col_offset)
                e_off = _line_col_to_offset(text, dnode.end_lineno, dnode.end_col_offset)
                spans.append((s_off, e_off, name, text[s_off:e_off]))
            spans.sort(key=lambda x: -x[0])
            for s_off, e_off, name, orig_def in spans:
                patched = patched[:s_off] + "None" + patched[e_off:]
                inits.append((name, orig_def))
            inits.reverse()

            # Re-parse to insert initialization guards cleanly at top of function body (after docstring if any)
            p_tree = ast.parse(patched)
            target_fn = next(
                (n for n in ast.walk(p_tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == node.name and n.lineno == node.lineno),
                None,
            )
            if target_fn and target_fn.body:
                first_stmt = target_fn.body[0]
                if isinstance(first_stmt, ast.Expr) and isinstance(first_stmt.value, ast.Constant) and isinstance(first_stmt.value.value, str) and len(target_fn.body) > 1:
                    ins_line = target_fn.body[1].lineno
                    indent_col = target_fn.body[1].col_offset
                elif isinstance(first_stmt, ast.Expr) and isinstance(first_stmt.value, ast.Constant) and isinstance(first_stmt.value.value, str):
                    ins_line = getattr(first_stmt, "end_lineno", first_stmt.lineno) + 1
                    indent_col = first_stmt.col_offset
                else:
                    ins_line = first_stmt.lineno
                    indent_col = first_stmt.col_offset
                p_lines = patched.splitlines(keepends=True)
                eol = "\r\n" if "\r\n" in patched else "\n"
                indent = " " * indent_col
                guard_lines = [f"{indent}if {nm} is None:{eol}{indent}    {nm} = {val}{eol}" for nm, val in inits]
                idx_ins = min(len(p_lines), max(0, ins_line - 1))
                p_lines[idx_ins:idx_ins] = guard_lines
                out.append(("deterministic:ast_mutable_default_none", "".join(p_lines)))
            break

    elif rule_id == "UNGUARDED_DIVISION":
        target_op: Optional[ast.BinOp] = None
        for node in ast.walk(tree):
            if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)) and node.lineno == line_no:
                target_op = node
                break
        if target_op is not None and hasattr(target_op, "end_lineno"):
            s_off = _line_col_to_offset(text, target_op.lineno, target_op.col_offset)
            e_off = _line_col_to_offset(text, target_op.end_lineno, target_op.end_col_offset)
            r_s = _line_col_to_offset(text, target_op.right.lineno, target_op.right.col_offset)
            r_e = _line_col_to_offset(text, target_op.right.end_lineno, target_op.right.end_col_offset)
            expr_src = text[s_off:e_off]
            denom_src = text[r_s:r_e]
            fallback = "0.0" if isinstance(target_op.op, ast.Div) else "0"
            guarded = f"({expr_src} if {denom_src} else {fallback})"
            out.append(("deterministic:ast_zero_div_guard", text[:s_off] + guarded + text[e_off:]))

    elif rule_id in ("DANGEROUS_EVAL_EXEC", "TAINT_CODE_INJECTION"):
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and node.lineno == line_no and isinstance(node.func, ast.Name) and node.func.id == "eval":
                f_s = _line_col_to_offset(text, node.func.lineno, node.func.col_offset)
                f_e = _line_col_to_offset(text, node.func.end_lineno, node.func.end_col_offset)
                patched = text[:f_s] + "ast.literal_eval" + text[f_e:]
                out.append(("deterministic:ast_literal_eval", _ensure_python_import(patched, "ast")))
                break

    elif rule_id in ("UNSAFE_DESERIALIZATION", "TAINT_DESERIALIZATION"):
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or node.lineno != line_no:
                continue
            q = ast.unparse(node.func)
            if q in ("pickle.loads", "pickle.load", "marshal.loads", "marshal.load"):
                f_s = _line_col_to_offset(text, node.func.lineno, node.func.col_offset)
                f_e = _line_col_to_offset(text, node.func.end_lineno, node.func.end_col_offset)
                fn_rep = "json.loads" if q.endswith("s") else "json.load"
                patched = text[:f_s] + fn_rep + text[f_e:]
                out.append(("deterministic:deser_json", _ensure_python_import(patched, "json")))
                break
            if q in ("yaml.load", "yaml.unsafe_load"):
                args_str = ast.unparse(node.args[0]) if node.args else ""
                if args_str:
                    s_off = _line_col_to_offset(text, node.lineno, node.col_offset)
                    e_off = _line_col_to_offset(text, node.end_lineno, node.end_col_offset)
                    out.append(("deterministic:yaml_safe_load", text[:s_off] + f"yaml.safe_load({args_str})" + text[e_off:]))
                    break

    elif rule_id in ("SUBPROCESS_SHELL_TRUE", "TAINT_COMMAND_INJECTION"):
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or node.lineno != line_no:
                continue
            q = ast.unparse(node.func)
            if not q.startswith("subprocess.") or not any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in node.keywords):
                continue
            if not node.args:
                continue
            arg0 = node.args[0]
            kept_kws = [f"{kw.arg}={ast.unparse(kw.value)}" for kw in node.keywords if kw.arg != "shell"]
            new_arg0: Optional[str] = None
            need_shlex = False
            if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                parts = shlex.split(arg0.value)
                new_arg0 = repr(parts)
            elif isinstance(arg0, ast.JoinedStr):
                items: List[str] = []
                ok_split = True
                for val in arg0.values:
                    if isinstance(val, ast.Constant) and isinstance(val.value, str):
                        try:
                            toks = shlex.split(val.value)
                        except ValueError:
                            toks = val.value.split()
                        items.extend(repr(tok) for tok in toks if tok)
                    elif isinstance(val, ast.FormattedValue):
                        # Strip redundant shlex.quote(x) -> x when switching away from shell=True
                        inner = val.value
                        if isinstance(inner, ast.Call) and ast.unparse(inner.func).endswith("quote") and inner.args:
                            items.append(f"str({ast.unparse(inner.args[0])})")
                        else:
                            items.append(f"str({ast.unparse(inner)})")
                    else:
                        ok_split = False
                if ok_split and items:
                    new_arg0 = "[" + ", ".join(items) + "]"
            elif isinstance(arg0, ast.BinOp) and isinstance(arg0.op, ast.Add) and isinstance(arg0.left, ast.Constant) and isinstance(arg0.left.value, str):
                parts = [repr(t) for t in arg0.left.value.split() if t]
                parts.append(f"str({ast.unparse(arg0.right)})")
                new_arg0 = "[" + ", ".join(parts) + "]"
            elif isinstance(arg0, ast.Name):
                new_arg0 = f"shlex.split({arg0.id})"
                need_shlex = True
            if new_arg0:
                s_off = _line_col_to_offset(text, node.lineno, node.col_offset)
                e_off = _line_col_to_offset(text, node.end_lineno, node.end_col_offset)
                all_args = [new_arg0] + [ast.unparse(a) for a in node.args[1:]] + kept_kws
                patched = text[:s_off] + f"{q}({', '.join(all_args)})" + text[e_off:]
                if need_shlex:
                    patched = _ensure_python_import(patched, "shlex")
                out.append(("deterministic:subprocess_no_shell", patched))
                break

    elif rule_id in ("PY_SQL_FORMAT", "TAINT_SQL_INJECTION"):
        # Driver-aware: '?' for sqlite3, '%s' for psycopg2/pymysql/...; abstains when the driver is unknown or a value
        # cannot become a parameter (identifiers, IN lists). Quoted literals such as LIKE '%{n}%' move into the value.
        from codeghost_core.healing.sql_params import detect_repo_paramstyle, parameterize_call
        repo_style = detect_repo_paramstyle(repo_root) if repo_root is not None else None
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or node.lineno != line_no or not node.args:
                continue
            replacement = parameterize_call(text, node, repo_style)
            if replacement is None:
                continue
            s_off = _line_col_to_offset(text, node.lineno, node.col_offset)
            e_off = _line_col_to_offset(text, node.end_lineno, node.end_col_offset)
            out.append(("deterministic:ast_sql_parameterize", text[:s_off] + replacement + text[e_off:]))
            break

    elif rule_id in ("TAINT_XSS", "DJANGO_MARK_SAFE"):
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and node.lineno == line_no and ast.unparse(node.func).rsplit(".", 1)[-1] == "mark_safe" and node.args:
                arg0 = node.args[0]
                s_off = _line_col_to_offset(text, node.lineno, node.col_offset)
                e_off = _line_col_to_offset(text, node.end_lineno, node.end_col_offset)
                patched = text[:s_off] + f"html.escape(str({ast.unparse(arg0)}))" + text[e_off:]
                out.append(("deterministic:ast_html_escape_mark_safe", _ensure_python_import(patched, "html")))
                break
            if isinstance(node, ast.JoinedStr) and node.lineno == line_no:
                new_parts: List[str] = []
                changed_xss = False
                for part in node.values:
                    if isinstance(part, ast.Constant) and isinstance(part.value, str):
                        new_parts.append(part.value)
                    elif isinstance(part, ast.FormattedValue):
                        new_parts.append(f"{{html.escape(str({ast.unparse(part.value)}))}}")
                        changed_xss = True
                if changed_xss:
                    s_off = _line_col_to_offset(text, node.lineno, node.col_offset)
                    e_off = _line_col_to_offset(text, node.end_lineno, node.end_col_offset)
                    patched = text[:s_off] + 'f"' + "".join(new_parts).replace('"', '\\"') + '"' + text[e_off:]
                    out.append(("deterministic:ast_html_escape_fstring", _ensure_python_import(patched, "html")))
                    break

    elif rule_id in ("PY_WEAK_HASH", "WEAK_HASH"):
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and node.lineno == line_no:
                q = ast.unparse(node.func)
                if q in ("hashlib.md5", "hashlib.sha1"):
                    s_off = _line_col_to_offset(text, node.func.lineno, node.func.col_offset)
                    e_off = _line_col_to_offset(text, node.func.end_lineno, node.func.end_col_offset)
                    out.append(("deterministic:ast_sha256", text[:s_off] + "hashlib.sha256" + text[e_off:]))
                    break

    elif rule_id == "PY_WEAK_RANDOM":
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and node.lineno == line_no:
                q = ast.unparse(node.func)
                if q in ("random.choice", "random.getrandbits", "random.randbelow"):
                    rep = "secrets.randbits" if q == "random.getrandbits" else f"secrets.{q.split('.')[-1]}"
                    s_off = _line_col_to_offset(text, node.func.lineno, node.func.col_offset)
                    e_off = _line_col_to_offset(text, node.func.end_lineno, node.func.end_col_offset)
                    out.append(("deterministic:ast_secrets", _ensure_python_import(text[:s_off] + rep + text[e_off:], "secrets")))
                    break

    elif rule_id == "CONFIG_DEBUG_MODE":
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and node.lineno == line_no:
                for kw in node.keywords:
                    if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        s_off = _line_col_to_offset(text, kw.value.lineno, kw.value.col_offset)
                        e_off = _line_col_to_offset(text, kw.value.end_lineno, kw.value.end_col_offset)
                        out.append(("deterministic:ast_debug_false", text[:s_off] + "False" + text[e_off:]))
                        break

    elif rule_id == "TAINT_PATH_TRAVERSAL":
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and node.lineno == line_no and ast.unparse(node.func) == "os.path.join" and len(node.args) >= 2:
                last = node.args[-1]
                s_off = _line_col_to_offset(text, last.lineno, last.col_offset)
                e_off = _line_col_to_offset(text, last.end_lineno, last.end_col_offset)
                patched = text[:s_off] + f"os.path.basename({ast.unparse(last)})" + text[e_off:]
                out.append(("deterministic:ast_path_basename", _ensure_python_import(patched, "os")))
                break

    return out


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
        sandbox: Optional[str] = None,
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
                from codeghost_core.healing.sql_params import detect_repo_paramstyle
                rname, edited_lines = _ff._rule_edit(lines_no_nl, line_no - 1,
                                                     {**f_dict, "_sql_paramstyle": detect_repo_paramstyle(root)}, ftype)
                if edited_lines is not None:
                    matched = _ff._match_eol(lines_no_nl, edited_lines)
                    raw_candidates.append((f"deterministic:{rname}", False, "\n".join(matched)))
            except Exception:
                pass

        # 3b. Additional M4 security rule deterministic patchers
        for label, after in _extra_security_rule_candidates(rel_path, ftype, before_text, line_no, rule_id, repo_root=root):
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

        notes = _ff.guidance_for(rule_id)
        if 1 <= line_no <= len(lines_no_nl) and is_yaml_load(rule_id, lines_no_nl[line_no - 1]):
            python_yaml = needs_full_loader(root)
            if python_yaml:                      # safe_load would refuse the YAML this repository writes itself
                raw_candidates = []
                notes = f"Left to a person: the repository uses Python-specific YAML ({python_yaml}), which yaml.safe_load refuses."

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
                notes=notes,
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
                sandbox=sandbox,
            )
            diff = _unified_diff(rel_path, before_text, after_text)
            cand = CandidatePatch(
                source=label,
                is_ai_generated=is_ai,
                suggestion_only=(is_ai and not self.allow_auto_apply_ai),
                after_text=after_text,
                diff=diff,
                verification=verdict,
                quality_score=score_candidate_patch(label, is_ai, diff, verdict),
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

        # Select verified patch with highest quality_score (breaking ties by shortest diff)
        winner = sorted(accepted, key=lambda c: (-c.quality_score, c.is_ai_generated, len(c.diff)))[0]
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
                verification_state="verified" if winner.verification.tests_ok else "partially_verified",
            )
        tested = winner.verification.tests_ok is True
        if not tested:
            why = next((r for r in winner.verification.reasons if "test" in r), "The project's tests were not run.")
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
                notes=(f"Candidate {winner.source} removes the finding and adds no new one, but no test confirmed that the program still works. {why}"
                       + ("" if winner.source in _KEEPS_BEHAVIOUR else " It can change what the code does: check the callers before using it.")),
                verification_state="partially_verified",
            )

        return RepairReport(
            finding_id=fid,
            rule_id=rule_id,
            file_path=rel_path,
            line=line_no,
            status="VERIFIED_FIX",
            requires_human_approval=winner.is_ai_generated or winner.source not in _KEEPS_BEHAVIOUR,
            original_untouched=True,
            patch_diff=winner.diff,
            proposed_text=winner.after_text,
            investigation=inv,
            winning_candidate=winner,
            rejected_candidates=tuple(rejected),
            notes=f"Candidate {winner.source} passed independent boundary, syntax, security re-scan, and non-regression checks, and the project's tests pass."
                  + ("" if winner.source in _KEEPS_BEHAVIOUR else " It can change what the code does in cases the tests do not cover, so review it."),
            verification_state="verified",
        )
