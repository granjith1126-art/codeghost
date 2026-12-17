"""Control Flow Graph (CFG) builder and reachability + predicate-guard analysis.

Supports:
- Python stdlib ``ast`` function bodies (exact AST CFGs: branches, loops, try/except/finally,
  with-statements, early returns, raise/break/continue, unreachable-code marking).
- Tree-sitter ASTs for JS, TS, TSX, Java, and Go (if/else, loops, try/catch/finally, switch,
  return/throw/break/continue, unreachable-code marking).
"""

from __future__ import annotations

import ast
import re
from collections import deque
from typing import Dict, List, Optional, Sequence, Set, Tuple

from codeghost_core.engine.ir import CFGBlock, CFGEdge, PredicateGuard


class _CFGBuilder:
    """Shared CFG graph construction and BFS reachability helper."""

    def __init__(self, start_line: int, end_line: int) -> None:
        self.blocks: List[CFGBlock] = []
        self.edges: List[CFGEdge] = []
        self.entry = self.new_block("entry", start_line, start_line)
        self.exit = self.new_block("exit", end_line, end_line)
        self._loop_stack: List[Tuple[int, int]] = []  # (continue_target, break_target)

    def new_block(self, kind: str, start_line: int, end_line: int = 0, branch_cond: str = "") -> CFGBlock:
        blk = CFGBlock(
            id=len(self.blocks),
            kind=kind,
            start_line=start_line,
            end_line=end_line or start_line,
            branch_cond=branch_cond,
        )
        self.blocks.append(blk)
        return blk

    def add_edge(self, src: int, dst: int, kind: str = "fallthrough", guard: str = "") -> None:
        if src == dst and kind == "fallthrough":
            return
        self.edges.append(CFGEdge(src=src, dst=dst, kind=kind, guard=guard))
        if dst not in self.blocks[src].succs:
            self.blocks[src].succs.append(dst)
        if src not in self.blocks[dst].preds:
            self.blocks[dst].preds.append(src)

    def finalize(self) -> Tuple[List[CFGBlock], List[CFGEdge], Set[int]]:
        """Mark reachable blocks via BFS from entry and collect strictly unreachable statement lines."""
        seen: Set[int] = set()
        q: deque[int] = deque([self.entry.id])
        while q:
            cur = q.popleft()
            if cur in seen:
                continue
            seen.add(cur)
            self.blocks[cur].reachable = True
            for nxt in self.blocks[cur].succs:
                if nxt not in seen:
                    q.append(nxt)

        reachable_lines: Set[int] = set()
        all_stmt_lines: Set[int] = set()
        for blk in self.blocks:
            for ln in blk.stmt_lines:
                all_stmt_lines.add(ln)
                if blk.reachable:
                    reachable_lines.add(ln)
        unreachable_lines = all_stmt_lines - reachable_lines
        return self.blocks, self.edges, unreachable_lines


# ---------------------------------------------------------------------------
# Predicate guard extractor (shared across Python AST and braced languages)
# ---------------------------------------------------------------------------

_PY_DIGIT_GUARD_RE = re.compile(r"^\s*(not\s+)?([A-Za-z_][A-Za-z0-9_.]*)\.(?:isdigit|isnumeric|isdecimal)\s*\(\s*\)\s*$")
_PY_ISINSTANCE_RE = re.compile(r"^\s*(not\s+)?isinstance\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*,\s*\(?\s*(int|float|bool|uuid\.UUID|UUID)\b")
_PY_ALLOWLIST_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_.]*)\s+(not\s+in|in)\s+([A-Za-z_][A-Za-z0-9_.]*|[\[{(\"'])")
_PY_FULLMATCH_RE = re.compile(r"^\s*(not\s+)?re\.(?:fullmatch|match)\s*\([^,]+,\s*([A-Za-z_][A-Za-z0-9_.]*)")
_JS_JAVA_NUM_GUARD_RE = re.compile(r"^\s*(!\s*)?(?:Number\.is(?:Finite|Integer|SafeInteger)|!isNaN|isFinite)\s*\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\)")
_REGEX_TEST_RE = re.compile(r"^\s*(!\s*)?/[\\^][^/]*\$/[a-z]*\.test\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\)")
_JAVA_CONTAINS_RE = re.compile(r"^\s*(!\s*)?([A-Za-z_][A-Za-z0-9_.]*)\.(?:contains|containsKey|includes|has)\s*\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\)")
_STARTSWITH_GUARD_RE = re.compile(
    r"^\s*(!\s*|not\s+)?([A-Za-z_$][A-Za-z0-9_$.]*(?:\([^)]*\))?(?:\.[A-Za-z_$][A-Za-z0-9_$.]*(?:\([^)]*\))?)*)\.(?:startswith|startsWith)\s*\(([^)]+)\)"
)
_STRINGS_PREFIX_CALL_RE = re.compile(r"^\s*(!\s*)?strings\.HasPrefix\s*\(\s*([^,]+)\s*,\s*([^)]+)\)")
_CANONICAL_PATH_HINT_RE = re.compile(
    r"\b(?:realpath|abspath|resolve|getCanonicalPath|normalize|toRealPath|Clean|Rel|commonpath|is_relative_to)\b"
)
_UNSAFE_ABS_PATH_ONLY_RE = re.compile(r"\bgetAbsolutePath\b")
_SSRF_ALLOWLIST_GUARD_RE = re.compile(
    r"""\b(?:urlparse\s*\(\s*([A-Za-z_]\w*)\s*\)\.(?:netloc|hostname|scheme)\s+(not\s+in|in)\b|"""
    r"""(?:ALLOWED_HOSTS|ALLOWED_DOMAINS|allowedHosts|allowlist|whitelist)\s*\.\s*(?:contains|includes|has)\s*\(\s*([A-Za-z_$][\w$.]*)(?:\.(?:getHost|hostname|host)\s*\(?\)?)?|"""
    r"""(!\s*)?(?:ipaddress\.|ip\.)?(?:is_private|is_loopback|is_link_local|is_multicast|IsPrivate|IsLoopback|isLoopbackAddress|isSiteLocalAddress)\b|"""
    r"""(!\s*|not\s+)?(?:is_safe_url|isSafeUrl|validate_url|validateUrl|checkUrl)\s*\(\s*([A-Za-z_$][\w$.]*))""",
    re.I,
)
_PATH_REL_CONTAINMENT_RE = re.compile(
    r"""^\s*(!\s*|not\s+)?(?:Path\s*\(\s*([A-Za-z_]\w*)\s*\)\.resolve\(\)\.is_relative_to|([A-Za-z_]\w*)(?:\.resolve\(\))?\.is_relative_to|os\.path\.commonpath\s*\(\s*\[[^,\]]*,\s*([A-Za-z_]\w*)|filepath\.Rel\s*\([^,]+,\s*([A-Za-z_]\w*))"""
)
_BASE_IDENT_RE = re.compile(r"([A-Za-z_$][A-Za-z0-9_$]*)$")


def parse_predicate_guards(cond_text: str, line: int) -> List[PredicateGuard]:
    """Extract security-relevant guards from a branch condition expression."""
    guards: List[PredicateGuard] = []
    cond = " ".join((cond_text or "").split())
    if not cond:
        return guards

    m = _PY_DIGIT_GUARD_RE.match(cond)
    if m:
        guards.append(PredicateGuard(
            var_name=m.group(2),
            guard_kind="numeric_check",
            negated=bool(m.group(1)),
            raw_condition=cond,
            line=line,
            neutralizes_cwes=("sqli", "cmdi", "xss", "path_traversal", "open_redirect", "ssrf", "ldap", "xpath"),
        ))

    m = _PY_ISINSTANCE_RE.match(cond)
    if m:
        guards.append(PredicateGuard(
            var_name=m.group(2),
            guard_kind="type_check",
            negated=bool(m.group(1)),
            raw_condition=cond,
            line=line,
            neutralizes_cwes=("sqli", "cmdi", "xss", "path_traversal", "open_redirect", "ssrf"),
        ))

    m = _PY_ALLOWLIST_RE.match(cond)
    if m:
        guards.append(PredicateGuard(
            var_name=m.group(1),
            guard_kind="allowlist_check",
            negated=(m.group(2) == "not in"),
            raw_condition=cond,
            line=line,
            neutralizes_cwes=("sqli", "cmdi", "xss", "path_traversal", "open_redirect", "ssrf", "ssti"),
        ))

    m = _PY_FULLMATCH_RE.match(cond)
    if m:
        guards.append(PredicateGuard(
            var_name=m.group(2),
            guard_kind="regex_check",
            negated=bool(m.group(1)),
            raw_condition=cond,
            line=line,
            neutralizes_cwes=("sqli", "cmdi", "path_traversal", "open_redirect", "ssrf", "log_injection"),
        ))

    m = _JS_JAVA_NUM_GUARD_RE.match(cond)
    if m:
        guards.append(PredicateGuard(
            var_name=m.group(2),
            guard_kind="numeric_check",
            negated=bool(m.group(1)),
            raw_condition=cond,
            line=line,
            neutralizes_cwes=("sqli", "cmdi", "xss", "path_traversal", "open_redirect", "ssrf"),
        ))

    m = _REGEX_TEST_RE.match(cond)
    if m:
        guards.append(PredicateGuard(
            var_name=m.group(2),
            guard_kind="regex_check",
            negated=bool(m.group(1)),
            raw_condition=cond,
            line=line,
            neutralizes_cwes=("sqli", "cmdi", "path_traversal", "open_redirect", "ssrf", "log_injection"),
        ))

    m = _JAVA_CONTAINS_RE.match(cond)
    if m:
        guards.append(PredicateGuard(
            var_name=m.group(3),
            guard_kind="allowlist_check",
            negated=bool(m.group(1)),
            raw_condition=cond,
            line=line,
            neutralizes_cwes=("sqli", "cmdi", "xss", "path_traversal", "open_redirect", "ssrf"),
        ))

    m = _STARTSWITH_GUARD_RE.match(cond)
    if m:
        neg, expr, prefix_arg = bool(m.group(1)), m.group(2), m.group(3)
        # Skip bypassable `file.getAbsolutePath().startsWith(base)` when not canonicalized
        if _UNSAFE_ABS_PATH_ONLY_RE.search(cond) and not _CANONICAL_PATH_HINT_RE.search(cond):
            pass
        else:
            inner_call = re.search(r"\b(?:realpath|abspath|resolve|getCanonicalPath|normalize|toRealPath|Clean)\s*\(\s*([A-Za-z_$][\w$.]*)", expr)
            ident_m = _BASE_IDENT_RE.search(expr.split("(")[0])
            var = inner_call.group(1) if inner_call else (ident_m.group(1) if ident_m else expr)
            # Trailing separator or canonical call prevents `/base_secret` sibling bypasses
            is_canon_path = bool(
                _CANONICAL_PATH_HINT_RE.search(cond)
                or re.search(r"""[/\\]['"]\s*$|\b(?:sep|separator)\b""", prefix_arg)
            )
            cwes = ("path_traversal", "open_redirect", "ssrf") if is_canon_path else ("open_redirect", "ssrf")
            guards.append(PredicateGuard(
                var_name=var,
                guard_kind="path_prefix",
                negated=neg,
                raw_condition=cond,
                line=line,
                neutralizes_cwes=cwes,
            ))

    m = _STRINGS_PREFIX_CALL_RE.match(cond)
    if m:
        neg, target_expr, prefix_arg = bool(m.group(1)), m.group(2).strip(), m.group(3).strip()
        inner_call = re.search(r"\b(?:Clean|Abs|Rel)\s*\(\s*([A-Za-z_][\w.]*)", target_expr)
        var = inner_call.group(1) if inner_call else target_expr
        has_canon = bool(_CANONICAL_PATH_HINT_RE.search(target_expr) or re.search(r"""[/\\]["']|\bPathSeparator\b""", prefix_arg))
        guards.append(PredicateGuard(
            var_name=var,
            guard_kind="path_prefix",
            negated=neg,
            raw_condition=cond,
            line=line,
            neutralizes_cwes=("path_traversal", "open_redirect", "ssrf") if has_canon else ("open_redirect", "ssrf"),
        ))

    m = _PATH_REL_CONTAINMENT_RE.match(cond)
    if m:
        var = m.group(2) or m.group(3) or m.group(4) or m.group(5) or ""
        if var:
            guards.append(PredicateGuard(
                var_name=var,
                guard_kind="canonical_containment",
                negated=bool(m.group(1)),
                raw_condition=cond,
                line=line,
                neutralizes_cwes=("path_traversal",),
            ))

    m = _SSRF_ALLOWLIST_GUARD_RE.search(cond)
    if m:
        if m.group(1):
            guards.append(PredicateGuard(
                var_name=m.group(1),
                guard_kind="ssrf_allowlist",
                negated=(m.group(2).lower() == "not in"),
                raw_condition=cond,
                line=line,
                neutralizes_cwes=("ssrf", "open_redirect"),
            ))
        elif m.group(3):
            v = m.group(3).split(".")[0]
            guards.append(PredicateGuard(
                var_name=v,
                guard_kind="ssrf_allowlist",
                negated=cond.lstrip().startswith("!"),
                raw_condition=cond,
                line=line,
                neutralizes_cwes=("ssrf", "open_redirect"),
            ))
        elif m.group(6):
            guards.append(PredicateGuard(
                var_name=m.group(6).split(".")[0],
                guard_kind="ssrf_validator",
                negated=bool(m.group(5)),
                raw_condition=cond,
                line=line,
                neutralizes_cwes=("ssrf", "open_redirect"),
            ))

    return guards


def _invert_guard(g: PredicateGuard) -> PredicateGuard:
    return PredicateGuard(
        var_name=g.var_name,
        guard_kind=g.guard_kind,
        negated=not g.negated,
        raw_condition=f"NOT({g.raw_condition})",
        line=g.line,
        neutralizes_cwes=g.neutralizes_cwes,
    )


# ---------------------------------------------------------------------------
# Python AST CFG builder
# ---------------------------------------------------------------------------

def _unparse_py(node: Optional[ast.AST]) -> str:
    if node is None:
        return ""
    try:
        return ast.unparse(node)
    except Exception:
        return ""


def _build_py_seq(
    builder: _CFGBuilder,
    stmts: Sequence[ast.stmt],
    incoming: List[Tuple[int, str]],
) -> List[Tuple[int, str]]:
    """Build CFG nodes for a Python statement list. Returns outgoing open tails [(block_id, edge_kind)]."""
    tails = list(incoming)
    cur_blk: Optional[CFGBlock] = None

    def flush_cur() -> None:
        nonlocal cur_blk, tails
        if cur_blk is not None:
            tails = [(cur_blk.id, "fallthrough")]
            cur_blk = None

    def ensure_blk(line: int, kind: str = "normal") -> CFGBlock:
        nonlocal cur_blk, tails
        if cur_blk is None:
            cur_blk = builder.new_block(kind, line, line)
            for src_id, ekind in tails:
                builder.add_edge(src_id, cur_blk.id, ekind)
            tails = []
        return cur_blk

    for stmt in stmts:
        ln = getattr(stmt, "lineno", 1)
        end_ln = getattr(stmt, "end_lineno", ln) or ln

        if isinstance(stmt, ast.If):
            flush_cur()
            cond_txt = _unparse_py(stmt.test)
            branch_blk = builder.new_block("branch", ln, ln, branch_cond=cond_txt)
            branch_blk.stmt_lines.append(ln)
            branch_blk.stmts.append(f"if {cond_txt}")
            for src_id, ekind in tails:
                builder.add_edge(src_id, branch_blk.id, ekind)

            raw_guards = parse_predicate_guards(cond_txt, ln)
            # True path gets positive guards (`not g.negated`)
            then_blk_start = len(builder.blocks)
            then_tails = _build_py_seq(builder, stmt.body, [(branch_blk.id, "true")])
            if then_blk_start < len(builder.blocks):
                for g in raw_guards:
                    if not g.negated:
                        builder.blocks[then_blk_start].guards_in.append(g)

            out_tails: List[Tuple[int, str]] = list(then_tails)
            if stmt.orelse:
                else_blk_start = len(builder.blocks)
                else_tails = _build_py_seq(builder, stmt.orelse, [(branch_blk.id, "false")])
                if else_blk_start < len(builder.blocks):
                    for g in raw_guards:
                        if g.negated:
                            builder.blocks[else_blk_start].guards_in.append(_invert_guard(g))
                out_tails.extend(else_tails)
            else:
                out_tails.append((branch_blk.id, "false"))

            # If the true branch terminated (e.g. `if not x.isdigit(): return`), any post-if fallthrough
            # only runs when the condition was FALSE -> propagate inverted negative guards!
            if not then_tails and out_tails:
                pos_guards = [_invert_guard(g) for g in raw_guards if g.negated]
                if pos_guards:
                    join = builder.new_block("normal", end_ln, end_ln)
                    join.guards_in.extend(pos_guards)
                    for src_id, ekind in out_tails:
                        builder.add_edge(src_id, join.id, ekind)
                    tails = [(join.id, "fallthrough")]
                    continue
            tails = out_tails

        elif isinstance(stmt, (ast.While, ast.For, ast.AsyncFor)):
            flush_cur()
            cond_txt = _unparse_py(stmt.test) if isinstance(stmt, ast.While) else _unparse_py(stmt.iter)
            loop_hdr = builder.new_block("loop", ln, ln, branch_cond=cond_txt)
            loop_hdr.stmt_lines.append(ln)
            loop_hdr.stmts.append(f"loop {cond_txt}")
            for src_id, ekind in tails:
                builder.add_edge(src_id, loop_hdr.id, ekind)

            after_loop = builder.new_block("normal", end_ln, end_ln)
            builder._loop_stack.append((loop_hdr.id, after_loop.id))
            body_tails = _build_py_seq(builder, stmt.body, [(loop_hdr.id, "true")])
            builder._loop_stack.pop()
            for src_id, ekind in body_tails:
                builder.add_edge(src_id, loop_hdr.id, "loop_back")

            if stmt.orelse:
                else_tails = _build_py_seq(builder, stmt.orelse, [(loop_hdr.id, "false")])
                for src_id, ekind in else_tails:
                    builder.add_edge(src_id, after_loop.id, ekind)
            else:
                builder.add_edge(loop_hdr.id, after_loop.id, "false")
            tails = [(after_loop.id, "fallthrough")] if after_loop.preds else []

        elif isinstance(stmt, ast.Try):
            flush_cur()
            try_entry = builder.new_block("try", ln, ln)
            for src_id, ekind in tails:
                builder.add_edge(src_id, try_entry.id, ekind)
            try_tails = _build_py_seq(builder, stmt.body, [(try_entry.id, "fallthrough")])

            all_tails: List[Tuple[int, str]] = list(try_tails)
            if stmt.orelse and try_tails:
                all_tails = _build_py_seq(builder, stmt.orelse, try_tails)

            for handler in stmt.handlers:
                h_ln = getattr(handler, "lineno", ln)
                h_blk = builder.new_block("except", h_ln, h_ln)
                builder.add_edge(try_entry.id, h_blk.id, "exception")
                all_tails.extend(_build_py_seq(builder, handler.body, [(h_blk.id, "fallthrough")]))

            if stmt.finalbody and all_tails:
                all_tails = _build_py_seq(builder, stmt.finalbody, all_tails)
            tails = all_tails

        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            blk = ensure_blk(ln)
            blk.end_line = max(blk.end_line, ln)
            blk.stmt_lines.append(ln)
            blk.stmts.append(_unparse_py(stmt).splitlines()[0][:120])
            flush_cur()
            tails = _build_py_seq(builder, stmt.body, tails)

        elif isinstance(stmt, (ast.Return, ast.Raise)):
            blk = ensure_blk(ln, kind="return")
            blk.end_line = max(blk.end_line, end_ln)
            blk.stmt_lines.extend(range(ln, end_ln + 1))
            blk.stmts.append(_unparse_py(stmt)[:120])
            builder.add_edge(blk.id, builder.exit.id, "return")
            cur_blk = None
            tails = []  # subsequent statements in this block sequence are unreachable!

        elif isinstance(stmt, (ast.Break, ast.Continue)):
            blk = ensure_blk(ln)
            blk.stmt_lines.append(ln)
            blk.stmts.append("break" if isinstance(stmt, ast.Break) else "continue")
            if builder._loop_stack:
                cont_id, brk_id = builder._loop_stack[-1]
                if isinstance(stmt, ast.Break):
                    builder.add_edge(blk.id, brk_id, "break")
                else:
                    builder.add_edge(blk.id, cont_id, "continue")
            cur_blk = None
            tails = []

        else:
            blk = ensure_blk(ln)
            blk.end_line = max(blk.end_line, end_ln)
            blk.stmt_lines.extend(range(ln, end_ln + 1))
            txt = _unparse_py(stmt).replace("\n", " ")[:120]
            if txt:
                blk.stmts.append(txt)

    flush_cur()
    return tails


def build_python_cfg(fn_node: ast.AST) -> Tuple[List[CFGBlock], List[CFGEdge], Set[int]]:
    """Build an intraprocedural CFG for a Python function AST node."""
    start = getattr(fn_node, "lineno", 1)
    end = getattr(fn_node, "end_lineno", start) or start
    builder = _CFGBuilder(start, end)
    body = getattr(fn_node, "body", [])
    tails = _build_py_seq(builder, body, [(builder.entry.id, "fallthrough")])
    for src_id, ekind in tails:
        builder.add_edge(src_id, builder.exit.id, ekind)
    return builder.finalize()


# ---------------------------------------------------------------------------
# Tree-sitter CFG builder for JS, TS, TSX, Java, Go
# ---------------------------------------------------------------------------

def _ts_text(node, src_bytes: bytes) -> str:
    if node is None:
        return ""
    return src_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def _ts_block_children(node) -> List:
    """Return executable statements inside a block / statement_list / compound node."""
    if node is None:
        return []
    t = node.type
    if t in ("statement_block", "block", "statement_list", "compound_statement"):
        out: List = []
        for c in node.children:
            if not c.is_named or c.type in ("comment", "line_comment", "block_comment"):
                continue
            if c.type == "statement_list":
                out.extend(_ts_block_children(c))
            else:
                out.append(c)
        return out
    return [node]


def _build_ts_seq(
    builder: _CFGBuilder,
    nodes: Sequence,
    src_bytes: bytes,
    incoming: List[Tuple[int, str]],
) -> List[Tuple[int, str]]:
    tails = list(incoming)
    cur_blk: Optional[CFGBlock] = None

    def flush_cur() -> None:
        nonlocal cur_blk, tails
        if cur_blk is not None:
            tails = [(cur_blk.id, "fallthrough")]
            cur_blk = None

    def ensure_blk(ln: int, kind: str = "normal") -> CFGBlock:
        nonlocal cur_blk, tails
        if cur_blk is None:
            cur_blk = builder.new_block(kind, ln, ln)
            for src_id, ekind in tails:
                builder.add_edge(src_id, cur_blk.id, ekind)
            tails = []
        return cur_blk

    for node in nodes:
        if not getattr(node, "is_named", True) or node.type in ("comment", "line_comment", "block_comment"):
            continue
        ntype = node.type
        ln = node.start_point[0] + 1
        end_ln = max(ln, node.end_point[0] + 1)

        if ntype == "if_statement":
            flush_cur()
            cond_node = node.child_by_field_name("condition")
            cond_txt = _ts_text(cond_node, src_bytes).strip()
            if cond_txt.startswith("(") and cond_txt.endswith(")"):
                cond_txt = cond_txt[1:-1].strip()
            branch_blk = builder.new_block("branch", ln, ln, branch_cond=cond_txt)
            branch_blk.stmt_lines.append(ln)
            branch_blk.stmts.append(f"if ({cond_txt[:90]})")
            for src_id, ekind in tails:
                builder.add_edge(src_id, branch_blk.id, ekind)

            raw_guards = parse_predicate_guards(cond_txt, ln)
            cons = node.child_by_field_name("consequence")
            then_idx = len(builder.blocks)
            then_tails = _build_ts_seq(builder, _ts_block_children(cons), src_bytes, [(branch_blk.id, "true")])
            if then_idx < len(builder.blocks):
                for g in raw_guards:
                    if not g.negated:
                        builder.blocks[then_idx].guards_in.append(g)

            alt = node.child_by_field_name("alternative")
            out_tails = list(then_tails)
            if alt is not None:
                # Java/JS alternative may be `else_clause` wrapping block/if_statement
                alt_stmts = [c for c in alt.children if c.is_named] if alt.type == "else_clause" else _ts_block_children(alt)
                if len(alt_stmts) == 1 and alt_stmts[0].type in ("statement_block", "block"):
                    alt_stmts = _ts_block_children(alt_stmts[0])
                else_idx = len(builder.blocks)
                else_tails = _build_ts_seq(builder, alt_stmts, src_bytes, [(branch_blk.id, "false")])
                if else_idx < len(builder.blocks):
                    for g in raw_guards:
                        if g.negated:
                            builder.blocks[else_idx].guards_in.append(_invert_guard(g))
                out_tails.extend(else_tails)
            else:
                out_tails.append((branch_blk.id, "false"))

            if not then_tails and out_tails:
                pos_guards = [_invert_guard(g) for g in raw_guards if g.negated]
                if pos_guards:
                    join = builder.new_block("normal", end_ln, end_ln)
                    join.guards_in.extend(pos_guards)
                    for src_id, ekind in out_tails:
                        builder.add_edge(src_id, join.id, ekind)
                    tails = [(join.id, "fallthrough")]
                    continue
            tails = out_tails

        elif ntype in ("for_statement", "for_in_statement", "while_statement", "do_statement", "enhanced_for_statement"):
            flush_cur()
            cond_node = node.child_by_field_name("condition") or node
            cond_txt = _ts_text(cond_node, src_bytes).splitlines()[0][:80]
            loop_hdr = builder.new_block("loop", ln, ln, branch_cond=cond_txt)
            loop_hdr.stmt_lines.append(ln)
            loop_hdr.stmts.append(f"loop {cond_txt[:80]}")
            for src_id, ekind in tails:
                builder.add_edge(src_id, loop_hdr.id, ekind)
            after_loop = builder.new_block("normal", end_ln, end_ln)
            body_node = node.child_by_field_name("body")
            builder._loop_stack.append((loop_hdr.id, after_loop.id))
            body_tails = _build_ts_seq(builder, _ts_block_children(body_node), src_bytes, [(loop_hdr.id, "true")])
            builder._loop_stack.pop()
            for src_id, ekind in body_tails:
                builder.add_edge(src_id, loop_hdr.id, "loop_back")
            builder.add_edge(loop_hdr.id, after_loop.id, "false")
            tails = [(after_loop.id, "fallthrough")] if after_loop.preds else []

        elif ntype in ("try_statement", "try_with_resources_statement"):
            flush_cur()
            try_entry = builder.new_block("try", ln, ln)
            for src_id, ekind in tails:
                builder.add_edge(src_id, try_entry.id, ekind)
            body_node = node.child_by_field_name("body")
            all_tails = _build_ts_seq(builder, _ts_block_children(body_node), src_bytes, [(try_entry.id, "fallthrough")])
            finalizer = None
            for ch in node.children:
                if ch.type in ("catch_clause",):
                    c_ln = ch.start_point[0] + 1
                    c_blk = builder.new_block("except", c_ln, c_ln)
                    builder.add_edge(try_entry.id, c_blk.id, "exception")
                    c_body = ch.child_by_field_name("body")
                    all_tails.extend(_build_ts_seq(builder, _ts_block_children(c_body), src_bytes, [(c_blk.id, "fallthrough")]))
                elif ch.type == "finally_clause":
                    finalizer = ch
            if finalizer is not None and all_tails:
                f_body = finalizer.child_by_field_name("body") or finalizer
                all_tails = _build_ts_seq(builder, _ts_block_children(f_body), src_bytes, all_tails)
            tails = all_tails

        elif ntype in ("return_statement", "throw_statement"):
            blk = ensure_blk(ln, kind="return")
            blk.end_line = max(blk.end_line, end_ln)
            blk.stmt_lines.extend(range(ln, end_ln + 1))
            blk.stmts.append(" ".join(_ts_text(node, src_bytes).split())[:120])
            builder.add_edge(blk.id, builder.exit.id, "return")
            cur_blk = None
            tails = []

        elif ntype in ("break_statement", "continue_statement"):
            blk = ensure_blk(ln)
            blk.stmt_lines.append(ln)
            blk.stmts.append(ntype)
            if builder._loop_stack:
                cont_id, brk_id = builder._loop_stack[-1]
                builder.add_edge(blk.id, brk_id if ntype == "break_statement" else cont_id, ntype.split("_")[0])
            cur_blk = None
            tails = []

        else:
            blk = ensure_blk(ln)
            blk.end_line = max(blk.end_line, end_ln)
            blk.stmt_lines.extend(range(ln, end_ln + 1))
            txt = " ".join(_ts_text(node, src_bytes).split())[:120]
            if txt:
                blk.stmts.append(txt)

    flush_cur()
    return tails


def build_ts_cfg(fn_node, src_bytes: bytes) -> Tuple[List[CFGBlock], List[CFGEdge], Set[int]]:
    """Build an intraprocedural CFG for a Tree-sitter function/method node."""
    start = fn_node.start_point[0] + 1
    end = max(start, fn_node.end_point[0] + 1)
    builder = _CFGBuilder(start, end)
    body = fn_node.child_by_field_name("body")
    if body is None:
        builder.add_edge(builder.entry.id, builder.exit.id, "fallthrough")
        return builder.finalize()
    tails = _build_ts_seq(builder, _ts_block_children(body), src_bytes, [(builder.entry.id, "fallthrough")])
    for src_id, ekind in tails:
        builder.add_edge(src_id, builder.exit.id, ekind)
    return builder.finalize()
