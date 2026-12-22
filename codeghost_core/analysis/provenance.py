"""Shared statement-level and variable provenance helpers across languages.

Line-by-line regex rules miss multi-line calls, helper variables (``sql = ...; db.Query(sql)``),
method parameters flowing into queries/HTML sinks, and safe constants/sanitizers spanning lines.
This module provides:

1. ``strip_and_mask``: comment-stripped and string-masked views of source text preserving exact
   character offsets and 1-based line numbers (with ``${...}`` template expressions kept active
   for JavaScript/TypeScript).
2. ``find_calls`` / ``split_args``: balanced call extraction across multi-line calls and chains.
3. ``extract_braced_scopes`` / ``analyze_braced_expr``: scope-aware backwards variable and
   parameter provenance for braced languages (Java, JS/TS, Go, PHP).
4. Python AST provenance helpers (``py_find_sql_issues``, ``py_expr_provenance``) that resolve
   multi-line strings and local variables cleanly and recognize bound parameters and numeric casts.
"""

from __future__ import annotations

import ast
import bisect
import re
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

SQL_KEYWORD_RE = re.compile(
    r"\b(?:select|insert\s+into|update\b[^;]*\bset|delete\s+from|drop\s+(?:table|database)|"
    r"create\s+table|alter\s+table|where|from\s+[A-Za-z_]|union\s+(?:all\s+)?select|into\s+[A-Za-z_])\b",
    re.I,
)

REQUEST_INPUT_RE = re.compile(
    r"\b(?:req(?:uest)?\.(?:params|query|body|headers|cookies|files|getParameter\w*|getHeader\w*|"
    r"getQueryString|getPathInfo|getRequestURI|getCookies|args|form|values|json|data|GET|POST|COOKIES|META)|"
    r"httpServletRequest\.(?:getParameter\w*|getHeader\w*)|servletRequest\.getParameter\w*|"
    r"r\.(?:URL\.Query|URL\.RawQuery|URL\.Path|FormValue|PostFormValue|Header\.Get|Cookie)|"
    r"mux\.Vars|chi\.URLParam|ctx\.(?:Query\w*|Param\w*|PostForm)|"
    r"c\.(?:Query\w*|Param\w*|PostForm)|\$_(?:GET|POST|REQUEST|COOKIE)|"
    r"(?:window\.|document\.)?location\.(?:hash|search|href|pathname)|location\b(?!\s*=)|"
    r"document\.(?:URL|documentURI|referrer|cookie|location)|window\.name)\b"
)

_SAFE_FIXED_REDIRECT_RE = re.compile(
    r"""^\s*(?:['"`]\/[A-Za-z0-9_.\-]+|\w+\.getContextPath\s*\(\s*\)\s*\+\s*['"`]\/)"""
)
_SAFE_FIXED_SSRF_RE = re.compile(
    r"""^\s*(?:f?['"`]|(?:fmt\.)?Sprintf\s*\(\s*['"`])https?://[A-Za-z0-9.-]+(?::\d+)?/"""
)


def is_safe_fixed_redirect(expr: str) -> bool:
    """True when *expr* starts with a hardcoded non-protocol-relative path prefix (cannot escape origin)."""
    return bool(_SAFE_FIXED_REDIRECT_RE.match((expr or "").strip()))


def is_safe_fixed_ssrf_url(expr: str) -> bool:
    """True when *expr* locks scheme + host + port before the first path '/' (RFC 3986 authority invariant)."""
    return bool(_SAFE_FIXED_SSRF_RE.match((expr or "").strip()))

NUMERIC_SAFE_CALL_RE = re.compile(
    r"\b(?:parseInt|parseFloat|Number|Boolean|Integer\.(?:parseInt|valueOf)|Long\.(?:parseLong|valueOf)|"
    r"Double\.(?:parseDouble|valueOf)|Short\.(?:parseShort|valueOf)|UUID\.fromString|"
    r"strconv\.(?:Atoi|ParseInt|ParseUint|ParseFloat|ParseBool)|int|float|bool|len)\s*\("
    r"|\.\s*(?:length|size)\s*\("
)

HTML_SANITIZER_RE = re.compile(
    r"\b(?:DOMPurify\.sanitize|sanitizeHtml|sanitizeUrl|sanitize|escapeHtml|escape_html|htmlEscape|html\.escape|"
    r"html\.EscapeString|template\.HTMLEscapeString|template\.JSEscapeString|"
    r"HtmlUtils\.htmlEscape\w*|StringEscapeUtils\.escapeHtml\w*|Encode\.forHtml\w*|ESAPI\.encoder\(\)\.encodeForHTML|"
    r"validator\.escape|bleach\.clean|markupsafe\.escape|cgi\.escape|htmlspecialchars|htmlentities|esc_html)\s*\("
)

_IDENT_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\b")
_KEYWORDS = {
    "return", "if", "else", "for", "while", "switch", "case", "default", "break", "continue",
    "try", "catch", "finally", "throw", "throws", "new", "var", "let", "const", "val", "func",
    "function", "async", "await", "public", "private", "protected", "static", "final", "class",
    "interface", "extends", "implements", "import", "export", "from", "package", "void", "null",
    "nil", "true", "false", "undefined", "this", "super", "self", "cls", "typeof", "instanceof",
    "fmt", "String", "Integer", "Long", "Double", "Boolean", "Object", "Math", "Arrays",
    "Collections", "Collectors", "ResponseEntity", "HttpStatus", "Optional", "List", "Map",
    "PreparedStatement", "Statement", "ResultSet", "JdbcTemplate", "Query", "TypedQuery",
    "Cookie", "ResponseCookie", "BasePeer", "Criteria", "Torque",
    "err", "gorm",
}

_STRING_ONLY_EXPR_RE = re.compile(
    r"""^\s*(?:"""
    r""""(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`[^`${}]*`|\b\d+(?:\.\d+)?[lLfF]?\b|\b(?:true|false|null|nil)\b"""
    r"""(?:\s*\+\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`[^`${}]*`|\b\d+(?:\.\d+)?[lLfF]?\b))*"""
    r""")\s*$""",
    re.S,
)


@dataclass(frozen=True)
class PreparedText:
    """Line-indexable comment-stripped and string-masked source views."""
    original: str
    code: str
    masked: str
    line_starts: Tuple[int, ...]

    def line_of(self, offset: int) -> int:
        return bisect.bisect_right(self.line_starts, offset)

    def snippet(self, start: int, end: int, limit: int = 120) -> str:
        s = " ".join(self.code[start:end].split())
        if len(s) > limit:
            return s[: limit - 3] + "..."
        return s


def _build_line_starts(text: str) -> Tuple[int, ...]:
    starts = [0]
    for i, ch in enumerate(text):
        if ch == "\n":
            starts.append(i + 1)
    return tuple(starts)


def prepare_text(text: str, language: str = "java") -> PreparedText:
    """Return ``PreparedText`` with comments removed and string interiors masked, preserving line numbers."""
    n = len(text)
    code = list(text)
    masked = list(text)
    hash_comments = language in ("python", "php", "ruby", "shell", "yaml", "ini", "toml")
    raw_backticks = language == "go"
    js_templates = language in ("javascript", "typescript", "tsx")

    i = 0
    # stack of active JS template brace depths when inside `${ ... }`
    tmpl_brace_stack: List[int] = []

    def mask_char(pos: int, *, clear_code: bool = False) -> None:
        ch = text[pos]
        if ch != "\n":
            masked[pos] = " "
            if clear_code:
                code[pos] = " "

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        # Check returning from `${...}` back into template string literal
        if tmpl_brace_stack:
            if ch == "{":
                tmpl_brace_stack[-1] += 1
                i += 1
                continue
            if ch == "}":
                if tmpl_brace_stack[-1] == 0:
                    tmpl_brace_stack.pop()
                    # Continue scanning the remainder of the template literal
                    i += 1
                    while i < n:
                        tc = text[i]
                        if tc == "\\" and i + 1 < n:
                            mask_char(i)
                            mask_char(i + 1)
                            i += 2
                            continue
                        if tc == "`":
                            i += 1
                            break
                        if tc == "$" and i + 1 < n and text[i + 1] == "{":
                            tmpl_brace_stack.append(0)
                            i += 2
                            break
                        mask_char(i)
                        i += 1
                    continue
                tmpl_brace_stack[-1] -= 1
                i += 1
                continue

        # Line comment //
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                mask_char(i, clear_code=True)
                i += 1
            continue

        # Block comment /* ... */
        if ch == "/" and nxt == "*":
            mask_char(i, clear_code=True)
            mask_char(i + 1, clear_code=True)
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    mask_char(i, clear_code=True)
                    mask_char(i + 1, clear_code=True)
                    i += 2
                    break
                mask_char(i, clear_code=True)
                i += 1
            continue

        # Hash comment (#) where applicable
        if hash_comments and ch == "#":
            while i < n and text[i] != "\n":
                mask_char(i, clear_code=True)
                i += 1
            continue

        # Backtick template or Go raw string
        if ch == "`" and (raw_backticks or js_templates or language in ("javascript", "typescript", "tsx", "go")):
            i += 1
            while i < n:
                tc = text[i]
                if not raw_backticks and tc == "\\" and i + 1 < n:
                    mask_char(i)
                    mask_char(i + 1)
                    i += 2
                    continue
                if tc == "`":
                    i += 1
                    break
                if js_templates and tc == "$" and i + 1 < n and text[i + 1] == "{":
                    tmpl_brace_stack.append(0)
                    i += 2
                    break
                mask_char(i)
                i += 1
            continue

        # Quoted strings "..." and '...'
        if ch in ('"', "'"):
            quote = ch
            # Java text blocks """..."""
            if quote == '"' and text[i : i + 3] == '"""' and language == "java":
                i += 3
                while i < n:
                    if text[i : i + 3] == '"""':
                        i += 3
                        break
                    mask_char(i)
                    i += 1
                continue
            i += 1
            while i < n:
                sc = text[i]
                if sc == "\\" and i + 1 < n:
                    mask_char(i)
                    mask_char(i + 1)
                    i += 2
                    continue
                if sc == quote:
                    i += 1
                    break
                mask_char(i)
                i += 1
            continue

        i += 1

    return PreparedText(text, "".join(code), "".join(masked), _build_line_starts(text))


def _match_delimiter(masked: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    n = len(masked)
    for idx in range(open_idx, n):
        c = masked[idx]
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return idx
    return -1


def split_args(raw_args: str, raw_masked: Optional[str] = None) -> Tuple[str, ...]:
    """Split comma-separated arguments while respecting nesting and string literals."""
    if not raw_args.strip():
        return ()
    if raw_masked is None:
        prep = prepare_text(raw_args, "javascript")
        raw_masked = prep.masked
    out: List[str] = []
    start = 0
    p = b = c = 0
    for idx, ch in enumerate(raw_masked):
        if ch == "(":
            p += 1
        elif ch == ")":
            p = max(0, p - 1)
        elif ch == "[":
            b += 1
        elif ch == "]":
            b = max(0, b - 1)
        elif ch == "{":
            c += 1
        elif ch == "}":
            c = max(0, c - 1)
        elif ch == "," and p == 0 and b == 0 and c == 0:
            out.append(raw_args[start:idx].strip())
            start = idx + 1
    tail = raw_args[start:].strip()
    if tail or out:
        out.append(tail)
    return tuple(out)


@dataclass(frozen=True)
class CallSite:
    """Balanced function or method call extracted across single or multiple lines."""
    line: int
    receiver: str
    method: str
    args: Tuple[str, ...]
    masked_args: Tuple[str, ...]
    raw_args: str
    start: int
    end: int

    @property
    def full_name(self) -> str:
        return f"{self.receiver}.{self.method}" if self.receiver else self.method


_CALL_TOKEN_RE = re.compile(r"([A-Za-z_$][\w$]*)\s*(?:<[^<>;{}()]{0,60}>)?\s*\(")
_CONTROL_KW = {"if", "for", "while", "switch", "catch", "synchronized", "return", "typeof", "throw", "sizeof"}


def _extract_receiver(code: str, masked: str, ident_start: int) -> str:
    j = ident_start - 1
    while j >= 0 and masked[j].isspace():
        j -= 1
    if j < 0 or masked[j] != ".":
        return ""
    end_recv = j
    j -= 1
    p = b = 0
    while j >= 0:
        mc = masked[j]
        if mc == ")":
            p += 1
        elif mc == "(":
            if p == 0:
                break
            p -= 1
        elif mc == "]":
            b += 1
        elif mc == "[":
            if b == 0:
                break
            b -= 1
        elif p == 0 and b == 0:
            if not (mc.isalnum() or mc in "_$."):
                break
        j -= 1
    return " ".join(code[j + 1 : end_recv].split())


_GO_FUNC_DECL_RE = re.compile(r"\bfunc\s*(?:\([^()]*\)\s*)?$")


def find_calls(
    text: str,
    language: str = "java",
    names: Optional[Set[str]] = None,
    *,
    prepared: Optional[PreparedText] = None,
) -> List[CallSite]:
    """Extract all balanced call sites from ``text``, optionally filtering by method name."""
    prep = prepared or prepare_text(text, language)
    masked = prep.masked
    code = prep.code
    out: List[CallSite] = []
    for m in _CALL_TOKEN_RE.finditer(masked):
        method = m.group(1)
        if method in _CONTROL_KW:
            continue
        if names is not None and method not in names:
            continue
        ident_start = m.start(1)
        if ident_start > 0 and masked[ident_start - 1] in (":",):
            continue
        if language == "go":
            # `func (c *Context) Query(key string)` declares Query; it is not a call (gin 2026-12: GO_SQL_INJECTION)
            if method == "func":
                continue
            line_start = masked.rfind("\n", 0, ident_start) + 1
            if _GO_FUNC_DECL_RE.search(masked[line_start:ident_start]):
                continue
        open_idx = m.end() - 1
        close_idx = _match_delimiter(masked, open_idx, "(", ")")
        if close_idx < 0:
            continue
        raw_args = code[open_idx + 1 : close_idx]
        raw_masked = masked[open_idx + 1 : close_idx]
        args = split_args(raw_args, raw_masked)
        m_args = split_args(raw_masked, raw_masked)
        recv = _extract_receiver(code, masked, ident_start)
        out.append(
            CallSite(
                line=prep.line_of(ident_start),
                receiver=recv,
                method=method,
                args=args,
                masked_args=m_args,
                raw_args=raw_args,
                start=ident_start,
                end=close_idx + 1,
            )
        )
    return out


# ------------------------------------------------------------------------------------------------ Braced scope provenance
@dataclass(frozen=True)
class Assignment:
    line: int
    var: str
    op: str          # "=" | "+=" | "append"
    rhs_code: str
    rhs_masked: str


@dataclass(frozen=True)
class BracedScope:
    start_line: int
    end_line: int
    params: FrozenSet[str]
    header: str
    assignments: Tuple[Assignment, ...]


_FUNC_HEADER_RE = re.compile(
    r"(?:"
    r"\bfunc\s*(?:\([^)]*\)\s*)?[A-Za-z_]\w*\s*\([^)]*\)(?:\s*(?:\([^)]*\)|[A-Za-z0-9_.*\[\]]+))?"
    r"|\b(?:async\s+)?function\s*\*?\s*(?:[A-Za-z_$][\w$]*)?\s*\([^)]*\)(?:\s*:\s*[\w.<>\[\]|&\s]{1,80})?"
    r"|(?:[A-Za-z_][\w$.<>\[\]]*\s+){1,6}[A-Za-z_$][\w$]*\s*\([^)]*\)(?:\s+throws\s+[\w.,\s]{1,80})?"
    r"|\([^)]*\)\s*(?::\s*[\w.<>\[\]|&\s]{1,80})?=>"
    r"|[A-Za-z_$][\w$]*\s*=>"
    r")\s*$",
    re.S,
)

_PARAM_DECL_SPLIT = re.compile(r"@\w+(?:\([^)]*\))?\s*")
_ASSIGN_LINE_RE = re.compile(
    r"^(?:(?:const|let|var|final)\s+)?(?:[A-Za-z_][\w.<>\[\]]*\s+)?"
    r"([A-Za-z_$][\w$]*)\s*(\+=|:=|=)(?!=)\s*(.+)$",
    re.S,
)
_APPEND_RE = re.compile(r"^([A-Za-z_$][\w$]*)\.append\s*\((.+)\)\s*;?$", re.S)


def _parse_params(sig: str, language: str) -> FrozenSet[str]:
    clean = _PARAM_DECL_SPLIT.sub("", sig)
    if clean.endswith("=>") and "(" not in clean:
        ident = clean[:-2].strip()
        return frozenset({ident}) if re.match(r"^[A-Za-z_$][\w$]*$", ident) else frozenset()
    if language == "go":
        mg = re.search(r"\bfunc\s*(?:\([^)]*\)\s*)?(?:[A-Za-z_]\w*\s*)?\(([^)]*)\)", clean)
        if not mg:
            return frozenset()
        inner = mg.group(1)
    else:
        start = clean.rfind("(")
        end = clean.rfind(")")
        if start < 0 or end <= start:
            return frozenset()
        inner = clean[start + 1 : end]
    params: Set[str] = set()
    for part in split_args(inner):
        p = part.strip()
        if not p or p in ("...",):
            continue
        p = p.split("=", 1)[0].strip()
        # Strip TS type annotations `name: string` unless Go multi-arg `a, b string`
        if language in ("javascript", "typescript", "tsx") and ":" in p:
            p = p.split(":", 1)[0].strip().rstrip("?")
        tokens = re.findall(r"[A-Za-z_$][\w$]*", p)
        if not tokens:
            continue
        if language == "go":
            # Go: `name Type` or first item in `a, b string`
            cand = tokens[0]
        else:
            cand = tokens[-1]
        if cand not in _KEYWORDS and not cand[0].isupper():
            params.add(cand)
    return frozenset(params)


def _split_top_statements(code: str, masked: str, start_idx: int, end_idx: int) -> List[Tuple[int, str, str]]:
    """Split a span [start_idx, end_idx) into top-level statement offsets & code/masked slices."""
    out: List[Tuple[int, str, str]] = []
    stmt_start = start_idx
    p = b = c = 0
    for idx in range(start_idx, end_idx):
        ch = masked[idx]
        if ch == "(":
            p += 1
        elif ch == ")":
            p = max(0, p - 1)
        elif ch == "[":
            b += 1
        elif ch == "]":
            b = max(0, b - 1)
        elif ch == "{":
            c += 1
        elif ch == "}":
            c = max(0, c - 1)
        elif p == 0 and b == 0 and c == 0 and ch == ";":
            c_txt = code[stmt_start:idx].strip()
            m_txt = masked[stmt_start:idx].strip()
            if c_txt:
                off = stmt_start + (len(code[stmt_start:idx]) - len(code[stmt_start:idx].lstrip()))
                out.append((off, c_txt, m_txt))
            stmt_start = idx + 1
        elif p == 0 and b == 0 and c == 0 and ch == "\n":
            seg = masked[max(stmt_start, idx - 64) : idx].rstrip()
            if seg and not seg.endswith(("+", ",", ".", "(", "[", "=", "?", ":", "&&", "||")):
                # Peek next non-space char to keep chained `.foo()` intact
                k = idx + 1
                while k < end_idx and masked[k].isspace():
                    k += 1
                if k < end_idx and masked[k] != ".":
                    c_txt = code[stmt_start:idx].strip()
                    m_txt = masked[stmt_start:idx].strip()
                    if c_txt:
                        off = stmt_start + (len(code[stmt_start:idx]) - len(code[stmt_start:idx].lstrip()))
                        out.append((off, c_txt, m_txt))
                    stmt_start = idx + 1
    if stmt_start < end_idx:
        c_txt = code[stmt_start:end_idx].strip()
        m_txt = masked[stmt_start:end_idx].strip()
        if c_txt:
            off = stmt_start + (len(code[stmt_start:end_idx]) - len(code[stmt_start:end_idx].lstrip()))
            out.append((off, c_txt, m_txt))
    return out


def extract_braced_scopes(
    text: str,
    language: str = "java",
    *,
    prepared: Optional[PreparedText] = None,
) -> List[BracedScope]:
    """Collect function/method scopes with parameter sets and ordered assignments."""
    prep = prepared or prepare_text(text, language)
    masked = prep.masked
    code = prep.code
    n = len(masked)
    scopes: List[BracedScope] = []
    file_assigns: List[Assignment] = []

    depth = 0
    func_starts: List[Tuple[int, int, str, FrozenSet[str]]] = []
    for i, ch in enumerate(masked):
        if ch == "{":
            if depth in (0, 1):
                head_slice = code[max(0, i - 260) : i]
                last_semi = max(head_slice.rfind(";"), head_slice.rfind("}"), head_slice.rfind("{"))
                cand_head = head_slice[last_semi + 1 :].strip() if last_semi >= 0 else head_slice.strip()
                m = _FUNC_HEADER_RE.search(cand_head)
                if m and not re.match(r"^(?:if|for|while|switch|catch|else|synchronized|try)\b", cand_head.lstrip()):
                    close_b = _match_delimiter(masked, i, "{", "}")
                    if close_b > i:
                        params = _parse_params(m.group(0), language)
                        func_starts.append((i, close_b, cand_head, params))
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)

    def collect_assigns(start_idx: int, end_idx: int) -> Tuple[Assignment, ...]:
        items: List[Assignment] = []
        for off, c_stmt, m_stmt in _split_top_statements(code, masked, start_idx, end_idx):
            ln = prep.line_of(off)
            c_clean = c_stmt.strip().rstrip(";").strip()
            if len(c_clean) > 4000:
                continue
            am = _ASSIGN_LINE_RE.match(c_clean)
            if am:
                var, op, rhs = am.group(1), am.group(2), am.group(3).strip()
                m_clean = m_stmt.strip().rstrip(";").strip()
                mm = _ASSIGN_LINE_RE.match(m_clean) if len(m_clean) <= 4000 else None
                rhs_m = mm.group(3).strip() if mm else prepare_text(rhs, language).masked
                items.append(Assignment(ln, var, "+=" if op == "+=" else "=", rhs, rhs_m))
                continue
            ap = _APPEND_RE.match(c_clean)
            if ap:
                var, rhs = ap.group(1), ap.group(2).strip()
                items.append(Assignment(ln, var, "append", rhs, prepare_text(rhs, language).masked))
        return tuple(items)

    # Top-level assignments (constants, globals) in single linear O(N) pass
    top_buf_start = 0
    idx = 0
    while idx < n:
        if masked[idx] == "{":
            if idx > top_buf_start:
                file_assigns.extend(collect_assigns(top_buf_start, idx))
            close_b = _match_delimiter(masked, idx, "{", "}")
            if close_b <= idx:
                break
            top_buf_start = close_b + 1
            idx = top_buf_start
            continue
        idx += 1
    if not func_starts and top_buf_start == 0:
        file_assigns = list(collect_assigns(0, n))

    if file_assigns:
        scopes.append(BracedScope(1, prep.line_of(max(0, n - 1)), frozenset(), "<file>", tuple(file_assigns)))

    for start_b, end_b, header, params in func_starts:
        scopes.append(
            BracedScope(
                start_line=prep.line_of(start_b),
                end_line=prep.line_of(end_b),
                params=params,
                header=header,
                assignments=collect_assigns(start_b + 1, end_b),
            )
        )
    return scopes


def scope_for_line(scopes: Sequence[BracedScope], line: int) -> Optional[BracedScope]:
    """Return the narrowest scope enclosing ``line``."""
    best: Optional[BracedScope] = None
    for sc in scopes:
        if sc.start_line <= line <= sc.end_line:
            if best is None or (sc.end_line - sc.start_line) <= (best.end_line - best.start_line):
                best = sc
    return best


@dataclass(frozen=True)
class ExprProvenance:
    """Result of tracing how an expression passed to a sink was built."""
    is_literal_only: bool
    is_sanitized: bool
    is_numeric_safe: bool
    is_dynamic: bool
    has_request_input: bool
    params_used: Tuple[str, ...]
    var_chain: Tuple[Tuple[str, int, str], ...]
    evidence: str


_SB_CTOR_RE = re.compile(r"^new\s+String(?:Builder|Buffer)\s*\((.*)\)$", re.S)
_FORMAT_CALL_RE = re.compile(r"^(?:String|fmt)\s*\.\s*(?:format|Sprintf)\s*\((.*)\)$", re.S)
_HTML_REPLACE_CHAIN_RE = re.compile(r"[A-Za-z_$][\w$.]*(?:\s*\([^()]*\))?(?:\s*\.\s*replace(?:All)?\s*\([^()]*\))+", re.S)
_HTML_LT_ESCAPE_RE = re.compile(r"\.\s*replace(?:All)?\s*\(\s*[\"']<[\"']")


def _strip_numeric_and_sanitizer_calls(expr: str, context_kind: str) -> str:
    """Blank out known safe conversion calls (and HTML sanitizers for html context) before checking dynamic vars."""
    cleaned = NUMERIC_SAFE_CALL_RE.sub(lambda m: " 0" + "(" * 0, expr)
    if context_kind == "html":
        cleaned = HTML_SANITIZER_RE.sub(" ''", cleaned)
    return cleaned


def _balanced_call_sub(expr: str, call_re: re.Pattern[str], replacement: str) -> Tuple[str, bool]:
    """Replace full balanced call expressions matching ``call_re`` with ``replacement``."""
    found = False
    prep = prepare_text(expr, "javascript")
    masked = prep.masked
    out = expr
    spans: List[Tuple[int, int]] = []
    for m in call_re.finditer(masked):
        open_idx = m.end() - 1
        close_idx = _match_delimiter(masked, open_idx, "(", ")")
        if close_idx > open_idx:
            spans.append((m.start(), close_idx + 1))
    if not spans:
        return expr, False
    found = True
    parts: List[str] = []
    prev = 0
    for s, e in spans:
        if s < prev:
            continue
        parts.append(out[prev:s])
        parts.append(replacement)
        prev = e
    parts.append(out[prev:])
    return "".join(parts), found


def _extract_format_parts(expr_code: str, language: str) -> Optional[Tuple[str, Tuple[str, ...]]]:
    """If ``expr_code`` is ``fmt.Sprintf(fmt, a, ...)`` or ``String.format(fmt, a, ...)``, return (fmt, args)."""
    m = _FORMAT_CALL_RE.match(expr_code.strip())
    if not m:
        return None
    args = split_args(m.group(1))
    if not args:
        return None
    return args[0], args[1:]


def _strip_quotes(s: str) -> str:
    t = s.strip()
    if len(t) >= 2 and ((t[0] == '"' and t[-1] == '"') or (t[0] == "'" and t[-1] == "'") or (t[0] == "`" and t[-1] == "`")):
        return t[1:-1]
    return t


def _template_interpolations(expr: str) -> List[str]:
    """Return all ``${...}`` inner expressions from JS/TS template literals inside ``expr``."""
    out: List[str] = []
    i = 0
    n = len(expr)
    while i < n:
        if expr[i] == "`":
            i += 1
            while i < n:
                if expr[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if expr[i] == "`":
                    i += 1
                    break
                if expr[i : i + 2] == "${":
                    i += 2
                    start = i
                    depth = 1
                    while i < n and depth > 0:
                        if expr[i] == "{":
                            depth += 1
                        elif expr[i] == "}":
                            depth -= 1
                            if depth == 0:
                                break
                        i += 1
                    out.append(expr[start:i].strip())
                    i += 1
                    continue
                i += 1
        else:
            i += 1
    return out


def analyze_braced_expr(
    expr: str,
    scope: Optional[BracedScope],
    line_no: int,
    *,
    language: str = "java",
    context_kind: str = "sql",
) -> ExprProvenance:
    """Trace variable and parameter provenance of ``expr`` at ``line_no``."""
    raw = expr.strip()
    params_set = scope.params if scope else frozenset()
    assigns_before = [a for a in (scope.assignments if scope else ()) if a.line < line_no]

    var_chain: List[Tuple[str, int, str]] = []
    params_used: List[str] = []
    has_req = False
    is_sanitized = False
    is_numeric = False
    saw_concat_or_format = False
    has_non_const_runtime = False

    visited: Set[str] = set()

    def trace(node_expr: str, depth: int = 0) -> None:
        nonlocal has_req, is_sanitized, is_numeric, saw_concat_or_format, has_non_const_runtime
        e = node_expr.strip()
        if not e or depth > 6:
            return

        if REQUEST_INPUT_RE.search(e):
            has_req = True
            has_non_const_runtime = True

        # Check wrapped numeric conversion (entire expression or part of it)
        e_num, had_num = _balanced_call_sub(e, NUMERIC_SAFE_CALL_RE, "0")
        if had_num:
            is_numeric = True
            e = e_num

        # Check HTML sanitizer if HTML context
        if context_kind == "html":
            e_html, had_html = _balanced_call_sub(e, HTML_SANITIZER_RE, '"__SAFE_HTML__"')
            if had_html:
                is_sanitized = True
                e = e_html
            if _HTML_LT_ESCAPE_RE.search(e):
                def _sub_lt_escape(match: re.Match[str]) -> str:
                    nonlocal is_sanitized
                    if _HTML_LT_ESCAPE_RE.search(match.group(0)):
                        is_sanitized = True
                        return '"__SAFE_HTML__"'
                    return match.group(0)
                e = _HTML_REPLACE_CHAIN_RE.sub(_sub_lt_escape, e)

        if _STRING_ONLY_EXPR_RE.match(e):
            return

        # Format calls like String.format / fmt.Sprintf
        fmt_parts = _extract_format_parts(e, language)
        if fmt_parts is not None:
            fmt_lit, fmt_args = fmt_parts
            saw_concat_or_format = True
            if not _STRING_ONLY_EXPR_RE.match(fmt_lit):
                trace(fmt_lit, depth + 1)
            for fa in fmt_args:
                trace(fa, depth + 1)
            return

        # Template literal `${...}` in JS/TS
        if "`" in e and "${" in e:
            saw_concat_or_format = True
            for sub in _template_interpolations(e):
                trace(sub, depth + 1)
            return

        # `new StringBuilder("SELECT ...").append(x)...`
        sb_m = _SB_CTOR_RE.match(e)
        if sb_m:
            saw_concat_or_format = True
            for a in split_args(sb_m.group(1)):
                trace(a, depth + 1)
            return

        prep = prepare_text(e, language)
        if "+" in prep.masked:
            saw_concat_or_format = True

        # Look up referenced identifiers outside quoted literals in `prep.masked`
        assigned_vars = {a.var for a in assigns_before}
        for im in _IDENT_RE.finditer(prep.masked):
            ident = im.group(1)
            # Skip property/method member names following `.`
            if im.start() > 0 and prep.masked[im.start() - 1] == ".":
                continue
            if ident in params_set:
                if ident not in params_used:
                    params_used.append(ident)
                has_non_const_runtime = True
                continue
            if ident in _KEYWORDS and ident not in assigned_vars:
                continue
            # Follow assignments to this variable prior to `line_no`
            defs = [a for a in assigns_before if a.var == ident]
            if defs and ident not in visited:
                visited.add(ident)
                # Find last `=` definition, then any subsequent `+=` / `append` edits
                last_reset_idx = 0
                for idx_a, a in enumerate(defs):
                    if a.op == "=":
                        last_reset_idx = idx_a
                relevant = defs[last_reset_idx:]
                for a in relevant:
                    summary = " ".join(a.rhs_code.split())[:70]
                    var_chain.append((ident, a.line, summary))
                    if a.op in ("+=", "append"):
                        saw_concat_or_format = True
                    trace(a.rhs_code, depth + 1)
            elif not defs:
                # Unknown non-literal identifier (helper call return, field, request method, etc.)
                if ident[0].isupper() and re.match(r"^[A-Z][A-Z0-9_]+$", ident):
                    # Uppercase Java/JS constant like DEFAULT_LIMIT without local assignment
                    continue
                has_non_const_runtime = True

    trace(raw)

    if context_kind == "html" and is_sanitized and not has_non_const_runtime:
        is_literal_only = False
        is_dynamic = False
    elif not has_non_const_runtime and is_numeric:
        is_literal_only = False
        is_dynamic = False
    elif not has_non_const_runtime and not has_req and not params_used:
        is_literal_only = True
        is_dynamic = False
    else:
        is_literal_only = False
        is_dynamic = has_non_const_runtime and (saw_concat_or_format or bool(var_chain) or has_req or bool(params_used))

    reasons: List[str] = []
    if var_chain:
        first = var_chain[0]
        reasons.append(f"built via '{first[0]}' (line {first[1]})")
    if has_req:
        reasons.append("incorporates request input")
    elif params_used:
        reasons.append(f"uses parameter(s) {', '.join(repr(p) for p in params_used)}")
    elif has_non_const_runtime and not is_sanitized:
        reasons.append("interpolates a runtime expression")
    if is_sanitized and not is_dynamic:
        reasons.append("passed through output sanitizer")
    if is_numeric and not is_dynamic:
        reasons.append("coerced to numeric type")
    evidence = "; ".join(reasons) if reasons else "constant/literal expression"

    return ExprProvenance(
        is_literal_only=is_literal_only,
        is_sanitized=is_sanitized,
        is_numeric_safe=is_numeric,
        is_dynamic=is_dynamic,
        has_request_input=has_req,
        params_used=tuple(params_used),
        var_chain=tuple(var_chain),
        evidence=evidence,
    )


# ------------------------------------------------------------------------------------------------ Python AST provenance
_PY_NUMERIC_SANITIZERS = {"int", "float", "bool", "len", "ord", "UUID", "uuid.UUID", "Decimal"}
_PY_HTML_SANITIZERS = {"html.escape", "escape", "markupsafe.escape", "bleach.clean", "cgi.escape"}


def _py_dotted(node: ast.AST) -> str:
    parts: List[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _py_is_const_or_numeric(node: ast.AST, defs: Dict[str, List[Tuple[int, ast.AST]]], line_limit: int, visited: Set[str]) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return all(_py_is_const_or_numeric(el, defs, line_limit, visited) for el in node.elts)
    if isinstance(node, ast.Dict):
        return all(
            (k is None or _py_is_const_or_numeric(k, defs, line_limit, visited))
            and _py_is_const_or_numeric(v, defs, line_limit, visited)
            for k, v in zip(node.keys, node.values)
        )
    if isinstance(node, ast.Call):
        qn = _py_dotted(node.func)
        if qn in _PY_NUMERIC_SANITIZERS or qn.rsplit(".", 1)[-1] in _PY_NUMERIC_SANITIZERS:
            return True
    if isinstance(node, ast.JoinedStr):
        return all(
            isinstance(v, ast.Constant)
            or (isinstance(v, ast.FormattedValue) and _py_is_const_or_numeric(v.value, defs, line_limit, visited))
            for v in node.values
        )
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return _py_is_const_or_numeric(node.left, defs, line_limit, visited) and _py_is_const_or_numeric(
            node.right, defs, line_limit, visited
        )
    if isinstance(node, ast.Name) and node.id not in visited:
        prior = [val for ln, val in defs.get(node.id, []) if ln < line_limit]
        if prior:
            visited = visited | {node.id}
            return _py_is_const_or_numeric(prior[-1], defs, line_limit, visited)
    return False


def _py_describe_dynamic_string(
    node: ast.AST,
    defs: Dict[str, List[Tuple[int, ast.AST]]],
    params: Set[str],
    line_limit: int,
    visited: Optional[Set[str]] = None,
) -> Optional[str]:
    """Return a concrete evidence string if ``node`` is dynamically formatted/concatenated SQL/HTML, else None."""
    visited = visited or set()
    if _py_is_const_or_numeric(node, defs, line_limit, visited):
        return None
    if isinstance(node, ast.JoinedStr):
        dyn = [v.value for v in node.values if isinstance(v, ast.FormattedValue) and not _py_is_const_or_numeric(v.value, defs, line_limit, visited)]
        if dyn:
            names = [n.id for d in dyn for n in ast.walk(d) if isinstance(n, ast.Name)]
            from_p = [p for p in names if p in params]
            detail = f"from parameter(s) {', '.join(repr(p) for p in dict.fromkeys(from_p))}" if from_p else (f"interpolating {', '.join(repr(x) for x in dict.fromkeys(names[:2]))}" if names else "via f-string")
            return f"f-string SQL construction ({detail})"
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str) or isinstance(node.left, ast.Name):
            if not _py_is_const_or_numeric(node.right, defs, line_limit, visited):
                return "'%' formatting into SQL string"
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left_dyn = not _py_is_const_or_numeric(node.left, defs, line_limit, visited)
        right_dyn = not _py_is_const_or_numeric(node.right, defs, line_limit, visited)
        if left_dyn or right_dyn:
            return "string concatenation ('+') into SQL query"
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        if any(not _py_is_const_or_numeric(a, defs, line_limit, visited) for a in node.args) or any(
            not _py_is_const_or_numeric(k.value, defs, line_limit, visited) for k in node.keywords
        ):
            return "'.format()' interpolation into SQL query"
    if isinstance(node, ast.Name) and node.id not in visited:
        prior = [(ln, val) for ln, val in defs.get(node.id, []) if ln < line_limit]
        if prior:
            def_line, def_val = prior[-1]
            sub = _py_describe_dynamic_string(def_val, defs, params, def_line, visited | {node.id})
            if sub:
                return f"via '{node.id}' (line {def_line}): {sub}"
    return None


def _py_const_strings(node: ast.AST, defs: Dict[str, List[Tuple[int, ast.AST]]], line_limit: int, visited: Optional[Set[str]] = None) -> str:
    visited = visited or set()
    parts: List[str] = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            parts.append(sub.value)
        elif isinstance(sub, ast.Name) and sub.id not in visited:
            prior = [(ln, val) for ln, val in defs.get(sub.id, []) if ln < line_limit]
            if prior:
                parts.append(_py_const_strings(prior[-1][1], defs, prior[-1][0], visited | {sub.id}))
    return " ".join(parts)


_PY_SQL_SINK_METHODS = {"execute", "executemany", "executescript", "raw", "extra", "mogrify", "run"}


def py_find_sql_issues(tree: ast.AST) -> List[Tuple[int, str]]:
    """Multi-line, variable-provenance Python SQL injection finder returning ``(line, evidence)`` pairs.

    Filters out parameterized queries (``execute("... %s", (uid,))``, ``run("... :id", id=uid)``),
    pure constant strings, and explicit numeric casts (``int(x)``).
    """
    issues: List[Tuple[int, str]] = []
    seen_lines: Set[int] = set()

    def scan_block(stmts: Sequence[ast.stmt], params: Set[str], defs: Dict[str, List[Tuple[int, ast.AST]]]) -> None:
        local_defs = {k: list(v) for k, v in defs.items()}
        for st in stmts:
            # Record calls inside this statement before updating definitions for future lines
            if not isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                for n in ast.walk(st):
                    if isinstance(n, ast.Call):
                        qn = _py_dotted(n.func)
                        attr = n.func.attr if isinstance(n.func, ast.Attribute) else qn.rsplit(".", 1)[-1]
                        if attr in _PY_SQL_SINK_METHODS or qn in ("sqlalchemy.text", "text", "django.db.models.expressions.RawSQL", "RawSQL"):
                            arg0 = n.args[0] if n.args else next((k.value for k in n.keywords if k.arg in ("sql", "query", "statement")), None)
                            if arg0 is not None and n.lineno not in seen_lines:
                                # Pure constant query string with bound parameters is safe
                                ev = _py_describe_dynamic_string(arg0, local_defs, params, n.lineno)
                                if ev:
                                    const_text = _py_const_strings(arg0, local_defs, n.lineno)
                                    if SQL_KEYWORD_RE.search(const_text):
                                        seen_lines.add(n.lineno)
                                        issues.append((n.lineno, ev))
            # Track assignments & recurse
            if isinstance(st, ast.Assign):
                for t in st.targets:
                    if isinstance(t, ast.Name):
                        local_defs.setdefault(t.id, []).append((st.lineno, st.value))
            elif isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and st.value is not None:
                local_defs.setdefault(st.target.id, []).append((st.lineno, st.value))
            elif isinstance(st, ast.AugAssign) and isinstance(st.target, ast.Name):
                local_defs.setdefault(st.target.id, []).append((st.lineno, ast.BinOp(ast.Name(st.target.id, ast.Load()), st.op, st.value)))
            elif isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn_params = {a.arg for a in st.args.posonlyargs + st.args.args + st.args.kwonlyargs} - {"self", "cls"}
                scan_block(st.body, fn_params, {})
            elif isinstance(st, ast.ClassDef):
                scan_block(st.body, set(), local_defs)
            else:
                for child_body in ("body", "orelse", "finalbody"):
                    sub = getattr(st, child_body, None)
                    if isinstance(sub, list):
                        scan_block(sub, params, local_defs)
                if isinstance(st, ast.Try):
                    for h in st.handlers:
                        scan_block(h.body, params, local_defs)

    if isinstance(tree, ast.Module):
        scan_block(tree.body, set(), {})
    return issues
