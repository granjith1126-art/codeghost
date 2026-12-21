"""Deterministic fixes for the rules in codeghost_core/analysis/langrules.py (JS/TS, Go, C/C++, Django, Spring, Python SQL).

Every fix takes ``(lines, i, finding, file_type)`` and returns the new list of lines, or None when the code has a shape it does not
understand (the local model is tried then). Fixes are verified by the caller: the finding must be gone and nothing new may appear."""

from __future__ import annotations

import re
from typing import Callable, Dict, List, Optional, Tuple

Edit = Optional[List[str]]


def _flip(pattern: str, repl: str, flags: int = 0):
    def fix(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
        new = re.sub(pattern, repl, lines[i], count=1, flags=flags)
        return lines[:i] + [new] + lines[i + 1:] if new != lines[i] else None
    return fix


# ------------------------------------------------------------------------------------------------------------ helpers
def match_paren(s: str, open_at: int) -> int:
    """Index of the ')' that closes the '(' at ``open_at`` (string- and bracket-aware), or -1."""
    depth, i, quote = 0, open_at, ""
    while i < len(s):
        c = s[i]
        if quote:
            if c == "\\" and quote != "`":
                i += 1
            elif c == quote:
                quote = ""
        elif c in "\"'`":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def split_args(s: str) -> List[str]:
    """Split on top-level commas."""
    out, depth, quote, cur, i = [], 0, "", [], 0
    while i < len(s):
        c = s[i]
        if quote:
            cur.append(c)
            if c == "\\" and quote != "`" and i + 1 < len(s):
                cur.append(s[i + 1]); i += 1
            elif c == quote:
                quote = ""
        elif c in "\"'`":
            quote = c; cur.append(c)
        elif c in "([{":
            depth += 1; cur.append(c)
        elif c in ")]}":
            depth -= 1; cur.append(c)
        elif c == "," and depth == 0:
            out.append("".join(cur).strip()); cur = []
        else:
            cur.append(c)
        i += 1
    if "".join(cur).strip():
        out.append("".join(cur).strip())
    return out


def _insert_after_imports(lines: List[str], stmt: str, pattern: str) -> List[str]:
    last = -1
    for k, ln in enumerate(lines[:120]):
        if re.match(pattern, ln):
            last = k
    if last >= 0:
        return lines[:last + 1] + [stmt] + lines[last + 1:]
    at = 0
    for k, ln in enumerate(lines[:10]):
        if ln.startswith("#!") or re.match(r"""^\s*['"]use strict['"]""", ln) or ln.startswith("from __future__"):
            at = k + 1
    return lines[:at] + [stmt] + lines[at:]


def _ensure_python_import(lines: List[str], name: str, stmt: str) -> List[str]:
    if any(re.match(rf"\s*(?:import\s+{name}\b|from\s+\S+\s+import\s+.*\b{name}\b)", ln) for ln in lines):
        return lines
    return _insert_after_imports(lines, stmt, r"^(?:import|from)\s+\S")


def _ensure_js_module(lines: List[str], name: str, module: str) -> List[str]:
    if any(re.search(rf"\b(?:const|let|var)\s+{name}\b|\bimport\s+(?:\*\s+as\s+)?{name}\b|\bimport\s*\{{[^}}]*\b{name}\b", ln) for ln in lines):
        return lines
    esm = any(re.match(r"\s*import\s", ln) for ln in lines)
    stmt = f'import {name} from "{module}";' if esm else f'const {name} = require("{module}");'
    return _insert_after_imports(lines, stmt, r"^\s*(?:import\s.*|(?:const|let|var)\s+\w+\s*=\s*require\(.*)$")


def _sql_style(text: str, kind: str, hint: Optional[str] = None) -> str:
    """Placeholder style the file's database driver uses."""
    if kind == "js":
        return "$" if re.search(r"""['"](?:pg|pg-promise|postgres|@vercel/postgres)['"]|\$1\b""", text) else "?"
    if kind == "go":
        return "$" if re.search(r"lib/pq|pgx|postgres", text) else "?"
    from codeghost_core.healing.sql_params import detect_paramstyle
    style = detect_paramstyle(text) or hint              # the file's driver import, else the repository's
    if style is None:                                     # no driver imported here: sqlite mentioned -> '?', else '%s'
        return "?" if re.search(r"sqlite", text) else "%s"   # (Django's cursor and .raw() always take '%s')
    return "?" if style == "qmark" else "%s"


def _value_position(before: str) -> bool:
    """Is the text before a placeholder a spot where a value (not a name) may stand?"""
    b = before.rstrip()
    if b.endswith(("'", '"')):
        b = b[:-1].rstrip()
    return bool(re.search(r"(?:=|<|>|!=|<>|\(|,|\blike|\bin|\bvalues|\blimit|\boffset)$", b, re.I)) and not re.search(r"%\s*$", before)


# --------------------------------------------------------------------------------------------------------------- JS / TS
def _fix_js_random(lines: List[str], i: int, f: dict, ft: str) -> Edit:
    line = lines[i]
    new = re.sub(r"Math\.random\(\)\.toString\(\s*36\s*\)(?:\.(?:substring|slice|substr)\(\s*\d+(?:\s*,\s*\d+)?\s*\))?",
                 'crypto.randomBytes(16).toString("hex")', line)
    if new == line:
        new = line.replace("Math.random()", "(crypto.randomBytes(4).readUInt32BE(0) / 4294967296)")
    if new == line:
        return None
    return _ensure_js_module(lines[:i] + [new] + lines[i + 1:], "crypto", "crypto")


def _fix_js_sql(lines: List[str], i: int, f: dict, ft: str) -> Edit:
    line = lines[i]
    m = re.search(r"\.(?:query|execute|all|get|run|raw)\s*\(\s*`([^`]*)`", line)
    if not m or "\n" in m.group(1):
        return None
    after = line[m.end():].lstrip()
    if not after.startswith((")", ",")):
        return None
    body, style = m.group(1), _sql_style("\n".join(lines), "js")
    params: List[str] = []
    out, pos = [], 0
    for p in re.finditer(r"""(['"]?)\$\{([^{}]+)\}(['"]?)""", body):
        if p.group(1) != p.group(3) or not _value_position(body[:p.start()]):
            return None
        params.append(p.group(2).strip())
        out.append(body[pos:p.start()])
        out.append(f"${len(params)}" if style == "$" else "?")
        pos = p.end()
    out.append(body[pos:])
    if not params or "${" in "".join(out):
        return None
    new_body = "".join(out)
    arr = "[" + ", ".join(params) + "]"
    new = line[:m.start(1) - 1] + "`" + new_body + "`" + ", " + arr + line[m.end():]
    return lines[:i] + [new] + lines[i + 1:]


def _fix_js_path(lines: List[str], i: int, f: dict, ft: str) -> Edit:
    line = lines[i]
    pat = re.compile(r"(?<!basename\()\breq(?:uest)?\.(?:params|query|body)(?:\.\w+|\[['\"]\w+['\"]\])+")
    new = pat.sub(lambda m: f"path.basename({m.group(0)})", line)
    if new == line:
        return None
    return _ensure_js_module(lines[:i] + [new] + lines[i + 1:], "path", "path")


def _fix_js_redirect(lines: List[str], i: int, f: dict, ft: str) -> Edit:
    line = lines[i]
    new = re.sub(r"\.redirect\s*\(\s*(req(?:uest)?\.(?:params|query|body)[\w.\[\]'\"]*)\s*\)",
                 lambda m: f'.redirect(/^\\/(?![\\/\\\\])/.test({m.group(1)}) ? {m.group(1)} : "/")', line, count=1)
    return lines[:i] + [new] + lines[i + 1:] if new != line else None


def _fix_cors(lines: List[str], i: int, f: dict, ft: str) -> Edit:
    line = lines[i]
    new = re.sub(r"\bcors\s*\(\s*\)", "cors({ origin: process.env.CORS_ORIGIN || false })", line, count=1)
    if new == line:
        new = re.sub(r"(\borigin\s*:\s*)['\"]\*['\"]", r"\1process.env.CORS_ORIGIN || false", line, count=1)
    if new == line:
        new = re.sub(r"(Access-Control-Allow-Origin['\"]\s*,\s*)['\"]\*['\"]", r'\1process.env.CORS_ORIGIN || ""', line, count=1)
    return lines[:i] + [new] + lines[i + 1:] if new != line else None


# ---------------------------------------------------------------------------------------------------------------------- Go
def _fix_go_crypto(lines: List[str], i: int, f: dict, ft: str) -> Edit:
    text = "\n".join(lines)
    if not re.search(r"\b(?:md5|sha1)\.", text):
        return None
    has_256 = bool(re.search(r'"crypto/sha256"', text))
    out: List[str] = []
    for ln in lines:
        m = re.match(r'^(\s*)"crypto/(?:md5|sha1)"\s*$', ln)
        if m:
            out.append("" if has_256 else f'{m.group(1)}"crypto/sha256"')
            has_256 = True
            continue
        if re.match(r'^\s*import\s+"crypto/(?:md5|sha1)"\s*$', ln):
            out.append("" if has_256 else 'import "crypto/sha256"')
            has_256 = True
            continue
        ln = re.sub(r"\b(?:md5|sha1)\.Sum\(", "sha256.Sum256(", ln)
        ln = re.sub(r"\b(?:md5|sha1)\.New\(", "sha256.New(", ln)
        ln = re.sub(r"\b(?:md5|sha1)\.Size\b", "sha256.Size", ln)
        out.append(ln)
    if re.search(r"\b(?:md5|sha1)\.", "\n".join(out)):
        return None
    return out


def _fix_go_sql(lines: List[str], i: int, f: dict, ft: str) -> Edit:
    line = lines[i]
    m = re.search(r"fmt\.Sprintf\s*\(", line)
    if not m:
        return None
    open_at = m.end() - 1
    close = match_paren(line, open_at)
    if close < 0:
        return None
    args = split_args(line[open_at + 1:close])
    if len(args) < 2 or not re.match(r'^("(?:[^"\\]|\\.)*"|`[^`]*`)$', args[0]):
        return None
    fmt = args[0][1:-1]
    verbs = re.findall(r"%.", fmt)
    if any(v not in ("%s", "%d", "%v") for v in verbs) or len(verbs) != len(args) - 1:
        return None
    style = _sql_style("\n".join(lines), "go")
    out, pos, n = [], 0, 0
    for p in re.finditer(r"('?)%[sdv]('?)", fmt):
        if p.group(1) != p.group(2) or not _value_position(fmt[:p.start()]):
            return None
        n += 1
        out.append(fmt[pos:p.start()])
        out.append(f"${n}" if style == "$" else "?")
        pos = p.end()
    out.append(fmt[pos:])
    new_lit = args[0][0] + "".join(out) + args[0][-1]
    new = line[:m.start()] + ", ".join([new_lit] + args[1:]) + line[close + 1:]
    return lines[:i] + [new] + lines[i + 1:]


# ---------------------------------------------------------------------------------------------------------------------- C
def _array_decl(lines: List[str], i: int, name: str) -> bool:
    """Is ``name`` a local/global ``char name[N]`` array (so sizeof(name) is its length)? Function parameters do not count."""
    pat = re.compile(rf"\bchar\s+(?:[^;()]*,\s*)?{re.escape(name)}\s*\[\s*[^\]\s][^\]]*\]")
    for ln in lines[:i + 1]:
        m = pat.search(ln)
        if m and "(" not in ln[:m.start()]:
            return True
    return False


def _array_size(lines: List[str], i: int, name: str) -> Optional[int]:
    for ln in lines[:i + 1]:
        m = re.search(rf"\bchar\s+(?:[^;()]*,\s*)?{re.escape(name)}\s*\[\s*(\d+)\s*\]", ln)
        if m and "(" not in ln[:m.start()]:
            return int(m.group(1))
    return None


def _ensure_include(lines: List[str], header: str) -> List[str]:
    if any(re.match(rf"\s*#\s*include\s*[<\"](?:{re.escape(header)})[>\"]", ln) for ln in lines):
        return lines
    return _insert_after_imports(lines, f"#include <{header}>", r"^\s*#\s*include\b")


def _fix_c_format(lines: List[str], i: int, f: dict, ft: str) -> Edit:
    line = lines[i]
    new = re.sub(r"\bprintf\s*\(\s*([A-Za-z_]\w*)\s*\)", r'printf("%s", \1)', line, count=1)
    if new == line:
        new = re.sub(r"\b(fprintf|syslog)\s*\(\s*(\w+)\s*,\s*([A-Za-z_]\w*)\s*\)", r'\1(\2, "%s", \3)', line, count=1)
    return lines[:i] + [new] + lines[i + 1:] if new != line else None


def _fix_c_scanf(lines: List[str], i: int, f: dict, ft: str) -> Edit:
    line = lines[i]
    m = re.search(r"\b(scanf|fscanf|sscanf)\s*\(", line)
    if not m:
        return None
    close = match_paren(line, m.end() - 1)
    if close < 0:
        return None
    args = split_args(line[m.end():close])
    skip = {"scanf": 0, "fscanf": 1, "sscanf": 1}[m.group(1)]
    if len(args) <= skip + 1 or not args[skip].startswith('"'):
        return None
    fmt, dests = args[skip], args[skip + 1:]
    convs = list(re.finditer(r"%(\*?)(\d*)([a-zA-Z\[])", fmt))
    targets = [c for c in convs if not c.group(1)]
    if len(targets) != len(dests):
        return None
    new_fmt, pos = [], 0
    for c, d in zip(targets, dests):
        if c.group(3) == "s" and not c.group(2):
            if not re.match(r"^[A-Za-z_]\w*$", d):
                return None
            size = _array_size(lines, i, d)
            if not size or size < 2:
                return None
            new_fmt.append(fmt[pos:c.start()] + f"%{size - 1}s")
            pos = c.end()
    if not new_fmt:
        return None
    new_fmt.append(fmt[pos:])
    new_args = args[:skip] + ["".join(new_fmt)] + dests
    new = line[:m.end()] + ", ".join(new_args) + line[close:]
    return lines[:i] + [new] + lines[i + 1:]


def _fix_c_unsafe(lines: List[str], i: int, f: dict, ft: str) -> Edit:
    line = lines[i]
    m = re.search(r"\b(gets|strcpy|strcat|sprintf|vsprintf)\s*\(", line)
    if not m:
        return None
    fn = m.group(1)
    close = match_paren(line, m.end() - 1)
    if close < 0:
        return None
    args = split_args(line[m.end():close])
    if not args or not re.match(r"^[A-Za-z_]\w*$", args[0]) or not _array_decl(lines, i, args[0]):
        return None
    dst = args[0]
    statement = line[:m.start()].strip() == "" and line[close + 1:].strip().startswith(";")
    if fn == "gets" and len(args) == 1:
        repl, header = f"fgets({dst}, sizeof({dst}), stdin)", "stdio.h"
    elif fn == "sprintf" and len(args) >= 2:
        repl, header = f"snprintf({dst}, sizeof({dst}), {', '.join(args[1:])})", "stdio.h"
    elif fn == "vsprintf" and len(args) == 3:
        repl, header = f"vsnprintf({dst}, sizeof({dst}), {args[1]}, {args[2]})", "stdio.h"
    elif fn == "strcpy" and len(args) == 2 and statement:
        repl, header = f'snprintf({dst}, sizeof({dst}), "%s", {args[1]})', "stdio.h"
    elif fn == "strcat" and len(args) == 2 and statement:
        repl, header = f"strncat({dst}, {args[1]}, sizeof({dst}) - strlen({dst}) - 1)", "string.h"
    else:
        return None
    new = line[:m.start()] + repl + line[close + 1:]
    return _ensure_include(lines[:i] + [new] + lines[i + 1:], header)


# ----------------------------------------------------------------------------------------------------------- Django / Python
def _fix_django_debug(lines: List[str], i: int, f: dict, ft: str) -> Edit:
    new = re.sub(r"^DEBUG\s*=\s*True\b.*$", 'DEBUG = os.environ.get("DJANGO_DEBUG", "").lower() in ("1", "true", "yes")', lines[i])
    return _ensure_python_import(lines[:i] + [new] + lines[i + 1:], "os", "import os") if new != lines[i] else None


def _fix_django_hosts(lines: List[str], i: int, f: dict, ft: str) -> Edit:
    new = re.sub(r"^ALLOWED_HOSTS\s*=\s*\[\s*['\"]\*['\"]\s*\].*$",
                 'ALLOWED_HOSTS = [h for h in os.environ.get("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",") if h]', lines[i])
    return _ensure_python_import(lines[:i] + [new] + lines[i + 1:], "os", "import os") if new != lines[i] else None


def _fix_mark_safe(lines: List[str], i: int, f: dict, ft: str) -> Edit:
    if any(re.match(r"\s*(?:def|class)\s+escape\b|\s*escape\s*=", ln) for ln in lines):
        return None
    new = re.sub(r"\bmark_safe\s*\(\s*([A-Za-z_][\w.]*)\s*\)", r"escape(\1)", lines[i], count=1)
    if new == lines[i]:
        return None
    out = lines[:i] + [new] + lines[i + 1:]
    if not any(re.match(r"\s*from\s+django\.utils\.html\s+import\s+.*\bescape\b", ln) for ln in out):
        out = _insert_after_imports(out, "from django.utils.html import escape", r"^(?:import|from)\s+\S")
    return out


def _fix_py_sql(lines: List[str], i: int, f: dict, ft: str) -> Edit:
    line = lines[i]
    m = re.search(r"\.(execute|executemany|raw)\s*\(\s*", line)
    if not m:
        return None
    open_at = line.index("(", m.start())
    close = match_paren(line, open_at)
    if close < 0:
        return None
    inner = line[open_at + 1:close]
    args = split_args(inner)
    if len(args) != 1:
        return None
    from codeghost_core.healing.sql_params import uses_other_sql_library
    if uses_other_sql_library("\n".join(lines)):            # asyncpg/SQLAlchemy/ORM execute(): not a DB-API call
        return None
    style = _sql_style("\n".join(lines), "py", f.get("_sql_paramstyle"))
    ph = lambda n: style                                    # noqa: E731  (positional placeholder)
    expr = args[0]
    sql, params = None, []
    fm = re.match(r"""^f(["'])(.*)\1$""", expr)
    if fm:
        body = fm.group(2)
        if "{{" in body or "}}" in body:
            return None
        out, pos = [], 0
        for p in re.finditer(r"""(['"]?)\{([^{}!:]+)\}(['"]?)""", body):
            if p.group(1) != p.group(3) or not _value_position(body[:p.start()]):
                return None
            out += [body[pos:p.start()], ph(len(params))]
            params.append(p.group(2).strip())
            pos = p.end()
        out.append(body[pos:])
        sql = "".join(out)
        q = fm.group(1)
    else:
        pm = re.match(r"""^(["'])((?:[^"'\\]|\\.)*)\1\s*%\s*(.+)$""", expr)
        fo = re.match(r"""^(["'])((?:[^"'\\]|\\.)*)\1\.format\((.*)\)$""", expr)
        if pm:
            q, body, rhs = pm.group(1), pm.group(2), pm.group(3).strip()
            vals = split_args(rhs[1:-1]) if rhs.startswith("(") and rhs.endswith(")") else [rhs]
            out, pos = [], 0
            for p in re.finditer(r"""(['"]?)%[sd](['"]?)""", body):
                if p.group(1) != p.group(2) or not _value_position(body[:p.start()]):
                    return None
                out += [body[pos:p.start()], ph(len(params))]
                pos = p.end()
                params.append("")
            out.append(body[pos:])
            if len(params) != len(vals) or re.search(r"%[^%sd]", re.sub(r"%[sd]", "", body)):
                return None
            params, sql = vals, "".join(out)
        elif fo:
            q, body, rest = fo.group(1), fo.group(2), fo.group(3)
            vals = split_args(rest)
            if any("=" in v.split("(")[0] for v in vals) or "{" in re.sub(r"\{\}", "", body):
                return None
            out, pos = [], 0
            for p in re.finditer(r"""(['"]?)\{\}(['"]?)""", body):
                if p.group(1) != p.group(2) or not _value_position(body[:p.start()]):
                    return None
                out += [body[pos:p.start()], ph(len(params))]
                pos = p.end()
                params.append("")
            out.append(body[pos:])
            if len(params) != len(vals):
                return None
            params, sql = vals, "".join(out)
        else:
            return None
    if not params:
        return None
    if m.group(1) == "raw":
        plist = "[" + ", ".join(params) + "]"
    else:
        plist = "(" + ", ".join(params) + ("," if len(params) == 1 else "") + ")"
    new_call = f"{q}{sql}{q}, {plist}"
    new = line[:open_at + 1] + new_call + line[close:]
    return lines[:i] + [new] + lines[i + 1:]


def _fix_js_cookie(lines: List[str], i: int, f: dict, ft: str) -> Edit:
    new = re.sub(r"\b(httpOnly|secure)(\s*:\s*)false\b", r"\1\2true", lines[i])
    return lines[:i] + [new] + lines[i + 1:] if new != lines[i] else None


RULES: Dict[str, Callable[[List[str], int, dict, str], Edit]] = {
    "JS_INSECURE_TLS": lambda L, i, f, t: (_flip(r"(rejectUnauthorized\s*:\s*)false", r"\1true")(L, i, f, t)
                                           or _flip(r"(NODE_TLS_REJECT_UNAUTHORIZED[^=]*=\s*['\"])0(['\"])", r"\g<1>1\2")(L, i, f, t)),
    "JS_WEAK_CRYPTO": _flip(r"(createHash\(\s*['\"])(?:md5|sha1)(['\"])", r"\1sha256\2", re.I),
    "JS_INSECURE_RANDOM": _fix_js_random,
    "JS_SQL_INJECTION": _fix_js_sql,
    "JS_PATH_TRAVERSAL": _fix_js_path,
    "JS_OPEN_REDIRECT": _fix_js_redirect,
    "JS_JWT_NONE_ALG": _flip(r"(algorithms?\s*:\s*\[?\s*['\"])none(['\"])", r"\1HS256\2", re.I),
    "EXPRESS_INSECURE_COOKIE": _fix_js_cookie,
    "EXPRESS_CORS_WILDCARD": _fix_cors,
    "GO_INSECURE_TLS": _flip(r"(InsecureSkipVerify\s*:\s*)true", r"\1false"),
    "GO_WEAK_CRYPTO": _fix_go_crypto,
    "GO_SQL_INJECTION": _fix_go_sql,
    "C_FORMAT_STRING": _fix_c_format,
    "C_UNBOUNDED_SCANF": _fix_c_scanf,
    "CPP_UNSAFE_FUNCTION": _fix_c_unsafe,
    "DJANGO_DEBUG_TRUE": _fix_django_debug,
    "DJANGO_ALLOWED_HOSTS_WILDCARD": _fix_django_hosts,
    "DJANGO_INSECURE_COOKIE": _flip(r"(=\s*)False\b", r"\1True"),
    "DJANGO_MARK_SAFE": _fix_mark_safe,
    "PY_SQL_FORMAT": _fix_py_sql,
    "TAINT_SQL_INJECTION": _fix_py_sql,
    "SPRING_H2_CONSOLE": _flip(r"(\s*[=:]\s*)true\b", r"\1false"),
    "SPRING_STACKTRACE_EXPOSED": _flip(r"(\s*[=:]\s*)(?:always|on_param)\b", r"\1never", re.I),
    "SPRING_HEALTH_DETAILS": _flip(r"(\s*[=:]\s*)always\b", r"\1when-authorized", re.I),
}

MANUAL = {
    "DJANGO_CSRF_EXEMPT",             # removing it breaks API clients: a decision
    "SPRING_CSRF_DISABLED", "SPRING_PERMIT_ALL",
    "GO_UNESCAPED_HTML",
}

HINTS = {
    "JS_COMMAND_INJECTION": "Do not build a shell string. Use child_process.execFile or spawn with an array of arguments (no shell), or validate the input against an allow-list.",
    "JS_REFLECTED_XSS": "Escape request input before it goes into HTML (an escape-html helper), or send it as JSON/plain text with res.json/res.type('text').",
    "JS_SQL_INJECTION": "Use query parameters: put ? (or $1, $2 for PostgreSQL) in the SQL text and pass the values as an array argument.",
    "GO_COMMAND_INJECTION": "Do not pass a shell command line. Call exec.Command with the program and each argument separately, and validate the input.",
    "GO_SQL_INJECTION": "Use placeholders (? or $1) in the query text and pass the values as separate arguments to Query/Exec.",
    "PY_SQL_FORMAT": "Use query parameters: placeholders in the SQL text and the values as a separate tuple/list argument; never format them into the string.",
    "CPP_UNSAFE_FUNCTION": "Replace it with the bounded version (fgets, snprintf, strncat) and pass the real buffer size.",
    "C_FORMAT_STRING": "Pass the variable as an argument to a constant format: printf(\"%s\", text).",
    "C_UNBOUNDED_SCANF": "Give %s a width one smaller than the buffer, e.g. %63s for char buf[64].",
}


# rules added in codeghost_core/analysis/langrules_ext.py (PHP, Go, C, Rust, TypeScript, Python async, Spring extras)
from codeghost_core.healing import langfix_ext as _ext  # noqa: E402

RULES.update(_ext.RULES)
MANUAL |= _ext.MANUAL
HINTS.update(_ext.HINTS)

# rules added in codeghost_core/analysis/security_ext.py (Dockerfile, OpenAPI, missing authorization): all need a human decision
from codeghost_core.analysis import security_ext as _sec  # noqa: E402

MANUAL |= _sec.MANUAL
HINTS.update(_sec.HINTS)
