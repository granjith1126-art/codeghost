"""Driver-aware SQL parameterization for Python DB-API repairs, and a binding check for patched queries.

Two jobs:

* ``parameterize_call`` turns ``cur.execute(f"... '{x}' ...")`` (f-string, ``+`` concatenation or ``%`` formatting) into
  ``cur.execute("... ? ...", (str(x),))`` using the placeholder style of the database driver the file imports
  (``?`` for sqlite3, ``%s`` for psycopg2/psycopg/pymysql/MySQLdb/mysql.connector/pg8000/aiopg/aiomysql). A value that was
  interpolated inside a quoted SQL literal takes the whole literal with it, so ``LIKE '%{n}%'`` becomes ``LIKE ?`` with the
  parameter ``'%' + str(n) + '%'``: the wildcards stay part of the value. It returns None (no repair) when the driver is
  unknown or ambiguous, or the value sits where a parameter cannot go (table or column names, ``IN (...)`` lists, part of a
  word, a double-quoted identifier).

* ``sql_binding_problems`` finds ``execute`` calls whose SQL text and parameter tuple would fail when the query runs:
  a placeholder of the wrong style for the driver, a placeholder inside a quoted literal (which the driver does not bind),
  or a different number of placeholders and parameters. The verifier uses it to refuse a patch that is syntactically fine
  but would raise ``ProgrammingError`` / ``TypeError`` at run time.
"""
from __future__ import annotations

import ast
import re
from typing import List, Optional, Tuple

QMARK_DRIVERS = {"sqlite3", "aiosqlite"}
FORMAT_DRIVERS = {"django", "psycopg2", "psycopg", "pymysql", "MySQLdb", "mysql", "pg8000", "aiopg", "aiomysql", "pgdb"}

# Libraries whose execute() does not take a DB-API (sql, tuple) pair in either style: asyncpg wants $1 and *args,
# SQLAlchemy 2 wants text() with named binds, the ORMs have their own APIs. A file importing one is never repaired
# with the repository's DB-API style, because its execute() may be this library's.
OTHER_SQL_LIBS = {"asyncpg", "sqlalchemy", "sqlmodel", "databases", "peewee", "pony", "tortoise", "records", "psycopg_pool"}

_IDENT_CONTEXT = re.compile(
    r"(?:\bFROM|\bJOIN|\bINTO|\bUPDATE|\bTABLE|\bORDER\s+BY|\bGROUP\s+BY|\bLIMIT|\bOFFSET|\bIN\s*\(|\bAS|\.)\s*$", re.I)
_EXEC_NAMES = (".execute", ".executemany")


def _imported_modules(text: str) -> Optional[set]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None
    mods = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            mods.add(node.module.split(".")[0])
    return mods


def uses_other_sql_library(text: str) -> bool:
    """True when the file imports a database library that is not a plain DB-API driver (see OTHER_SQL_LIBS)."""
    mods = _imported_modules(text)
    return bool(mods and mods & OTHER_SQL_LIBS)


def detect_paramstyle(text: str) -> Optional[str]:
    """``"qmark"``, ``"format"`` or None from the database modules a Python file imports (None if none or both kinds)."""
    mods = _imported_modules(text)
    if not mods:
        return None
    q, f = bool(mods & QMARK_DRIVERS), bool(mods & FORMAT_DRIVERS)
    if q == f:
        return None
    return "qmark" if q else "format"


_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "site-packages", "dist", "build"}


def detect_repo_paramstyle(root, max_files: int = 400) -> Optional[str]:
    """The placeholder style for a file that imports no driver itself: the one driver kind the repository imports, else None."""
    import os
    from pathlib import Path
    kinds = set()
    seen = 0
    for dirpath, dirs, files in os.walk(Path(root)):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        for name in sorted(files):
            if not name.endswith(".py"):
                continue
            seen += 1
            if seen > max_files:
                break
            try:
                st = detect_paramstyle((Path(dirpath) / name).read_text(encoding="utf-8", errors="replace"))
            except OSError:
                continue
            if st:
                kinds.add(st)
        if seen > max_files:
            break
    return kinds.pop() if len(kinds) == 1 else None


# ------------------------------------------------------------------------------------------------ building the query
def _segments(node: ast.AST, top: bool = True) -> Optional[List[Tuple[str, str]]]:
    """Flatten the SQL expression into ("lit", text) and ("val", python-expression) pieces, or None if not understood."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return None if top else [("lit", node.value)]
    if isinstance(node, ast.JoinedStr):
        out: List[Tuple[str, str]] = []
        for part in node.values:
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                out.append(("lit", part.value))
            elif isinstance(part, ast.FormattedValue) and part.format_spec is None and part.conversion in (-1, 115):
                out.append(("val", ast.unparse(part.value)))
            else:
                return None                                   # {x!r}, {x:05d}: the text differs from str(x)
        return out
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _segments(node.left, False), _segments(node.right, False)
        return None if left is None or right is None else left + right
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) and isinstance(node.left, ast.Constant) \
            and isinstance(node.left.value, str):
        if isinstance(node.right, ast.Dict) or isinstance(node.right, ast.Starred):
            return None
        vals = [ast.unparse(e) for e in node.right.elts] if isinstance(node.right, (ast.Tuple, ast.List)) else [ast.unparse(node.right)]
        out, k, s = [], 0, node.left.value
        buf = ""
        i = 0
        while i < len(s):
            if s[i] == "%":
                spec = s[i + 1:i + 2]
                if spec == "%":
                    buf += "%"
                elif spec in ("s", "d"):
                    if k >= len(vals):
                        return None
                    out.append(("lit", buf))
                    buf = ""
                    out.append(("val", vals[k] if spec == "s" else f"int({vals[k]})"))
                    k += 1
                else:
                    return None
                i += 2
                continue
            buf += s[i]
            i += 1
        out.append(("lit", buf))
        return out if k == len(vals) else None
    if not top and isinstance(node, (ast.Name, ast.Attribute, ast.Subscript, ast.Call)):
        return [("val", ast.unparse(node))]
    return None


def _quote_state(text: str, in_quote: bool) -> bool:
    for ch in text:
        if ch == "'":
            in_quote = not in_quote                           # '' inside a literal toggles twice: still inside
    return in_quote


def build_parameterized(sql_node: ast.AST, style: str) -> Optional[Tuple[str, List[str]]]:
    """(SQL with placeholders, parameter expressions) or None when the query cannot be parameterized safely."""
    segs = _segments(sql_node)
    if not segs or not any(k == "val" for k, _ in segs):
        return None
    ph = "?" if style == "qmark" else "%s"
    sql, params = "", []
    i = 0
    in_quote = False
    while i < len(segs):
        kind, val = segs[i]
        if kind == "lit":
            sql += val
            in_quote = _quote_state(val, in_quote)
            i += 1
            continue
        if not in_quote:
            nxt = segs[i + 1][1] if i + 1 < len(segs) and segs[i + 1][0] == "lit" else ""
            if _IDENT_CONTEXT.search(sql) or re.search(r'[\w"`]$', sql) or re.match(r'[\w"`(]', nxt):
                return None                                   # identifier, list or part of a word: not a value position
            sql += "\0"
            params.append(val)
            i += 1
            continue
        # Inside a quoted literal: the literal (with its wildcards and other text) becomes the parameter value.
        qpos = sql.rfind("'")
        prefix = sql[qpos + 1:].replace("''", "'")
        sql = sql[:qpos]
        pieces = ([repr(prefix)] if prefix else []) + [f"str({val})"]
        i += 1
        closed = False
        while i < len(segs):
            k2, v2 = segs[i]
            if k2 == "val":
                pieces.append(f"str({v2})")
                i += 1
                continue
            j, n = 0, len(v2)
            while j < n:
                if v2[j] == "'":
                    if j + 1 < n and v2[j + 1] == "'":
                        j += 2
                        continue
                    break
                j += 1
            if j < n:
                inner = v2[:j].replace("''", "'")
                if inner:
                    pieces.append(repr(inner))
                rest = v2[j + 1:]
                segs[i] = ("lit", rest)
                closed = True
                break
            pieces.append(repr(v2.replace("''", "'")))
            i += 1
        if not closed:
            return None
        in_quote = False
        sql += "\0"
        params.append(" + ".join(pieces))
    if in_quote or not params:
        return None
    if style == "format":
        sql = sql.replace("%", "%%")
    sql = sql.replace("\0", ph)
    if not re.match(r"\s*(SELECT|INSERT|UPDATE|DELETE|WITH|REPLACE)\b", sql, re.I):
        return None
    return sql, params


def parameterize_call(text: str, call: ast.Call, fallback_style: Optional[str] = None) -> Optional[str]:
    """The patched source for one ``execute`` call, or None when it should not be repaired automatically.
    ``fallback_style`` (from ``detect_repo_paramstyle``) is used only when the file itself imports no driver."""
    func = ast.unparse(call.func)
    if not func.endswith(_EXEC_NAMES) or len(call.args) != 1 or call.keywords:
        return None
    if uses_other_sql_library(text):
        return None
    style = detect_paramstyle(text) or fallback_style
    if style is None:
        return None
    built = build_parameterized(call.args[0], style)
    if not built:
        return None
    sql, params = built
    tup = f"({params[0]},)" if len(params) == 1 else f"({', '.join(params)})"
    return f"{func}({sql!r}, {tup})"


# ------------------------------------------------------------------------------------------------ checking a query
def _placeholders_outside_quotes(sql: str) -> Tuple[int, int, bool]:
    """(number of ? outside literals, number of %s outside literals, any placeholder inside a quoted literal)."""
    q = f = 0
    inside_ph = False
    in_quote = False
    i = 0
    while i < len(sql):
        c = sql[i]
        if c == "'":
            in_quote = not in_quote
        elif c == "%" and sql[i + 1:i + 2] == "%":
            i += 2
            continue
        elif c == "?" or (c == "%" and sql[i + 1:i + 2] == "s"):
            if in_quote:
                inside_ph = True
            elif c == "?":
                q += 1
            else:
                f += 1
        i += 1
    return q, f, inside_ph


def sql_binding_problems(text: str, fallback_style: Optional[str] = None) -> List[str]:
    """Problems that would make an ``execute(sql, params)`` call fail or bind nothing when it runs.
    ``fallback_style`` is the repository's driver style, used when the file imports no driver itself."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    if uses_other_sql_library(text):
        return []
    style = detect_paramstyle(text) or fallback_style
    problems: List[str] = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and ast.unparse(node.func).endswith(_EXEC_NAMES) and len(node.args) >= 2):
            continue
        sql_node, params_node = node.args[0], node.args[1]
        if not (isinstance(sql_node, ast.Constant) and isinstance(sql_node.value, str)):
            continue
        if not isinstance(params_node, (ast.Tuple, ast.List)) or ast.unparse(node.func).endswith(".executemany"):
            continue
        sql = sql_node.value
        if "%(" in sql or re.search(r":\w+", re.sub(r"'[^']*'", "", sql)):
            continue                                          # named styles: not checked here
        q, f, inside = _placeholders_outside_quotes(sql)
        n = len(params_node.elts)
        where = f"line {node.lineno}"
        if inside:
            problems.append(f"{where}: a placeholder sits inside a quoted SQL literal, so the driver will not bind it.")
        if style == "format" and q:
            problems.append(f"{where}: '?' placeholders, but this file's driver uses '%s'.")
        elif style == "qmark" and f:
            problems.append(f"{where}: '%s' placeholders, but sqlite3 uses '?'.")
        used = f if style == "format" else q if style == "qmark" else max(q, f)
        if used != n:
            problems.append(f"{where}: {used} placeholder(s) for {n} parameter(s).")
    return problems
