"""Data-flow (taint) analysis for Python: does user-controlled input reach a dangerous call?

A pattern rule says "this file calls ``subprocess`` with ``shell=True``". Taint analysis says whether anything an attacker controls
actually gets there. It follows values through assignments, string building (f-strings, ``+``, ``%``, ``.format``), containers,
``self`` attributes and calls to functions (in the same file, and in other files of the repository through
``find_project_taint_flows``), and stops at sanitizers and guards.

Sanitizers are specific to the kind of sink: ``shlex.quote`` makes a value safe for a shell command but not for SQL, ``html.escape``
only for HTML, ``os.path.basename`` only for a file path; ``int()`` makes it safe everywhere. Guards are understood on the branch
they protect: ``if x not in ALLOWED: return``, ``if not x.isdigit(): abort()``, ``if ".." in x: raise``, a resolved path checked with
``startswith`` / ``commonpath`` / ``is_relative_to``, and a URL whose host is checked against an allowlist. Conditions made only of
constants are evaluated, so a branch that can never run carries no taint.

Sources: ``input()``, ``sys.argv``, ``sys.stdin``, socket ``recv``, anything read from a web request (Flask, Django, FastAPI and
Starlette, Tornado, aiohttp, Twisted ``req.args``), the parameters of route handlers and of Django views. Environment variables and
configuration are not sources. Sinks: shell commands and process creation, ``eval``/``exec``, SQL (DB-API ``execute``, SQLAlchemy,
Django ``raw``/``extra``/``RawSQL``, pandas), file paths (``open``, ``codecs.open``, ``pathlib``, ``os``/``shutil``, archives,
``send_file``), outgoing requests and sockets (SSRF), redirects, deserialization, template strings and HTML.

Limits (on purpose, to stay fast and predictable): no aliasing through containers mutated later, one level of object attributes
(``self.x``), and a function is summarised once for all its callers (context-insensitive).
"""

from __future__ import annotations

import ast
import operator
import re
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, Iterable, List, Optional, Set, Tuple

from codeghost_core.analysis.provenance import is_safe_fixed_redirect, is_safe_fixed_ssrf_url
from codeghost_core.engine.cfg import parse_predicate_guards

# A label is "<origin>" or "<origin>~<kind>.<kind>": the origin is "S12" (a source read at line 12) or "P0" (the function's
# first parameter); the kinds after "~" are the sink kinds the value has already been made safe for.
Labels = FrozenSet[str]
EMPTY: Labels = frozenset()

SQL, CMD, PATH, SSRF, XSS, REDIRECT, CODE, DESER, TEMPLATE = "sql", "cmd", "path", "ssrf", "xss", "redirect", "code", "deser", "tmpl"
ALL_KINDS: FrozenSet[str] = frozenset({SQL, CMD, PATH, SSRF, XSS, REDIRECT, CODE, DESER, TEMPLATE})
RULE_KIND = {
    "TAINT_SQL_INJECTION": SQL, "TAINT_COMMAND_INJECTION": CMD, "TAINT_PATH_TRAVERSAL": PATH, "TAINT_SSRF": SSRF,
    "TAINT_XSS": XSS, "TAINT_OPEN_REDIRECT": REDIRECT, "TAINT_CODE_INJECTION": CODE, "TAINT_DESERIALIZATION": DESER,
    "TAINT_TEMPLATE_INJECTION": TEMPLATE,
}
_GUARD_CWE_KIND = {"sqli": SQL, "cmdi": CMD, "xss": XSS, "path_traversal": PATH, "open_redirect": REDIRECT, "ssrf": SSRF,
                   "ssti": TEMPLATE}

# sanitizer -> the sink kinds its result is safe for
_NUMERIC = ALL_KINDS
SANITIZER_KINDS: Dict[str, FrozenSet[str]] = {
    **{n: _NUMERIC for n in ("int", "float", "bool", "len", "round", "abs", "ord", "hex", "oct", "bin", "uuid.UUID", "UUID",
                             "Decimal", "decimal.Decimal", "ipaddress.ip_address", "ipaddress.ip_network", "hash", "id",
                             "datetime.date.fromisoformat", "datetime.datetime.fromisoformat", "math.floor", "math.ceil")},
    **{n: frozenset({CMD}) for n in ("shlex.quote", "pipes.quote", "shlex.join")},
    **{n: frozenset({XSS}) for n in ("html.escape", "markupsafe.escape", "cgi.escape", "escape", "bleach.clean",
                                     "django.utils.html.escape", "django.utils.html.conditional_escape", "conditional_escape",
                                     "flask.escape", "jinja2.escape", "xml.sax.saxutils.escape", "urllib.parse.quote",
                                     "urllib.parse.quote_plus", "quote_plus", "urlencode", "urllib.parse.urlencode")},
    "quote": frozenset({XSS, CMD}),          # shlex.quote or urllib.parse.quote imported bare: safe for HTML either way
    **{n: frozenset({PATH}) for n in ("os.path.basename", "basename", "secure_filename", "werkzeug.utils.secure_filename",
                                      "pathvalidate.sanitize_filename", "pathvalidate.sanitize_filepath", "safe_join",
                                      "werkzeug.security.safe_join", "werkzeug.utils.safe_join", "flask.safe_join")},
    **{n: frozenset({REDIRECT, SSRF}) for n in ("url_for", "flask.url_for", "reverse", "django.urls.reverse",
                                                "django.shortcuts.resolve_url", "resolve_url")},
    **{n: frozenset({SQL}) for n in ("psycopg2.sql.Identifier", "psycopg2.sql.Literal", "sql.Identifier", "sql.Literal",
                                     "sqlalchemy.bindparam", "bindparam", "MySQLdb.escape_string", "escape_string",
                                     "pymysql.converters.escape_string", "sqlite3.complete_statement")},
    **{n: frozenset({DESER, CODE}) for n in ("json.loads", "json.load", "ast.literal_eval")},
}
# checks that return True/False for "is this safe": used in conditions, they guard a variable (see _guard_vars)
_CHECK_FUNCS: Dict[str, FrozenSet[str]] = {
    "is_safe_url": frozenset({REDIRECT, SSRF}), "is_safe_redirect_url": frozenset({REDIRECT, SSRF}),
    "url_has_allowed_host_and_scheme": frozenset({REDIRECT, SSRF}),
    "django.utils.http.url_has_allowed_host_and_scheme": frozenset({REDIRECT, SSRF}),
    "is_valid_filename": frozenset({PATH}), "is_safe_path": frozenset({PATH}),
}
# imported helpers judged by their name (their body is in another package): the words say which sink they protect
_NAME_KIND_WORDS = [
    (re.compile(r"sql|query|ident", re.I), frozenset({SQL})),
    (re.compile(r"shell|cmd|command|arg", re.I), frozenset({CMD})),
    (re.compile(r"html|xss|markup", re.I), frozenset({XSS})),
    (re.compile(r"path|file|dir", re.I), frozenset({PATH})),
    (re.compile(r"url|uri|host|redirect", re.I), frozenset({REDIRECT, SSRF})),
]
_SANITIZER_NAME = re.compile(r"(sanitiz|escap|quote|validat|clean|safe_|is_safe|whitelist|allowlist)", re.I)
_ROUTE_DECORATORS = {"route", "get", "post", "put", "delete", "patch", "api_route", "websocket", "head", "options"}
_RESOLVING = {"os.path.realpath", "os.path.abspath", "os.path.normpath", "realpath", "abspath", "normpath", "resolve",
              "absolute", "safe_join", "werkzeug.security.safe_join", "werkzeug.utils.safe_join"}

_SSRF = ("TAINT_SSRF", "an outgoing request URL")
_PATHS = ("TAINT_PATH_TRAVERSAL", "a file path")
_CMDS = ("TAINT_COMMAND_INJECTION", "a shell command")
# qualified call name -> (rule id, what it is)
SINKS: Dict[str, Tuple[str, str]] = {
    "os.system": _CMDS, "os.popen": _CMDS, "subprocess.getoutput": _CMDS, "subprocess.getstatusoutput": _CMDS,
    "commands.getoutput": _CMDS, "asyncio.create_subprocess_shell": _CMDS,
    "eval": ("TAINT_CODE_INJECTION", "eval()"), "exec": ("TAINT_CODE_INJECTION", "exec()"),
    "compile": ("TAINT_CODE_INJECTION", "compile()"),
    "__import__": ("TAINT_CODE_INJECTION", "a dynamic import"), "importlib.import_module": ("TAINT_CODE_INJECTION", "a dynamic import"),
    **{n: _PATHS for n in ("open", "io.open", "codecs.open", "os.open", "os.remove", "os.unlink", "os.rmdir", "os.removedirs",
                           "os.rename", "os.renames", "os.replace", "os.makedirs", "os.mkdir", "os.listdir", "os.scandir",
                           "os.chmod", "os.chown", "os.symlink", "os.link", "os.truncate", "os.walk",
                           "shutil.rmtree", "shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.copytree", "shutil.move",
                           "shutil.make_archive", "send_file", "flask.send_file", "FileResponse", "django.http.FileResponse",
                           "starlette.responses.FileResponse", "fastapi.responses.FileResponse",
                           "tarfile.open", "zipfile.ZipFile", "pathlib.Path.open", "aiofiles.open", "linecache.getlines",
                           "fileinput.input", "numpy.load", "numpy.save", "np.load", "np.save", "imp.load_source")},
    **{n: _SSRF for n in ("requests.get", "requests.post", "requests.put", "requests.delete", "requests.patch", "requests.head",
                          "requests.options", "requests.request", "httpx.get", "httpx.post", "httpx.put", "httpx.delete",
                          "httpx.patch", "httpx.head", "httpx.request", "httpx.stream", "urllib.request.urlopen", "urlopen",
                          "urllib.request.Request", "urllib.request.urlretrieve", "urllib.urlopen", "urllib2.urlopen",
                          "urllib3.request", "http.client.HTTPConnection", "http.client.HTTPSConnection",
                          "httplib.HTTPConnection", "httplib2.Http.request", "pycurl.Curl.setopt", "socket.create_connection",
                          "ftplib.FTP", "smtplib.SMTP", "telnetlib.Telnet", "xmlrpc.client.ServerProxy")},
    "redirect": ("TAINT_OPEN_REDIRECT", "a redirect target"), "flask.redirect": ("TAINT_OPEN_REDIRECT", "a redirect target"),
    "HttpResponseRedirect": ("TAINT_OPEN_REDIRECT", "a redirect target"),
    "django.http.HttpResponseRedirect": ("TAINT_OPEN_REDIRECT", "a redirect target"),
    "django.shortcuts.redirect": ("TAINT_OPEN_REDIRECT", "a redirect target"),
    "RedirectResponse": ("TAINT_OPEN_REDIRECT", "a redirect target"),
    "starlette.responses.RedirectResponse": ("TAINT_OPEN_REDIRECT", "a redirect target"),
    "fastapi.responses.RedirectResponse": ("TAINT_OPEN_REDIRECT", "a redirect target"),
    "pickle.loads": ("TAINT_DESERIALIZATION", "pickle"), "pickle.load": ("TAINT_DESERIALIZATION", "pickle"),
    "cPickle.loads": ("TAINT_DESERIALIZATION", "pickle"), "_pickle.loads": ("TAINT_DESERIALIZATION", "pickle"),
    "marshal.loads": ("TAINT_DESERIALIZATION", "marshal"), "dill.loads": ("TAINT_DESERIALIZATION", "dill"),
    "shelve.open": ("TAINT_DESERIALIZATION", "shelve"), "joblib.load": ("TAINT_DESERIALIZATION", "joblib"),
    "yaml.load": ("TAINT_DESERIALIZATION", "yaml.load"), "yaml.unsafe_load": ("TAINT_DESERIALIZATION", "yaml.unsafe_load"),
    "jsonpickle.decode": ("TAINT_DESERIALIZATION", "jsonpickle"),
    "render_template_string": ("TAINT_TEMPLATE_INJECTION", "a template string"),
    "flask.render_template_string": ("TAINT_TEMPLATE_INJECTION", "a template string"),
    "jinja2.Template": ("TAINT_TEMPLATE_INJECTION", "a template string"), "Template": ("TAINT_TEMPLATE_INJECTION", "a template string"),
    "jinja2.Environment.from_string": ("TAINT_TEMPLATE_INJECTION", "a template string"),
    "Markup": ("TAINT_XSS", "HTML marked safe"), "markupsafe.Markup": ("TAINT_XSS", "HTML marked safe"),
    "mark_safe": ("TAINT_XSS", "HTML marked safe"), "django.utils.safestring.mark_safe": ("TAINT_XSS", "HTML marked safe"),
    "format_html": ("TAINT_XSS", "HTML marked safe"),
    "sqlalchemy.text": ("TAINT_SQL_INJECTION", "a SQL query"), "text": ("TAINT_SQL_INJECTION", "a SQL query"),
    "sqlalchemy.sql.text": ("TAINT_SQL_INJECTION", "a SQL query"), "sqlalchemy.sql.expression.text": ("TAINT_SQL_INJECTION", "a SQL query"),
    "RawSQL": ("TAINT_SQL_INJECTION", "a SQL query"), "django.db.models.expressions.RawSQL": ("TAINT_SQL_INJECTION", "a SQL query"),
    "pandas.read_sql": ("TAINT_SQL_INJECTION", "a SQL query"), "pandas.read_sql_query": ("TAINT_SQL_INJECTION", "a SQL query"),
    "pd.read_sql": ("TAINT_SQL_INJECTION", "a SQL query"), "pd.read_sql_query": ("TAINT_SQL_INJECTION", "a SQL query"),
}
# constructor -> the class name used for its methods (`s = requests.Session(); s.get(url)` is "requests.Session.get")
_CLIENT_TYPES = {
    "requests.Session": "requests.Session", "requests.session": "requests.Session", "httpx.Client": "httpx.Client",
    "httpx.AsyncClient": "httpx.Client", "aiohttp.ClientSession": "aiohttp.ClientSession",
    "urllib3.PoolManager": "urllib3.PoolManager", "urllib3.ProxyManager": "urllib3.PoolManager",
    "socket.socket": "socket.socket", "socket.create_connection": "socket.socket", "pycurl.Curl": "pycurl.Curl",
    "httplib2.Http": "httplib2.Http", "pathlib.Path": "pathlib.Path", "Path": "pathlib.Path",
    "jinja2.Environment": "jinja2.Environment", "Environment": "jinja2.Environment",
    "ftplib.FTP": "ftplib.FTP",
}
_CLIENT_METHOD_SINKS: Dict[str, Tuple[Tuple[str, str], int]] = {        # "<type>.<method>" -> (sink, URL argument index)
    **{f"{t}.{m}": (_SSRF, 0) for t in ("requests.Session", "httpx.Client", "aiohttp.ClientSession")
       for m in ("get", "post", "put", "delete", "patch", "head", "options", "stream", "ws_connect")},
    **{f"{t}.request": (_SSRF, 1) for t in ("requests.Session", "httpx.Client", "aiohttp.ClientSession", "urllib3.PoolManager")},
    "urllib3.PoolManager.urlopen": (_SSRF, 1),
    "socket.socket.connect": (_SSRF, 0), "socket.socket.connect_ex": (_SSRF, 0), "socket.socket.sendto": (_SSRF, 1),
    "httplib2.Http.request": (_SSRF, 0), "ftplib.FTP.connect": (_SSRF, 0),
    "jinja2.Environment.from_string": (("TAINT_TEMPLATE_INJECTION", "a template string"), 0),
}
_PATH_METHOD_SINKS = {"read_text", "read_bytes", "write_text", "write_bytes", "extractall", "extract", "unlink", "rmdir",
                      "mkdir", "touch", "rename", "replace", "symlink_to", "hardlink_to", "chmod", "iterdir", "glob", "rglob"}
_SSRF_REQ_METHODS = {"get", "post", "put", "delete", "patch", "head", "request"}
SQL_METHODS = {"execute", "executemany", "executescript", "raw", "extra", "mogrify", "exec_driver_sql"}
SUBPROCESS_FUNCS = {"run", "call", "check_call", "check_output", "Popen"}
_SHELLS = ("sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "pwsh")
# taint rule -> the older pattern rule that already reports the same call (it gets upgraded instead of duplicated)
PATTERN_TWIN = {"TAINT_CODE_INJECTION": "DANGEROUS_EVAL_EXEC", "TAINT_COMMAND_INJECTION": "SUBPROCESS_SHELL_TRUE",
                "TAINT_DESERIALIZATION": "UNSAFE_DESERIALIZATION", "TAINT_XSS": "DJANGO_MARK_SAFE"}

# web request objects and what reading them looks like
_REQUEST_ROOTS = {"request", "req", "flask.request", "self.request", "bottle.request", "cherrypy.request", "web.input",
                  "falcon.Request", "starlette.requests.Request", "fastapi.Request"}
_REQUEST_RESOLVED = {"flask.request", "django.http.request", "fastapi.Request", "bottle.request", "quart.request",
                     "starlette.requests.Request", "sanic.request"}
_REQUEST_METHODS = {"get_argument", "get_arguments", "get_query_argument", "get_query_arguments", "get_body_argument",
                    "get_body_arguments", "get_cookie", "get_secure_cookie"}        # Tornado: self.get_argument(...)
_SOCKET_READS = {"recv", "recvfrom", "recv_into", "recvmsg"}
_MUTATORS = {"append", "extend", "insert", "add", "update", "set", "setdefault", "put", "put_nowait", "appendleft",
             "write", "writelines", "__setitem__", "push", "add_argument_value", "set_value"}


def _callee_tail(func: ast.AST) -> str:
    return func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""


def _lab(origin: str, kinds: Iterable[str] = ()) -> str:
    ks = sorted(set(kinds))
    return f"{origin}~{'.'.join(ks)}" if ks else origin


def origin_of(label: str) -> str:
    return label.split("~", 1)[0]


def cleared_of(label: str) -> FrozenSet[str]:
    return frozenset(label.split("~", 1)[1].split(".")) if "~" in label else frozenset()


def clear(labels: Labels, kinds: FrozenSet[str]) -> Labels:
    """The same values, now safe for `kinds` (a value safe for every kind carries no taint at all)."""
    if not kinds or not labels:
        return labels
    out = set()
    for l in labels:
        ks = cleared_of(l) | kinds
        if ks >= ALL_KINDS:
            continue
        out.add(_lab(origin_of(l), ks))
    return frozenset(out)


def live(labels: Labels, kind: str) -> Labels:
    """The labels that still matter for a sink of `kind`."""
    return frozenset(l for l in labels if kind not in cleared_of(l))


def _sources(labels: Labels) -> List[str]:
    return sorted({origin_of(l) for l in labels if l.startswith("S")}, key=lambda o: int(o[1:]))


@dataclass
class Flow:
    line: int
    col: int
    rule_id: str
    message: str


@dataclass
class Summary:
    params: List[str]
    param_sinks: Dict[int, List[Tuple[str, str]]] = field(default_factory=dict)      # param index -> [(rule, sink text)]
    returns: Labels = EMPTY                                                          # labels that reach `return`
    source_in_return: bool = False


def qualname(node: ast.AST) -> str:
    parts: List[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _root_name(node: ast.AST) -> str:
    while isinstance(node, (ast.Attribute, ast.Subscript, ast.Call)):
        node = node.value if not isinstance(node, ast.Call) else node.func
    return node.id if isinstance(node, ast.Name) else ""


def _names_in(node: ast.AST) -> Set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def is_constant_expr(node: ast.AST) -> bool:
    """A value fixed in the source: literals and `+`, `%`, f-string pieces of literals only."""
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.JoinedStr):
        return all(isinstance(v, ast.Constant) for v in node.values)
    if isinstance(node, ast.BinOp):
        return is_constant_expr(node.left) and is_constant_expr(node.right)
    if isinstance(node, (ast.Tuple, ast.List)):
        return all(is_constant_expr(e) for e in node.elts)
    return False


def _sanitizer_kinds(name: str) -> FrozenSet[str]:
    """What a call to an imported/builtin function named `name` makes its result safe for (empty: nothing)."""
    if not name:
        return frozenset()
    if name in SANITIZER_KINDS:
        return SANITIZER_KINDS[name]
    short = name.rsplit(".", 1)[-1]
    if short in SANITIZER_KINDS and "." not in short:
        k = SANITIZER_KINDS[short]
        if short in ("escape",) and not name.endswith(("html.escape", "markupsafe.escape", "cgi.escape")) and name != "escape":
            return frozenset()           # re.escape, ldap escape, ...: not an HTML escape
        return k
    if _SANITIZER_NAME.search(short) and not re.match(r"un(quote|escape)|unsafe", short, re.I):
        kinds = frozenset().union(*(k for rx, k in _NAME_KIND_WORDS if rx.search(short)))
        return kinds or ALL_KINDS
    return frozenset()


def _const_key(node: ast.Subscript) -> Optional[str]:
    """'d["k"]' for a subscript of a plain name by a literal key, else None."""
    if isinstance(node.value, ast.Name) and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, (str, int)):
        return f"{node.value.id}[{node.slice.value!r}]"
    return None


def _lit(node: ast.AST, consts: Dict[str, object]) -> Optional[object]:
    v = fold(node, consts)
    return v if isinstance(v, (str, int, float, bool)) else None


def _list_get(env: Dict[str, Labels], name: str) -> Optional[List[Labels]]:
    """The exact elements of a local list, or None when not known (then the list's own labels cover every element)."""
    n = env.get(f"{name}#n")
    if not n or len(n) != 1:
        return None
    size = int(next(iter(n))[1:])
    return [env.get(f"{name}[{i!r}]", EMPTY) for i in range(size)]


def _list_consts(env: Dict[str, Labels], name: str) -> List[object]:
    """The literal value of each element of a tracked list (None where not a literal). Where branches built the list
    differently, an element whose possible values are all shells (or all "-c") is reported as one of them."""
    v = env.get(f"{name}#v")
    if not v:
        return []
    try:
        options = [list(ast.literal_eval(x[1:])) for x in v]
    except (ValueError, SyntaxError):
        return []
    n = max(len(o) for o in options)
    out: List[object] = []
    for i in range(n):
        vals = {o[i] if i < len(o) else None for o in options}
        if len(vals) == 1:
            out.append(next(iter(vals)))
        elif all(isinstance(x, str) and x.replace("\\", "/").rsplit("/", 1)[-1].lower() in _SHELLS for x in vals):
            out.append("sh")
        elif vals <= {"-c", "/c"}:
            out.append("-c")
        else:
            out.append(None)
    return out


def _list_set(env: Dict[str, Labels], name: str, items: List[Labels], consts: Optional[List[object]] = None) -> None:
    _list_forget(env, name)
    env[f"{name}#n"] = frozenset({f"#{len(items)}"})
    env[f"{name}#v"] = frozenset({"=" + repr(tuple(consts if consts and len(consts) == len(items) else [None] * len(items)))})
    for i, labs in enumerate(items):
        env[f"{name}[{i!r}]"] = labs
        env[f"{name}[{i - len(items)!r}]"] = labs
    env[name] = frozenset().union(*items) if items else EMPTY


def _list_forget(env: Dict[str, Labels], name: str) -> None:
    if f"{name}#n" in env:
        for k in [k for k in env if k.startswith(name + "[") or k in (f"{name}#n", f"{name}#v")]:
            del env[k]


def _match_const(pat: ast.AST, value: object) -> Optional[bool]:
    """Does a `case` pattern match a known constant? None when the pattern is not simple enough to say."""
    if isinstance(pat, ast.MatchValue):
        v = fold(pat.value, {})
        return None if v is _UNKNOWN else v == value
    if isinstance(pat, ast.MatchOr):
        res = [_match_const(p, value) for p in pat.patterns]
        return None if None in res else any(res)
    if isinstance(pat, ast.MatchAs) and pat.pattern is None:
        return True                                          # case _ / case name
    return None


def _build_import_aliases(tree: ast.AST) -> Dict[str, str]:
    aliases: Dict[str, str] = {}
    for stmt in ast.walk(tree):
        if isinstance(stmt, ast.Import):
            for al in stmt.names:
                local = al.asname or al.name.split(".")[0]
                aliases[local] = al.name if al.asname else local
        elif isinstance(stmt, ast.ImportFrom) and stmt.module:
            for al in stmt.names:
                if al.name == "*":
                    continue
                local = al.asname or al.name
                aliases[local] = f"{stmt.module}.{al.name}"
    return aliases


# ------------------------------------------------------------------------------------------------ constant folding
_BINOPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Mod: operator.mod,
           ast.FloorDiv: operator.floordiv, ast.BitAnd: operator.and_, ast.BitOr: operator.or_, ast.BitXor: operator.xor}
_CMPOPS = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt,
           ast.GtE: operator.ge}
_UNKNOWN = object()


def fold(node: Optional[ast.AST], consts: Dict[str, object]) -> object:
    """The value of an expression made only of literals and names bound to literals, else _UNKNOWN."""
    try:
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float, str, bool, type(None))):
            return node.value
        if isinstance(node, ast.Name):
            return consts.get(node.id, _UNKNOWN)
        if isinstance(node, ast.Attribute):
            q = qualname(node)
            return consts.get(q, _UNKNOWN) if q else _UNKNOWN
        if isinstance(node, ast.Subscript):
            base, idx = fold(node.value, consts), fold(node.slice, consts)
            if isinstance(base, (str, tuple)) and isinstance(idx, int) and -len(base) <= idx < len(base):
                return base[idx]
            return _UNKNOWN
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("split", "rsplit") \
                and len(node.args) == 1 and not node.keywords:
            base, sep = fold(node.func.value, consts), fold(node.args[0], consts)
            if isinstance(base, str) and isinstance(sep, str) and sep:
                return tuple(base.split(sep))
            return _UNKNOWN
        if isinstance(node, ast.BinOp) and type(node.op) in _BINOPS:
            a, b = fold(node.left, consts), fold(node.right, consts)
            if a is _UNKNOWN or b is _UNKNOWN or isinstance(a, str) and isinstance(b, int) or isinstance(b, str) and isinstance(a, int):
                return _UNKNOWN
            if isinstance(a, (int, float)) and isinstance(b, (int, float)) and abs(a) < 1e12 and abs(b) < 1e12:
                return _BINOPS[type(node.op)](a, b)
            if isinstance(a, str) and isinstance(b, str) and isinstance(node.op, ast.Add) and len(a) + len(b) < 10000:
                return a + b
            return _UNKNOWN
        if isinstance(node, ast.UnaryOp):
            v = fold(node.operand, consts)
            if v is _UNKNOWN:
                return _UNKNOWN
            if isinstance(node.op, ast.Not):
                return not v
            if isinstance(node.op, ast.USub) and isinstance(v, (int, float)):
                return -v
            return _UNKNOWN
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], (ast.In, ast.NotIn)):
            a, b = fold(node.left, consts), fold(node.comparators[0], consts)
            if isinstance(a, str) and isinstance(b, str):
                return (a in b) == isinstance(node.ops[0], ast.In)
            return _UNKNOWN
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and type(node.ops[0]) in _CMPOPS:
            a, b = fold(node.left, consts), fold(node.comparators[0], consts)
            if a is _UNKNOWN or b is _UNKNOWN or type(a) is not type(b) and not (isinstance(a, (int, float)) and isinstance(b, (int, float))):
                return _UNKNOWN
            return _CMPOPS[type(node.ops[0])](a, b)
        if isinstance(node, ast.BoolOp):
            vals = [fold(v, consts) for v in node.values]
            if isinstance(node.op, ast.And):
                if any(v is not _UNKNOWN and not v for v in vals):
                    return False
                return _UNKNOWN if any(v is _UNKNOWN for v in vals) else True
            if any(v is not _UNKNOWN and v for v in vals):
                return True
            return _UNKNOWN if any(v is _UNKNOWN for v in vals) else False
    except Exception:
        return _UNKNOWN
    return _UNKNOWN


# ------------------------------------------------------------------------------------------------ guards
def _unwrap(node: ast.AST) -> ast.AST:
    """str(x), x.lower(), os.fspath(x), x.as_posix() -> x (forms that keep the value checked)."""
    while True:
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("str", "repr") and node.args:
            node = node.args[0]
        elif isinstance(node, ast.Call) and qualname(node.func) in ("os.fspath",) and node.args:
            node = node.args[0]
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in (
                "lower", "upper", "strip", "lstrip", "rstrip", "as_posix", "casefold") and not node.args:
            node = node.func.value
        else:
            return node


def _guard_vars(test: ast.AST, resolved: Set[str], q) -> List[Tuple[str, FrozenSet[str], bool]]:
    """[(variable, kinds made safe, holds_when_true)] for a branch condition.

    holds_when_true is True when the variable is safe in the branch taken when `test` is true (`if x in ALLOWED:`),
    False when it is safe when `test` is false (`if ".." in x:` -> safe in the else branch / after an early return)."""
    out: List[Tuple[str, FrozenSet[str], bool]] = []
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return [(v, k, not w) for v, k, w in _guard_vars(test.operand, resolved, q)]
    if isinstance(test, ast.BoolOp):
        parts = [_guard_vars(v, resolved, q) for v in test.values]
        if isinstance(test.op, ast.And):        # `a and b` true -> both hold; false tells nothing
            return [g for p in parts for g in p if g[2]]
        return [g for p in parts for g in p if not g[2]]          # `a or b` false -> neither holds
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        op, left, right = test.ops[0], test.left, test.comparators[0]
        if isinstance(op, (ast.In, ast.NotIn)):
            positive = isinstance(op, ast.In)
            # ".." in x / "/" in x / x.startswith("/") style rejection: unsafe when true
            if isinstance(left, ast.Constant) and isinstance(left.value, str) and left.value in ("..", "../", "..\\", "/", "\\", "\x00"):
                base = _unwrap(right)
                if isinstance(base, ast.Name):
                    out.append((base.id, frozenset({PATH}), not positive))
                return out
            # x in ALLOWED (a name, a literal collection, or keys of one): safe when true
            if not _names_in(right) & {"request", "req"}:
                base = _unwrap(left)
                if isinstance(base, ast.Name):
                    out.append((base.id, ALL_KINDS, positive))
                else:
                    host = [n.id for n in ast.walk(left) if isinstance(n, ast.Name)]
                    if host and isinstance(left, (ast.Attribute, ast.Call, ast.Subscript)):
                        out.append((host[-1], frozenset({SSRF, REDIRECT}), positive))      # urlparse(u).hostname in HOSTS
            return out
        if isinstance(op, (ast.Eq, ast.NotEq)):
            # os.path.commonpath([base, p]) == base   /   x == "literal"
            for a, b in ((left, right), (right, left)):
                if isinstance(a, ast.Call) and q(a.func).endswith("commonpath"):
                    for n in ast.walk(a):
                        if isinstance(n, ast.Name) and n.id in resolved:
                            out.append((n.id, frozenset({PATH}), isinstance(op, ast.Eq)))
                    return out
                base = _unwrap(a)
                if isinstance(base, ast.Name) and isinstance(b, ast.Constant):
                    out.append((base.id, ALL_KINDS, isinstance(op, ast.Eq)))
            return out
    if isinstance(test, ast.Call):
        name = q(test.func)
        short = test.func.attr if isinstance(test.func, ast.Attribute) else name.rsplit(".", 1)[-1]
        if isinstance(test.func, ast.Attribute) and short in ("startswith", "is_relative_to") and test.args:
            base = _unwrap(test.func.value)
            if isinstance(base, ast.Name) and base.id in resolved:
                return [(base.id, frozenset({PATH}), True)]
            if isinstance(base, ast.Name) and short == "startswith" and isinstance(test.args[0], (ast.Constant, ast.Tuple)):
                consts = [test.args[0]] if isinstance(test.args[0], ast.Constant) else test.args[0].elts
                vals = [c.value for c in consts if isinstance(c, ast.Constant) and isinstance(c.value, str)]
                if vals and all(v in ("/", "\\", "..", "~", "//") for v in vals):
                    return [(base.id, frozenset({PATH, REDIRECT}), False)]      # x.startswith("/") -> rejected
                if vals and all(re.match(r"https?://[^/]+/", v) for v in vals):
                    return [(base.id, frozenset({SSRF, REDIRECT}), True)]       # pinned scheme + host
            return []
        if isinstance(test.func, ast.Attribute) and short in ("isdigit", "isnumeric", "isdecimal", "isalnum", "isalpha",
                                                                "isidentifier") and not test.args:
            base = _unwrap(test.func.value)
            if isinstance(base, ast.Name):
                return [(base.id, ALL_KINDS, True)]
        if short in ("fullmatch", "match") and len(test.args) >= 2 and q(test.func).startswith(("re.", "regex.")):
            base = _unwrap(test.args[1])
            if isinstance(base, ast.Name):
                return [(base.id, frozenset(ALL_KINDS - {XSS}) if short == "match" else ALL_KINDS, True)]
        if isinstance(test.func, ast.Attribute) and short in ("fullmatch", "match") and test.args:
            base = _unwrap(test.args[0])                                         # PATTERN.fullmatch(x)
            if isinstance(base, ast.Name):
                return [(base.id, ALL_KINDS, True)]
        if name in _CHECK_FUNCS or short in _CHECK_FUNCS:
            kinds = _CHECK_FUNCS.get(name) or _CHECK_FUNCS[short]
            return [(a.id, kinds, True) for a in (_unwrap(x) for x in test.args[:1]) if isinstance(a, ast.Name)]
        if name == "isinstance" and len(test.args) == 2:
            t = test.args[1]
            tnames = {qualname(e) for e in (t.elts if isinstance(t, ast.Tuple) else [t])}
            if tnames and tnames <= {"int", "float", "bool", "uuid.UUID", "UUID", "Decimal"} and isinstance(test.args[0], ast.Name):
                return [(test.args[0].id, ALL_KINDS, True)]
        if name in ("os.path.isabs", "isabs") and test.args:
            base = _unwrap(test.args[0])
            if isinstance(base, ast.Name):
                return [(base.id, frozenset(), False)]                           # rejecting absolute paths alone is not enough
    return out


# ------------------------------------------------------------------------------------------------ the analyzer
class _Analyzer:
    def __init__(self, funcs: Dict[str, ast.AST], summaries: Dict[str, Summary], report: bool,
                 aliases: Optional[Dict[str, str]] = None, fields: Optional[Dict[str, Labels]] = None,
                 external: Optional[Dict[str, Summary]] = None):
        self.funcs, self.summaries, self.report = funcs, summaries, report
        self.aliases: Dict[str, str] = aliases or {}
        self.fields: Dict[str, Labels] = fields if fields is not None else {}   # "self.x" -> source labels set by any method
        self.external: Dict[str, Summary] = external or {}                      # "pkg.mod.func" -> summary from another file
        self.flows: List[Flow] = []
        self.types: Dict[str, str] = {}                                         # local name -> client type
        self.consts: Dict[str, object] = {}                                     # local name -> literal value
        self.resolved: Set[str] = set()                                         # names holding a resolved/absolute path
        self.parsed_from: Dict[str, str] = {}                                   # u = urlparse(x): "u" -> "x"
        self.single: Set[str] = set()                                           # names assigned exactly once (foldable)
        self.html_route = False                                                 # a Flask-style view: a returned str is HTML
        self.text_vars: Set[str] = set()                                        # names that hold built text
        self._env_at_return: Optional[Dict[str, Labels]] = None

    def set_scope(self, body: List[ast.stmt]) -> None:
        """Only a name bound once in the whole scope can be treated as a constant, whatever branch binds it."""
        counts: Dict[str, int] = {}
        for st in body:
            for n in ast.walk(st):
                targets: List[ast.AST] = []
                if isinstance(n, ast.Assign):
                    targets = n.targets
                elif isinstance(n, (ast.AnnAssign, ast.AugAssign, ast.For, ast.AsyncFor, ast.NamedExpr)):
                    targets = [n.target]
                elif isinstance(n, (ast.With, ast.AsyncWith)):
                    targets = [i.optional_vars for i in n.items if i.optional_vars is not None]
                elif isinstance(n, (ast.Global, ast.Nonlocal)):
                    for name in n.names:
                        counts[name] = 99
                for t in targets:
                    for x in ast.walk(t):
                        if isinstance(x, ast.Name):
                            counts[x.id] = counts.get(x.id, 0) + (2 if isinstance(n, (ast.AugAssign, ast.For, ast.AsyncFor)) else 1)
        self.single = {k for k, c in counts.items() if c == 1}
        self.field_writes: Dict[str, Labels] = {}
        self.safe: Set[Tuple[int, str]] = set()                                 # sinks proven to get only clean values

    def _qname(self, node: ast.AST) -> str:
        raw = qualname(node)
        if not raw:
            return raw
        head, sep, tail = raw.partition(".")
        if head in self.types and sep:
            return f"{self.types[head]}.{tail}"
        if not self.aliases:
            return raw
        if raw in self.aliases:
            return self.aliases[raw]
        if sep and head in self.aliases:
            return f"{self.aliases[head]}.{tail}"
        return raw

    def _is_request(self, node: ast.AST) -> bool:
        """`request.args[...]`, `req.GET`, `self.request.body`, `flask.request.form`: an attribute read on a request object."""
        if not isinstance(node, (ast.Attribute, ast.Subscript)):
            return False
        root = _root_name(node)
        if root in ("request", "req") or self.aliases.get(root, "") in _REQUEST_RESOLVED:
            return True
        q = qualname(node.value if isinstance(node, ast.Subscript) else node)
        return q.startswith(("flask.request", "self.request", "sys.argv", "sys.stdin")) or q == "sys.argv"

    # ---------------------------------------------------------------- expressions
    def labels(self, node: Optional[ast.AST], env: Dict[str, Labels]) -> Labels:
        if node is None or isinstance(node, ast.Constant):
            return EMPTY
        if isinstance(node, ast.Name):
            if node.id not in env and (node.id in ("request", "req") and node.id not in self.aliases
                                       or self.aliases.get(node.id, "") in _REQUEST_RESOLVED):
                return frozenset({f"S{node.lineno}"})            # the request object itself, passed to a helper
            return env.get(node.id, EMPTY)
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            if self._is_request(node):
                return frozenset({f"S{node.lineno}"})
            if isinstance(node, ast.Attribute):
                key = qualname(node)
                if key.startswith(("self.", "cls.")) and key.count(".") == 1:
                    if key in env:
                        return env[key]
                    return self.fields.get(key, EMPTY)
                return self.labels(node.value, env)
            key = _const_key(node)
            if key is not None and key in env:
                return env[key]
            return self.labels(node.value, env) | self.labels(node.slice, env)
        if isinstance(node, ast.Call):
            return self.call_labels(node, env)
        if isinstance(node, ast.IfExp):
            v = fold(node.test, self.consts)
            if v is not _UNKNOWN:
                return self.labels(node.body if v else node.orelse, env)
            return self.labels(node.body, env) | self.labels(node.orelse, env)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            inner = dict(env)
            for gen in node.generators:
                self.assign(gen.target, self.labels(gen.iter, inner), inner)
            parts = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
            return frozenset().union(*(self.labels(p, inner) for p in parts))
        if isinstance(node, ast.Lambda):
            return EMPTY
        if isinstance(node, ast.Compare):
            return EMPTY                                     # a comparison is a bool
        out: Labels = EMPTY
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                out |= self.labels(child, env)
        return out

    def call_labels(self, call: ast.Call, env: Dict[str, Labels]) -> Labels:
        name = self._qname(call.func)
        local = self._local(call)
        ext = self._external(call, name) if local is None else None
        short = name.rsplit(".", 1)[-1] if name else ""
        root = _root_name(call.func)
        if name in ("input", "raw_input", "builtins.input", "sys.stdin.read", "sys.stdin.readline", "sys.stdin.readlines"):
            return frozenset({f"S{call.lineno}"})
        if isinstance(call.func, ast.Attribute):
            if root in ("request", "req") or self.aliases.get(root, "") in _REQUEST_RESOLVED or name.startswith(("flask.request", "self.request")):
                return frozenset({f"S{call.lineno}"})
            if call.func.attr in _REQUEST_METHODS and qualname(call.func.value) == "self":
                return frozenset({f"S{call.lineno}"})
            if call.func.attr in _SOCKET_READS and self.types.get(qualname(call.func.value)) == "socket.socket":
                return frozenset({f"S{call.lineno}"})
        arg_labels = [self.labels(a, env) for a in call.args]
        kw_labels = [self.labels(k.value, env) for k in call.keywords]
        if local is None and ext is None:
            kinds = _sanitizer_kinds(name)
            if kinds:
                out = EMPTY
                for ls in arg_labels + kw_labels:
                    out |= ls
                if isinstance(call.func, ast.Attribute) and not out:
                    out = self.labels(call.func.value, env)
                return clear(out, kinds)
        summ = self.summaries.get(local) if local is not None else ext
        if summ is not None:
            offset = 1 if (local is not None and isinstance(call.func, ast.Attribute) and summ.params[:1] in (["self"], ["cls"])) else 0
            out = frozenset(l for l in summ.returns if l.startswith("S"))
            for l in summ.returns:
                if l.startswith("P"):
                    idx = int(origin_of(l)[1:]) - offset
                    src = arg_labels[idx] if 0 <= idx < len(arg_labels) else EMPTY
                    if not src:
                        pname = summ.params[idx + offset] if 0 <= idx + offset < len(summ.params) else None
                        src = next((kw_labels[j] for j, k in enumerate(call.keywords) if k.arg == pname), EMPTY)
                    out |= clear(src, cleared_of(l))
            return out
        out = EMPTY
        for ls in arg_labels + kw_labels:
            out |= ls
        if isinstance(call.func, ast.Attribute):
            out |= self.labels(call.func.value, env)          # "x".format(tainted), tainted.strip()
        return out

    def _local(self, call: ast.Call) -> Optional[str]:
        f = call.func
        if isinstance(f, ast.Name) and f.id in self.funcs and f.id not in self.aliases:
            return f.id
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id in ("self", "cls") and f.attr in self.funcs:
            return f.attr
        return None

    def _external(self, call: ast.Call, name: str) -> Optional[Summary]:
        if not self.external or not name:
            return None
        return self.external.get(name)

    # ---------------------------------------------------------------- statements
    def assign(self, target: ast.AST, labels: Labels, env: Dict[str, Labels]) -> None:
        if isinstance(target, ast.Name):
            for k in [k for k in env if k.startswith(target.id + "[") or k == target.id + "#n"]:
                del env[k]
            env[target.id] = labels
            self.text_vars.discard(target.id)
            self.parsed_from.pop(target.id, None)
            self.consts.pop(target.id, None)
            self.types.pop(target.id, None)
            self.resolved.discard(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for t in target.elts:
                self.assign(t, labels, env)
        elif isinstance(target, ast.Starred):
            self.assign(target.value, labels, env)
        elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
            _list_forget(env, target.value.id)
            env[target.value.id] = env.get(target.value.id, EMPTY) | labels       # d[k] = tainted taints d
            key = _const_key(target)
            if key is not None:
                env[key] = labels                                                  # ... and d["k"] holds exactly this
        elif isinstance(target, ast.Attribute):
            key = qualname(target)
            if key.startswith(("self.", "cls.")) and key.count(".") == 1:
                env[key] = labels
                srcs = frozenset(l for l in labels if l.startswith("S"))
                if srcs:
                    self.field_writes[key] = self.field_writes.get(key, EMPTY) | srcs
            elif isinstance(target.value, ast.Name) and labels:
                env[target.value.id] = env.get(target.value.id, EMPTY) | labels   # obj.x = tainted taints obj

    def _note_value(self, target: ast.AST, value: ast.AST) -> None:
        """Remember literals, client objects and resolved paths bound to a plain name."""
        if not isinstance(target, ast.Name):
            return
        if self._is_text(value):
            self.text_vars.add(target.id)
        v = fold(value, self.consts)
        if v is not _UNKNOWN and target.id in self.single:
            self.consts[target.id] = v
        if isinstance(value, ast.Call):
            ctor = self._qname(value.func)
            if ctor.rsplit(".", 1)[-1] in ("urlparse", "urlsplit", "urlparse_", "parse_url", "URL", "furl") and value.args \
                    and isinstance(value.args[0], ast.Name):
                self.parsed_from[target.id] = value.args[0].id
            t = _CLIENT_TYPES.get(ctor)
            if t is not None:
                self.types[target.id] = t
            attr = value.func.attr if isinstance(value.func, ast.Attribute) else ""
            if ctor in _RESOLVING or ctor.rsplit(".", 1)[-1] in ("resolve", "realpath", "abspath", "normpath", "absolute") \
                    or attr in ("resolve", "absolute"):
                self.resolved.add(target.id)
        if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Div):            # base / name -> a pathlib.Path
            self.types[target.id] = "pathlib.Path"

    def _always_exits(self, body: List[ast.stmt]) -> bool:
        if not body:
            return False
        last = body[-1]
        if isinstance(last, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            return True
        if isinstance(last, ast.Expr) and isinstance(last.value, ast.Call):
            n = qualname(last.value.func).rsplit(".", 1)[-1]
            return n in ("abort", "exit", "_exit", "fail", "error", "HTTPException", "PermissionDenied", "Http404", "deny",
                         "forbidden", "bad_request", "redirect_to_error")
        if isinstance(last, ast.If):
            return self._always_exits(last.body) and self._always_exits(last.orelse)
        return False

    def _apply_guards(self, env: Dict[str, Labels], test: ast.AST, branch_true: bool) -> None:
        for var, kinds, when_true in _guard_vars(test, self.resolved, self._qname):
            if when_true == branch_true and kinds:
                for v in (var, self.parsed_from.get(var)):
                    if v and v in env:
                        env[v] = clear(env[v], kinds)
        try:
            guards = parse_predicate_guards(ast.unparse(test), getattr(test, "lineno", 0))
        except Exception:
            guards = []
        for g in guards:
            if g.negated == (not branch_true):
                continue
            base = g.var_name.split(".")[0]
            if base in env:
                kinds = frozenset(_GUARD_CWE_KIND[c] for c in g.neutralizes_cwes if c in _GUARD_CWE_KIND)
                if g.guard_kind in ("numeric_check", "type_check"):
                    kinds = ALL_KINDS
                env[base] = clear(env[base], kinds)

    def run(self, body: List[ast.stmt], env: Dict[str, Labels], summ: Summary, depth: int = 0) -> bool:
        """Analyse a block; True if it always leaves (return/raise/abort)."""
        for st in body:
            self.statement(st, env, summ, depth)
            if isinstance(st, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                return True
        return self._always_exits(body)

    def statement(self, st: ast.stmt, env: Dict[str, Labels], summ: Summary, depth: int) -> None:
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if isinstance(st, ast.ClassDef):
                self.run(st.body, dict(env), summ, depth)
            return                                           # nested functions are analysed as functions of their own
        if isinstance(st, ast.If):
            v = fold(st.test, self.consts)
            if v is not _UNKNOWN:                            # a condition made of constants: only one branch can run
                for call in (n for n in ast.walk(st.test) if isinstance(n, ast.Call)):
                    self.check_call(call, env, summ)
                self.run(st.body if v else st.orelse, env, summ, depth + 1)
                return
        for expr in self._expressions(st):
            for call in (n for n in ast.walk(expr) if isinstance(n, ast.Call)):
                self.check_call(call, env, summ)
        if isinstance(st, ast.Assign):
            lab = EMPTY if fold(st.value, self.consts) is not _UNKNOWN else self.labels(st.value, env)
            for t in st.targets:
                self.assign(t, lab, env)
                self._note_value(t, st.value)
                if isinstance(t, ast.Name) and isinstance(st.value, ast.Dict):
                    for k, v in zip(st.value.keys, st.value.values):
                        if isinstance(k, ast.Constant) and isinstance(k.value, (str, int)):
                            env[f"{t.id}[{k.value!r}]"] = self.labels(v, env)
                if isinstance(t, ast.Name) and isinstance(st.value, ast.List) and not any(isinstance(e, ast.Starred) for e in st.value.elts):
                    _list_set(env, t.id, [self.labels(e, env) for e in st.value.elts], [_lit(e, self.consts) for e in st.value.elts])
        elif isinstance(st, ast.AnnAssign) and st.value is not None:
            self.assign(st.target, self.labels(st.value, env), env)
            self._note_value(st.target, st.value)
        elif isinstance(st, ast.AugAssign):
            if isinstance(st.target, ast.Name):
                _list_forget(env, st.target.id)
                env[st.target.id] = env.get(st.target.id, EMPTY) | self.labels(st.value, env)
                self.consts.pop(st.target.id, None)
                if self._is_text(st.value):
                    self.text_vars.add(st.target.id)
        elif isinstance(st, ast.Return):
            lab = self.labels(st.value, env)
            summ.returns |= lab
            self._env_at_return = env
            self.check_html_return(st, lab, summ)
        elif isinstance(st, (ast.For, ast.AsyncFor)):
            self.assign(st.target, self.labels(st.iter, env), env)
            for _ in range(2):
                self.run(st.body, env, summ, depth + 1)
            self.run(st.orelse, env, summ, depth + 1)
        elif isinstance(st, ast.While):
            for _ in range(2):
                self.run(st.body, env, summ, depth + 1)
            self.run(st.orelse, env, summ, depth + 1)
        elif isinstance(st, ast.Assert):
            self._apply_guards(env, st.test, True)
        elif isinstance(st, ast.If):
            a, b = dict(env), dict(env)
            self._apply_guards(a, st.test, True)
            self._apply_guards(b, st.test, False)
            then_exits = self.run(st.body, a, summ, depth + 1)
            else_exits = self.run(st.orelse, b, summ, depth + 1)
            if then_exits and not else_exits:
                env.clear()
                env.update(b)
            elif else_exits and not then_exits:
                env.clear()
                env.update(a)
            elif not then_exits and not else_exits:
                for k in set(a) | set(b):
                    env[k] = a.get(k, EMPTY) | b.get(k, EMPTY)
        elif isinstance(st, (ast.With, ast.AsyncWith)):
            for item in st.items:
                if item.optional_vars is not None:
                    q = self._qname(item.context_expr.func) if isinstance(item.context_expr, ast.Call) else ""
                    self.assign(item.optional_vars, EMPTY if q in ("open", "io.open", "codecs.open") else self.labels(item.context_expr, env), env)
                    if isinstance(item.context_expr, ast.Call):
                        self._note_value(item.optional_vars, item.context_expr)
            self.run(st.body, env, summ, depth + 1)
        elif isinstance(st, ast.Try):
            self.run(st.body, env, summ, depth + 1)
            for h in st.handlers:
                self.run(h.body, env, summ, depth + 1)
            self.run(st.orelse, env, summ, depth + 1)
            self.run(st.finalbody, env, summ, depth + 1)
        elif isinstance(st, ast.Match):
            subj = fold(st.subject, self.consts)
            if subj is not _UNKNOWN:                         # match on a constant: run the one case that matches
                for case in st.cases:
                    hit = _match_const(case.pattern, subj)
                    if hit is None:
                        break
                    if hit and case.guard is None:
                        self.run(case.body, env, summ, depth + 1)
                        return
            branches = []
            for case in st.cases:
                e = dict(env)
                self.run(case.body, e, summ, depth + 1)
                branches.append(e)
            for e in branches:
                for k, v in e.items():
                    env[k] = env.get(k, EMPTY) | v

    @staticmethod
    def _expressions(st: ast.stmt) -> List[ast.AST]:
        if isinstance(st, (ast.If, ast.While)):
            return [st.test]
        if isinstance(st, (ast.For, ast.AsyncFor)):
            return [st.iter]
        if isinstance(st, (ast.With, ast.AsyncWith)):
            return [i.context_expr for i in st.items]
        if isinstance(st, ast.Try):
            return []
        if isinstance(st, ast.Match):
            return [st.subject]
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return []
        return [n for n in ast.iter_child_nodes(st) if isinstance(n, ast.expr)]

    # ---------------------------------------------------------------- sinks
    def _db_session_module(self) -> bool:
        """`session.delete(hero)` is an ORM call when the module imports an ORM and no HTTP client (FastAPI SQLModel
        tutorials: 4 SSRF reports)."""
        roots = {v.split(".")[0] for v in self.aliases.values()}
        return bool(roots & {"sqlalchemy", "sqlmodel", "peewee", "pony", "mongoengine", "neomodel"}) and \
            not roots & {"requests", "httpx", "aiohttp", "urllib3", "http"}

    def _sink_of(self, call: ast.Call, env: Optional[Dict[str, Labels]] = None) -> Optional[Tuple[str, str, ast.AST]]:
        name = self._qname(call.func)
        kw_map = {k.arg: k.value for k in call.keywords if k.arg}
        last = name.rsplit(".", 1)[-1] if name else (call.func.attr if isinstance(call.func, ast.Attribute) else "")
        # methods of a known client object: session.get(url), sock.connect((host, port)), env.from_string(src)
        if name in _CLIENT_METHOD_SINKS:
            (rule, what), idx = _CLIENT_METHOD_SINKS[name]
            arg = kw_map.get("url") or (call.args[idx] if len(call.args) > idx else None)
            if arg is not None:
                try:
                    if rule == "TAINT_SSRF" and is_safe_fixed_ssrf_url(ast.unparse(arg)):
                        return None
                except Exception:
                    pass
                return rule, what, arg
            return None
        # receiver-only Path/TarFile methods (`path_obj.read_text()`, `tf.extractall()`, `Path(x).open()`)
        if isinstance(call.func, ast.Attribute) and (call.func.attr in _PATH_METHOD_SINKS or (
                call.func.attr == "open" and name.startswith("pathlib.Path."))):
            if call.func.attr in ("extractall", "extract"):
                return "TAINT_PATH_TRAVERSAL", "an archive extraction", call.func.value
            recv_call = call.func.value if isinstance(call.func.value, ast.Call) else None
            recv_is_path = recv_call is not None and _callee_tail(recv_call.func) in ("Path", "PurePath", "PosixPath", "WindowsPath")
            # `header.upper().replace("-", "_")` and `request.get_full_path().replace(a, b, 1)` are str.replace, not
            # Path.replace (django 75c3564: 2 path-traversal reports); Path.replace/rename take exactly one argument
            if name.startswith("pathlib.Path.") or call.func.attr not in ("replace", "rename", "glob", "chmod") or (
                    recv_is_path and (call.func.attr not in ("replace", "rename") or len(call.args) == 1)):
                return "TAINT_PATH_TRAVERSAL", "a file path", call.func.value
        # request(method, url, ...) puts URL at arg index 1
        if last == "request" and (name.startswith(("requests.", "httpx.", "session.", "client.")) or "pool" in name.lower()):
            url_arg = kw_map.get("url") or (call.args[1] if len(call.args) >= 2 else (call.args[0] if call.args else None))
            if url_arg is not None:
                return "TAINT_SSRF", "an outgoing request URL", url_arg
        if isinstance(call.func, ast.Attribute) and last in _SSRF_REQ_METHODS and name.startswith(("session.", "http_client.", "aiohttp.", "self.session.", "self.client.", "http.")) \
                and not (name.startswith(("session.", "self.session.")) and self._db_session_module()):
            url_arg = kw_map.get("url") or (call.args[0] if call.args else None)
            if url_arg is not None:
                return "TAINT_SSRF", "an outgoing request URL", url_arg
        if name in ("shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.move", "shutil.copytree", "os.rename",
                    "os.replace", "os.symlink", "os.link") and len(call.args) >= 2:
            return "TAINT_PATH_TRAVERSAL", "a file path", ast.Tuple(elts=list(call.args[:2]), ctx=ast.Load())
        arg0 = call.args[0] if call.args else next((kw_map[k] for k in ("sql", "query", "command", "cmd", "args", "url", "uri",
                                                                        "path", "filename", "file", "name", "source") if k in kw_map), None)
        if name.startswith(("requests.", "httpx.")) and last in ("get", "post", "put", "delete", "patch", "head", "options", "request", "stream"):
            arg0 = kw_map.get("url") or (call.args[1] if last in ("request", "stream") and len(call.args) >= 2 else (call.args[0] if call.args else None))
        if name in ("pandas.read_sql", "pandas.read_sql_query", "pd.read_sql", "pd.read_sql_query"):
            arg0 = kw_map.get("sql") or (call.args[0] if call.args else None)
        if arg0 is None:
            return None
        if isinstance(arg0, ast.Name) and env is not None and _list_get(env, arg0.id) is not None:
            vals = _list_consts(env, arg0.id)                 # a tracked list: look at its elements one by one
            arg0 = ast.List(elts=[ast.Constant(v) if v is not None else ast.Subscript(value=ast.Name(arg0.id, ast.Load()), slice=ast.Constant(i), ctx=ast.Load())
                                  for i, v in enumerate(vals)], ctx=ast.Load())
        if name.startswith("subprocess.") and name.split(".")[-1] in SUBPROCESS_FUNCS or name in ("os.execv", "os.execvp", "os.execve", "os.execvpe"):
            if name.startswith("os.exec"):
                tgt = call.args[1] if len(call.args) >= 2 else arg0
                if isinstance(tgt, (ast.List, ast.Tuple)) and tgt.elts:
                    return "TAINT_COMMAND_INJECTION", "the program to run", ast.Tuple(elts=[arg0], ctx=ast.Load())
                return "TAINT_COMMAND_INJECTION", "the program to run", arg0
            if any(k.arg == "shell" and not (isinstance(k.value, ast.Constant) and not k.value.value) for k in call.keywords):
                return "TAINT_COMMAND_INJECTION", "a shell command", arg0
            if isinstance(arg0, (ast.List, ast.Tuple)) and arg0.elts:
                b0 = arg0.elts[0].value if isinstance(arg0.elts[0], ast.Constant) and isinstance(arg0.elts[0].value, str) else ""
                f1 = arg0.elts[1].value if len(arg0.elts) >= 3 and isinstance(arg0.elts[1], ast.Constant) and isinstance(arg0.elts[1].value, str) else ""
                if b0.replace("\\", "/").rsplit("/", 1)[-1].lower() in _SHELLS and f1 in ("-c", "/c", "-Command", "-lc"):
                    return "TAINT_COMMAND_INJECTION", "a shell command", ast.Tuple(elts=list(arg0.elts[2:]), ctx=ast.Load())
                if not isinstance(arg0.elts[0], ast.Starred):
                    return "TAINT_COMMAND_INJECTION", "the program to run", arg0.elts[0]
                return None
            return "TAINT_COMMAND_INJECTION", "the program to run", arg0                  # a whole argv/str from outside
        if name.startswith(("os.spawn", "os.exec", "os.posix_spawn")) or name in ("pty.spawn", "asyncio.create_subprocess_exec"):
            tgt = ast.Tuple(elts=list(call.args[1:] if name.startswith("os.spawn") and len(call.args) >= 2 else call.args[:1]), ctx=ast.Load())
            return "TAINT_COMMAND_INJECTION", "a process command", tgt
        if name in ("yaml.load", "yaml.load_all") and any(k.arg == "Loader" and any(s in (self._qname(k.value) or "") for s in ("Safe", "BaseLoader")) for k in call.keywords):
            return None
        if name in ("yaml.load", "yaml.load_all") and len(call.args) >= 2 and any(s in self._qname(call.args[1]) for s in ("Safe", "BaseLoader")):
            return None
        if name in SINKS:
            rule, what = SINKS[name]
            try:
                arg_txt = ast.unparse(arg0)
            except Exception:
                arg_txt = ""
            if rule == "TAINT_SSRF" and is_safe_fixed_ssrf_url(arg_txt):
                return None
            if rule == "TAINT_OPEN_REDIRECT" and is_safe_fixed_redirect(arg_txt):
                return None
            if name == "Template":
                return None                                   # a bare Template() not imported from Jinja (string.Template is safe)
            return rule, what, arg0
        if isinstance(call.func, ast.Attribute) and last in SQL_METHODS:
            return "TAINT_SQL_INJECTION", "a SQL query", arg0
        short = name.rsplit(".", 1)[-1]
        if name and short in ("send_file", "redirect", "render_template_string", "mark_safe", "Markup", "HttpResponseRedirect",
                              "RedirectResponse", "FileResponse") and short in SINKS:
            rule, what = SINKS[short]
            try:
                arg_txt = ast.unparse(arg0)
            except Exception:
                arg_txt = ""
            if rule == "TAINT_OPEN_REDIRECT" and is_safe_fixed_redirect(arg_txt):
                return None
            return rule, what, arg0
        if short in ("HttpResponse", "make_response", "Response", "HTMLResponse") and call.args and self._html_literal(arg0):
            return "TAINT_XSS", "an HTML response", arg0
        return None

    @staticmethod
    def _html_literal(node: ast.AST) -> bool:
        if not isinstance(node, (ast.JoinedStr, ast.BinOp, ast.Call)):
            return False
        consts = " ".join(n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str))
        return bool(re.search(r"<\w+[^>]*>", consts))

    def check_call(self, call: ast.Call, env: Dict[str, Labels], summ: Summary) -> None:
        f = call.func
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and _list_get(env, f.value.id) is not None:
            self._list_op(call, f.value.id, env)
        if isinstance(f, ast.Attribute) and f.attr in _MUTATORS and isinstance(f.value, ast.Name) and f.value.id in env \
                or isinstance(f, ast.Attribute) and f.attr in _MUTATORS and isinstance(f.value, ast.Name) and (call.args or call.keywords) \
                and f.value.id not in self.aliases and f.value.id not in ("self", "cls", "os", "sys"):
            added = EMPTY
            for a in list(call.args) + [k.value for k in call.keywords]:
                added |= self.labels(a, env)
            if added:                                          # lst.append(tainted), conf.set(s, k, tainted): the container holds it
                env[f.value.id] = env.get(f.value.id, EMPTY) | added
        hit = self._sink_of(call, env)
        if hit is not None:
            rule, what, arg = hit
            self.reach(call, self.labels(arg, env), rule, what, summ)
        local = self._local(call)
        callee = self.summaries.get(local) if local is not None else self._external(call, self._qname(call.func))
        if callee is not None:
            offset = 1 if local is not None and isinstance(call.func, ast.Attribute) and callee.params[:1] in (["self"], ["cls"]) else 0
            fname = local or self._qname(call.func).rsplit(".", 1)[-1]
            for i, a in enumerate(call.args):
                for rule, what in callee.param_sinks.get(i + offset, []):
                    self.reach(call, self.labels(a, env), rule, f"{what} inside {fname}()", summ)
            for k in call.keywords:
                if k.arg in callee.params:
                    for rule, what in callee.param_sinks.get(callee.params.index(k.arg), []):
                        self.reach(call, self.labels(k.value, env), rule, f"{what} inside {fname}()", summ)
        if not (isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and _list_get(env, f.value.id) is not None):
            for a in call.args:                                # a tracked list passed to a call may be changed there
                if isinstance(a, ast.Name) and _list_get(env, a.id) is not None and self._qname(call.func) not in ("len", "print", "str", "repr", "tuple", "list", "sorted"):
                    _list_forget(env, a.id)

    def _list_op(self, call: ast.Call, name: str, env: Dict[str, Labels]) -> None:
        """Keep the elements of a local list exact through append / insert / pop with literal positions."""
        items = _list_get(env, name)
        vals = _list_consts(env, name) or [None] * len(items)
        op = call.func.attr
        idx = fold(call.args[0], self.consts) if call.args else None
        if op == "append" and len(call.args) == 1:
            items.append(self.labels(call.args[0], env))
            vals.append(_lit(call.args[0], self.consts))
        elif op == "insert" and len(call.args) == 2 and isinstance(idx, int):
            items.insert(idx, self.labels(call.args[1], env))
            vals.insert(idx, _lit(call.args[1], self.consts))
        elif op == "pop" and (not call.args or isinstance(idx, int)) and items:
            try:
                items.pop(-1 if not call.args else idx)
                vals.pop(-1 if not call.args else idx)
            except IndexError:
                _list_forget(env, name)
                return
        elif op in ("copy", "index", "count", "__len__"):
            return
        else:
            _list_forget(env, name)
            return
        _list_set(env, name, items, vals)

    def reach(self, call: ast.Call, labels: Labels, rule: str, what: str, summ: Summary) -> None:
        kind = RULE_KIND.get(rule)
        labels = live(labels, kind) if kind else labels
        for lab in labels:
            if lab.startswith("P"):
                entry = (rule, what)
                bucket = summ.param_sinks.setdefault(int(origin_of(lab)[1:]), [])
                if entry not in bucket:
                    bucket.append(entry)
        srcs = _sources(labels)
        if not labels and self.report:
            self.safe.add((call.lineno, rule))
        if srcs and self.report:
            self.flows.append(Flow(call.lineno, call.col_offset + 1, rule,
                                   f"User-controlled data (read at line {srcs[0][1:]}) reaches {what} without sanitization."))

    def check_html_return(self, st: ast.Return, labels: Labels, summ: Summary) -> None:
        v = st.value
        labels = live(labels, XSS)
        if v is None or not any(l.startswith("S") for l in labels) or not self.report:
            return
        body = v.elts[0] if isinstance(v, ast.Tuple) and v.elts else v              # return text, 200
        if self._html_literal(body):
            src = _sources(labels)[0]
            self.flows.append(Flow(st.lineno, st.col_offset + 1, "TAINT_XSS",
                                   f"User-controlled data (read at line {src[1:]}) is returned inside HTML without escaping."))
        elif self.html_route and self._is_text(body):
            labels = live(self.labels(body, self._env_at_return), XSS) if self._env_at_return is not None else labels
            srcs = _sources(labels)
            if srcs:                                       # Flask serves a returned str as text/html
                self.flows.append(Flow(st.lineno, st.col_offset + 1, "TAINT_XSS",
                                       f"User-controlled data (read at line {srcs[0][1:]}) is returned as the HTML page without escaping."))

    def _is_text(self, node: ast.AST) -> bool:
        if isinstance(node, (ast.JoinedStr,)) or isinstance(node, ast.Constant) and isinstance(node.value, str):
            return True
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            return self._is_text(node.left) or self._is_text(node.right)
        if isinstance(node, ast.Name):
            return node.id in self.text_vars
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("format", "join", "replace", "strip"):
            return isinstance(node.func.value, (ast.Constant, ast.JoinedStr)) or self._is_text(node.func.value)
        return False


def _is_route(fn: ast.AST) -> bool:
    for d in getattr(fn, "decorator_list", []):
        target = d.func if isinstance(d, ast.Call) else d
        if isinstance(target, ast.Attribute) and target.attr in _ROUTE_DECORATORS:
            return True
        if isinstance(target, ast.Name) and target.id in ("api_view", "require_http_methods", "require_GET", "require_POST", "csrf_exempt"):
            return True
    return False


def _is_html_route(fn: ast.AST) -> bool:
    """@app.route / @bp.route / @route: the framework sends a returned str as text/html."""
    for d in getattr(fn, "decorator_list", []):
        target = d.func if isinstance(d, ast.Call) else d
        if isinstance(target, ast.Attribute) and target.attr == "route" or isinstance(target, ast.Name) and target.id == "route":
            return True
    return False


def _literal_route(fn: ast.AST) -> Optional[str]:
    """The URL rule of a view with exactly one @route("/fixed/path") and no <converter> parts."""
    rules = []
    for d in getattr(fn, "decorator_list", []):
        if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in _ROUTE_DECORATORS:
            rules.append(d.args[0].value if d.args and isinstance(d.args[0], ast.Constant) and isinstance(d.args[0].value, str) else None)
    if len(rules) == 1 and rules[0] and "<" not in rules[0] and rules[0].startswith("/"):
        return rules[0]
    return None


def _params(fn) -> List[str]:
    a = fn.args
    return [x.arg for x in a.posonlyargs + a.args + a.kwonlyargs]


_INJECTED_TYPE = re.compile(r"^(?:\w+\.)*(?:\w*Deps?|\w*Dependency|Session|AsyncSession|BackgroundTasks|Response|SecurityScopes)$")


def _injected(fn) -> Set[str]:
    """FastAPI parameters filled from dependencies (`session: SessionDep`, `db=Depends(get_db)`): not request input
    (FastAPI SQLModel tutorials: `session.delete(hero)` was SSRF from the `session` parameter)."""
    a = fn.args
    pos = a.posonlyargs + a.args
    defaults = dict(zip([x.arg for x in pos][len(pos) - len(a.defaults):], a.defaults))
    defaults.update({x.arg: d for x, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None})
    out: Set[str] = set()
    for x in pos + a.kwonlyargs:
        ann = ast.unparse(x.annotation) if x.annotation is not None else ""
        dflt = ast.unparse(defaults[x.arg]) if x.arg in defaults else ""
        if _INJECTED_TYPE.match(ann) or re.search(r"\b(?:Depends|Security)\s*\(", ann + " " + dflt):
            out.add(x.arg)
    return out


def _entry_sources(fn, params: List[str], django: bool = False) -> Set[str]:
    """Parameters an attacker sets: all parameters of a route handler; the URL parameters of a Django view (everything
    after `request`, in a module that imports Django); `event` of an AWS Lambda handler."""
    if _is_route(fn):
        return {p for p in params if p not in ("self", "cls", "request", "req")} - _injected(fn)
    if django and (params[:1] == ["request"] or params[:2] == ["self", "request"]):
        start = params.index("request") + 1
        return set(params[start:])
    if fn.name == "lambda_handler" and "event" in params:
        return {"event"}
    return set()


def _module_funcs(tree: ast.AST) -> Dict[str, ast.AST]:
    funcs: Dict[str, ast.AST] = {}
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            funcs.setdefault(n.name, n)
    return funcs


def _top_level_funcs(tree: ast.AST) -> Dict[str, ast.AST]:
    return {n.name: n for n in getattr(tree, "body", []) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}


class _Module:
    """One file's functions, their summaries and the class fields written from request data."""

    def __init__(self, tree: ast.AST, external: Optional[Dict[str, Summary]] = None):
        self.tree = tree
        self.aliases = _build_import_aliases(tree)
        self.funcs = _module_funcs(tree)
        self.summaries: Dict[str, Summary] = {name: Summary(_params(fn)) for name, fn in self.funcs.items()}
        self.fields: Dict[str, Labels] = {}
        self.external = external or {}
        self.serves_html = any(v.split(".")[0] in ("flask", "quart", "bottle") for v in self.aliases.values())
        self.django = any(v.split(".")[0] in ("django", "rest_framework") for v in self.aliases.values())

    def round(self, report: bool) -> List[Flow]:
        flows: List[Flow] = []
        self.safe: Set[Tuple[int, str]] = set()
        new_fields: Dict[str, Labels] = {}
        for name, fn in self.funcs.items():
            an = _Analyzer(self.funcs, self.summaries, report=report, aliases=self.aliases, fields=self.fields, external=self.external)
            an.html_route = self.serves_html and _is_html_route(fn)
            route = _literal_route(fn) if self.serves_html else None
            if route is not None:
                an.consts["request.path"] = route                 # no converters: the path is the rule itself
            params = _params(fn)
            summ = Summary(params)
            env: Dict[str, Labels] = {}
            entry = _entry_sources(fn, params, self.django)
            for i, p in enumerate(params):
                if p in ("self", "cls"):
                    continue
                if p in entry:
                    env[p] = frozenset({f"S{fn.lineno}"})
                elif p not in ("request", "req"):
                    env[p] = frozenset({f"P{i}"})
            an.set_scope(fn.body)
            an.run(fn.body, env, summ)
            self.summaries[name] = summ
            flows += an.flows
            self.safe |= an.safe
            for k, v in an.field_writes.items():
                new_fields[k] = new_fields.get(k, EMPTY) | v
        self.fields = new_fields
        if report:
            module = _Analyzer(self.funcs, self.summaries, report=True, aliases=self.aliases, fields=self.fields, external=self.external)
            top = [s for s in self.tree.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))]
            module.set_scope(top)
            module.run(top, {}, Summary([]))
            flows += module.flows
            self.safe |= module.safe
        return flows


def _unique(flows: List[Flow]) -> List[Flow]:
    seen: Set[Tuple[int, str]] = set()
    unique = []
    for f in flows:
        if (f.line, f.rule_id) not in seen:
            seen.add((f.line, f.rule_id))
            unique.append(f)
    return sorted(unique, key=lambda f: (f.line, f.rule_id))


def find_taint_flows_with_safety(tree: ast.AST, external: Optional[Dict[str, Summary]] = None
                                 ) -> Tuple[List[Flow], Dict[str, Set[int]]]:
    """Flows inside one file, and per rule the sink lines proven to receive only constant or sanitised values (nothing
    from a request and nothing from an unknown caller). `external` maps "pkg.mod.func" to summaries from other files."""
    mod = _Module(tree, external)
    for _ in range(2):                                       # call chains converge in a few rounds
        mod.round(report=False)
    flows = _unique(mod.round(report=True))
    tainted = {(f.line, f.rule_id) for f in flows}
    safe: Dict[str, Set[int]] = {}
    for line, rule in mod.safe:
        if (line, rule) not in tainted:
            safe.setdefault(rule, set()).add(line)
    return flows, safe


def find_taint_flows(tree: ast.AST, external: Optional[Dict[str, Summary]] = None) -> List[Flow]:
    """Flows inside one file. `external` maps qualified names ("pkg.mod.func") to summaries of functions in other files."""
    return find_taint_flows_with_safety(tree, external)[0]


# ------------------------------------------------------------------------------------------------ across files
def _module_name(rel_path: str) -> List[str]:
    """Dotted names a file can be imported as: a/b/c.py -> a.b.c, b.c, c (and the package for __init__.py)."""
    parts = rel_path.replace("\\", "/").rsplit(".py", 1)[0].split("/")
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    for root in ("src", "lib"):
        if parts and parts[0] == root:
            parts = parts[1:]
    return [".".join(parts[i:]) for i in range(len(parts)) if parts[i:]]


def find_project_taint_flows(files: Dict[str, ast.AST], max_rounds: int = 3) -> Dict[str, List[Flow]]:
    """Flows that cross files: a function in one file passes request data to a sink inside a function of another file,
    or calls a helper from another file that returns request data. Only flows that need the other file are returned
    (single-file flows come from find_taint_flows)."""
    mods = {rel: _Module(tree) for rel, tree in files.items()}
    names: Dict[str, Tuple[str, str]] = {}                   # "pkg.mod.func" -> (rel, func)
    for rel, mod in mods.items():
        for mname in _module_name(rel):
            for fname in _top_level_funcs(mod.tree):
                names.setdefault(f"{mname}.{fname}", (rel, fname))
    if not names:
        return {}
    # which files import something defined in another file
    users = {rel: mod for rel, mod in mods.items() if any(v in names for v in mod.aliases.values())}
    if not users:
        return {}
    for _ in range(max_rounds):
        external = {q: mods[rel].summaries[f] for q, (rel, f) in names.items()}
        for mod in mods.values():
            mod.external = external
            mod.round(report=False)
    external = {q: mods[rel].summaries[f] for q, (rel, f) in names.items()}
    out: Dict[str, List[Flow]] = {}
    for rel, mod in users.items():
        alone = {(f.line, f.rule_id) for f in find_taint_flows(mod.tree)}
        mod.external = external
        both = _unique(mod.round(report=True))
        extra = [f for f in both if (f.line, f.rule_id) not in alone]
        if extra:
            out[rel] = extra
    return out
