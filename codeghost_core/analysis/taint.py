"""Data-flow (taint) analysis for Python: does user-controlled input reach a dangerous call?

A pattern rule says "this file calls ``subprocess`` with ``shell=True``". Taint analysis says whether anything an attacker controls
actually gets there. It follows values through assignments, string building (f-strings, ``+``, ``%``, ``.format``), containers
and calls to functions defined in the same file (including helpers that pass the value on), and stops at sanitizers such as
``int()``, ``shlex.quote``, ``html.escape`` or ``os.path.basename``.

Sources: ``input()``, ``sys.argv``, anything read from ``request`` (Flask, Django, FastAPI-style), and the parameters of route
handlers. Sinks: shell commands, ``eval``/``exec``, SQL ``execute``, ``open`` and file operations, outgoing HTTP requests,
redirects, deserialization, template strings and HTML marked safe.

Limits (on purpose, to stay fast and predictable): one file at a time, no object attributes, no aliasing through containers
that are mutated later, and a guard such as ``if x.isdigit():`` is not understood (the value stays tainted).
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, List, Optional, Set, Tuple

from codeghost_core.analysis.provenance import is_safe_fixed_redirect, is_safe_fixed_ssrf_url
from codeghost_core.engine.cfg import parse_predicate_guards

Labels = FrozenSet[str]          # "S12" = a source read at line 12, "P0" = the function's first parameter
EMPTY: Labels = frozenset()

SANITIZERS = {
    "int", "float", "bool", "len", "round", "abs", "ord", "hex", "oct", "bin",
    "shlex.quote", "pipes.quote", "quote", "urllib.parse.quote", "urllib.parse.quote_plus", "html.escape", "escape",
    "markupsafe.escape", "cgi.escape", "os.path.basename", "basename", "secure_filename", "werkzeug.utils.secure_filename",
    "bleach.clean", "uuid.UUID", "UUID", "Decimal", "decimal.Decimal", "ipaddress.ip_address", "re.escape",
    "url_for", "flask.url_for", "is_safe_url", "is_safe_redirect_url", "django.utils.http.url_has_allowed_host_and_scheme",
    "os.path.commonpath", "pathvalidate.sanitize_filename", "pathvalidate.sanitize_filepath",
}
_SANITIZER_NAME = re.compile(r"(sanitiz|escap|quote|validat|clean|safe_|is_safe|whitelist|allowlist)", re.I)
_ROUTE_DECORATORS = {"route", "get", "post", "put", "delete", "patch", "api_route", "websocket"}

# qualified call name -> (rule id, what it is)
SINKS: Dict[str, Tuple[str, str]] = {
    "os.system": ("TAINT_COMMAND_INJECTION", "a shell command"), "os.popen": ("TAINT_COMMAND_INJECTION", "a shell command"),
    "subprocess.getoutput": ("TAINT_COMMAND_INJECTION", "a shell command"),
    "subprocess.getstatusoutput": ("TAINT_COMMAND_INJECTION", "a shell command"),
    "eval": ("TAINT_CODE_INJECTION", "eval()"), "exec": ("TAINT_CODE_INJECTION", "exec()"),
    "__import__": ("TAINT_CODE_INJECTION", "a dynamic import"), "importlib.import_module": ("TAINT_CODE_INJECTION", "a dynamic import"),
    "open": ("TAINT_PATH_TRAVERSAL", "a file path"), "io.open": ("TAINT_PATH_TRAVERSAL", "a file path"),
    "os.remove": ("TAINT_PATH_TRAVERSAL", "a file path"), "os.unlink": ("TAINT_PATH_TRAVERSAL", "a file path"),
    "os.rmdir": ("TAINT_PATH_TRAVERSAL", "a file path"), "os.rename": ("TAINT_PATH_TRAVERSAL", "a file path"),
    "os.makedirs": ("TAINT_PATH_TRAVERSAL", "a file path"), "os.listdir": ("TAINT_PATH_TRAVERSAL", "a file path"),
    "shutil.rmtree": ("TAINT_PATH_TRAVERSAL", "a file path"), "shutil.copy": ("TAINT_PATH_TRAVERSAL", "a file path"),
    "shutil.copyfile": ("TAINT_PATH_TRAVERSAL", "a file path"), "shutil.move": ("TAINT_PATH_TRAVERSAL", "a file path"),
    "send_file": ("TAINT_PATH_TRAVERSAL", "a file path"), "flask.send_file": ("TAINT_PATH_TRAVERSAL", "a file path"),
    "requests.get": ("TAINT_SSRF", "an outgoing request URL"), "requests.post": ("TAINT_SSRF", "an outgoing request URL"),
    "requests.put": ("TAINT_SSRF", "an outgoing request URL"), "requests.delete": ("TAINT_SSRF", "an outgoing request URL"),
    "requests.patch": ("TAINT_SSRF", "an outgoing request URL"), "requests.head": ("TAINT_SSRF", "an outgoing request URL"),
    "requests.options": ("TAINT_SSRF", "an outgoing request URL"), "requests.request": ("TAINT_SSRF", "an outgoing request URL"),
    "httpx.get": ("TAINT_SSRF", "an outgoing request URL"), "httpx.post": ("TAINT_SSRF", "an outgoing request URL"),
    "httpx.put": ("TAINT_SSRF", "an outgoing request URL"), "httpx.delete": ("TAINT_SSRF", "an outgoing request URL"),
    "httpx.request": ("TAINT_SSRF", "an outgoing request URL"),
    "urllib.request.urlopen": ("TAINT_SSRF", "an outgoing request URL"), "urlopen": ("TAINT_SSRF", "an outgoing request URL"),
    "urllib3.PoolManager": ("TAINT_SSRF", "an outgoing request URL"),
    "http.client.HTTPConnection": ("TAINT_SSRF", "an outgoing request URL"),
    "http.client.HTTPSConnection": ("TAINT_SSRF", "an outgoing request URL"),
    "aiohttp.ClientSession.get": ("TAINT_SSRF", "an outgoing request URL"),
    "redirect": ("TAINT_OPEN_REDIRECT", "a redirect target"),
    "pickle.loads": ("TAINT_DESERIALIZATION", "pickle"), "pickle.load": ("TAINT_DESERIALIZATION", "pickle"),
    "marshal.loads": ("TAINT_DESERIALIZATION", "marshal"), "dill.loads": ("TAINT_DESERIALIZATION", "dill"),
    "yaml.load": ("TAINT_DESERIALIZATION", "yaml.load"), "jsonpickle.decode": ("TAINT_DESERIALIZATION", "jsonpickle"),
    "render_template_string": ("TAINT_TEMPLATE_INJECTION", "a template string"),
    "Markup": ("TAINT_XSS", "HTML marked safe"), "mark_safe": ("TAINT_XSS", "HTML marked safe"),
    "sqlalchemy.text": ("TAINT_SQL_INJECTION", "a SQL query"), "text": ("TAINT_SQL_INJECTION", "a SQL query"),
}
_PATH_METHOD_SINKS = {"read_text", "read_bytes", "write_text", "write_bytes", "extractall"}
_SSRF_REQ_METHODS = {"get", "post", "put", "delete", "patch", "head", "request"}
SQL_METHODS = {"execute", "executemany", "executescript", "raw", "extra", "mogrify"}
SUBPROCESS_FUNCS = {"run", "call", "check_call", "check_output", "Popen"}
# taint rule -> the older pattern rule that already reports the same call (it gets upgraded instead of duplicated)
PATTERN_TWIN = {"TAINT_CODE_INJECTION": "DANGEROUS_EVAL_EXEC", "TAINT_COMMAND_INJECTION": "SUBPROCESS_SHELL_TRUE",
                "TAINT_DESERIALIZATION": "UNSAFE_DESERIALIZATION"}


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


def _is_sanitizer(name: str) -> bool:
    return name in SANITIZERS or name.rsplit(".", 1)[-1] in SANITIZERS or bool(_SANITIZER_NAME.search(name.rsplit(".", 1)[-1]))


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


class _Analyzer:
    def __init__(self, funcs: Dict[str, ast.AST], summaries: Dict[str, Summary], report: bool, aliases: Optional[Dict[str, str]] = None):
        self.funcs, self.summaries, self.report = funcs, summaries, report
        self.aliases: Dict[str, str] = aliases or {}
        self.flows: List[Flow] = []

    def _qname(self, node: ast.AST) -> str:
        raw = qualname(node)
        if not self.aliases or not raw:
            return raw
        if raw in self.aliases:
            return self.aliases[raw]
        head, sep, tail = raw.partition(".")
        if sep and head in self.aliases:
            return f"{self.aliases[head]}.{tail}"
        return raw

    # ---------------------------------------------------------------- expressions
    def labels(self, node: Optional[ast.AST], env: Dict[str, Labels]) -> Labels:
        if node is None or isinstance(node, ast.Constant):
            return EMPTY
        if isinstance(node, ast.Name):
            return env.get(node.id, EMPTY)
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            root = _root_name(node)
            q = self._qname(node) if isinstance(node, ast.Attribute) else self._qname(node.value) if isinstance(node.value, ast.Attribute) else ""
            root_resolved = self.aliases.get(root, root)
            if root in ("request", "flask.request") or root_resolved in ("flask.request", "django.http.request", "fastapi.Request") or q.startswith(("flask.request", "self.request", "sys.argv")) or (isinstance(node, ast.Subscript) and q == "sys.argv"):
                return frozenset({f"S{node.lineno}"})
            if isinstance(node, ast.Subscript):
                return self.labels(node.value, env) | self.labels(node.slice, env)
            return self.labels(node.value, env)
        if isinstance(node, ast.Call):
            return self.call_labels(node, env)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            inner = dict(env)
            for gen in node.generators:
                self.assign(gen.target, self.labels(gen.iter, inner), inner)
            parts = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
            return frozenset().union(*(self.labels(p, inner) for p in parts))
        if isinstance(node, ast.Lambda):
            return EMPTY
        out: Labels = EMPTY
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                out |= self.labels(child, env)
        return out

    def call_labels(self, call: ast.Call, env: Dict[str, Labels]) -> Labels:
        name = self._qname(call.func)
        local = self._local(call)
        if local is None and _is_sanitizer(name):             # a function defined here is judged by what it does, not by its name
            return EMPTY
        root = _root_name(call.func)
        if name in ("input", "raw_input", "builtins.input") or root == "request" or self.aliases.get(root, "") == "flask.request" or name.startswith(("flask.request", "self.request")):
            return frozenset({f"S{call.lineno}"})
        arg_labels = [self.labels(a, env) for a in call.args]
        kw_labels = [self.labels(k.value, env) for k in call.keywords]
        if local is not None:
            summ = self.summaries.get(local)
            if summ is not None:
                out: Labels = frozenset(l for l in summ.returns if l.startswith("S"))
                for l in summ.returns:
                    if l.startswith("P"):
                        idx = int(l[1:])
                        if idx < len(arg_labels):
                            out |= arg_labels[idx]
                return out
        out = EMPTY
        for ls in arg_labels + kw_labels:
            out |= ls
        if isinstance(call.func, ast.Attribute):
            out |= self.labels(call.func.value, env)          # "x".format(tainted), tainted.strip()
        return out

    def _local(self, call: ast.Call) -> Optional[str]:
        f = call.func
        if isinstance(f, ast.Name) and f.id in self.funcs:
            return f.id
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id in ("self", "cls") and f.attr in self.funcs:
            return f.attr
        return None

    # ---------------------------------------------------------------- statements
    def assign(self, target: ast.AST, labels: Labels, env: Dict[str, Labels]) -> None:
        if isinstance(target, ast.Name):
            env[target.id] = labels
        elif isinstance(target, (ast.Tuple, ast.List)):
            for t in target.elts:
                self.assign(t, labels, env)
        elif isinstance(target, ast.Starred):
            self.assign(target.value, labels, env)
        elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
            env[target.value.id] = env.get(target.value.id, EMPTY) | labels       # d[k] = tainted taints d

    def _always_exits(self, body: List[ast.stmt]) -> bool:
        return bool(body) and isinstance(body[-1], (ast.Return, ast.Raise, ast.Break, ast.Continue))

    def _clear_guard_vars(self, env: Dict[str, Labels], guards, *, keep_negated: bool) -> None:
        for g in guards:
            if g.negated == keep_negated:
                base = g.var_name.split(".")[0]
                if base in env:
                    env[base] = EMPTY

    def run(self, body: List[ast.stmt], env: Dict[str, Labels], summ: Summary, depth: int = 0) -> None:
        for st in body:
            self.statement(st, env, summ, depth)
            if isinstance(st, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                break

    def statement(self, st: ast.stmt, env: Dict[str, Labels], summ: Summary, depth: int) -> None:
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if isinstance(st, ast.ClassDef):
                self.run(st.body, dict(env), summ, depth)
            return                                           # nested functions are analysed as functions of their own
        for expr in self._expressions(st):
            for call in (n for n in ast.walk(expr) if isinstance(n, ast.Call)):
                self.check_call(call, env, summ)
        if isinstance(st, ast.Assign):
            lab = self.labels(st.value, env)
            for t in st.targets:
                self.assign(t, lab, env)
        elif isinstance(st, ast.AnnAssign) and st.value is not None:
            self.assign(st.target, self.labels(st.value, env), env)
        elif isinstance(st, ast.AugAssign):
            if isinstance(st.target, ast.Name):
                env[st.target.id] = env.get(st.target.id, EMPTY) | self.labels(st.value, env)
        elif isinstance(st, ast.Return):
            lab = self.labels(st.value, env)
            summ.returns |= lab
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
            try:
                guards = parse_predicate_guards(ast.unparse(st.test), st.lineno)
                self._clear_guard_vars(env, guards, keep_negated=False)
            except Exception:
                pass
        elif isinstance(st, ast.If):
            a, b = dict(env), dict(env)
            try:
                guards = parse_predicate_guards(ast.unparse(st.test), st.lineno)
            except Exception:
                guards = []
            self._clear_guard_vars(a, guards, keep_negated=False)
            self._clear_guard_vars(b, guards, keep_negated=True)
            self.run(st.body, a, summ, depth + 1)
            self.run(st.orelse, b, summ, depth + 1)
            then_exits = self._always_exits(st.body)
            else_exits = self._always_exits(st.orelse)
            if then_exits and not else_exits:
                for k in b:
                    env[k] = b[k]
            elif else_exits and not then_exits:
                for k in a:
                    env[k] = a[k]
            elif not then_exits and not else_exits:
                for k in set(a) | set(b):
                    env[k] = a.get(k, EMPTY) | b.get(k, EMPTY)
        elif isinstance(st, (ast.With, ast.AsyncWith)):
            for item in st.items:
                if item.optional_vars is not None:
                    q = qualname(item.context_expr.func) if isinstance(item.context_expr, ast.Call) else ""
                    self.assign(item.optional_vars, EMPTY if q == "open" else self.labels(item.context_expr, env), env)
            self.run(st.body, env, summ, depth + 1)
        elif isinstance(st, ast.Try):
            self.run(st.body, env, summ, depth + 1)
            for h in st.handlers:
                self.run(h.body, env, summ, depth + 1)
            self.run(st.orelse, env, summ, depth + 1)
            self.run(st.finalbody, env, summ, depth + 1)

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
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return []
        return [n for n in ast.iter_child_nodes(st) if isinstance(n, ast.expr)]

    # ---------------------------------------------------------------- sinks
    def _sink_of(self, call: ast.Call) -> Optional[Tuple[str, str, ast.AST]]:
        name = self._qname(call.func)
        kw_map = {k.arg: k.value for k in call.keywords if k.arg}
        # receiver-only Path/TarFile methods (`path_obj.read_text()`, `tf.extractall()`)
        if isinstance(call.func, ast.Attribute) and call.func.attr in _PATH_METHOD_SINKS:
            return "TAINT_PATH_TRAVERSAL", "a file path", call.func.value
        # request(method, url, ...) puts URL at arg index 1
        last = name.rsplit(".", 1)[-1] if name else (call.func.attr if isinstance(call.func, ast.Attribute) else "")
        if last == "request" and (name.startswith(("requests.", "httpx.", "session.", "client.")) or "pool" in name.lower()):
            url_arg = kw_map.get("url") or (call.args[1] if len(call.args) >= 2 else (call.args[0] if call.args else None))
            if url_arg is not None:
                return "TAINT_SSRF", "an outgoing request URL", url_arg
        if isinstance(call.func, ast.Attribute) and last in _SSRF_REQ_METHODS and name.startswith(("session.", "http_client.", "aiohttp.")):
            url_arg = kw_map.get("url") or (call.args[0] if call.args else None)
            if url_arg is not None:
                return "TAINT_SSRF", "an outgoing request URL", url_arg
        if name in ("shutil.copy", "shutil.copyfile", "shutil.move") and len(call.args) >= 2:
            # Check both src and dst paths
            return "TAINT_PATH_TRAVERSAL", "a file path", ast.Tuple(elts=list(call.args[:2]), ctx=ast.Load())
        arg0 = call.args[0] if call.args else next((kw_map[k] for k in ("sql", "query", "command", "cmd", "args", "url", "uri", "path", "filename") if k in kw_map), None)
        if name in ("requests.get", "requests.post", "requests.put", "requests.delete", "requests.patch", "requests.head", "requests.request", "httpx.get", "httpx.post", "httpx.put", "httpx.delete"):
            arg0 = kw_map.get("url") or (call.args[1] if name.endswith(".request") and len(call.args) >= 2 else (call.args[0] if call.args else None))
        if arg0 is None:
            return None
        if name.startswith("subprocess.") and name.split(".")[-1] in SUBPROCESS_FUNCS:
            if any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in call.keywords):
                return "TAINT_COMMAND_INJECTION", "a shell command", arg0
            if isinstance(arg0, (ast.List, ast.Tuple)) and len(arg0.elts) >= 3:
                b0 = arg0.elts[0].value if isinstance(arg0.elts[0], ast.Constant) and isinstance(arg0.elts[0].value, str) else ""
                f1 = arg0.elts[1].value if isinstance(arg0.elts[1], ast.Constant) and isinstance(arg0.elts[1].value, str) else ""
                if b0.replace("\\", "/").rsplit("/", 1)[-1].lower() in ("sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "pwsh") and f1 in ("-c", "/c", "-Command"):
                    return "TAINT_COMMAND_INJECTION", "a shell command", ast.Tuple(elts=list(arg0.elts[2:]), ctx=ast.Load())
            return None
        if name.startswith(("os.spawn", "os.exec", "os.posix_spawn")) or name in ("pty.spawn", "asyncio.create_subprocess_shell"):
            tgt = ast.Tuple(elts=list(call.args[1:] if name.startswith("os.spawn") and len(call.args) >= 2 else call.args), ctx=ast.Load())
            return "TAINT_COMMAND_INJECTION", "a process command", tgt
        if name == "yaml.load" and any(k.arg == "Loader" and any(s in (self._qname(k.value) or "") for s in ("Safe", "BaseLoader")) for k in call.keywords):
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
            return rule, what, arg0
        if isinstance(call.func, ast.Attribute) and last in SQL_METHODS:
            return "TAINT_SQL_INJECTION", "a SQL query", arg0
        short = name.rsplit(".", 1)[-1]
        if name and short in ("send_file", "redirect", "render_template_string", "mark_safe", "Markup") and short in SINKS:
            rule, what = SINKS[short]
            try:
                arg_txt = ast.unparse(arg0)
            except Exception:
                arg_txt = ""
            if rule == "TAINT_OPEN_REDIRECT" and is_safe_fixed_redirect(arg_txt):
                return None
            return rule, what, arg0
        return None

    def check_call(self, call: ast.Call, env: Dict[str, Labels], summ: Summary) -> None:
        hit = self._sink_of(call)
        if hit is not None:
            rule, what, arg = hit
            self.reach(call, self.labels(arg, env), rule, what, summ)
        local = self._local(call)
        if local is not None and local in self.summaries:
            callee = self.summaries[local]
            offset = 1 if isinstance(call.func, ast.Attribute) and callee.params[:1] in (["self"], ["cls"]) else 0
            for i, a in enumerate(call.args):
                for rule, what in callee.param_sinks.get(i + offset, []):
                    self.reach(call, self.labels(a, env), rule, f"{what} inside {local}()", summ)

    def reach(self, call: ast.Call, labels: Labels, rule: str, what: str, summ: Summary) -> None:
        for lab in labels:
            if lab.startswith("P"):
                entry = (rule, what)
                bucket = summ.param_sinks.setdefault(int(lab[1:]), [])
                if entry not in bucket:
                    bucket.append(entry)
        srcs = sorted((l for l in labels if l.startswith("S")), key=lambda l: int(l[1:]))
        if srcs and self.report:
            self.flows.append(Flow(call.lineno, call.col_offset + 1, rule,
                                   f"User-controlled data (read at line {srcs[0][1:]}) reaches {what} without sanitization."))

    def check_html_return(self, st: ast.Return, labels: Labels, summ: Summary) -> None:
        v = st.value
        if v is None or not any(l.startswith("S") for l in labels) or not self.report:
            return
        if not isinstance(v, (ast.JoinedStr, ast.BinOp, ast.Call)):
            return
        consts = " ".join(n.value for n in ast.walk(v) if isinstance(n, ast.Constant) and isinstance(n.value, str))
        if re.search(r"<\w+[^>]*>", consts):
            src = sorted((l for l in labels if l.startswith("S")), key=lambda l: int(l[1:]))[0]
            self.flows.append(Flow(st.lineno, st.col_offset + 1, "TAINT_XSS",
                                   f"User-controlled data (read at line {src[1:]}) is returned inside HTML without escaping."))


def _is_route(fn: ast.AST) -> bool:
    for d in getattr(fn, "decorator_list", []):
        target = d.func if isinstance(d, ast.Call) else d
        if isinstance(target, ast.Attribute) and target.attr in _ROUTE_DECORATORS:
            return True
    return False


def find_taint_flows(tree: ast.AST) -> List[Flow]:
    aliases = _build_import_aliases(tree)
    funcs: Dict[str, ast.AST] = {}
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            funcs.setdefault(n.name, n)
    summaries: Dict[str, Summary] = {}

    def params(fn) -> List[str]:
        a = fn.args
        return [x.arg for x in a.posonlyargs + a.args + a.kwonlyargs]

    for name, fn in funcs.items():
        summaries[name] = Summary(params(fn))
    for rnd in range(3):                                     # call chains converge in a few rounds
        last = rnd == 2
        flows: List[Flow] = []
        for name, fn in funcs.items():
            an = _Analyzer(funcs, summaries, report=last, aliases=aliases)
            summ = Summary(params(fn))
            env: Dict[str, Labels] = {}
            route = _is_route(fn)
            is_lambda = name == "lambda_handler" and "event" in summ.params
            for i, p in enumerate(summ.params):
                if p in ("self", "cls", "request"):
                    continue
                if route or (is_lambda and p == "event"):
                    env[p] = frozenset({f"S{fn.lineno}"})
                else:
                    env[p] = frozenset({f"P{i}"})
            an.run(fn.body, env, summ)
            summaries[name] = summ
            flows += an.flows
        if last:
            module = _Analyzer(funcs, summaries, report=True, aliases=aliases)       # module-level code (scripts)
            top = [s for s in tree.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))]
            module.run(top, {}, Summary([]))
            flows += module.flows
            seen: Set[Tuple[int, str]] = set()
            unique = []
            for f in flows:
                if (f.line, f.rule_id) not in seen:
                    seen.add((f.line, f.rule_id))
                    unique.append(f)
            return sorted(unique, key=lambda f: (f.line, f.rule_id))
    return []
