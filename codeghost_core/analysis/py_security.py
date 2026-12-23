"""Python security checks added after the false-negative benchmark (reports/validation/false-negatives.md).

Each rule is an AST rule that follows import aliases (`import subprocess as sp`, `from hashlib import md5`), so the common
spellings are matched and not only the textbook one.  Rules that are about judgement (a weak hash is fine for a cache key) report
at "info" unless the surrounding code is about passwords, tokens or secrets.
"""
from __future__ import annotations

import ast
import re
from typing import Callable, Dict, List, Optional, Set, Tuple

from codeghost_core.analysis import secrets as _secrets

Emit = Callable[..., None]

SECRET_CONTEXT = re.compile(r"passw|passwd|secret|credential|auth_?token|session|csrf|salt|api_?key|jwt|hmac|signature|signing", re.I)
_NON_SECRET_KEY = re.compile(r"\b(?:cache|sort|primary|foreign|bucket|partition|hash|lookup|etag|chunk)_?key\b", re.I)
TOKEN_NAME = re.compile(r"token|passw|secret|otp|nonce|session|csrf|salt|key|reset|invite|code|uuid|ident", re.I)
RANDOM_FUNCS = {"random", "randint", "randrange", "choice", "choices", "sample", "getrandbits", "uniform", "shuffle"}
HTTP_LIBS = {"requests", "httpx", "session", "client", "s", "http"}


def _aliases(tree: ast.AST) -> Dict[str, str]:
    """local name -> dotted original name, from the imports of the module."""
    out: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                out[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for a in node.names:
                out[a.asname or a.name] = f"{node.module}.{a.name}"
    return out


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else ""
    return ""


def _resolve(node: ast.AST, aliases: Dict[str, str]) -> str:
    name = _dotted(node)
    if not name:
        return ""
    head, _, rest = name.partition(".")
    full = aliases.get(head, head)
    return f"{full}.{rest}" if rest else full


def _is_const(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) or (isinstance(node, (ast.Tuple, ast.List)) and all(_is_const(e) for e in node.elts))


def _dynamic_string(node: ast.AST) -> bool:
    """A string built from something other than literals: f-string, concatenation, % formatting or .format()."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return not (_is_const(node.left) and _is_const(node.right))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


_JWT_NONE_RE = re.compile(r"^none$", re.I)
_HTML_TAG_RE = re.compile(r"<[A-Za-z][^>]*>")
_HTML_ESCAPERS = {"html.escape", "escape", "markupsafe.escape", "bleach.clean", "cgi.escape", "django.utils.html.escape"}
_SESSION_COOKIE_RE = re.compile(r"session|sid|token|jwt|auth|csrf", re.I)


def _py_bool(node: Optional[ast.AST]) -> Optional[bool]:
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return node.value
    return None


def _py_str_const(node: Optional[ast.AST], consts: Dict[str, str]) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and node.id in consts:
        return consts[node.id]
    return None


def _py_has_html_escape(node: ast.AST, al: Dict[str, str], vars_map: Optional[Dict[str, ast.AST]] = None, depth: int = 0) -> bool:
    if depth > 4:
        return False
    if isinstance(node, ast.Name) and vars_map and node.id in vars_map:
        return _py_has_html_escape(vars_map[node.id], al, vars_map, depth + 1)
    if isinstance(node, ast.Call):
        fn_name = _resolve(node.func, al)
        short = fn_name.rsplit(".", 1)[-1]
        if fn_name in _HTML_ESCAPERS or short in ("escape", "html_escape", "clean", "int", "float", "bool", "len", "round", "abs", "UUID"):
            return True
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.JoinedStr):
        return all(isinstance(v, ast.Constant) or (isinstance(v, ast.FormattedValue) and _py_has_html_escape(v.value, al, vars_map, depth + 1)) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _py_has_html_escape(node.left, al, vars_map, depth + 1) and _py_has_html_escape(node.right, al, vars_map, depth + 1)
    return False


def _py_dynamic_html(node: ast.AST, al: Dict[str, str], vars_map: Dict[str, ast.AST]) -> Optional[str]:
    """Return concrete evidence when ``node`` dynamically builds HTML without escaping."""
    if _py_has_html_escape(node, al, vars_map):
        return None
    if isinstance(node, ast.Name) and node.id in vars_map:
        sub = vars_map[node.id]
        if sub is not node:
            res = _py_dynamic_html(sub, al, vars_map)
            if res:
                return f"via '{node.id}': {res}"
    const_text = " ".join(n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str))
    if not _HTML_TAG_RE.search(const_text):
        return None
    if isinstance(node, ast.JoinedStr) and any(isinstance(v, ast.FormattedValue) and not _py_has_html_escape(v.value, al, vars_map) for v in node.values):
        return "unescaped f-string HTML interpolation"
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mod, ast.Add)):
        return "unescaped HTML string formatting/concatenation"
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        if any(not _py_has_html_escape(a, al, vars_map) for a in node.args):
            return "unescaped HTML .format() interpolation"
    return None


def check_python_security(text: str, lines: List[str], emit: Emit, *, ast_tree: Optional[ast.AST] = None) -> None:
    if ast_tree is not None:
        tree = ast_tree
    else:
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError):
            return
    al = _aliases(tree)
    emitted: Set[Tuple[str, int]] = set()

    def send(rule: str, severity: str, category: str, message: str, ln: int) -> None:
        if (rule, ln) not in emitted:
            emitted.add((rule, ln))
            emit(rule, severity, category, message, ln)

    funcs: Dict[int, str] = {}
    func_has_web_input: Dict[str, bool] = {}
    fn_var_exprs: Dict[str, Dict[str, ast.AST]] = {"": {}}
    fn_str_consts: Dict[str, Dict[str, str]] = {"": {}}
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn_src = ast.get_source_segment(text, fn) or ""
            is_web = bool(fn.decorator_list) or any(a.arg in ("request", "req") for a in fn.args.args) or "request." in fn_src or "input(" in fn_src
            func_has_web_input[fn.name] = is_web
            f_vars = fn_var_exprs.setdefault(fn.name, {})
            f_consts = fn_str_consts.setdefault(fn.name, {})
            for n in ast.walk(fn):
                if hasattr(n, "lineno"):
                    funcs[n.lineno] = fn.name
                if isinstance(n, (ast.Assign, ast.AnnAssign)):
                    tgts = n.targets if isinstance(n, ast.Assign) else [n.target]
                    for t in tgts:
                        if isinstance(t, ast.Name) and n.value is not None:
                            f_vars[t.id] = n.value
                            if isinstance(n.value, ast.Constant) and isinstance(n.value.value, str):
                                f_consts[t.id] = n.value.value
    assigned: Dict[int, str] = {}
    str_consts: Dict[str, str] = {}
    var_exprs: Dict[str, ast.AST] = {}
    for n in tree.body:
        if isinstance(n, (ast.Assign, ast.AnnAssign)):
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            names = " ".join(_dotted(t) for t in targets)
            for t in targets:
                if isinstance(t, ast.Name) and n.value is not None:
                    var_exprs[t.id] = n.value
                    if isinstance(n.value, ast.Constant) and isinstance(n.value.value, str):
                        str_consts[t.id] = n.value.value
            for sub in ast.walk(n):
                if hasattr(sub, "lineno"):
                    assigned.setdefault(sub.lineno, names)
    for n in ast.walk(tree):
        if isinstance(n, (ast.Assign, ast.AnnAssign)):
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            names = " ".join(_dotted(t) for t in targets)
            for sub in ast.walk(n):
                if hasattr(sub, "lineno"):
                    assigned.setdefault(sub.lineno, names)

    def _scope_maps(ln_no: int) -> Tuple[Dict[str, ast.AST], Dict[str, str]]:
        fn_nm = funcs.get(ln_no, "")
        if fn_nm and fn_nm in fn_var_exprs:
            return ({**var_exprs, **fn_var_exprs[fn_nm]}, {**str_consts, **fn_str_consts[fn_nm]})
        return (var_exprs, str_consts)

    def _is_quoted_or_const(val_node: ast.AST, vmap: Dict[str, ast.AST], depth: int = 0) -> bool:
        if depth > 4:
            return False
        if _is_const(val_node):
            return True
        if isinstance(val_node, ast.Call):
            q = _resolve(val_node.func, al)
            if q in ("shlex.quote", "pipes.quote", "shlex.join", "int", "float", "bool", "len") or _dotted(val_node.func).rsplit(".", 1)[-1] in ("quote", "escape"):
                return True
        if isinstance(val_node, ast.Name) and val_node.id in vmap:
            return _is_quoted_or_const(vmap[val_node.id], vmap, depth + 1)
        if isinstance(val_node, ast.JoinedStr):
            return all(isinstance(v, ast.Constant) or (isinstance(v, ast.FormattedValue) and _is_quoted_or_const(v.value, vmap, depth + 1)) for v in val_node.values)
        return False

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _resolve(node.func, al)
            line = node.lineno
            kw = {k.arg: k.value for k in node.keywords if k.arg}
            ctx = f"{funcs.get(line, '')} {assigned.get(line, '')} {' '.join(lines[max(0, line - 2):line])}"

            # --- operating-system commands that always run through a shell
            if name in ("os.system", "os.popen") and node.args and not is_const(node.args[0]):
                send("SUBPROCESS_SHELL_TRUE", "error", "security", f"'{name}()' runs its argument in a shell; a value inside it can inject commands (CWE-78). Use subprocess.run([...]) with a list.", line)
            # --- os.spawn* / os.exec* / os.posix_spawn* / pty.spawn / asyncio.create_subprocess_shell
            if (
                name.startswith(("os.spawn", "os.exec", "os.posix_spawn"))
                or name in ("pty.spawn", "asyncio.create_subprocess_shell", "subprocess.getoutput", "subprocess.getstatusoutput")
            ) and node.args:
                vmap_cmd, _ = _scope_maps(line)
                cmd_args = node.args[1:] if name.startswith("os.spawn") and len(node.args) >= 2 else node.args
                if re.search(r"(?:spawn|exec)\w*e$", name) and len(cmd_args) >= 2:
                    cmd_args = cmd_args[:-1]           # *e variants: the last argument is the environment mapping, not argv
                if cmd_args and any(not _is_quoted_or_const(a, vmap_cmd) and not (_dotted(a).startswith("os.P_")) for a in cmd_args):
                    send("SUBPROCESS_SHELL_TRUE", "error", "security", f"'{name}()' executes dynamic process arguments without shell-free list isolation (CWE-78).", line)
            # --- subprocess array invoking a shell interpreter (`subprocess.run(["sh", "-c", user_cmd])`)
            if name.startswith("subprocess.") or name == "asyncio.create_subprocess_exec":
                arg0 = node.args[0] if node.args else kw.get("args")
                vmap_cmd, smap_cmd = _scope_maps(line)
                if isinstance(arg0, (ast.List, ast.Tuple)) and len(arg0.elts) >= 3:
                    bin_str = _py_str_const(arg0.elts[0], smap_cmd) or ""
                    flag_str = _py_str_const(arg0.elts[1], smap_cmd) or ""
                    bin_base = bin_str.replace("\\", "/").rsplit("/", 1)[-1].lower()
                    if bin_base in ("sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "pwsh") and flag_str in ("-c", "/c", "-Command"):
                        if not all(_is_quoted_or_const(e, vmap_cmd) for e in arg0.elts[2:]):
                            send("SUBPROCESS_SHELL_TRUE", "error", "security", f"'{name}([\"{bin_base}\", \"{flag_str}\", ...])' invokes a shell on dynamic input (CWE-78).", line)
            # --- subprocess through an alias: sp.call("..." + x, shell=True)
            if name.startswith("subprocess.") and _dotted(node.func).split(".")[0] != "subprocess":
                sh = kw.get("shell")
                arg0 = node.args[0] if node.args else kw.get("args")
                vmap, _ = _scope_maps(line)
                is_safe_arg0 = arg0 is not None and _is_quoted_or_const(arg0, vmap)
                if isinstance(sh, ast.Constant) and sh.value is True and (arg0 is None or not is_safe_arg0):
                    send("SUBPROCESS_SHELL_TRUE", "error", "security", f"'{name}(..., shell=True)' enables shell command injection.", line)

            # --- weak hashes
            if name in ("hashlib.md5", "hashlib.sha1") or (name == "hashlib.new" and node.args and isinstance(node.args[0], ast.Constant)
                                                           and str(node.args[0].value).lower() in ("md5", "sha1")):
                uf = kw.get("usedforsecurity")
                if not (isinstance(uf, ast.Constant) and uf.value is False):
                    sev = "warning" if (SECRET_CONTEXT.search(ctx) and not _NON_SECRET_KEY.search(ctx)) else "info"
                    send("PY_WEAK_HASH", sev, "security", f"'{name}' is a broken hash for security use (CWE-327). Use sha256 or better, and a password hasher (bcrypt/argon2/scrypt) for passwords.", line)

            # --- TLS verification off
            if kw.get("verify") is not None and isinstance(kw["verify"], ast.Constant) and kw["verify"].value is False and not name.endswith(".decode"):
                send("PY_TLS_VERIFY_OFF", "warning", "security", "TLS certificate verification is switched off (verify=False), so any server can impersonate the real one (CWE-295).", line)
            if name in ("ssl._create_unverified_context",):
                send("PY_TLS_VERIFY_OFF", "warning", "security", "ssl._create_unverified_context() disables certificate checks (CWE-295).", line)

            # --- predictable randomness for secrets
            parts = name.split(".")
            if len(parts) == 2 and al.get(parts[0], parts[0]) == "random" and parts[1] in RANDOM_FUNCS and parts[1] != "shuffle":
                fn_name = funcs.get(line, "")
                if TOKEN_NAME.search(fn_name) or TOKEN_NAME.search(assigned.get(line, "")):
                    send("PY_WEAK_RANDOM", "warning", "security", "The random module is predictable; use the secrets module for tokens, passwords and keys (CWE-338).", line)

            # --- web app switches
            if parts[-1] == "run" and isinstance(kw.get("debug"), ast.Constant) and kw["debug"].value is True:
                send("CONFIG_DEBUG_MODE", "warning", "security", "The development server runs with debug=True; its debugger allows code execution (CWE-489).", line)
            if parts[-1] in ("CORS", "CORSMiddleware", "add_middleware") or name.endswith("CORS"):
                origins = kw.get("origins", kw.get("allow_origins"))
                star = isinstance(origins, ast.Constant) and origins.value == "*" or (isinstance(origins, (ast.List, ast.Tuple)) and any(isinstance(e, ast.Constant) and e.value == "*" for e in origins.elts))
                creds = kw.get("supports_credentials", kw.get("allow_credentials"))
                if star:
                    both = isinstance(creds, ast.Constant) and creds.value is True
                    send("CONFIG_PERMISSIVE_CORS", "error" if both else "warning", "security",
                         "Every origin may call this API" + (" with the user's credentials" if both else "") + " (CWE-942).", line)
            if name in ("marshal.load", "marshal.loads"):
                send("UNSAFE_DESERIALIZATION", "warning", "security", f"'{name}()' on untrusted input can crash or corrupt the interpreter (CWE-502).", line)

            # --- Python XXE via aliased/imported stdlib or lxml XML parsers
            _XML_UNSAFE_PARSERS = {
                "lxml.etree.fromstring", "lxml.etree.fromstringlist", "lxml.etree.parse", "lxml.etree.XML",
                "lxml.etree.iterparse", "lxml.etree.XMLParser",
                "xml.sax.parse", "xml.sax.parseString", "xml.sax.make_parser",
                "xml.dom.pulldom.parse", "xml.dom.pulldom.parseString",
                "xml.dom.minidom.parse", "xml.dom.minidom.parseString",
                "xml.etree.ElementTree.fromstring", "xml.etree.ElementTree.parse",
                "xml.etree.ElementTree.XML", "xml.etree.ElementTree.iterparse",
                "xml.etree.cElementTree.fromstring", "xml.etree.cElementTree.parse",
                "xml.etree.cElementTree.XML", "xmltodict.parse",
            }
            if name in _XML_UNSAFE_PARSERS and "defuse_stdlib" not in text:
                vmap_xml, smap_xml = _scope_maps(line)
                if name == "lxml.etree.XMLParser":
                    res_ent = kw.get("resolve_entities")
                    if not (isinstance(res_ent, ast.Constant) and res_ent.value is False):
                        send("XXE_UNPROTECTED_PARSER", "warning", "security",
                             "lxml XMLParser() permits external entities unless resolve_entities=False (CWE-611).", line)
                elif name == "xml.sax.make_parser":
                    if "feature_external_ges" not in text:
                        send("XXE_UNPROTECTED_PARSER", "warning", "security",
                             "xml.sax.make_parser() enables external entities unless feature_external_ges is disabled (CWE-611).", line)
                elif node.args:
                    arg0 = node.args[0]
                    is_static = _is_const(arg0) or (
                        isinstance(arg0, ast.Name) and arg0.id in smap_xml
                        and not any(tok in ctx.lower() for tok in ("req", "request", "input", "upload", "xml_body"))
                    )
                    parser_kw = kw.get("parser")
                    if isinstance(parser_kw, ast.Name) and parser_kw.id in vmap_xml:
                        parser_kw = vmap_xml[parser_kw.id]
                    safe_parser_kw = (
                        isinstance(parser_kw, ast.Call)
                        and any(k.arg == "resolve_entities" and isinstance(k.value, ast.Constant) and k.value.value is False for k in parser_kw.keywords)
                    )
                    if not is_static and not safe_parser_kw:
                        send("XXE_UNPROTECTED_PARSER", "warning", "security",
                             f"'{name}()' parses non-constant XML without defusedxml or resolve_entities=False (CWE-611).", line)

            # --- Jinja2 autoescape disabled or omitted (XSS)
            short = parts[-1]
            if name == "jinja2.Environment" or short == "Environment" and "jinja2" in text:
                ae = kw.get("autoescape")
                if ae is None:
                    send("TAINT_XSS", "warning", "security", "Jinja2 Environment omits autoescape=True/select_autoescape(), leaving HTML templates unescaped (CWE-79).", line)
                elif _py_bool(ae) is False:
                    send("TAINT_XSS", "warning", "security", "Jinja2 Environment explicitly disables autoescape=False (CWE-79).", ae.lineno)
            if (name == "jinja2.Template" or short == "Template" and "jinja2" in text) and _py_bool(kw.get("autoescape")) is False:
                send("TAINT_XSS", "warning", "security", "Jinja2 Template explicitly disables autoescape (CWE-79).", line)
            # --- Flask render_template() on non-HTML/XML extensions bypasses autoescape
            if (name in ("flask.render_template", "render_template") or short == "render_template") and node.args and (node.keywords or len(node.args) > 1):
                _, smap_tpl = _scope_maps(line)
                tpl_name = _py_str_const(node.args[0], smap_tpl)
                if tpl_name and "." in tpl_name:
                    tpl_ext = "." + tpl_name.rsplit(".", 1)[-1].lower()
                    if tpl_ext not in (".html", ".htm", ".xhtml", ".xml", ".j2", ".jinja", ".jinja2"):
                        send("TAINT_XSS", "warning", "security", f"Flask render_template('{tpl_name}') skips HTML auto-escaping on non-HTML extension '{tpl_ext}' (CWE-79).", line)
            # --- SSRF: host-position interpolation (`f"http://{host}/..."`) & http.client.HTTPConnection(host)
            if name in ("http.client.HTTPConnection", "http.client.HTTPSConnection", "httplib.HTTPConnection", "httplib.HTTPSConnection") and node.args:
                vmap_http, _ = _scope_maps(line)
                if not _is_quoted_or_const(node.args[0], vmap_http):
                    send("TAINT_SSRF", "warning", "security", f"'{name}()' connects to a dynamically supplied host without allowlist validation (CWE-918).", line)
            elif name in (
                "requests.get", "requests.post", "requests.put", "requests.delete", "requests.patch", "requests.head", "requests.request",
                "httpx.get", "httpx.post", "httpx.put", "httpx.delete", "httpx.request",
                "urllib.request.urlopen", "urlopen",
            ):
                url_nd = kw.get("url") or (node.args[1] if name.endswith(".request") and len(node.args) >= 2 else (node.args[0] if node.args else None))
                if url_nd is not None:
                    vmap_http, _ = _scope_maps(line)
                    if isinstance(url_nd, ast.Name) and url_nd.id in vmap_http:
                        url_nd = vmap_http[url_nd.id]
                    try:
                        u_src = ast.unparse(url_nd)
                    except Exception:
                        u_src = ""
                    # Flag dynamic scheme/host interpolation (before authority's trailing '/'), never fixed-host URLs
                    is_host_interp = False
                    if isinstance(url_nd, ast.JoinedStr) and url_nd.values:
                        prefix_str = ""
                        for part in url_nd.values:
                            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                                prefix_str += part.value
                            elif isinstance(part, ast.FormattedValue):
                                if re.match(r"^(?:https?://[^/]*|)$", prefix_str):
                                    is_host_interp = not _is_quoted_or_const(part.value, vmap_http)
                                break
                    elif isinstance(url_nd, ast.BinOp) and isinstance(url_nd.op, ast.Add) and isinstance(url_nd.left, ast.Constant) and isinstance(url_nd.left.value, str):
                        if re.match(r"^https?://[^/]*$", url_nd.left.value):
                            is_host_interp = not _is_quoted_or_const(url_nd.right, vmap_http)
                    elif isinstance(url_nd, ast.BinOp) and isinstance(url_nd.op, ast.Mod) and isinstance(url_nd.left, ast.Constant) and isinstance(url_nd.left.value, str):
                        if re.match(r"^https?://[^/]*%[sd]", url_nd.left.value):
                            is_host_interp = not _is_quoted_or_const(url_nd.right, vmap_http)
                    if is_host_interp and not re.search(r"\b(?:ALLOWED|allowlist|whitelist|is_safe)\b", text):
                        send("TAINT_SSRF", "warning", "security", f"'{name}()' interpolates an unvalidated host into URL ({u_src[:80]}) (CWE-918).", line)

            # --- Flask/Django HTTP response with raw formatted HTML
            vmap, smap = _scope_maps(line)
            if short in ("make_response", "Response", "HttpResponse", "HTMLResponse") and node.args:
                ct = _py_str_const(kw.get("content_type") or kw.get("mimetype"), smap) or ""
                if "json" not in ct.lower() and "text/plain" not in ct.lower():
                    ev = _py_dynamic_html(node.args[0], al, vmap)
                    if ev:
                        send("TAINT_XSS", "error", "security", f"Dynamic unescaped HTML passed to {short}() ({ev}) (CWE-79).", line)

            # --- Markup / mark_safe multi-line or expression check
            if name in ("markupsafe.Markup", "flask.Markup", "Markup", "django.utils.safestring.mark_safe", "mark_safe") and node.args:
                if not _py_has_html_escape(node.args[0], al, vmap):
                    send("DJANGO_MARK_SAFE", "warning", "security", f"'{short}()' disables HTML escaping on a dynamic expression (CWE-79).", line)

            # --- JWT hardcoded secret & unverified decode / none algorithm / ignored exp
            if ("jwt" in name.lower() or al.get(parts[0], "") == "jwt") and short in ("encode", "decode"):
                key_node = kw.get("key") or (node.args[1] if len(node.args) >= 2 else None)
                key_lit = _py_str_const(key_node, smap)
                if key_lit and len(key_lit) >= 3 and "BEGIN PUBLIC KEY" not in key_lit and not _secrets.PLACEHOLDER.search(key_lit):
                    send("SECRET_JWT", "error", "security", f"Hardcoded JWT signing secret passed to {name}() ({_secrets.redact(key_lit)}) (CWE-798).", line)
                if short == "decode":
                    if _py_bool(kw.get("verify")) is False:
                        send("JS_JWT_NONE_ALG", "error", "security", "jwt.decode(..., verify=False) accepts forged/unverified tokens (CWE-347).", line)
                    opts = kw.get("options")
                    if isinstance(opts, ast.Dict):
                        for k_n, v_n in zip(opts.keys, opts.values):
                            if isinstance(k_n, ast.Constant) and isinstance(k_n.value, str) and _py_bool(v_n) is False:
                                if k_n.value in ("verify_signature", "verify_exp"):
                                    send("JS_JWT_NONE_ALG", "error", "security", f"jwt.decode() sets '{k_n.value}': False, bypassing verification (CWE-347).", line)
                    algs = kw.get("algorithms") or (node.args[2] if len(node.args) >= 3 else None)
                    if isinstance(algs, (ast.List, ast.Tuple, ast.Set)) and any(isinstance(e, ast.Constant) and isinstance(e.value, str) and _JWT_NONE_RE.match(e.value) for e in algs.elts):
                        send("JS_JWT_NONE_ALG", "error", "security", "JWT decode permits 'none' algorithm, allowing unsigned tokens (CWE-347).", line)

            # --- Python Flask/Django/FastAPI set_cookie flags
            if short == "set_cookie":
                sec_v = _py_bool(kw.get("secure"))
                http_v = _py_bool(kw.get("httponly"))
                cname = _py_str_const(kw.get("key") or (node.args[0] if node.args else None), str_consts) or ""
                samesite = _py_str_const(kw.get("samesite"), str_consts) or ""
                if sec_v is False or http_v is False:
                    send("DJANGO_INSECURE_COOKIE", "warning", "security", "Cookie sets secure=False or httponly=False (CWE-614/1004).", line)
                elif samesite.lower() == "none" and sec_v is not True:
                    send("DJANGO_INSECURE_COOKIE", "warning", "security", "Cookie with SameSite=None must also set secure=True (CWE-614).", line)
                elif _SESSION_COOKIE_RE.search(cname) and ("secure" not in kw or "httponly" not in kw):
                    send("DJANGO_INSECURE_COOKIE", "warning", "security", f"Sensitive cookie '{cname}' is set without explicit secure=True and httponly=True flags (CWE-614/1004).", line)

        elif isinstance(node, ast.Assign):
            # --- ssl context switches
            for t in node.targets:
                d = _dotted(t)
                if d.endswith(".check_hostname") and isinstance(node.value, ast.Constant) and node.value.value is False:
                    send("PY_TLS_VERIFY_OFF", "warning", "security", "check_hostname = False accepts a certificate issued for another host (CWE-295).", node.lineno)
                if d.endswith(".verify_mode") and _dotted(node.value).endswith("CERT_NONE"):
                    send("PY_TLS_VERIFY_OFF", "warning", "security", "verify_mode = CERT_NONE switches certificate validation off (CWE-295).", node.lineno)
                if isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant) and str(t.slice.value).lower() == "access-control-allow-origin":
                    val = _py_str_const(node.value, str_consts)
                    if val == "*":
                        send("CONFIG_PERMISSIVE_CORS", "warning", "security", "Access-Control-Allow-Origin set to wildcard '*' (CWE-942).", node.lineno)

        elif isinstance(node, ast.Return) and node.value is not None:
            # --- Returning formatted HTML from a web route/request handler function
            fn_nm = funcs.get(node.lineno, "")
            if fn_nm and not (fn_nm.startswith("__") and fn_nm.endswith("__")) and func_has_web_input.get(fn_nm, False) and ("@app." in text or "@router." in text or "flask" in text or "django" in text or "fastapi" in text):
                vmap, _ = _scope_maps(node.lineno)
                ev = _py_dynamic_html(node.value, al, vmap)
                if ev:
                    send("TAINT_XSS", "warning", "security", f"Handler returns unescaped HTML ({ev}) (CWE-79).", node.lineno)


def is_const(node: ast.AST) -> bool:
    return _is_const(node)
