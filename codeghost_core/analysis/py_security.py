"""Python security checks added after the false-negative benchmark (reports/validation/false-negatives.md).

Each rule is an AST rule that follows import aliases (`import subprocess as sp`, `from hashlib import md5`), so the common
spellings are matched and not only the textbook one.  Rules that are about judgement (a weak hash is fine for a cache key) report
at "info" unless the surrounding code is about passwords, tokens or secrets.
"""
from __future__ import annotations

import ast
import re
from typing import Callable, Dict, List

Emit = Callable[..., None]

SECRET_CONTEXT = re.compile(r"passw|passwd|secret|token|credential|auth|otp|nonce|session|csrf|salt|api_?key|reset|invite|verif", re.I)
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


def check_python_security(text: str, lines: List[str], emit: Emit) -> None:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return
    al = _aliases(tree)
    funcs: Dict[int, str] = {}
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for n in ast.walk(fn):
                if hasattr(n, "lineno"):
                    funcs[n.lineno] = fn.name
    assigned: Dict[int, str] = {}
    for n in ast.walk(tree):
        if isinstance(n, (ast.Assign, ast.AnnAssign)):
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            names = " ".join(_dotted(t) for t in targets)
            for sub in ast.walk(n):
                if hasattr(sub, "lineno"):
                    assigned.setdefault(sub.lineno, names)

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _resolve(node.func, al)
            line = node.lineno
            kw = {k.arg: k.value for k in node.keywords if k.arg}
            ctx = f"{funcs.get(line, '')} {assigned.get(line, '')} {' '.join(lines[max(0, line - 2):line])}"

            # --- operating-system commands that always run through a shell
            if name in ("os.system", "os.popen") and node.args and not is_const(node.args[0]):
                emit("SUBPROCESS_SHELL_TRUE", "error", "security", f"'{name}()' runs its argument in a shell; a value inside it can inject commands (CWE-78). Use subprocess.run([...]) with a list.", line)
            # --- subprocess through an alias: sp.call("..." + x, shell=True)
            if name.startswith("subprocess.") and _dotted(node.func).split(".")[0] != "subprocess":
                sh = kw.get("shell")
                if isinstance(sh, ast.Constant) and sh.value is True:
                    emit("SUBPROCESS_SHELL_TRUE", "error", "security", f"'{name}(..., shell=True)' enables shell command injection.", line)

            # --- weak hashes
            if name in ("hashlib.md5", "hashlib.sha1") or (name == "hashlib.new" and node.args and isinstance(node.args[0], ast.Constant)
                                                           and str(node.args[0].value).lower() in ("md5", "sha1")):
                uf = kw.get("usedforsecurity")
                if not (isinstance(uf, ast.Constant) and uf.value is False):
                    sev = "warning" if SECRET_CONTEXT.search(ctx) else "info"
                    emit("PY_WEAK_HASH", sev, "security", f"'{name}' is a broken hash for security use (CWE-327). Use sha256 or better, and a password hasher (bcrypt/argon2/scrypt) for passwords.", line)

            # --- TLS verification off
            if kw.get("verify") is not None and isinstance(kw["verify"], ast.Constant) and kw["verify"].value is False:
                emit("PY_TLS_VERIFY_OFF", "warning", "security", "TLS certificate verification is switched off (verify=False), so any server can impersonate the real one (CWE-295).", line)
            if name in ("ssl._create_unverified_context",):
                emit("PY_TLS_VERIFY_OFF", "warning", "security", "ssl._create_unverified_context() disables certificate checks (CWE-295).", line)

            # --- predictable randomness for secrets
            parts = name.split(".")
            if len(parts) == 2 and al.get(parts[0], parts[0]) == "random" and parts[1] in RANDOM_FUNCS and parts[1] != "shuffle":
                fn_name = funcs.get(line, "")
                if TOKEN_NAME.search(fn_name) or TOKEN_NAME.search(assigned.get(line, "")):
                    emit("PY_WEAK_RANDOM", "warning", "security", "The random module is predictable; use the secrets module for tokens, passwords and keys (CWE-338).", line)

            # --- web app switches
            if parts[-1] == "run" and isinstance(kw.get("debug"), ast.Constant) and kw["debug"].value is True:
                emit("CONFIG_DEBUG_MODE", "warning", "security", "The development server runs with debug=True; its debugger allows code execution (CWE-489).", line)
            if parts[-1] in ("CORS", "CORSMiddleware", "add_middleware") or name.endswith("CORS"):
                origins = kw.get("origins", kw.get("allow_origins"))
                star = isinstance(origins, ast.Constant) and origins.value == "*" or (isinstance(origins, (ast.List, ast.Tuple)) and any(isinstance(e, ast.Constant) and e.value == "*" for e in origins.elts))
                creds = kw.get("supports_credentials", kw.get("allow_credentials"))
                if star:
                    both = isinstance(creds, ast.Constant) and creds.value is True
                    emit("CONFIG_PERMISSIVE_CORS", "error" if both else "warning", "security",
                         "Every origin may call this API" + (" with the user's credentials" if both else "") + " (CWE-942).", line)
            if name in ("marshal.load", "marshal.loads"):
                emit("UNSAFE_DESERIALIZATION", "warning", "security", f"'{name}()' on untrusted input can crash or corrupt the interpreter (CWE-502).", line)

        elif isinstance(node, ast.Assign):
            # --- ssl context switches
            for t in node.targets:
                d = _dotted(t)
                if d.endswith(".check_hostname") and isinstance(node.value, ast.Constant) and node.value.value is False:
                    emit("PY_TLS_VERIFY_OFF", "warning", "security", "check_hostname = False accepts a certificate issued for another host (CWE-295).", node.lineno)
                if d.endswith(".verify_mode") and _dotted(node.value).endswith("CERT_NONE"):
                    emit("PY_TLS_VERIFY_OFF", "warning", "security", "verify_mode = CERT_NONE switches certificate validation off (CWE-295).", node.lineno)


def is_const(node: ast.AST) -> bool:
    return _is_const(node)
