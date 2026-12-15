"""An independent, deterministic review of a model-written Python patch.

The model writes a patch; this module never sees the model's reasoning and shares no code with the prompt. It looks only at the
file before and after and refuses patches that fail one of the written criteria below. A rejection says which criterion failed.

Why these criteria: a manual review of 13 model patches that had passed every earlier check (the finding gone, nothing new, the
file parses) found the failures to be (a) patches that delete a neighbouring assignment the next line needs, (b) patches that
turn an `async def` generator into a plain coroutine or remove the `raise` a test relies on, (c) calls that do not match the
API (`ast.literal_eval(code, globs)`), and (d) a pasted duplicate function header. Each criterion below closes one of those.
They cannot prove a patch correct; they only remove patches that are demonstrably broken.

Criteria (reason codes in brackets):
  [scope-name]     a name the function still reads is no longer defined anywhere in that function, its module or builtins
  [function-kind]  a function changed between plain / async / generator, or its parameters changed
  [duplicate-def]  a function or class is defined twice in the same scope
  [lost-raise]     a function has fewer `raise` or `assert` statements than before
  [api-signature]  a new call to a standard-library function whose arguments do not fit its signature
"""

from __future__ import annotations

import ast
import builtins
import importlib
import inspect
from typing import Dict, List, Optional, Set, Tuple

# modules that are safe to import in order to read a signature (none has side effects at import time)
_SIGNATURE_MODULES = {
    "ast", "os", "os.path", "json", "re", "math", "shlex", "subprocess", "html", "urllib.parse", "pathlib", "shutil", "hashlib",
    "secrets", "random", "operator", "itertools", "functools", "collections", "string", "tempfile", "textwrap", "base64",
    "hmac", "uuid", "time", "datetime", "statistics", "typing", "copy", "glob", "fnmatch", "ipaddress", "pickle", "marshal",
}
_BUILTINS = set(dir(builtins)) | {"__file__", "__name__", "__doc__"}


def _param_names(args: ast.arguments) -> List[str]:
    return [a.arg for a in args.posonlyargs + args.args + args.kwonlyargs] + [a.arg for a in (args.vararg, args.kwarg) if a]


def _functions(tree: ast.AST) -> Dict[str, ast.AST]:
    """Qualified name -> function node. Duplicate qualified names get a numeric suffix so both stay visible."""
    found: Dict[str, ast.AST] = {}

    def walk(node: ast.AST, prefix: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = f"{prefix}{child.name}"
                key, n = name, 1
                while key in found:
                    n += 1
                    key = f"{name}#{n}"
                found[key] = child
                walk(child, name + ".")
            else:
                walk(child, prefix)

    walk(tree, "")
    return found


def _own_nodes(fn: ast.AST):
    """Nodes of a function body, not descending into nested functions or classes (their names are their own scope)."""
    stack = list(ast.iter_child_nodes(fn))
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        stack.extend(ast.iter_child_nodes(node))


def _is_generator(fn: ast.AST) -> bool:
    return any(isinstance(n, (ast.Yield, ast.YieldFrom)) for n in _own_nodes(fn))


def _defined_in(fn: ast.AST) -> Set[str]:
    names = set(_param_names(fn.args)) if hasattr(fn, "args") else set()
    for n in _own_nodes(fn):
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            names.add(n.id)
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(n.name)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            for al in n.names:
                names.add((al.asname or al.name).split(".")[0])
        elif isinstance(n, ast.ExceptHandler) and n.name:
            names.add(n.name)
        elif isinstance(n, (ast.Global, ast.Nonlocal)):
            names.update(n.names)
        elif isinstance(n, ast.MatchAs) and n.name:
            names.add(n.name)
        elif isinstance(n, ast.NamedExpr) and isinstance(n.target, ast.Name):
            names.add(n.target.id)
    return names


def _loads_in(fn: ast.AST) -> Set[str]:
    out = set()
    for n in ast.walk(fn):                    # nested scopes count as readers of the enclosing function's names
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
            out.add(n.id)
    return out


def _module_names(tree: ast.Module) -> Set[str]:
    names: Set[str] = set()
    for n in tree.body:
        for sub in ast.walk(n) if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) else [n]:
            if isinstance(sub, ast.Name) and isinstance(sub.ctx, (ast.Store, ast.Del)):
                names.add(sub.id)
            elif isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.add(sub.name)
            elif isinstance(sub, (ast.Import, ast.ImportFrom)):
                for al in sub.names:
                    names.add((al.asname or al.name).split(".")[0])
                    if al.name == "*":
                        names.add("*")
    return names


def _count(fn: ast.AST, kinds: Tuple[type, ...]) -> int:
    return sum(isinstance(n, kinds) for n in _own_nodes(fn))


def _import_map(tree: ast.Module) -> Dict[str, str]:
    """Local name -> dotted standard-library path it refers to (module-level imports only)."""
    out: Dict[str, str] = {}
    for n in tree.body:
        if isinstance(n, ast.Import):
            for al in n.names:
                out[al.asname or al.name.split(".")[0]] = al.name if al.asname else al.name.split(".")[0]
        elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
            for al in n.names:
                out[al.asname or al.name] = f"{n.module}.{al.name}"
    return out


def _dotted(node: ast.AST) -> Optional[str]:
    parts: List[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _resolve(dotted: str, imports: Dict[str, str]):
    head, _, rest = dotted.partition(".")
    base = imports.get(head)
    if not base:
        return None
    full = f"{base}.{rest}" if rest else base
    parts = full.split(".")
    for cut in range(len(parts) - 1, 0, -1):          # longest module prefix first: os.path.join -> module os.path, attr join
        module = ".".join(parts[:cut])
        if module in _SIGNATURE_MODULES:
            try:
                obj = importlib.import_module(module)
                for attr in parts[cut:]:
                    obj = getattr(obj, attr)
                return full, obj
            except Exception:
                return None
    return None


def _call_problem(call: ast.Call, imports: Dict[str, str]) -> Optional[str]:
    dotted = _dotted(call.func)
    if not dotted:
        return None
    resolved = _resolve(dotted, imports)
    if not resolved or not callable(resolved[1]):
        return None
    full, obj = resolved
    if any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords):
        return None                                      # *args / **kwargs: cannot count
    try:
        sig = inspect.signature(obj)
    except (TypeError, ValueError):
        return None                                      # builtin without introspectable signature
    try:
        sig.bind(*[None] * len(call.args), **{k.arg: None for k in call.keywords})
    except TypeError as exc:
        return f"{full}{sig} cannot be called with {len(call.args)} positional and {len(call.keywords)} keyword argument(s): {exc}"
    return None


def review_python_patch(old: str, new: str) -> List[str]:
    """Reasons to reject the patch old -> new; an empty list means no criterion failed."""
    try:
        old_tree, new_tree = ast.parse(old), ast.parse(new)
    except (SyntaxError, ValueError):
        return []                                        # the parse check is somebody else's job
    reasons: List[str] = []
    old_fns, new_fns = _functions(old_tree), _functions(new_tree)

    new_dup = {k.split("#")[0] for k in new_fns if "#" in k}
    old_dup = {k.split("#")[0] for k in old_fns if "#" in k}
    for name in sorted(new_dup - old_dup):
        reasons.append(f"[duplicate-def] `{name}` is now defined twice in the same scope")

    module_defined = _module_names(new_tree)
    star = "*" in module_defined
    for key, old_fn in old_fns.items():
        new_fn = new_fns.get(key)
        if new_fn is None or isinstance(old_fn, ast.ClassDef) or isinstance(new_fn, ast.ClassDef):
            continue
        short = key.split("#")[0]
        if (isinstance(old_fn, ast.AsyncFunctionDef), _is_generator(old_fn)) != (isinstance(new_fn, ast.AsyncFunctionDef), _is_generator(new_fn)):
            reasons.append(f"[function-kind] `{short}` changed between plain, async and generator")
        if _param_names(old_fn.args) != _param_names(new_fn.args):
            reasons.append(f"[function-kind] the parameters of `{short}` changed")
        if _count(new_fn, (ast.Raise, ast.Assert)) < _count(old_fn, (ast.Raise, ast.Assert)):
            reasons.append(f"[lost-raise] `{short}` has fewer raise/assert statements than before")
        if not star:
            old_missing = _loads_in(old_fn) - _defined_in(old_fn) - module_defined - _BUILTINS
            new_missing = _loads_in(new_fn) - _defined_in(new_fn) - module_defined - _BUILTINS
            # names defined by an enclosing function stay visible to a nested one
            enclosing = set()
            parts = short.split(".")
            for n in range(1, len(parts)):
                outer = new_fns.get(".".join(parts[:n]))
                if outer is not None and not isinstance(outer, ast.ClassDef):
                    enclosing |= _defined_in(outer)
            for name in sorted(new_missing - old_missing - enclosing):
                reasons.append(f"[scope-name] `{name}` is still read in `{short}` but is no longer defined")

    for fn_key in old_fns:
        if fn_key not in new_fns and "#" not in fn_key:
            reasons.append(f"[function-kind] `{fn_key}` was removed")

    imports = _import_map(new_tree)
    old_calls = {ast.dump(n) for n in ast.walk(old_tree) if isinstance(n, ast.Call)}
    for node in ast.walk(new_tree):
        if isinstance(node, ast.Call) and ast.dump(node) not in old_calls:
            problem = _call_problem(node, imports)
            if problem:
                reasons.append(f"[api-signature] {problem}")
    return reasons
