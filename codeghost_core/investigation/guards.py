"""Does a check in front of a dangerous call really make it safe?

A condition that merely runs before the call proves nothing: ``if q.startswith("a")`` still lets ``"a; rm -rf /"`` through.
``proven_guards`` returns only checks that (1) hold on the path to the call, (2) pin the value down for this kind of
attack (an allowlist of constants, letters and digits only, a number, an anchored pattern, a resolved path inside a
folder), and (3) cover every value the call uses. Anything short of that is not proof, and the finding stands.
"""

from __future__ import annotations

import ast
import re
from typing import Dict, List, Optional, Sequence, Set, Tuple

from codeghost_core.analysis.provenance import REQUEST_INPUT_RE
from codeghost_core.analysis.taint import ALL_KINDS, CMD, CODE, DESER, PATH, REDIRECT, SQL, SSRF, TEMPLATE, XSS, _guard_vars, qualname
from codeghost_core.engine.ir import PredicateGuard

_KIND_WORDS = ((("SQL",), SQL), (("COMMAND", "CMD", "SUBPROCESS", "SHELL", "OS_SYSTEM"), CMD), (("TRAVERSAL", "PATH_"), PATH), (("SSRF",), SSRF),
               (("XSS", "MARK_SAFE"), XSS), (("REDIRECT",), REDIRECT), (("DESER",), DESER), (("SSTI", "TEMPLATE"), TEMPLATE), (("EVAL", "CODE_INJ", "EXEC"), CODE))
_CWE_KIND = {"CWE-89": SQL, "CWE-78": CMD, "CWE-22": PATH, "CWE-918": SSRF, "CWE-79": XSS, "CWE-601": REDIRECT, "CWE-502": DESER, "CWE-1336": TEMPLATE,
             "CWE-94": CODE, "CWE-95": CODE}
_ENGINE_NAME = {SQL: "sqli", CMD: "cmdi", PATH: "path_traversal", SSRF: "ssrf", XSS: "xss", REDIRECT: "open_redirect", TEMPLATE: "ssti", DESER: "deserialization"}
_SAFE_METHODS = {"isdigit", "isnumeric", "isdecimal", "isalnum", "isalpha", "isidentifier"}
_VALUE_KEEPING = {"str", "repr", "int", "float", "format", "join", "strip", "lower", "upper", "encode", "lstrip", "rstrip", "f", "quote"}
_CANONICAL_RE = re.compile(r"\b(?:realpath|resolve|getCanonicalPath|toRealPath|normalize|Clean)\b")
_SEPARATOR_END_RE = re.compile(r"""[/\\]['"]\s*\)?\s*$|\b(?:sep|separator|PathSeparator|Separator)\b""")
_ALLOWLIST_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]+$|(?i:allow|white_?list|valid|permitted|supported)")


def attack_kind(rule_id: str, cwe: str = "") -> Optional[str]:
    upper = rule_id.upper()
    return next((kind for words, kind in _KIND_WORDS if any(w in upper for w in words)), None) or _CWE_KIND.get(cwe)


def _narrow_pattern(pattern: str, whole: bool) -> bool:
    """A pattern that pins the entire value down to an explicit set of characters without shell, SQL or path meaning."""
    if not whole:
        if not (pattern.startswith(("^", r"\A")) and re.search(r"(?<!\\)\$$|\\[Zz]$", pattern)):
            return False
    if re.search(r"(?m)(?<!\\)\|", pattern):
        return False
    body = re.sub(r"^(?:\^|\\A)|(?:\$|\\[Zz])$", "", pattern)
    body = re.sub(r"\\[wd]|\\[.\-_]|\{\d+(?:,\d*)?\}|[+*?()]", "", body)
    body = re.sub(r"\[(?!\^)([\w.\-]*)\]", "", body)
    return re.fullmatch(r"[\w\-]*", body) is not None


def _constant(node: ast.AST, module: Dict[str, ast.AST]) -> bool:
    """A literal, a collection of literals, or a module-level name bound once to one."""
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(_constant(e, module) for e in node.elts)
    if isinstance(node, ast.Dict):
        return all(k is not None and _constant(k, module) for k in node.keys)
    if isinstance(node, ast.Call) and qualname(node.func) in ("frozenset", "set", "tuple", "list") and len(node.args) == 1:
        return _constant(node.args[0], module)
    return isinstance(node, ast.Name) and node.id in module and _constant(module[node.id], {})


def _exact(test: ast.AST, module: Dict[str, ast.AST]) -> bool:
    """Every part of the condition is a check that pins the value down, not just one that looks at it."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _exact(test.operand, module)
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        right = test.comparators[0]
        if isinstance(test.ops[0], (ast.In, ast.NotIn)):
            # `x in "abc"` is a substring test, and a set built at run time can hold anything
            text = module.get(right.id) if isinstance(right, ast.Name) else right
            return _constant(right, module) and not isinstance(text, ast.Constant)
        return isinstance(test.ops[0], (ast.Eq, ast.NotEq)) and (_constant(right, module) or _constant(test.left, module))
    if isinstance(test, ast.Call):
        name = qualname(test.func)
        short = name.rsplit(".", 1)[-1]
        if short in _SAFE_METHODS:
            return True
        if name == "isinstance":
            return True                                              # _guard_vars only accepts numbers and UUIDs
        if short in ("fullmatch", "match"):
            pattern = test.args[0] if name.startswith(("re.", "regex.")) and test.args else None
            if pattern is None and isinstance(test.func, ast.Attribute) and isinstance(test.func.value, ast.Name):
                made = module.get(test.func.value.id)                # PATTERN = re.compile("...")
                pattern = made.args[0] if isinstance(made, ast.Call) and qualname(made.func) == "re.compile" and made.args else None
            return isinstance(pattern, ast.Constant) and isinstance(pattern.value, str) and _narrow_pattern(pattern.value, short == "fullmatch")
    return False


def _leaves(body: Sequence[ast.stmt]) -> bool:
    return bool(body) and isinstance(body[-1], (ast.Return, ast.Raise, ast.Continue, ast.Break))


def _python_guards(tree: ast.AST, line: int, kind: Optional[str]) -> List[Tuple[str, str, int]]:
    """[(variable, condition, line)] of the exact checks that hold when ``line`` runs."""
    module = {t.id: n.value for n in getattr(tree, "body", ()) if isinstance(n, ast.Assign) for t in n.targets if isinstance(t, ast.Name)}
    held: List[Tuple[str, str, int]] = []

    def take(test: ast.AST, truth: bool) -> None:
        both = isinstance(test, ast.BoolOp)
        if both and isinstance(test.op, ast.And) != truth:           # `a or b` being true, or `a and b` being false, proves neither
            return
        for part in (test.values if both else [test]):
            if isinstance(part, ast.BoolOp):
                take(part, truth)
            elif _exact(part, module):
                for var, kinds, when in _guard_vars(part, set(), qualname):
                    if when == truth and (kinds >= ALL_KINDS or (kind is not None and kind in kinds)
                                          or isinstance(part, ast.Call) and qualname(part.func).endswith("match")):
                        held.append((var, ast.unparse(test), part.lineno))

    def visit(body: Sequence[ast.stmt]) -> None:
        for stmt in body:
            if stmt.lineno <= line <= (stmt.end_lineno or stmt.lineno):
                if isinstance(stmt, ast.If):
                    if any(s.lineno <= line <= (s.end_lineno or s.lineno) for s in stmt.body):
                        take(stmt.test, True)
                    elif any(s.lineno <= line <= (s.end_lineno or s.lineno) for s in stmt.orelse):
                        take(stmt.test, False)
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    held.clear()                                     # checks outside say nothing about when this body runs
                for field in ("body", "orelse", "finalbody"):
                    visit([s for s in getattr(stmt, field, ()) or () if isinstance(s, ast.stmt)])
                for h in getattr(stmt, "handlers", ()):
                    visit(h.body)
                return
            if stmt.lineno > line:
                return
            if isinstance(stmt, ast.If) and _leaves(stmt.body) and not stmt.orelse:
                take(stmt.test, False)                               # `if not ok(x): return`
            elif isinstance(stmt, ast.Assert):
                pass                                                 # removed by python -O, so not a security check

    if any(s.lineno <= line <= (s.end_lineno or s.lineno) for s in getattr(tree, "body", ())):
        visit(tree.body)
    return held


def _loads(node: ast.AST) -> Set[str]:
    """Names whose value reaches the result of an expression (the called function itself is not a value)."""
    out: Set[str] = set()
    stack = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, ast.Name):
            out.add(n.id)
        elif isinstance(n, ast.Call):
            stack += list(n.args) + [k.value for k in n.keywords]
            if isinstance(n.func, ast.Attribute):
                stack.append(n.func.value)
        else:
            stack += list(ast.iter_child_nodes(n))
    return out


def _covers_python(tree: ast.AST, line: int, guards: List[Tuple[str, str, int]]) -> List[str]:
    """The guard conditions, if together they cover every value used on ``line``; else []."""
    scope: ast.AST = tree
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.lineno <= line <= (n.end_lineno or n.lineno):
            scope = n
    statements = [n for n in ast.walk(scope) if isinstance(n, ast.stmt) and n.lineno <= line <= (n.end_lineno or n.lineno)
                  and not hasattr(n, "body")]
    if not statements:
        return []
    imported = {(a.asname or a.name).split(".")[0] for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
    module = {t.id: n.value for n in getattr(tree, "body", ()) if isinstance(n, ast.Assign) for t in n.targets if isinstance(t, ast.Name)}
    writes: Dict[str, List[Tuple[int, ast.AST]]] = {}
    for n in ast.walk(scope):
        if isinstance(n, (ast.Assign, ast.AugAssign, ast.AnnAssign, ast.NamedExpr)) and n.value is not None:
            for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                for name in (x.id for x in ast.walk(t) if isinstance(x, ast.Name)):
                    writes.setdefault(name, []).append((n.lineno, n.value))
        elif isinstance(n, (ast.For, ast.AsyncFor)):
            for x in ast.walk(n.target):
                if isinstance(x, ast.Name):
                    writes.setdefault(x.id, []).append((n.lineno, n.iter))
    used: List[str] = []
    seen: Set[str] = set()
    todo = list(_loads(statements[-1]))
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        check = next((g for g in guards if g[0] == name and not any(g[2] < at < line for at, _ in writes.get(name, ()))), None)
        if check:
            used.append(check[1])
            continue
        made = [v for at, v in writes.get(name, ()) if at < line]
        if not made:
            if name in imported or (name in module and _constant(module[name], module)):
                continue
            return []                                                # a parameter or global nobody checked
        for value in made:
            if REQUEST_INPUT_RE.search(ast.unparse(value)):
                return []
            if any(isinstance(c, ast.Call) and qualname(c.func).rsplit(".", 1)[-1] not in _VALUE_KEEPING for c in ast.walk(value)):
                return []                                            # the result of some other function: unknown
            todo += list(_loads(value))
    return sorted(set(used))


def _canonical(var: str, lines: Sequence[str], line: int) -> bool:
    pat = re.compile(rf"\b{re.escape(var)}\s*(?::=|=)(?!=)\s*(.+)")
    made = [m.group(1) for ln in lines[max(0, line - 40):line] for m in [pat.search(ln)] if m]
    return bool(made and _CANONICAL_RE.search(made[-1]))


def _general_guards(guards: Sequence[PredicateGuard], kind: Optional[str], lines: Sequence[str], line: int, python: bool) -> List[str]:
    """Checks the control-flow graph found, for languages without the analysis above and for path containment."""
    wanted = _ENGINE_NAME.get(kind or "")
    sink = lines[line - 1]
    out = []
    for g in guards:
        cond = g.raw_condition
        flipped = cond.startswith("NOT(")
        # A negated `a && b` or a plain `a || b` does not tell which half held.
        if g.negated or re.search(r"&&|\band\b" if flipped else r"\|\||\bor\b", cond) or wanted not in g.neutralizes_cwes:
            continue
        if not re.search(rf"(?<![\w$.]){re.escape(g.var_name)}(?![\w$])", sink):
            continue
        contained = g.guard_kind == "canonical_containment"
        prefix = (g.guard_kind == "path_prefix" and kind == PATH and _SEPARATOR_END_RE.search(cond.rstrip(")"))
                  and (_CANONICAL_RE.search(cond) or _canonical(g.var_name, lines, line)))
        if python:
            ok = (contained and (_CANONICAL_RE.search(cond) or _canonical(g.var_name, lines, line))) or prefix
        elif g.guard_kind == "allowlist_check":
            m = re.search(r"([\w$]+)\.(?:contains|containsKey|includes|has)\s*\(", cond)
            ok = bool(m and _ALLOWLIST_NAME_RE.search(m.group(1)))
        elif g.guard_kind == "regex_check":
            m = re.search(r"/(.+)/[a-z]*\.test", cond)
            ok = bool(m and _narrow_pattern(m.group(1), False))
        else:
            ok = g.guard_kind == "numeric_check" or contained or bool(prefix)
        if ok:
            out.append(cond)
    return out


def proven_guards(rule_id: str, cwe: str, lang: str, text: str, line: int, cfg_guards: Sequence[PredicateGuard]) -> List[str]:
    """The conditions that prove the finding on ``line`` harmless, or [] when nothing does."""
    kind = attack_kind(rule_id, cwe)
    lines = text.splitlines()
    if not 1 <= line <= len(lines):
        return []
    found = _general_guards(cfg_guards, kind, lines, line, lang == "python") if kind else []
    if lang == "python":
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError):
            return found
        found += _covers_python(tree, line, _python_guards(tree, line, kind))
    elif len(set(re.findall(r"[A-Za-z_$][\w$]*", re.sub(r"\"[^\"]*\"|'[^']*'|[\w$.]+\s*\(", " ", lines[line - 1])))
             - {"return", "await", "const", "let", "var", "new", "String", "final", "if", "err", "_"}
             - {g.var_name.split(".")[0] for g in cfg_guards if g.raw_condition in found}) and found:
        return []                                                    # the call also uses a value that was not checked
    return sorted(set(found))
