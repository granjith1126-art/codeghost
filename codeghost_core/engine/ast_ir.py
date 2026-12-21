"""Unified AST -> ModuleIR / FunctionIR extractor across Python, JS/TS/TSX, Java, and Go.

Python uses stdlib ``ast`` for full syntactic precision.
JavaScript, TypeScript, TSX, Java, and Go use the repository's Tree-sitter parsers via
``ASTParserManager`` (falling back cleanly if a grammar is unavailable).
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from codeghost_core.engine.cfg import build_python_cfg, build_ts_cfg
from codeghost_core.engine.ir import (
    AssignmentIR,
    CallSite,
    FunctionIR,
    ImportBinding,
    ModuleIR,
    SymbolDef,
)

_TS_MANAGER = None
_TS_LOAD_TRIED = False


def _get_ts_manager():
    global _TS_MANAGER, _TS_LOAD_TRIED
    if not _TS_LOAD_TRIED:
        _TS_LOAD_TRIED = True
        try:
            from codeghost_core.ingestion.ast_parser import ASTParserManager
            _TS_MANAGER = ASTParserManager()
        except Exception:
            _TS_MANAGER = None
    return _TS_MANAGER


def _ts_text(node, src_bytes: bytes) -> str:
    if node is None:
        return ""
    return src_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Python AST extraction
# ---------------------------------------------------------------------------

def _py_unparse(node: Optional[ast.AST]) -> str:
    if node is None:
        return ""
    try:
        return ast.unparse(node)
    except Exception:
        return ""


def _py_is_constant_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return all(_py_is_constant_expr(e) for e in node.elts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _py_is_constant_expr(node.left) and _py_is_constant_expr(node.right)
    return False


def _resolve_py_alias(full: str, alias_map: Optional[Dict[str, str]]) -> str:
    if not alias_map or not full:
        return full
    if full in alias_map:
        return alias_map[full]
    head, sep, tail = full.partition(".")
    if sep and head in alias_map:
        return f"{alias_map[head]}.{tail}"
    return full


def _py_collect_calls_and_assigns(
    nodes: Sequence[ast.AST],
    fn_ir: Optional[FunctionIR],
    scope_id: str,
    alias_map: Optional[Dict[str, str]] = None,
) -> Tuple[List[CallSite], List[AssignmentIR], List[SymbolDef], List[Tuple[int, str]]]:
    calls: List[CallSite] = []
    assigns: List[AssignmentIR] = []
    symbols: List[SymbolDef] = []
    returns: List[Tuple[int, str]] = []

    def _blk_id(ln: int) -> int:
        if fn_ir is None:
            return 0
        blk = fn_ir.block_for_line(ln)
        return blk.id if blk else 0

    for root in nodes:
        for node in ast.walk(root):
            # Do not walk into nested function definitions when summarizing outer function
            if node is not root and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            ln = getattr(node, "lineno", 0)
            if isinstance(node, ast.Call):
                raw_full = _py_unparse(node.func)
                full = _resolve_py_alias(raw_full, alias_map)
                if "." in full:
                    recv, _, callee = full.rpartition(".")
                else:
                    callee = node.func.attr if isinstance(node.func, ast.Attribute) else (node.func.id if isinstance(node.func, ast.Name) else full)
                    recv = _py_unparse(node.func.value) if isinstance(node.func, ast.Attribute) else ""
                args = tuple(_py_unparse(a) for a in node.args)
                kws = tuple((kw.arg or "**", _py_unparse(kw.value)) for kw in node.keywords)
                calls.append(CallSite(
                    callee=callee,
                    full_name=full,
                    args=args,
                    kw_args=kws,
                    line=ln,
                    receiver=recv,
                    raw_expr=_py_unparse(node)[:200],
                ))
            elif isinstance(node, ast.Assign):
                val = _py_unparse(node.value)
                is_const = _py_is_constant_expr(node.value)
                for tgt in node.targets:
                    tname = _py_unparse(tgt)
                    assigns.append(AssignmentIR(target=tname, value_expr=val, line=ln, block_id=_blk_id(ln), kind="assign"))
                    if isinstance(tgt, (ast.Tuple, ast.List)):
                        for elt in tgt.elts:
                            if isinstance(elt, ast.Name) and elt.id != "_":
                                assigns.append(AssignmentIR(target=elt.id, value_expr=val, line=ln, block_id=_blk_id(ln), kind="assign"))
                                symbols.append(SymbolDef(name=elt.id, kind="local", scope_id=scope_id, line=ln, value_expr=val, is_constant=is_const))
                    elif isinstance(tgt, ast.Name):
                        symbols.append(SymbolDef(name=tgt.id, kind="local", scope_id=scope_id, line=ln, value_expr=val, is_constant=is_const))
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                tname = _py_unparse(node.target)
                val = _py_unparse(node.value)
                ann = _py_unparse(node.annotation)
                assigns.append(AssignmentIR(target=tname, value_expr=val, line=ln, block_id=_blk_id(ln), kind="assign"))
                if isinstance(node.target, ast.Name):
                    symbols.append(SymbolDef(
                        name=node.target.id, kind="local", scope_id=scope_id, line=ln,
                        type_hint=ann, value_expr=val, is_constant=_py_is_constant_expr(node.value),
                    ))
            elif isinstance(node, ast.AugAssign):
                tname = _py_unparse(node.target)
                val = _py_unparse(node.value)
                assigns.append(AssignmentIR(target=tname, value_expr=val, line=ln, block_id=_blk_id(ln), kind="aug_assign"))
            elif isinstance(node, ast.Return) and node.value is not None:
                returns.append((ln, _py_unparse(node.value)))
    return calls, assigns, symbols, returns


def _extract_python_module(rel_path: str, source: str, ast_tree: Optional[ast.AST] = None) -> ModuleIR:
    mod = ModuleIR(file_path=rel_path, language="python", parse_backend="python_ast")
    if ast_tree is not None:
        tree = ast_tree
    else:
        try:
            tree = ast.parse(source)
        except SyntaxError as exc:
            mod.errors.append(f"SyntaxError line {exc.lineno}: {exc.msg}")
            return mod

    # Build import alias map (`import X as Y`, `from M import Z as W`) before collecting calls
    alias_map: Dict[str, str] = {}
    for stmt in ast.walk(tree):
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                local = alias.asname or alias.name.split(".")[0]
                alias_map[local] = alias.name if alias.asname else local
        elif isinstance(stmt, ast.ImportFrom) and stmt.module:
            for alias in stmt.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                alias_map[local] = f"{stmt.module}.{alias.name}"

    # Module-level imports & top-level statements
    top_stmts: List[ast.AST] = []

    def _visit_top_or_class(body: Sequence[ast.stmt], class_prefix: str = "") -> None:
        for stmt in body:
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    local = alias.asname or alias.name.split(".")[0]
                    mod.imports.append(ImportBinding(local_name=local, module_path=alias.name, symbol_name="*", line=stmt.lineno))
                    mod.symbols.append(SymbolDef(name=local, kind="import", scope_id="<module>", line=stmt.lineno, value_expr=alias.name))
            elif isinstance(stmt, ast.ImportFrom):
                base = ("." * (stmt.level or 0)) + (stmt.module or "")
                for alias in stmt.names:
                    local = alias.asname or alias.name
                    mod.imports.append(ImportBinding(local_name=local, module_path=base, symbol_name=alias.name, line=stmt.lineno))
                    mod.symbols.append(SymbolDef(name=local, kind="import", scope_id="<module>", line=stmt.lineno, value_expr=f"{base}.{alias.name}"))
            elif isinstance(stmt, ast.ClassDef):
                mod.symbols.append(SymbolDef(name=stmt.name, kind="class", scope_id="<module>", line=stmt.lineno))
                _visit_top_or_class(stmt.body, f"{class_prefix}{stmt.name}.")
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qname = f"{class_prefix}{stmt.name}"
                all_args = list(stmt.args.posonlyargs) + list(stmt.args.args) + list(stmt.args.kwonlyargs)
                params = tuple(a.arg for a in all_args)
                if stmt.args.vararg:
                    params += (stmt.args.vararg.arg,)
                if stmt.args.kwarg:
                    params += (stmt.args.kwarg.arg,)
                decs = tuple(_py_unparse(d) for d in stmt.decorator_list)
                blocks, edges, unreachable = build_python_cfg(stmt)
                fn_src = ast.get_source_segment(source, stmt) or ""
                fn_ir = FunctionIR(
                    name=stmt.name,
                    qualified_name=qname,
                    language="python",
                    file_path=rel_path,
                    start_line=stmt.lineno,
                    end_line=getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno,
                    params=params,
                    is_async=isinstance(stmt, ast.AsyncFunctionDef),
                    is_method=bool(class_prefix),
                    decorators=decs,
                    blocks=blocks,
                    edges=edges,
                    unreachable_lines=unreachable,
                    source_text=fn_src,
                )
                for a in all_args:
                    fn_ir.symbols.append(SymbolDef(
                        name=a.arg, kind="param", scope_id=qname, line=a.lineno,
                        type_hint=_py_unparse(a.annotation),
                    ))
                c, asg, syms, rets = _py_collect_calls_and_assigns(stmt.body, fn_ir, qname, alias_map=alias_map)
                fn_ir.calls = c
                fn_ir.assignments = asg
                fn_ir.symbols.extend(syms)
                fn_ir.returns = rets
                mod.functions.append(fn_ir)
                mod.symbols.append(SymbolDef(name=qname, kind="func", scope_id="<module>", line=stmt.lineno))
            elif not class_prefix:
                top_stmts.append(stmt)

    _visit_top_or_class(tree.body)
    if top_stmts:
        c, asg, syms, _ = _py_collect_calls_and_assigns(top_stmts, None, "<module>", alias_map=alias_map)
        mod.top_level_calls = c
        mod.top_level_assignments = asg
        mod.symbols.extend(syms)
    return mod


# ---------------------------------------------------------------------------
# Tree-sitter extraction (JS, TS, TSX, Java, Go)
# ---------------------------------------------------------------------------

_TS_FN_TYPES = {
    "function_declaration",
    "function_expression",
    "arrow_function",
    "method_definition",
    "method_declaration",
    "constructor_declaration",
    "func_literal",
}

_TS_IMPORT_TYPES = {
    "import_statement",
    "import_declaration",
    "import_spec",
}


def _ts_walk(node):
    yield node
    for ch in node.children:
        yield from _ts_walk(ch)


def _ts_extract_params(fn_node, src_bytes: bytes, language: str) -> Tuple[str, ...]:
    params: List[str] = []
    pnode = fn_node.child_by_field_name("parameters")
    if pnode is None:
        param_single = fn_node.child_by_field_name("parameter")
        if param_single is not None:
            txt = _ts_text(param_single, src_bytes).strip()
            if txt:
                return (txt,)
        return ()

    for ch in pnode.children:
        if not ch.is_named:
            continue
        if language == "java" and ch.type in ("formal_parameter", "spread_parameter"):
            name_node = ch.child_by_field_name("name")
            if name_node is not None:
                params.append(_ts_text(name_node, src_bytes).strip())
        elif language == "go" and ch.type in ("parameter_declaration", "variadic_parameter_declaration"):
            for sub in ch.children:
                if sub.type == "identifier":
                    params.append(_ts_text(sub, src_bytes).strip())
        elif ch.type == "identifier":
            params.append(_ts_text(ch, src_bytes).strip())
        elif ch.type in ("required_parameter", "optional_parameter", "rest_pattern", "assignment_pattern"):
            pat = ch.child_by_field_name("pattern") or ch.child_by_field_name("left")
            if pat is not None and pat.type == "identifier":
                params.append(_ts_text(pat, src_bytes).strip())
            else:
                for sub in ch.children:
                    if sub.type == "identifier":
                        params.append(_ts_text(sub, src_bytes).strip())
                        break
    return tuple(params)


def _ts_fn_name(fn_node, src_bytes: bytes, fallback_idx: int) -> str:
    n = fn_node.child_by_field_name("name")
    if n is not None:
        return _ts_text(n, src_bytes).strip()
    # Arrow function assigned to `const handler = (...) => ...`
    parent = getattr(fn_node, "parent", None)
    if parent is not None and parent.type in ("variable_declarator", "assignment_expression"):
        left = parent.child_by_field_name("name") or parent.child_by_field_name("left")
        if left is not None:
            return _ts_text(left, src_bytes).strip()
    return f"<anon_{fn_node.start_point[0] + 1}_{fallback_idx}>"


def _ts_split_args(arg_node, src_bytes: bytes) -> Tuple[str, ...]:
    if arg_node is None:
        return ()
    out = []
    for ch in arg_node.children:
        if ch.is_named and ch.type not in ("comment", "line_comment", "block_comment"):
            out.append(_ts_text(ch, src_bytes).strip())
    return tuple(out)


def _ts_collect_calls_and_assigns(
    root_node,
    src_bytes: bytes,
    language: str,
    fn_ir: Optional[FunctionIR],
    scope_id: str,
) -> Tuple[List[CallSite], List[AssignmentIR], List[SymbolDef], List[Tuple[int, str]]]:
    calls: List[CallSite] = []
    assigns: List[AssignmentIR] = []
    symbols: List[SymbolDef] = []
    returns: List[Tuple[int, str]] = []

    def _blk_id(ln: int) -> int:
        if fn_ir is None:
            return 0
        blk = fn_ir.block_for_line(ln)
        return blk.id if blk else 0

    stack = [root_node]
    while stack:
        node = stack.pop()
        if node is not root_node and node.type in _TS_FN_TYPES:
            continue
        ln = node.start_point[0] + 1
        ntype = node.type

        if ntype in ("call_expression", "method_invocation", "object_creation_expression"):
            if ntype == "object_creation_expression":
                type_n = node.child_by_field_name("type")
                args_n = node.child_by_field_name("arguments")
                full = _ts_text(type_n, src_bytes).strip().split("<", 1)[0]
                recv = ""
                callee = full.rsplit(".", 1)[-1]
            elif ntype == "method_invocation":
                obj_n = node.child_by_field_name("object")
                name_n = node.child_by_field_name("name")
                args_n = node.child_by_field_name("arguments")
                recv = _ts_text(obj_n, src_bytes).strip()
                callee = _ts_text(name_n, src_bytes).strip()
                full = f"{recv}.{callee}" if recv else callee
            else:
                fn_n = node.child_by_field_name("function")
                args_n = node.child_by_field_name("arguments")
                full = _ts_text(fn_n, src_bytes).strip()
                if fn_n is not None and fn_n.type in ("member_expression", "selector_expression"):
                    obj_n = fn_n.child_by_field_name("object") or fn_n.child_by_field_name("operand")
                    prop_n = fn_n.child_by_field_name("property") or fn_n.child_by_field_name("field")
                    recv = _ts_text(obj_n, src_bytes).strip()
                    callee = _ts_text(prop_n, src_bytes).strip() or full.split(".")[-1]
                else:
                    recv = ""
                    callee = full.split(".")[-1]
            calls.append(CallSite(
                callee=callee,
                full_name=full,
                args=_ts_split_args(args_n, src_bytes),
                line=ln,
                receiver=recv,
                raw_expr=" ".join(_ts_text(node, src_bytes).split())[:200],
            ))
        elif ntype == "variable_declarator":
            lhs = node.child_by_field_name("name")
            rhs = node.child_by_field_name("value")
            if lhs is not None and rhs is not None and rhs.type not in ("arrow_function", "function_expression"):
                tname = _ts_text(lhs, src_bytes).strip()
                val = " ".join(_ts_text(rhs, src_bytes).split())
                assigns.append(AssignmentIR(target=tname, value_expr=val, line=ln, block_id=_blk_id(ln), kind="assign"))
                symbols.append(SymbolDef(name=tname, kind="local", scope_id=scope_id, line=ln, value_expr=val))
        elif ntype in ("assignment_expression", "short_var_declaration", "assignment_statement"):
            lhs = node.child_by_field_name("left")
            rhs = node.child_by_field_name("right")
            if lhs is not None and rhs is not None:
                tname = _ts_text(lhs, src_bytes).strip()
                val = " ".join(_ts_text(rhs, src_bytes).split())
                # Split Go multi-value assignments (`val, err := helper(x)`) into individual targets
                parts = [p.strip() for p in tname.split(",") if p.strip() and p.strip() != "_"] if "," in tname else [tname]
                for part in parts:
                    assigns.append(AssignmentIR(target=part, value_expr=val, line=ln, block_id=_blk_id(ln), kind="assign"))
                    symbols.append(SymbolDef(name=part, kind="local", scope_id=scope_id, line=ln, value_expr=val))
        elif ntype == "return_statement":
            txt = " ".join(_ts_text(node, src_bytes).split())
            if txt.startswith("return"):
                expr = txt[6:].rstrip(";").strip()
                if expr:
                    returns.append((ln, expr))

        for ch in reversed(node.children):
            stack.append(ch)

    return calls, assigns, symbols, returns


def _extract_ts_module(rel_path: str, source: str, language: str) -> ModuleIR:
    mgr = _get_ts_manager()
    if mgr is None or language not in getattr(mgr, "_parsers", {}):
        return ModuleIR(file_path=rel_path, language=language, parse_backend="fallback", errors=[f"no tree-sitter parser for {language}"])

    src_bytes = source.encode("utf-8", errors="replace")
    try:
        tree = mgr.parse_source(source, language)
    except Exception as exc:
        return ModuleIR(file_path=rel_path, language=language, parse_backend="fallback", errors=[str(exc)])

    mod = ModuleIR(file_path=rel_path, language=language, parse_backend="tree_sitter")
    root = tree.root_node

    # Extract imports and functions with enclosing class name context
    anon_counter = 0

    def _walk_module(node, class_prefix: str = "") -> None:
        nonlocal anon_counter
        ntype = node.type
        if ntype in _TS_IMPORT_TYPES:
            ln = node.start_point[0] + 1
            if language == "go":
                # Collect every import_spec inside an import block or single import_declaration
                specs = [sub for sub in _ts_walk(node) if sub.type == "import_spec"]
                if specs:
                    for sp in specs:
                        alias_n = sp.child_by_field_name("name")
                        path_n = sp.child_by_field_name("path")
                        pkg_path = _ts_text(path_n, src_bytes).strip().strip('"`') if path_n is not None else ""
                        if pkg_path:
                            alias = _ts_text(alias_n, src_bytes).strip() if alias_n is not None else pkg_path.rsplit("/", 1)[-1]
                            mod.imports.append(ImportBinding(local_name=alias, module_path=pkg_path, symbol_name="*", line=sp.start_point[0] + 1))
                    return
            txt = " ".join(_ts_text(node, src_bytes).split())
            if language == "java":
                m_imp = re.match(r"import\s+(?:static\s+)?([\w.]+)\s*;", txt)
                if m_imp:
                    fq = m_imp.group(1)
                    mod.imports.append(ImportBinding(local_name=fq.rsplit(".", 1)[-1], module_path=fq, symbol_name="*", line=ln))
                    return
            mod.imports.append(ImportBinding(local_name=txt[:80], module_path=txt, symbol_name="*", line=ln))
            return

        if language == "java" and ntype == "field_declaration":
            type_n = node.child_by_field_name("type")
            ftyp = _ts_text(type_n, src_bytes).strip().split("<", 1)[0] if type_n is not None else ""
            if ftyp:
                for sub in node.children:
                    if sub.type == "variable_declarator":
                        vname_n = sub.child_by_field_name("name")
                        if vname_n is not None:
                            mod.symbols.append(SymbolDef(
                                name=_ts_text(vname_n, src_bytes).strip(),
                                kind="field",
                                scope_id=class_prefix.rstrip(".") or "<module>",
                                line=node.start_point[0] + 1,
                                type_hint=ftyp,
                            ))
            return

        if ntype in ("class_declaration",):
            cname_n = node.child_by_field_name("name")
            cname = _ts_text(cname_n, src_bytes).strip() if cname_n is not None else ""
            next_prefix = f"{class_prefix}{cname}." if cname else class_prefix
            for ch in node.children:
                _walk_module(ch, next_prefix)
            return

        if ntype in _TS_FN_TYPES:
            anon_counter += 1
            name = _ts_fn_name(node, src_bytes, anon_counter)
            qname = f"{class_prefix}{name}"
            params = _ts_extract_params(node, src_bytes, language)
            blocks, edges, unreachable = build_ts_cfg(node, src_bytes)
            decs: List[str] = []
            if language == "java":
                for ch in node.children:
                    if ch.type == "modifiers":
                        for mod_sub in ch.children:
                            if mod_sub.type in ("annotation", "marker_annotation"):
                                decs.append(_ts_text(mod_sub, src_bytes).strip())
                pnode = node.child_by_field_name("parameters")
                if pnode is not None:
                    ptxt = _ts_text(pnode, src_bytes)
                    for ann in ("@RequestParam", "@PathVariable", "@RequestBody", "@RequestHeader", "@CookieValue"):
                        if ann in ptxt:
                            decs.append(f"route:{ann}")
            fn_ir = FunctionIR(
                name=name,
                qualified_name=qname,
                language=language,
                file_path=rel_path,
                start_line=node.start_point[0] + 1,
                end_line=max(node.start_point[0] + 1, node.end_point[0] + 1),
                params=params,
                is_async=("async " in _ts_text(node, src_bytes)[:30]),
                is_method=bool(class_prefix) or ntype in ("method_definition", "method_declaration"),
                decorators=tuple(decs),
                blocks=blocks,
                edges=edges,
                unreachable_lines=unreachable,
                source_text=_ts_text(node, src_bytes),
            )
            for p in params:
                fn_ir.symbols.append(SymbolDef(name=p, kind="param", scope_id=qname, line=fn_ir.start_line))
            body = node.child_by_field_name("body") or node
            c, asg, syms, rets = _ts_collect_calls_and_assigns(body, src_bytes, language, fn_ir, qname)
            fn_ir.calls = c
            fn_ir.assignments = asg
            fn_ir.symbols.extend(syms)
            fn_ir.returns = rets
            mod.functions.append(fn_ir)
            mod.symbols.append(SymbolDef(name=qname, kind="func", scope_id="<module>", line=fn_ir.start_line))
            # Allow nested functions to still be visited if needed, but avoid double counting direct body stmts
            return

        for ch in node.children:
            _walk_module(ch, class_prefix)

    _walk_module(root)

    # Top-level non-function calls (Express `app.get(...)` / `const db = ...`)
    c, asg, syms, _ = _ts_collect_calls_and_assigns(root, src_bytes, language, None, "<module>")
    mod.top_level_calls = c
    mod.top_level_assignments = asg
    mod.symbols.extend(syms)
    return mod


def parse_module_ir(rel_path: str, source: str, language: str, *, ast_tree: Optional[ast.AST] = None) -> ModuleIR:
    """Parse ``source`` into a unified ``ModuleIR`` with CFGs, symbols, calls, and assignments."""
    lang = language.lower()
    if lang == "python":
        return _extract_python_module(rel_path, source, ast_tree=ast_tree)
    if lang in ("javascript", "typescript", "tsx", "java", "go"):
        return _extract_ts_module(rel_path, source, lang)
    return ModuleIR(file_path=rel_path, language=lang, parse_backend="fallback")


def parse_file_ir(root: Path, rel_path: str, language: str) -> ModuleIR:
    text = (Path(root) / rel_path).read_text(encoding="utf-8", errors="replace")
    return parse_module_ir(rel_path, text, language)
