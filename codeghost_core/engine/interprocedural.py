"""Milestone 3: Interprocedural call-graph & module-boundary taint analysis.

Extends Milestone 2 intraprocedural CFG/semantic IR with:
- Multi-file AST module indexing across Python, JS/TS/TSX, Java, and Go.
- Import-aware callee resolution (module aliases, ``from x import y``, ``require()``,
  class ``self.``/``this.`` methods, package qualifiers).
- Fixed-point ``FunctionSummary`` computation:
    * ``param_to_sink``: param indices reaching unguarded sinks (including transitively).
    * ``param_to_return``: param indices flowing to return values (tracking sanitizers applied).
    * ``returns_taint``: source-wrapping helpers returning untrusted input.
- Async / callback & Express/route middleware taint forwarding.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

from codeghost_core.analysis.provenance import REQUEST_INPUT_RE
from codeghost_core.engine.ast_ir import parse_module_ir
from codeghost_core.engine.ir import CallSite, DataFlowFinding, FunctionIR, ModuleIR
from codeghost_core.engine.semantics import (
    _PURE_CONST_RE,
    _VarState,
    _apply_guards,
    _classify_sink,
    _eval_expr_taint,
    _is_entry_route,
    _merge_states,
    _sanitized_cwes_for_expr,
)

SUPPORTED_IR_LANGUAGES = {"python", "javascript", "typescript", "tsx", "java", "go"}
_IDENT_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\b")


@dataclass(frozen=True)
class SinkSummary:
    rule_id: str
    cwe: str
    category: str
    severity: str
    sink_file: str
    sink_line: int
    sink_function: str
    sink_expr: str
    sanitized_cwes: Tuple[str, ...] = ()
    path_steps: Tuple[str, ...] = ()


@dataclass
class FunctionSummary:
    fid: str
    function_name: str
    file_path: str
    param_to_sinks: Dict[int, List[SinkSummary]] = field(default_factory=dict)
    param_to_return: Dict[int, Set[str]] = field(default_factory=dict)  # param_idx -> sanitized_cwes preserved/added
    returns_taint: bool = False
    return_source_line: int = 0
    return_source_expr: str = ""
    return_sanitized_cwes: Set[str] = field(default_factory=set)
    return_path: List[str] = field(default_factory=list)


@dataclass
class ProjectIRIndex:
    root: Path
    modules: Dict[str, ModuleIR] = field(default_factory=dict)
    functions: Dict[str, FunctionIR] = field(default_factory=dict)     # fid -> FunctionIR
    by_name: Dict[str, List[str]] = field(default_factory=dict)        # short name -> [fid]
    module_stem_map: Dict[str, str] = field(default_factory=dict)      # normalized stem -> file_path


def _stem_variants(rel_path: str) -> List[str]:
    p = rel_path.replace("\\", "/")
    no_ext = p.rsplit(".", 1)[0]
    variants = [no_ext, no_ext.replace("/", "."), Path(no_ext).name]
    if no_ext.endswith("/__init__"):
        pkg = no_ext[:-9]
        variants.extend([pkg, pkg.replace("/", ".")])
    if no_ext.endswith("/index"):
        pkg = no_ext[:-6]
        variants.extend([pkg, Path(pkg).name])
    return [v for v in variants if v]


def build_project_index(repo: Path, *, max_files: int = 4000) -> ProjectIRIndex:
    from codeghost_core.analysis.universal_scanner import BINARY_EXTENSIONS, MAX_FILE_BYTES, SKIP_SCAN_DIRS
    from codeghost_core.intelligence.detector import is_generated_or_excluded, resolve_language

    root = Path(repo).resolve()
    idx = ProjectIRIndex(root=root)
    count = 0

    for dirpath, dirs, filenames in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_SCAN_DIRS)
        for name in sorted(filenames):
            if count >= max_files:
                break
            path = Path(dirpath) / name
            if path.is_symlink():
                continue
            try:
                rel = path.relative_to(root).as_posix()
                size = path.stat().st_size
            except (OSError, ValueError):
                continue
            ext = path.suffix.lower()
            if ext in BINARY_EXTENSIONS or size > MAX_FILE_BYTES:
                continue
            lang = resolve_language(rel)
            if lang not in SUPPORTED_IR_LANGUAGES:
                continue
            try:
                raw = path.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw:
                continue
            text = raw.decode("utf-8", errors="replace")
            if is_generated_or_excluded(rel, text.splitlines()):
                continue

            count += 1
            mod = parse_module_ir(rel, text, lang)
            idx.modules[rel] = mod
            for st in _stem_variants(rel):
                idx.module_stem_map.setdefault(st, rel)
            for fn in mod.functions:
                fid = f"{rel}::{fn.qualified_name}"
                idx.functions[fid] = fn
                idx.by_name.setdefault(fn.name, []).append(fid)
                if fn.qualified_name != fn.name:
                    idx.by_name.setdefault(fn.qualified_name, []).append(fid)
    return idx


def _resolve_import_target(caller_file: str, raw_mod: str, idx: ProjectIRIndex) -> Optional[str]:
    clean = raw_mod.strip().strip("\"'`;")
    if clean.startswith("."):
        base_dir = Path(caller_file).parent
        rel_dots = len(clean) - len(clean.lstrip("."))
        tail = clean.lstrip(".")
        if "/" in clean:
            cand = (base_dir / clean).as_posix()
            # normalize .. segments cleanly
            parts: List[str] = []
            for part in cand.split("/"):
                if part in ("", "."):
                    continue
                if part == "..":
                    if parts:
                        parts.pop()
                else:
                    parts.append(part)
            norm = "/".join(parts)
            return idx.module_stem_map.get(norm)
        # Python relative `from .helpers import foo`
        anc = base_dir
        for _ in range(max(0, rel_dots - 1)):
            anc = anc.parent
        rel_mod = (anc / tail.replace(".", "/")).as_posix() if tail else anc.as_posix()
        return idx.module_stem_map.get(rel_mod)
    return idx.module_stem_map.get(clean) or idx.module_stem_map.get(clean.replace("/", "."))


def resolve_callee_fid(caller_fn: FunctionIR, call: CallSite, idx: ProjectIRIndex) -> Optional[str]:
    """Resolve a call site inside ``caller_fn`` to a known project ``fid`` if unambiguous."""
    caller_mod = idx.modules.get(caller_fn.file_path)
    full = call.full_name.strip()
    callee = call.callee.strip()

    # 1. `self.method` / `this.method` within same class or file
    if call.receiver in ("self", "this"):
        cls_prefix = caller_fn.qualified_name.rsplit(".", 1)[0] if "." in caller_fn.qualified_name else ""
        if cls_prefix:
            cand = f"{caller_fn.file_path}::{cls_prefix}.{callee}"
            if cand in idx.functions:
                return cand
        same = f"{caller_fn.file_path}::{callee}"
        if same in idx.functions:
            return same

    # 2. Same-file direct function
    local_fid = f"{caller_fn.file_path}::{full}"
    if local_fid in idx.functions:
        return local_fid
    local_short = f"{caller_fn.file_path}::{callee}"
    if not call.receiver and local_short in idx.functions:
        return local_short

    # 3. Imported module/symbol bindings
    if caller_mod is not None:
        for imp in caller_mod.imports:
            # Python `from pkg.helpers import query_user as qu` or `import pkg.helpers as h`
            if imp.symbol_name != "*" and imp.local_name == callee and not call.receiver:
                tgt_file = _resolve_import_target(caller_fn.file_path, imp.module_path, idx)
                if tgt_file:
                    cand = f"{tgt_file}::{imp.symbol_name}"
                    if cand in idx.functions:
                        return cand
            if call.receiver and imp.local_name == call.receiver.split(".")[0]:
                tgt_file = _resolve_import_target(caller_fn.file_path, imp.module_path, idx)
                if tgt_file:
                    cand = f"{tgt_file}::{callee}"
                    if cand in idx.functions:
                        return cand
            # JS/TS ES import or require line in imp.module_path
            if imp.module_path:
                m_js = re.search(r"""from\s+['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\)""", imp.module_path)
                if m_js:
                    spec = m_js.group(1) or m_js.group(2)
                    tgt_file = _resolve_import_target(caller_fn.file_path, spec, idx)
                    if tgt_file and f"{tgt_file}::{callee}" in idx.functions:
                        return f"{tgt_file}::{callee}"

    # 4. Receiver matches another file stem (e.g. `dbHelpers.fetchUser` or `helpers.run`)
    if call.receiver:
        rname = call.receiver.split(".")[-1]
        tgt_file = idx.module_stem_map.get(rname)
        if tgt_file and f"{tgt_file}::{callee}" in idx.functions:
            return f"{tgt_file}::{callee}"

    # 5. Unique project-wide function match (skip very generic names like `get`/`run` unless unique and non-stdlib)
    cands = idx.by_name.get(full) or (idx.by_name.get(callee) if not call.receiver and len(callee) >= 4 else None)
    if cands and len(cands) == 1:
        return cands[0]
    return None


def _propagate_with_summaries(
    fn_ir: FunctionIR,
    idx: ProjectIRIndex,
    summaries: Dict[str, FunctionSummary],
    *,
    param_mode: bool = False,
) -> Tuple[Dict[int, Dict[str, _VarState]], Dict[int, Dict[str, _VarState]], List[Tuple[int, str, CallSite, Dict[str, _VarState]]]]:
    """Evaluate CFG blocks for ``fn_ir``. Returns (in_states, out_states, reachable_calls_with_env)."""
    entry_env: Dict[str, _VarState] = {}
    auto_tainted = (not param_mode) and _is_entry_route(fn_ir)

    for p_idx, pname in enumerate(fn_ir.params):
        if pname in ("self", "cls"):
            continue
        if param_mode:
            entry_env[pname] = _VarState(
                tainted=True,
                source_line=fn_ir.start_line,
                source_expr=f"__param_{p_idx}:{pname}",
                path=[f"param({fn_ir.name}[{p_idx}]={pname})@{fn_ir.start_line}"],
            )
        elif auto_tainted:
            entry_env[pname] = _VarState(
                tainted=True,
                source_line=fn_ir.start_line,
                source_expr=f"param:{pname}",
                path=[f"entry({fn_ir.name}:{pname})@{fn_ir.start_line}"],
            )
        else:
            entry_env[pname] = _VarState(tainted=False)

    assigns_by_blk: Dict[int, List] = {}
    calls_by_blk: Dict[int, List[CallSite]] = {}
    for asg in fn_ir.assignments:
        if asg.line in fn_ir.unreachable_lines:
            continue
        blk = fn_ir.block_for_line(asg.line)
        if blk and blk.reachable:
            assigns_by_blk.setdefault(blk.id, []).append(asg)
    for call in fn_ir.calls:
        if call.line in fn_ir.unreachable_lines:
            continue
        blk = fn_ir.block_for_line(call.line)
        if blk and blk.reachable:
            calls_by_blk.setdefault(blk.id, []).append(call)

    def _eval_rhs_with_calls(expr: str, env: Dict[str, _VarState], line: int) -> _VarState:
        st = _eval_expr_taint(expr, env, line)
        # Check if RHS invokes a known summarized callee returning taint or transformed param!
        m = re.match(r"^\s*(?:await\s+)?([A-Za-z_$.][A-Za-z0-9_$.]*)\s*\((.*)\)\s*$", expr)
        if m:
            cname = m.group(1)
            for call in fn_ir.calls:
                if call.line == line and call.full_name == cname:
                    tgt_fid = resolve_callee_fid(fn_ir, call, idx)
                    if tgt_fid and tgt_fid in summaries:
                        csum = summaries[tgt_fid]
                        if csum.returns_taint:
                            return _VarState(
                                tainted=True,
                                source_line=csum.return_source_line or line,
                                source_expr=csum.return_source_expr or cname,
                                sanitized_cwes=set(csum.return_sanitized_cwes),
                                path=list(csum.return_path) + [f"ret({cname})@{line}"],
                            )
                        for pidx, added_san in csum.param_to_return.items():
                            if pidx < len(call.args):
                                arg_st = _eval_expr_taint(call.args[pidx], env, line)
                                if arg_st.tainted:
                                    arg_st.sanitized_cwes.update(added_san)
                                    arg_st.path.append(f"via({cname})@{line}")
                                    return arg_st
                        # If helper returns a purely sanitized value without propagating raw taint
                        if csum.return_sanitized_cwes and not csum.param_to_return:
                            return _VarState(tainted=False, sanitized_cwes=set(csum.return_sanitized_cwes))
        return st

    in_states: Dict[int, Dict[str, _VarState]] = {0: entry_env}
    out_states: Dict[int, Dict[str, _VarState]] = {}

    for _pass in range(max(3, len(fn_ir.blocks) * 2)):
        changed = False
        for blk in fn_ir.blocks:
            if not blk.reachable:
                continue
            if blk.id == 0:
                env = {k: v.copy() for k, v in entry_env.items()}
            else:
                pred_outs = [out_states[p] for p in blk.preds if p in out_states]
                if not pred_outs:
                    continue
                env = _merge_states(pred_outs)
            _apply_guards(env, blk.guards_in)
            in_states[blk.id] = {k: v.copy() for k, v in env.items()}
            for asg in sorted(assigns_by_blk.get(blk.id, ()), key=lambda a: a.line):
                rhs = _eval_rhs_with_calls(asg.value_expr, env, asg.line)
                if rhs.tainted:
                    rhs.path.append(f"{asg.target}={asg.value_expr[:50]}@{asg.line}")
                env[asg.target] = rhs
            prev = out_states.get(blk.id)
            if prev is None or len(prev) != len(env) or any(
                k not in prev or prev[k].tainted != v.tainted or prev[k].sanitized_cwes != v.sanitized_cwes
                for k, v in env.items()
            ):
                out_states[blk.id] = env
                changed = True
        if not changed:
            break

    # Collect snapshot env right before each reachable call
    call_envs: List[Tuple[int, str, CallSite, Dict[str, _VarState]]] = []
    for blk in fn_ir.blocks:
        if not blk.reachable:
            continue
        env = {k: v.copy() for k, v in in_states.get(blk.id, {}).items()}
        events: List[Tuple[int, str, object]] = []
        for asg in assigns_by_blk.get(blk.id, ()):
            events.append((asg.line, "asg", asg))
        for call in calls_by_blk.get(blk.id, ()):
            events.append((call.line, "call", call))
        events.sort(key=lambda e: (e[0], 0 if e[1] == "asg" else 1))
        for _, kind, obj in events:
            if kind == "asg":
                rhs = _eval_rhs_with_calls(obj.value_expr, env, obj.line)
                if rhs.tainted:
                    rhs.path.append(f"{obj.target}={obj.value_expr[:50]}@{obj.line}")
                env[obj.target] = rhs
            else:
                call_envs.append((blk.id, fn_ir.file_path, obj, {k: v.copy() for k, v in env.items()}))

    return in_states, out_states, call_envs


def compute_function_summaries(idx: ProjectIRIndex, *, max_rounds: int = 4) -> Dict[str, FunctionSummary]:
    """Compute bottom-up fixed-point summaries for all functions in ``idx``."""
    summaries: Dict[str, FunctionSummary] = {
        fid: FunctionSummary(fid=fid, function_name=fn.qualified_name, file_path=fn.file_path)
        for fid, fn in idx.functions.items()
    }

    param_idx_of_tag = re.compile(r"^__param_(\d+):")

    for _round in range(max_rounds):
        changed = False
        for fid, fn in idx.functions.items():
            fsum = summaries[fid]
            _, out_states, call_envs = _propagate_with_summaries(fn, idx, summaries, param_mode=True)

            # 1. Parameter -> direct or transitive sink
            for _, _, call, env in call_envs:
                sink_info = _classify_sink(call, fn.language)
                if sink_info is not None and call.args:
                    rule_id, cwe, cat, sev = sink_info
                    arg0 = call.args[0]
                    st = _eval_expr_taint(arg0, env, call.line)
                    if st.tainted and cat not in st.sanitized_cwes:
                        m_p = param_idx_of_tag.match(st.source_expr)
                        if m_p:
                            if cat == "sqli" and call.callee in ("execute", "query", "raw") and not re.search(
                                r"(?:select|insert|update|delete|from|where|sql|stmt)",
                                f"{arg0} {' '.join(st.path)}",
                                re.I,
                            ):
                                pass
                            else:
                                pidx = int(m_p.group(1))
                                ss = SinkSummary(
                                    rule_id=rule_id,
                                    cwe=cwe,
                                    category=cat,
                                    severity=sev,
                                    sink_file=fn.file_path,
                                    sink_line=call.line,
                                    sink_function=fn.qualified_name,
                                    sink_expr=call.raw_expr[:120],
                                    sanitized_cwes=tuple(sorted(st.sanitized_cwes)),
                                    path_steps=tuple(st.path + [f"sink:{call.full_name}@{call.line}"]),
                                )
                                bucket = fsum.param_to_sinks.setdefault(pidx, [])
                                if ss not in bucket:
                                    bucket.append(ss)
                                    changed = True

                # Transitive sink via callee summary
                tgt_fid = resolve_callee_fid(fn, call, idx)
                if tgt_fid and tgt_fid in summaries and tgt_fid != fid:
                    csum = summaries[tgt_fid]
                    for c_pidx, c_sinks in csum.param_to_sinks.items():
                        if c_pidx < len(call.args):
                            st = _eval_expr_taint(call.args[c_pidx], env, call.line)
                            m_p = param_idx_of_tag.match(st.source_expr) if st.tainted else None
                            if m_p:
                                outer_pidx = int(m_p.group(1))
                                for cs in c_sinks:
                                    if cs.category not in st.sanitized_cwes:
                                        merged_ss = SinkSummary(
                                            rule_id=cs.rule_id,
                                            cwe=cs.cwe,
                                            category=cs.category,
                                            severity=cs.severity,
                                            sink_file=cs.sink_file,
                                            sink_line=cs.sink_line,
                                            sink_function=cs.sink_function,
                                            sink_expr=cs.sink_expr,
                                            sanitized_cwes=tuple(sorted(set(cs.sanitized_cwes) | st.sanitized_cwes)),
                                            path_steps=tuple(st.path + [f"calls:{csum.function_name}@{call.line}"] + list(cs.path_steps)),
                                        )
                                        bucket = fsum.param_to_sinks.setdefault(outer_pidx, [])
                                        if merged_ss not in bucket:
                                            bucket.append(merged_ss)
                                            changed = True

            # 2. Parameter -> return / returns_taint / return sanitizers
            exit_envs = [out_states[b.id] for b in fn.blocks if b.reachable and b.id in out_states]
            combined_env = _merge_states(exit_envs) if exit_envs else {}
            for r_line, r_expr in fn.returns:
                if r_line in fn.unreachable_lines:
                    continue
                rst = _eval_expr_taint(r_expr, combined_env, r_line)
                # Direct call inside return expression e.g. `return get_user()` or `return helper(param)`
                m_ret_call = re.match(r"^\s*(?:await\s+)?([A-Za-z_$.][A-Za-z0-9_$.]*)\s*\((.*)\)\s*$", r_expr)
                if m_ret_call and not rst.tainted:
                    cname = m_ret_call.group(1)
                    for call in fn.calls:
                        if call.line == r_line and call.full_name == cname:
                            tgt = resolve_callee_fid(fn, call, idx)
                            if tgt and tgt in summaries:
                                csum = summaries[tgt]
                                if csum.returns_taint:
                                    rst = _VarState(
                                        tainted=True,
                                        source_line=csum.return_source_line or r_line,
                                        source_expr=csum.return_source_expr or cname,
                                        sanitized_cwes=set(csum.return_sanitized_cwes),
                                        path=list(csum.return_path) + [f"ret({cname})@{r_line}"],
                                    )
                if not rst.tainted:
                    san, _ = _sanitized_cwes_for_expr(r_expr)
                    if san and not fsum.return_sanitized_cwes >= san:
                        fsum.return_sanitized_cwes.update(san)
                        changed = True
                    continue

                m_p = param_idx_of_tag.match(rst.source_expr)
                if m_p:
                    pidx = int(m_p.group(1))
                    prev_s = fsum.param_to_return.get(pidx)
                    if prev_s is None or prev_s != rst.sanitized_cwes:
                        fsum.param_to_return[pidx] = set(rst.sanitized_cwes)
                        changed = True
                elif REQUEST_INPUT_RE.search(rst.source_expr) or "entry(" in " ".join(rst.path):
                    if not fsum.returns_taint:
                        fsum.returns_taint = True
                        fsum.return_source_line = rst.source_line or r_line
                        fsum.return_source_expr = rst.source_expr
                        fsum.return_sanitized_cwes = set(rst.sanitized_cwes)
                        fsum.return_path = list(rst.path)
                        changed = True
        if not changed:
            break

    return summaries


def analyze_project_interprocedural(
    repo: Path,
    *,
    max_files: int = 4000,
) -> Tuple[ProjectIRIndex, Dict[str, FunctionSummary], List[DataFlowFinding]]:
    """Run full M3 interprocedural taint analysis across all modules in ``repo``."""
    idx = build_project_index(repo, max_files=max_files)
    summaries = compute_function_summaries(idx)
    findings: List[DataFlowFinding] = []
    seen: Set[Tuple[str, str, int, str]] = set()

    # Check both function call-sites and top-level Express route middleware chains
    for fid, fn in idx.functions.items():
        _, _, call_envs = _propagate_with_summaries(fn, idx, summaries, param_mode=False)
        for blk_id, file_path, call, env in call_envs:
            # 1. Direct sink at call-site (with summary-enriched RHS taint)
            sink_info = _classify_sink(call, fn.language)
            if sink_info is not None and call.args:
                rule_id, cwe, cat, sev = sink_info
                arg0 = call.args[0]
                st = _eval_expr_taint(arg0, env, call.line)
                if st.tainted and cat not in st.sanitized_cwes:
                    if not (cat == "sqli" and call.callee in ("execute", "query", "raw") and not re.search(
                        r"(?:select|insert|update|delete|from|where|sql|stmt)",
                        f"{arg0} {st.source_expr} {' '.join(st.path)}",
                        re.I,
                    )):
                        key = (rule_id, file_path, call.line, call.full_name)
                        if key not in seen:
                            seen.add(key)
                            findings.append(DataFlowFinding(
                                rule_id=rule_id,
                                cwe=cwe,
                                category=cat,
                                severity=sev,
                                file_path=file_path,
                                line=call.line,
                                function_name=fn.qualified_name,
                                source_line=st.source_line,
                                source_expr=st.source_expr,
                                sink_expr=call.raw_expr[:120],
                                message=f"Tainted data from {st.source_expr} ({file_path}:{st.source_line}) flows to {cat} sink '{call.full_name}'",
                                confidence=0.90 if len(st.path) > 1 else 0.82,
                                path_steps=tuple(st.path + [f"sink:{call.full_name}@{file_path}:{call.line}"]),
                                evidence={"cfg_block": blk_id, "interprocedural": True},
                            ))

            # 2. Interprocedural call from tainted source -> helper param_to_sinks
            tgt_fid = resolve_callee_fid(fn, call, idx)
            if tgt_fid and tgt_fid in summaries:
                csum = summaries[tgt_fid]
                for pidx, sinks in csum.param_to_sinks.items():
                    if pidx >= len(call.args):
                        continue
                    arg_st = _eval_expr_taint(call.args[pidx], env, call.line)
                    if not arg_st.tainted:
                        continue
                    for s in sinks:
                        if s.category in arg_st.sanitized_cwes or s.category in set(s.sanitized_cwes):
                            continue
                        key = (s.rule_id, s.sink_file, s.sink_line, s.sink_expr)
                        if key in seen:
                            continue
                        seen.add(key)
                        steps = tuple(
                            arg_st.path
                            + [f"call:{fn.qualified_name}->{csum.function_name}@{file_path}:{call.line}"]
                            + list(s.path_steps)
                        )
                        findings.append(DataFlowFinding(
                            rule_id=s.rule_id,
                            cwe=s.cwe,
                            category=s.category,
                            severity=s.severity,
                            file_path=s.sink_file,
                            line=s.sink_line,
                            function_name=f"{fn.qualified_name} -> {csum.function_name}",
                            source_line=arg_st.source_line,
                            source_expr=arg_st.source_expr,
                            sink_expr=s.sink_expr,
                            message=(
                                f"Interprocedural {s.category} flow: untrusted {arg_st.source_expr} at "
                                f"{file_path}:{arg_st.source_line} passes via {csum.function_name}() to {s.sink_file}:{s.sink_line}"
                            ),
                            confidence=0.91,
                            path_steps=steps,
                            evidence={
                                "caller_file": file_path,
                                "caller_line": call.line,
                                "callee_file": s.sink_file,
                                "interprocedural": True,
                            },
                        ))

    # 3. Express/Router top-level callback handler links: `app.get('/path', middleware..., handler)`
    for mod in idx.modules.values():
        if mod.language not in ("javascript", "typescript", "tsx"):
            continue
        for call in mod.top_level_calls:
            if call.callee in ("get", "post", "put", "delete", "patch", "use") and len(call.args) >= 2:
                route_arg = call.args[0]
                if not re.match(r"""^['"`]/""", route_arg):
                    continue
                for handler_arg in call.args[1:]:
                    hname = handler_arg.strip()
                    if not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", hname):
                        continue
                    hfid = f"{mod.file_path}::{hname}"
                    if hfid not in summaries:
                        # check imported handler files
                        cands = idx.by_name.get(hname, [])
                        if len(cands) == 1:
                            hfid = cands[0]
                    if hfid in summaries:
                        csum = summaries[hfid]
                        for pidx, sinks in csum.param_to_sinks.items():
                            # first param of Express route handler is `(req, res)`
                            if pidx == 0:
                                for s in sinks:
                                    key = (s.rule_id, s.sink_file, s.sink_line, s.sink_expr)
                                    if key in seen:
                                        continue
                                    seen.add(key)
                                    findings.append(DataFlowFinding(
                                        rule_id=s.rule_id,
                                        cwe=s.cwe,
                                        category=s.category,
                                        severity=s.severity,
                                        file_path=s.sink_file,
                                        line=s.sink_line,
                                        function_name=f"route({route_arg}) -> {csum.function_name}",
                                        source_line=call.line,
                                        source_expr=f"Express route {route_arg}",
                                        sink_expr=s.sink_expr,
                                        message=f"HTTP route {route_arg} ({mod.file_path}:{call.line}) invokes handler {csum.function_name}() reaching {s.category} sink",
                                        confidence=0.87,
                                        path_steps=(f"route:{route_arg}@{mod.file_path}:{call.line}",) + s.path_steps,
                                        evidence={"route": route_arg, "handler": hfid, "callback": True},
                                    ))

    findings.sort(key=lambda f: (f.file_path, f.line, f.rule_id))
    return idx, summaries, findings
