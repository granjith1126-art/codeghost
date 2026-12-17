"""Program Dependence Graph (PDG) combining control and data dependencies for root-cause slicing."""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple

from codeghost_core.engine.ir import FunctionIR

_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")


@dataclass(frozen=True)
class PDGNode:
    line: int
    kind: str       # assign | call | branch | return
    label: str
    defs: Tuple[str, ...] = ()
    uses: Tuple[str, ...] = ()


@dataclass(frozen=True)
class PDGEdge:
    src_line: int
    dst_line: int
    kind: str       # data | control
    var: str = ""


@dataclass
class ProgramDependenceGraph:
    function_name: str
    file_path: str
    nodes: Dict[int, PDGNode] = field(default_factory=dict)
    edges: List[PDGEdge] = field(default_factory=list)
    preds: Dict[int, List[PDGEdge]] = field(default_factory=dict)

    def backward_slice(self, sink_line: int, *, max_depth: int = 12) -> List[int]:
        """Return sorted statement lines in the backward data+control slice reaching ``sink_line``."""
        if sink_line not in self.nodes and sink_line not in self.preds:
            return []
        visited: Set[int] = {sink_line}
        q: deque[Tuple[int, int]] = deque([(sink_line, 0)])
        while q:
            cur, d = q.popleft()
            if d >= max_depth:
                continue
            for ed in self.preds.get(cur, ()):
                if ed.src_line not in visited:
                    visited.add(ed.src_line)
                    q.append((ed.src_line, d + 1))
        return sorted(visited)


def build_function_pdg(fn_ir: FunctionIR) -> ProgramDependenceGraph:
    """Construct an intraprocedural PDG (def-use data edges + CFG branch control edges) for ``fn_ir``."""
    pdg = ProgramDependenceGraph(function_name=fn_ir.qualified_name, file_path=fn_ir.file_path)

    # Record latest definition line per variable as we scan ordered statements
    last_def: Dict[str, int] = {p: fn_ir.start_line for p in fn_ir.params if p not in ("self", "cls")}

    # Map lines governed by CFG predicate/branch blocks for control dependencies
    branch_control_lines: Dict[int, int] = {}
    for blk in fn_ir.blocks:
        if blk.kind in ("branch", "loop") and blk.stmt_lines:
            ctrl_ln = blk.stmt_lines[0]
            pdg.nodes.setdefault(ctrl_ln, PDGNode(line=ctrl_ln, kind="branch", label=blk.branch_cond[:80]))
            for succ_id in blk.succs:
                if 0 <= succ_id < len(fn_ir.blocks):
                    sblk = fn_ir.blocks[succ_id]
                    if sblk.id != blk.id and sblk.kind != "exit":
                        for sln in sblk.stmt_lines:
                            branch_control_lines.setdefault(sln, ctrl_ln)

    events: List[Tuple[int, str, object]] = []
    for asg in fn_ir.assignments:
        if asg.line not in fn_ir.unreachable_lines:
            events.append((asg.line, "asg", asg))
    for c in fn_ir.calls:
        if c.line not in fn_ir.unreachable_lines:
            events.append((c.line, "call", c))
    for rln, rexpr in fn_ir.returns:
        if rln not in fn_ir.unreachable_lines:
            events.append((rln, "ret", rexpr))
    events.sort(key=lambda e: (e[0], 0 if e[1] == "asg" else 1))

    def _add_edge(src: int, dst: int, kind: str, var: str = "") -> None:
        if src == dst or src <= 0 or dst <= 0:
            return
        ed = PDGEdge(src_line=src, dst_line=dst, kind=kind, var=var)
        pdg.edges.append(ed)
        pdg.preds.setdefault(dst, []).append(ed)

    for ln, kind, obj in events:
        if ln in branch_control_lines:
            _add_edge(branch_control_lines[ln], ln, "control", "guard")
        if kind == "asg":
            uses = tuple(u for u in _IDENT_RE.findall(obj.value_expr) if u in last_def)
            pdg.nodes[ln] = PDGNode(line=ln, kind="assign", label=f"{obj.target} = {obj.value_expr[:60]}", defs=(obj.target,), uses=uses)
            for u in uses:
                _add_edge(last_def[u], ln, "data", u)
            last_def[obj.target] = ln
        elif kind == "call":
            arg_txt = " ".join([obj.receiver, *obj.args, *(v for _, v in obj.kw_args)])
            uses = tuple(u for u in _IDENT_RE.findall(arg_txt) if u in last_def)
            pdg.nodes.setdefault(ln, PDGNode(line=ln, kind="call", label=obj.raw_expr[:80], uses=uses))
            for u in uses:
                _add_edge(last_def[u], ln, "data", u)
        else:
            uses = tuple(u for u in _IDENT_RE.findall(str(obj)) if u in last_def)
            pdg.nodes.setdefault(ln, PDGNode(line=ln, kind="return", label=f"return {str(obj)[:60]}", uses=uses))
            for u in uses:
                _add_edge(last_def[u], ln, "data", u)

    return pdg
