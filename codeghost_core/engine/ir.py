"""Unified typed IR models for Milestone 2/3/4 static, CFG, dataflow, and semantic analysis."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple


@dataclass(frozen=True)
class SourceSpan:
    file_path: str
    start_line: int
    end_line: int
    start_col: int = 0
    end_col: int = 0


@dataclass(frozen=True)
class SymbolDef:
    name: str
    kind: str              # param | local | field | global | import | func | class
    scope_id: str
    line: int
    type_hint: str = ""
    value_expr: str = ""
    is_constant: bool = False


@dataclass(frozen=True)
class CallSite:
    callee: str            # short method/function name (e.g. "execute")
    full_name: str         # receiver-qualified name if known (e.g. "cursor.execute")
    args: Tuple[str, ...] = ()
    kw_args: Tuple[Tuple[str, str], ...] = ()
    line: int = 0
    receiver: str = ""
    is_await: bool = False
    raw_expr: str = ""


@dataclass(frozen=True)
class AssignmentIR:
    target: str
    value_expr: str
    line: int
    block_id: int = 0
    kind: str = "assign"   # assign | aug_assign | return


@dataclass(frozen=True)
class PredicateGuard:
    """Boolean path guard active along a CFG branch or post-early-exit fallthrough."""
    var_name: str
    guard_kind: str        # numeric_check | type_check | allowlist_check | regex_check | path_prefix | null_check | eq_const | truthy
    negated: bool
    raw_condition: str
    line: int
    neutralizes_cwes: Tuple[str, ...] = ()


@dataclass
class CFGEdge:
    src: int
    dst: int
    kind: str = "fallthrough"   # fallthrough | true | false | loop_back | exception | return | break | continue
    guard: str = ""


@dataclass
class CFGBlock:
    id: int
    kind: str                   # entry | normal | branch | loop | try | except | finally | return | exit
    start_line: int
    end_line: int
    stmts: List[str] = field(default_factory=list)
    stmt_lines: List[int] = field(default_factory=list)
    preds: List[int] = field(default_factory=list)
    succs: List[int] = field(default_factory=list)
    reachable: bool = False
    branch_cond: str = ""
    guards_in: List[PredicateGuard] = field(default_factory=list)


@dataclass
class FunctionIR:
    name: str
    qualified_name: str
    language: str
    file_path: str
    start_line: int
    end_line: int
    params: Tuple[str, ...] = ()
    is_async: bool = False
    is_method: bool = False
    decorators: Tuple[str, ...] = ()
    blocks: List[CFGBlock] = field(default_factory=list)
    edges: List[CFGEdge] = field(default_factory=list)
    unreachable_lines: Set[int] = field(default_factory=set)
    symbols: List[SymbolDef] = field(default_factory=list)
    calls: List[CallSite] = field(default_factory=list)
    assignments: List[AssignmentIR] = field(default_factory=list)
    returns: List[Tuple[int, str]] = field(default_factory=list)
    source_text: str = ""
    _line_block_cache: Optional[Dict[int, CFGBlock]] = field(default=None, repr=False, compare=False)

    def reachable_blocks(self) -> List[CFGBlock]:
        return [b for b in self.blocks if b.reachable]

    def block_for_line(self, line: int) -> Optional[CFGBlock]:
        cache = self._line_block_cache
        if cache is None:
            cache = {}
            for b in self.blocks:
                for sln in b.stmt_lines:
                    cache.setdefault(sln, b)
            self._line_block_cache = cache
        hit = cache.get(line)
        if hit is not None:
            return hit
        for b in self.blocks:
            if b.start_line <= line <= b.end_line and b.id != 0:
                return b
        return None


@dataclass
class ImportBinding:
    local_name: str
    module_path: str
    symbol_name: str
    line: int


@dataclass
class ModuleIR:
    file_path: str
    language: str
    parse_backend: str     # python_ast | tree_sitter | fallback
    imports: List[ImportBinding] = field(default_factory=list)
    symbols: List[SymbolDef] = field(default_factory=list)
    functions: List[FunctionIR] = field(default_factory=list)
    top_level_calls: List[CallSite] = field(default_factory=list)
    top_level_assignments: List[AssignmentIR] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def to_summary(self) -> Dict[str, Any]:
        return {
            "file_path": self.file_path,
            "language": self.language,
            "parse_backend": self.parse_backend,
            "imports": len(self.imports),
            "functions": len(self.functions),
            "cfg_blocks": sum(len(f.blocks) for f in self.functions),
            "unreachable_lines": sum(len(f.unreachable_lines) for f in self.functions),
            "calls": len(self.top_level_calls) + sum(len(f.calls) for f in self.functions),
            "errors": list(self.errors),
        }


@dataclass(frozen=True)
class DataFlowFinding:
    rule_id: str
    cwe: str
    category: str
    severity: str
    file_path: str
    line: int
    function_name: str
    source_line: int
    source_expr: str
    sink_expr: str
    message: str
    confidence: float
    path_steps: Tuple[str, ...] = ()
    sanitizers_seen: Tuple[str, ...] = ()
    evidence: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
