"""Unified AST, CFG, and Semantic Analysis Engine (Milestone 2)."""

from codeghost_core.engine.ast_ir import parse_file_ir, parse_module_ir
from codeghost_core.engine.cfg import build_python_cfg, build_ts_cfg, parse_predicate_guards
from codeghost_core.engine.cross_lang import (
    CrossLanguageFlow,
    FrontendAPICall,
    extract_frontend_api_calls,
    normalize_api_path,
    trace_cross_language_flows,
)
from codeghost_core.engine.interprocedural import (
    FunctionSummary,
    ProjectIRIndex,
    SinkSummary,
    analyze_project_interprocedural,
    build_project_index,
    compute_function_summaries,
)
from codeghost_core.engine.ir import (
    AssignmentIR,
    CFGBlock,
    CFGEdge,
    CallSite,
    DataFlowFinding,
    FunctionIR,
    ImportBinding,
    ModuleIR,
    PredicateGuard,
    SourceSpan,
    SymbolDef,
)
from codeghost_core.engine.semantics import analyze_function_flow, analyze_module

__all__ = [
    "AssignmentIR",
    "CFGBlock",
    "CFGEdge",
    "CallSite",
    "CrossLanguageFlow",
    "DataFlowFinding",
    "FrontendAPICall",
    "FunctionIR",
    "FunctionSummary",
    "ImportBinding",
    "ModuleIR",
    "PredicateGuard",
    "ProjectIRIndex",
    "SinkSummary",
    "SourceSpan",
    "SymbolDef",
    "analyze_function_flow",
    "analyze_module",
    "analyze_project_interprocedural",
    "build_project_index",
    "build_python_cfg",
    "build_ts_cfg",
    "compute_function_summaries",
    "extract_frontend_api_calls",
    "normalize_api_path",
    "parse_file_ir",
    "parse_module_ir",
    "parse_predicate_guards",
    "trace_cross_language_flows",
]
