"""Typed schemas for Milestone 1 Unified Repository Intelligence."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Tuple


# Honest support capability tiers — never claim AST/rule support before adapters & tests exist.
LANGUAGE_SUPPORT_TIERS: Dict[str, str] = {
    "python": "full_ast_and_taint",
    "java": "tree_sitter_and_taint",
    "javascript": "tree_sitter_rules_and_provenance",
    "typescript": "tree_sitter_rules_and_provenance",
    "tsx": "tree_sitter_rules_and_provenance",
    "go": "tree_sitter_rules_and_provenance",
    "cpp": "tree_sitter_and_rules",
    "rust": "tree_sitter_and_rules",
    "php": "rules_and_universal",
    "shell": "rules_and_universal",
    "dockerfile": "rules_and_universal",
    "yaml": "iac_and_structured",
    "json": "structured_and_openapi",
    "toml": "structured",
    "xml": "structured",
    "html": "rules_and_universal",
    "sql": "rules_and_universal",
    "tf": "iac_rules",
    "ini": "structured_and_spring",
    "env": "secrets_and_config",
    "csharp": "inventory_only",
    "ruby": "inventory_only",
    "kotlin": "inventory_only",
    "swift": "inventory_only",
}


@dataclass(frozen=True)
class LanguageSummary:
    language: str
    files: int
    lines: int
    support_tier: str
    sample_files: Tuple[str, ...] = ()


@dataclass(frozen=True)
class DependencySpec:
    ecosystem: str
    name: str
    version_spec: str
    source_file: str
    line: int
    manifest_kind: str


@dataclass(frozen=True)
class FrameworkSignal:
    framework: str
    language: str
    category: str          # web | orm | auth | template | database | cli
    evidence_file: str
    line: int
    evidence: str


@dataclass(frozen=True)
class EntryPoint:
    kind: str              # http_route | cli | serverless | websocket | graphql | ci_trigger
    name: str
    file_path: str
    line: int
    method: str = ""
    route_or_target: str = ""
    framework: str = ""
    auth_protected: Optional[bool] = None
    evidence: str = ""


@dataclass(frozen=True)
class AuthBoundary:
    mechanism: str         # jwt | session | oauth2 | rbac_annotation | security_filter | middleware | openapi_security
    file_path: str
    line: int
    scope: str
    evidence: str


@dataclass(frozen=True)
class TrustBoundary:
    boundary_type: str     # http_to_db | http_to_exec | http_to_fs | http_to_http | http_to_html | ci_to_shell
    source_file: str
    source_line: int
    sink_file: str
    sink_line: int
    summary: str


@dataclass(frozen=True)
class InfraAsset:
    kind: str              # dockerfile | kubernetes | terraform | compose | github_workflow | gitlab_ci | openapi | sql_schema | env
    file_path: str
    details: str = ""


@dataclass
class RepositoryProfile:
    repo_name: str
    files_total: int
    files_excluded_generated: int
    languages: List[LanguageSummary] = field(default_factory=list)
    frameworks: List[FrameworkSignal] = field(default_factory=list)
    dependencies: List[DependencySpec] = field(default_factory=list)
    entry_points: List[EntryPoint] = field(default_factory=list)
    auth_boundaries: List[AuthBoundary] = field(default_factory=list)
    trust_boundaries: List[TrustBoundary] = field(default_factory=list)
    infra_assets: List[InfraAsset] = field(default_factory=list)
    dependency_graph_summary: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> Dict:
        return asdict(self)
