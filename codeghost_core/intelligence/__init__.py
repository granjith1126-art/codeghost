"""Unified Repository Intelligence (Milestone 1).

Builds a structured, evidence-grounded model of an entire repository:
- Languages and honest parser/rule capability tiers
- Dependencies across Python, JS/TS, Java/Maven/Gradle, Go, Rust, PHP, Ruby, .NET
- Frameworks, entry points (HTTP routes, CLI, serverless, CI), auth boundaries
- Infrastructure, API specs, database schemas, and trust-boundary flows
"""

from codeghost_core.intelligence.builder import build_repository_profile
from codeghost_core.intelligence.models import (
    AuthBoundary,
    DependencySpec,
    EntryPoint,
    FrameworkSignal,
    InfraAsset,
    LanguageSummary,
    RepositoryProfile,
    TrustBoundary,
)

__all__ = [
    "AuthBoundary",
    "DependencySpec",
    "EntryPoint",
    "FrameworkSignal",
    "InfraAsset",
    "LanguageSummary",
    "RepositoryProfile",
    "TrustBoundary",
    "build_repository_profile",
]
