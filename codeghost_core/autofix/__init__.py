"""CodeGhost Automated Fix Generation & Test Sandbox Engine (Milestone 6)."""

from codeghost_core.autofix.generator import FixGenerator
from codeghost_core.autofix.sandbox import TestSandbox
from codeghost_core.autofix.schemas import (
    FixCandidate,
    FixStrategy,
    SandboxExecutionResult,
    VerifiedFix,
)

__all__ = [
    "FixGenerator",
    "TestSandbox",
    "FixCandidate",
    "FixStrategy",
    "SandboxExecutionResult",
    "VerifiedFix",
]
