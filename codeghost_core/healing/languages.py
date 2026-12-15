"""Language detection and per-language file rules for self-healing.

CodeGhost's self-healing loop was originally Python-only. This module is the
seam that lets it work on other languages: given a repo, figure out which
language dominates, and know which files in that language are "product code"
(as opposed to tests, generated sources, or build output) for that language.

Adding a new language to self-healing means: (1) list its extensions here,
(2) teach ``is_product_file`` how to recognise its test files, and (3) add a
test runner for it in ``codeghost_core/healing/runners.py``. Localization and
patching are handled generically for any language tree-sitter supports (see
``codeghost_core/healing/polyglot.py``), so they don't need per-language code.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Dict, Optional, Set

# Extensions per language. Order doesn't matter; detection picks whichever
# language has the most source files in the repo.
LANGUAGE_EXTENSIONS: Dict[str, Set[str]] = {
    "python": {".py"},
    "java": {".java"},
    "javascript": {".js", ".jsx", ".mjs", ".cjs"},
    "typescript": {".ts", ".tsx"},
    "go": {".go"},
    "rust": {".rs"},
    "cpp": {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"},
}

# Languages with an actual test runner wired up in runners.py. Others are
# detected (for honest UI messaging) but self-healing can't run their tests
# yet.
SUPPORTED_FOR_HEALING: Set[str] = {"python", "java"}

SKIP_DIR_PARTS = {
    "node_modules", ".git", "__pycache__", ".venv", "venv", "target", "build",
    "dist", "out", ".pytest_cache", ".mypy_cache", "vendor", "third_party",
}

EXT_TO_LANGUAGE: Dict[str, str] = {
    ext: lang for lang, exts in LANGUAGE_EXTENSIONS.items() for ext in exts
}


def language_counts(repo: Path) -> Counter:
    """How many source files of each known language are in ``repo``."""
    counts: Counter = Counter()
    repo = Path(repo)
    for path in repo.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIR_PARTS for part in path.parts):
            continue
        lang = EXT_TO_LANGUAGE.get(path.suffix)
        if lang:
            counts[lang] += 1
    return counts


def detect_language(repo: Path) -> Optional[str]:
    """The dominant language in ``repo`` by file count, or None if none recognised."""
    counts = language_counts(repo)
    if not counts:
        return None
    return counts.most_common(1)[0][0]


def is_product_file(language: str, rel_path: str) -> bool:
    """True if ``rel_path`` is product code (not a test file) for ``language``."""
    p = Path(rel_path)
    parts_lower = [part.lower() for part in p.parts[:-1]]
    name = p.name.lower()

    if language == "python":
        if not name.endswith(".py"):
            return False
        if any(part in {"test", "tests", "testing", "docs", "examples", "example"} for part in parts_lower):
            return False
        return not (name.startswith("test_") or name.endswith("_test.py") or name in {"conftest.py", "setup.py", "noxfile.py"})

    if language == "java":
        if not name.endswith(".java"):
            return False
        # Maven/Gradle convention: src/main/java is product code, src/test/java is tests.
        if "test" in parts_lower:
            return False
        return name.endswith("test.java") is False and name.endswith("tests.java") is False

    if language in ("javascript", "typescript"):
        exts = LANGUAGE_EXTENSIONS[language]
        if p.suffix not in exts:
            return False
        if any(part in {"test", "tests", "__tests__", "spec"} for part in parts_lower):
            return False
        return not (".test." in name or ".spec." in name)

    if language == "go":
        return name.endswith(".go") and not name.endswith("_test.go")

    if language == "rust":
        return name.endswith(".rs") and "tests" not in parts_lower

    if language == "cpp":
        return p.suffix in LANGUAGE_EXTENSIONS["cpp"] and not any(part in {"test", "tests"} for part in parts_lower)

    return False


UNSUPPORTED_LANGUAGE_MESSAGE = (
    "CodeGhost's risk model and self-healing currently understand Python and Java. "
    "This repository is mostly {language}, so there's nothing to score yet."
)
