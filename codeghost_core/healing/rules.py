"""Deterministic fixes tried before the model: fast, predictable, no LLM.

Each rule returns ``{relative_path: new_file_text}`` or ``None``. The loop
still re-runs the tests, so a rule is only kept if it actually helps.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Dict, Optional

from codeghost_core.healing.runner import TestFailure
from codeghost_core.risk.history_miner import is_product_python_file

STDLIB = set(getattr(sys, "stdlib_module_names", ()))
COMMON_ALIASES = {"np": "import numpy as np", "pd": "import pandas as pd"}
NAME_ERROR_RE = re.compile(r"name '(\w+)' is not defined")


def _insert_import(source: str, statement: str) -> str:
    """Insert ``statement`` after the module docstring, __future__ imports and existing imports."""
    lines = source.splitlines(keepends=True)
    insert_at = 0
    i = 0
    if lines and lines[0].lstrip().startswith(('"""', "'''")):
        quote = lines[0].lstrip()[:3]
        if lines[0].count(quote) >= 2 and len(lines[0].strip()) > 3:
            i = 1
        else:
            i = 1
            while i < len(lines) and quote not in lines[i]:
                i += 1
            i += 1
        insert_at = i
    for j in range(i, len(lines)):
        stripped = lines[j].strip()
        if stripped.startswith(("import ", "from ")):
            insert_at = j + 1
        elif stripped and not stripped.startswith("#"):
            break
    lines.insert(insert_at, statement + "\n")
    return "".join(lines)


def fix_missing_import(workdir: Path, failure: TestFailure) -> Optional[Dict[str, str]]:
    """NameError for a standard-library module (or np/pd) -> add the import where it was raised."""
    if failure.error_type != "NameError":
        return None
    m = NAME_ERROR_RE.search(failure.message) or NAME_ERROR_RE.search(failure.traceback)
    if not m:
        return None
    name = m.group(1)
    statement = COMMON_ALIASES.get(name) or (f"import {name}" if name in STDLIB else None)
    if not statement:
        return None
    for frame in reversed(failure.frames):
        if is_product_python_file(frame.file) and (workdir / frame.file).exists():
            source = (workdir / frame.file).read_text(encoding="utf-8")
            if re.search(rf"^\s*{re.escape(statement)}\s*$", source, re.MULTILINE):
                return None
            return {frame.file: _insert_import(source, statement)}
    return None


RULES = [fix_missing_import]


def apply_rules(workdir: Path, failure: TestFailure) -> Optional[tuple]:
    """Return (rule_name, {path: new_text}) for the first rule that proposes a change."""
    for rule in RULES:
        change = rule(Path(workdir), failure)
        if change:
            return rule.__name__, change
    return None
