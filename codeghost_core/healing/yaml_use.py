"""Does a Python repository rely on YAML that ``yaml.safe_load`` refuses?

``yaml.dump`` writes tuples, sets of custom classes and other Python objects as ``!!python/...`` tags, and ``yaml.add_constructor`` adds tags
to the full loaders only. ``safe_load`` raises ``ConstructorError`` on both, so in such a repository the usual fix for ``yaml.load``
can break the program (Keras: ``Model.to_yaml`` writes tuples that ``model_from_yaml`` reads back). A person then has to decide."""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Optional

from codeghost_core.healing.langfix import match_paren
from codeghost_core.healing.sql_params import _SKIP_DIRS

_CALL = re.compile(r"\byaml\.(dump|dump_all|add_constructor|add_multi_constructor)\s*\(")
_OWN_TAGS = re.compile(r"!!python/|\bYAMLObject\b")
_MAX_FILES = 5000


def uses_python_yaml(text: str) -> Optional[str]:
    """What in this file writes or reads Python-specific YAML, or None."""
    if "yaml" not in text:
        return None
    for m in _CALL.finditer(text):
        close = match_paren(text, m.end() - 1)
        args = text[m.end():close] if close > 0 else text[m.end():m.end() + 200]
        if not re.search(r"Safe(?:Dumper|Loader)\b", args):
            return f"yaml.{m.group(1)}"
    tag = _OWN_TAGS.search(text)
    return tag.group(0) if tag else None


def needs_full_loader(root: Path) -> Optional[str]:
    """``"<file>: <what>"`` for the first Python file that relies on Python-specific YAML, or None."""
    seen = 0
    for dirpath, dirs, files in os.walk(Path(root)):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        for name in sorted(files):
            if not name.endswith(".py"):
                continue
            seen += 1
            if seen > _MAX_FILES:
                return None
            path = Path(dirpath) / name
            if path.is_symlink():
                continue
            try:
                what = uses_python_yaml(path.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                continue
            if what:
                return f"{path.relative_to(root).as_posix()}: {what}"
    return None


def is_yaml_load(rule_id: str, line: str) -> bool:
    return rule_id in ("UNSAFE_DESERIALIZATION", "TAINT_DESERIALIZATION") and re.search(r"\byaml\.(?:unsafe_)?load", line) is not None
