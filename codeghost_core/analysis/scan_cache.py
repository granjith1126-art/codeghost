"""Incremental scan cache: reuse a file's findings only when nothing that produced them has changed.

A file's findings depend on more than its own bytes, so an entry is reused only when all of these match:

* the file's content hash;
* the scanner itself: a hash of every CodeGhost source file (a CodeGhost upgrade or a rule change invalidates every
  entry, with no version string to remember to bump; the scanner imports from several packages, so all are hashed);
* settings that change findings: ``CODEGHOST_ALLOW_MAJOR_UPGRADES`` (dependency fix advice);
* the offline vulnerability database (dependency findings change when ``update-db`` runs);
* for Java files, the repository's Java context: every ``.java`` and ``.properties`` file, because the Java taint
  analysis follows helpers in other files and resolves ``getProperty("...")`` values (see ``_prepare_java_context``).

Entries for files that were not seen in a scan (deleted or renamed) are dropped when the cache is saved. Writes are
atomic (temp file + ``os.replace``). The cache is not safe for two processes writing the same file at once.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

SCANNER_CACHE_FORMAT = "cg-scan-cache-2"
JAVA_CONTEXT_SUFFIXES = (".java", ".jsp")


@lru_cache(maxsize=1)
def scanner_fingerprint() -> str:
    """Hash of the code that produces findings: every .py file of the codeghost_core package. The scanner imports
    from analysis, engine, ingestion, intelligence, risk and models, and that list grows; hashing the whole package
    costs a few milliseconds once per process and cannot miss one."""
    pkg = Path(__file__).resolve().parent.parent
    h = hashlib.sha256(SCANNER_CACHE_FORMAT.encode())
    for p in sorted(pkg.rglob("*.py")):
        if "__pycache__" in p.parts:
            continue
        h.update(p.relative_to(pkg).as_posix().encode())
        h.update(p.read_bytes())
    return h.hexdigest()


def settings_fingerprint() -> str:
    """Environment settings that change what a file's findings say."""
    return "major=" + os.environ.get("CODEGHOST_ALLOW_MAJOR_UPGRADES", "").lower()


def vulnerability_db_fingerprint() -> str:
    try:
        from codeghost_core.analysis.osv import default_db_path
        path = default_db_path()
        return f"{path}:{path.stat().st_mtime_ns}:{path.stat().st_size}" if path.is_file() else "none"
    except Exception:
        return "unknown"


def base_context() -> str:
    """The context every cache entry depends on: scanner code, vulnerability database and settings."""
    return context_fingerprint(scanner_fingerprint(), vulnerability_db_fingerprint(), settings_fingerprint())


def context_fingerprint(*parts: str) -> str:
    h = hashlib.sha256()
    for p in parts:
        h.update(p.encode("utf-8", errors="replace"))
        h.update(b"\0")
    return h.hexdigest()


def files_fingerprint(items: Iterable[Tuple[str, str]]) -> str:
    """Order-independent hash of (relative path, text) pairs."""
    h = hashlib.sha256()
    for rel, text in sorted(items):
        h.update(rel.encode("utf-8", errors="replace"))
        h.update(b"\0")
        h.update(hashlib.sha256(text.encode("utf-8", errors="replace")).digest())
    return h.hexdigest()


def needs_java_context(rel_path: str) -> bool:
    return rel_path.lower().endswith(JAVA_CONTEXT_SUFFIXES)


class IncrementalScanCache:
    """Maps a relative path to (content hash, context hash, findings)."""

    def __init__(self, cache_path: Path) -> None:
        self.cache_path = Path(cache_path)
        self.hits = 0
        self.misses = 0
        self._entries: Dict[str, Dict[str, Any]] = {}
        self._seen: set = set()
        self._dirty = False
        self._load()

    def _load(self) -> None:
        if not self.cache_path.is_file():
            return
        try:
            payload = json.loads(self.cache_path.read_text(encoding="utf-8"))
            if payload.get("format") == SCANNER_CACHE_FORMAT and isinstance(payload.get("entries"), dict):
                self._entries = payload["entries"]
        except (OSError, ValueError, TypeError):
            self._entries = {}

    @staticmethod
    def digest(raw: bytes) -> str:
        return hashlib.sha256(raw).hexdigest()

    def get(self, rel_path: str, file_hash: str, context: str) -> Optional[Tuple[str, int, List[Dict[str, Any]]]]:
        self._seen.add(rel_path)
        entry = self._entries.get(rel_path)
        if not entry or entry.get("hash") != file_hash or entry.get("context") != context:
            self.misses += 1
            return None
        self.hits += 1
        return (
            str(entry.get("file_type", "text")),
            int(entry.get("line_count", 0)),
            list(entry.get("errors", [])),
        )

    def put(self, rel_path: str, file_hash: str, context: str, file_type: str, line_count: int, errors: Sequence[Any]) -> None:
        self._seen.add(rel_path)
        self._entries[rel_path] = {
            "hash": file_hash,
            "context": context,
            "file_type": file_type,
            "line_count": line_count,
            "errors": [asdict(e) if hasattr(e, "__dataclass_fields__") else dict(e) for e in errors],
        }
        self._dirty = True

    def save(self) -> None:
        stale = set(self._entries) - self._seen
        for rel in stale:                                  # deleted or renamed since the last scan
            del self._entries[rel]
        if not self._dirty and not stale:
            return
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.cache_path.with_name(self.cache_path.name + f".{os.getpid()}.tmp")
        tmp.write_text(
            json.dumps({"format": SCANNER_CACHE_FORMAT, "entries": self._entries}, sort_keys=True),
            encoding="utf-8",
        )
        os.replace(tmp, self.cache_path)
        self._dirty = False
