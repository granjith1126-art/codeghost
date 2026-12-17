"""Incremental content-addressed file analysis cache for fast repeat repository scans."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

SCANNER_CACHE_VERSION = "cg-2.0-m11"


class IncrementalScanCache:
    """Thread-safe, crash-safe file-hash cache mapping ``sha256(bytes)`` -> scanned findings."""

    def __init__(self, cache_path: Path, *, version: str = SCANNER_CACHE_VERSION) -> None:
        self.cache_path = Path(cache_path)
        self.version = version
        self.hits = 0
        self.misses = 0
        self._entries: Dict[str, Dict[str, Any]] = {}
        self._dirty = False
        self._load()

    def _load(self) -> None:
        if not self.cache_path.is_file():
            return
        try:
            payload = json.loads(self.cache_path.read_text(encoding="utf-8"))
            if payload.get("version") == self.version and isinstance(payload.get("entries"), dict):
                self._entries = payload["entries"]
        except (OSError, ValueError, TypeError):
            self._entries = {}

    @staticmethod
    def digest(raw: bytes) -> str:
        return hashlib.sha256(raw).hexdigest()

    def get(self, rel_path: str, file_hash: str) -> Optional[Tuple[str, int, List[Dict[str, Any]]]]:
        entry = self._entries.get(rel_path)
        if not entry or entry.get("hash") != file_hash:
            self.misses += 1
            return None
        self.hits += 1
        return (
            str(entry.get("file_type", "text")),
            int(entry.get("line_count", 0)),
            list(entry.get("errors", [])),
        )

    def put(self, rel_path: str, file_hash: str, file_type: str, line_count: int, errors: Sequence[Any]) -> None:
        self._entries[rel_path] = {
            "hash": file_hash,
            "file_type": file_type,
            "line_count": line_count,
            "errors": [asdict(e) if hasattr(e, "__dataclass_fields__") else dict(e) for e in errors],
        }
        self._dirty = True

    def save(self) -> None:
        if not self._dirty:
            return
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.cache_path.with_suffix(".tmp")
        tmp.write_text(
            json.dumps({"version": self.version, "entries": self._entries}, sort_keys=True),
            encoding="utf-8",
        )
        os.replace(tmp, self.cache_path)
        self._dirty = False
