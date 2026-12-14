"""Offline vulnerability database built from OSV (https://osv.dev), the open, community-run advisory feed.

``python codeghost.py update-db`` downloads the OSV dumps for PyPI, npm, Maven, Go and crates.io from OSV's public bucket and
compacts them into one SQLite file (default ``~/.codeghost/osv.sqlite``, or set ``CODEGHOST_OSV_DB``). After that, scans look
packages up locally with no network. Without the file CodeGhost falls back to its small built-in table.

Matching follows the OSV schema: a version is affected when it falls inside an ``introduced`` to ``fixed`` (or
``last_affected``) interval of an ECOSYSTEM or SEMVER range, or is listed in ``versions``. Malware reports (``MAL-`` ids) are
left out unless asked for: they are about packages that should not be installed at all, not about a vulnerable version.
"""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import sqlite3
import tempfile
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Tuple

BASE_URL = "https://osv-vulnerabilities.storage.googleapis.com"
ECOSYSTEMS = ("PyPI", "npm", "Maven", "Go", "crates.io")
SCHEMA = """
CREATE TABLE IF NOT EXISTS adv (eco TEXT, name TEXT, id TEXT, aliases TEXT, summary TEXT, severity TEXT, ranges TEXT, versions TEXT);
CREATE INDEX IF NOT EXISTS adv_lookup ON adv (eco, name);
CREATE TABLE IF NOT EXISTS meta (eco TEXT PRIMARY KEY, updated TEXT, advisories INTEGER);
"""


def default_db_path() -> Path:
    return Path(os.environ.get("CODEGHOST_OSV_DB") or Path.home() / ".codeghost" / "osv.sqlite")


# ----------------------------------------------------------------------------------------------- versions
_RELEASE_WORDS = {"final", "ga", "release", "sp", "jre", "v"}
_PRE_RANK = {"dev": 0, "snapshot": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2, "milestone": 3, "m": 3, "rc": 4, "cr": 4, "pre": 0, "preview": 1}


def _generic_key(version: str) -> Tuple:
    v = version.strip().lstrip("vV").split("+", 1)[0]
    key: List[Tuple[int, int]] = []
    for tok in re.findall(r"\d+|[A-Za-z]+", v):
        if tok.isdigit():
            key.append((1, int(tok)))
        elif tok.lower() in _RELEASE_WORDS:
            continue
        else:
            key.append((-1, _PRE_RANK.get(tok.lower(), 1)))
    while key and key[-1] == (1, 0):
        key.pop()                                     # 1.0 == 1.0.0
    return tuple(key)


def compare(eco: str, a: str, b: str) -> int:
    """-1, 0 or 1. PyPI uses PEP 440 when the ``packaging`` library is available; everything else a semver/Maven-like order."""
    if eco == "PyPI":
        try:
            from packaging.version import InvalidVersion, Version
            va, vb = Version(a), Version(b)
            return (va > vb) - (va < vb)
        except Exception:
            pass
    ka, kb = _generic_key(a), _generic_key(b)
    width = max(len(ka), len(kb))
    pad = lambda k: k + ((1, 0),) * (width - len(k))   # noqa: E731
    ka, kb = pad(ka), pad(kb)
    return (ka > kb) - (ka < kb)


def normalize_name(eco: str, name: str) -> str:
    if eco == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower() if eco in ("npm", "crates.io") else name


def interval_hit(eco: str, version: str, events: List[Dict]) -> Tuple[bool, Optional[str]]:
    """Is ``version`` inside any introduced..fixed / last_affected interval of ``events``? Also returns that interval's fix."""
    start: Optional[str] = None
    open_interval = False
    for ev in events:
        if "introduced" in ev:
            start, open_interval = ev["introduced"], True
        elif open_interval and ("fixed" in ev or "last_affected" in ev):
            lo_ok = start in (None, "0") or compare(eco, version, start) >= 0
            if "fixed" in ev:
                if lo_ok and compare(eco, version, ev["fixed"]) < 0:
                    return True, ev["fixed"]
            elif lo_ok and compare(eco, version, ev["last_affected"]) <= 0:
                return True, None
            open_interval = False
    if open_interval and (start in (None, "0") or compare(eco, version, start) >= 0):
        return True, None
    return False, None


@dataclass
class Match:
    id: str
    aliases: List[str]
    summary: str
    severity: str
    fixed: Optional[str]


class OSVDatabase:
    def __init__(self, path: Path):
        self.path = path
        self._db = sqlite3.connect(str(path))
        self._have = {r[0] for r in self._db.execute("SELECT eco FROM meta")} if self._table("meta") else set()

    def _table(self, name: str) -> bool:
        return bool(self._db.execute("SELECT 1 FROM sqlite_master WHERE name=?", (name,)).fetchone())

    def has(self, eco: str) -> bool:
        return eco in self._have

    def status(self) -> Dict[str, Dict]:
        return {r[0]: {"updated": r[1], "advisories": r[2]} for r in self._db.execute("SELECT eco, updated, advisories FROM meta")}

    def query(self, eco: str, name: str, version: str) -> List[Match]:
        out: List[Match] = []
        for adv_id, aliases, summary, severity, ranges, versions in self._db.execute(
                "SELECT id, aliases, summary, severity, ranges, versions FROM adv WHERE eco=? AND name=?", (eco, normalize_name(eco, name))):
            fixed: Optional[str] = None
            hit = version in json.loads(versions or "[]")
            for events in json.loads(ranges or "[]"):
                ok, fx = interval_hit(eco, version, events)
                if ok:
                    hit, fixed = True, fx or fixed
            if hit:
                out.append(Match(adv_id, json.loads(aliases or "[]"), summary or "", severity or "", fixed))
        return out

    def close(self) -> None:
        self._db.close()


_CACHE: Dict[str, Optional[OSVDatabase]] = {}


def get_db() -> Optional[OSVDatabase]:
    """The local database, or None when it has not been downloaded (the built-in table is used then)."""
    path = default_db_path()
    key = f"{path}:{path.stat().st_mtime_ns if path.exists() else 0}"
    if key not in _CACHE:
        _CACHE.clear()
        _CACHE[key] = OSVDatabase(path) if path.is_file() else None
    return _CACHE[key]


# ----------------------------------------------------------------------------------------------- building
def compact(record: Dict, eco: str) -> List[Tuple]:
    """One OSV advisory -> rows (one per affected package of that ecosystem)."""
    if record.get("withdrawn"):
        return []
    sev = (record.get("database_specific") or {}).get("severity") or ""
    rows = []
    for aff in record.get("affected", []):
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem", "").split(":")[0] != eco:
            continue
        ranges = [r.get("events", []) for r in aff.get("ranges", []) if r.get("type") in ("ECOSYSTEM", "SEMVER")]
        versions = aff.get("versions", [])
        if not ranges and not versions:
            continue
        aliases = [a for a in record.get("aliases", []) if a.startswith(("CVE-", "GHSA-"))]
        rows.append((eco, normalize_name(eco, pkg.get("name", "")), record["id"], json.dumps(aliases),
                     (record.get("summary") or (record.get("details") or "").split("\n")[0])[:200], str(sev).upper(),
                     json.dumps(ranges), json.dumps(versions)))
    return rows


def write_rows(path: Path, eco: str, rows: Iterable[Tuple], updated: str) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(str(path))
    db.executescript(SCHEMA)
    with db:
        db.execute("DELETE FROM adv WHERE eco=?", (eco,))
        n = 0
        for r in rows:
            db.execute("INSERT INTO adv VALUES (?,?,?,?,?,?,?,?)", r)
            n += 1
        db.execute("INSERT OR REPLACE INTO meta VALUES (?,?,?)", (eco, updated, n))
    db.close()
    return n


def update_db(ecosystems: Iterable[str] = ECOSYSTEMS, path: Optional[Path] = None, base_url: str = BASE_URL,
              include_malware: bool = False, log: Callable[[str], None] = lambda m: None,
              opener: Callable = urllib.request.urlopen) -> Dict[str, int]:
    """Download the OSV dump of each ecosystem and (re)build its rows. Returns {ecosystem: rows}."""
    import datetime
    path = path or default_db_path()
    counts: Dict[str, int] = {}
    for eco in ecosystems:
        url = f"{base_url.rstrip('/')}/{eco}/all.zip"
        log(f"Downloading {url}")
        with tempfile.TemporaryDirectory(prefix="codeghost_osv_") as tmp:
            dest = Path(tmp) / "all.zip"
            with opener(url, timeout=300) as resp, open(dest, "wb") as fh:
                shutil.copyfileobj(resp, fh)

            def rows() -> Iterable[Tuple]:
                with zipfile.ZipFile(dest) as z:
                    for name in z.namelist():
                        if not name.endswith(".json") or (not include_malware and Path(name).name.startswith("MAL-")):
                            continue
                        try:
                            rec = json.loads(z.read(name))
                        except (json.JSONDecodeError, KeyError):
                            continue
                        yield from compact(rec, eco)
            counts[eco] = write_rows(path, eco, rows(), datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"))
        log(f"  {eco}: {counts[eco]} advisory entries")
    _CACHE.clear()
    return counts
