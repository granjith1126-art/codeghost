"""Look inside files that are not plain text: archives, Office/PDF documents, SQLite databases, compiled binaries.

Only leaked secrets are looked for here (provider key formats, hard-coded credentials, and for non-binary content also
long random-looking strings). Source-code checks need source code, and a file inside a jar cannot be edited in place, so
every finding from this module is reported as ``SECRET_IN_ARCHIVE`` and left to a human: rotate the secret, rebuild the file.

Everything is bounded: entry counts, bytes read and nesting depth, so a zip bomb or a huge database cannot hang a scan.
"""
from __future__ import annotations

import io
import re
import sqlite3
import zipfile
from pathlib import Path
from typing import Iterator, List, Optional, Tuple

ZIP_EXTS = {".zip", ".jar", ".war", ".ear", ".whl", ".egg", ".apk", ".nupkg", ".vsix", ".xpi"}
OFFICE_EXTS = {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm"}
SQLITE_EXTS = {".sqlite", ".sqlite3", ".db", ".db3"}
BINARY_STRING_EXTS = {".exe", ".dll", ".so", ".dylib", ".bin", ".class", ".pyc", ".pyo", ".pyd", ".o", ".a", ".lib",
                      ".elf", ".dex", ".apk"}
# Not worth reading: pictures, sound, video, fonts, machine-learning weights.
SKIP_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".bmp", ".tiff", ".mp3", ".mp4", ".wav", ".avi", ".mov",
             ".webm", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".gguf", ".onnx", ".joblib", ".pt", ".pth", ".safetensors"}

MAX_ENTRIES = 3000
MAX_ENTRY_BYTES = 1_500_000
MAX_TOTAL_BYTES = 60_000_000
MAX_DEPTH = 2
MAX_PDF_PAGES = 300
MAX_DB_TABLES = 60
MAX_DB_ROWS = 3000
MAX_BINARY_BYTES = 20_000_000
_STRING_RE = re.compile(rb"[\x20-\x7e]{8,300}")
_TAG_RE = re.compile(r"<[^>]+>")

Piece = Tuple[str, str, bool]           # (virtual path, text, entropy_checks_allowed)


def container_kind(rel: str) -> Optional[str]:
    ext = Path(rel).suffix.lower()
    if ext in SKIP_EXTS:
        return None
    if ext in OFFICE_EXTS:
        return "document"
    if ext in ZIP_EXTS:
        return "archive"
    if ext == ".pdf":
        return "document"
    if ext in SQLITE_EXTS:
        return "database"
    if ext in BINARY_STRING_EXTS:
        return "binary"
    return None


def _looks_text(data: bytes) -> bool:
    return b"\x00" not in data[:8192]


def _strings(data: bytes) -> str:
    return "\n".join(m.group().decode("ascii") for m in _STRING_RE.finditer(data))


def _xml_text(data: bytes) -> str:
    text = data.decode("utf-8", errors="replace")
    return "\n".join(t.strip() for t in _TAG_RE.split(text) if t.strip())


def _zip_pieces(rel: str, data: bytes, depth: int, office: bool, budget: List[int]) -> Iterator[Piece]:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError, ValueError):
        return
    with zf:
        for n, info in enumerate(zf.infolist()):
            if n >= MAX_ENTRIES or budget[0] <= 0:
                return
            if info.is_dir() or info.file_size > MAX_ENTRY_BYTES * (6 if depth == 0 else 1) or info.flag_bits & 0x1:
                continue                                   # directories, oversized members, encrypted members
            try:
                blob = zf.read(info)
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError, EOFError):
                continue
            budget[0] -= len(blob)
            name = f"{rel}!/{info.filename}"
            ext = Path(info.filename).suffix.lower()
            if ext in SKIP_EXTS:
                continue
            if office:
                if ext == ".xml":
                    yield name, _xml_text(blob), True
                continue
            if ext in ZIP_EXTS | OFFICE_EXTS and depth < MAX_DEPTH:
                yield from _zip_pieces(name, blob, depth + 1, ext in OFFICE_EXTS, budget)
            elif ext in BINARY_STRING_EXTS or not _looks_text(blob):
                yield name, _strings(blob), False
            else:
                yield name, blob.decode("utf-8", errors="replace"), True


def _pdf_pieces(rel: str, data: bytes) -> Iterator[Piece]:
    try:
        from pypdf import PdfReader
    except ImportError:
        return
    try:
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            return
        for n, page in enumerate(reader.pages):
            if n >= MAX_PDF_PAGES:
                break
            yield f"{rel}!/page{n + 1}", page.extract_text() or "", True
    except Exception:                                      # a malformed PDF must never stop the scan
        return


def _sqlite_pieces(rel: str, path: Path) -> Iterator[Piece]:
    try:
        con = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    except sqlite3.Error:
        return
    try:
        con.text_factory = lambda b: b.decode("utf-8", errors="replace")
        tables = [r[0] for r in con.execute("select name from sqlite_master where type='table'")][:MAX_DB_TABLES]
        for table in tables:
            quoted = '"' + table.replace('"', '""') + '"'
            try:
                cols = [r[1] for r in con.execute(f"pragma table_info({quoted})")]
                lines: List[str] = []
                for row in con.execute(f"select * from {quoted} limit {MAX_DB_ROWS}"):
                    for col, val in zip(cols, row):
                        if isinstance(val, str) and val:
                            lines.append(f'{col} = "{val[:300]}"')
                if lines:
                    yield f"{rel}!/{table}", "\n".join(lines), True
            except sqlite3.Error:
                continue
    except sqlite3.Error:
        return
    finally:
        con.close()


def extract(rel: str, path: Path) -> Iterator[Piece]:
    kind = container_kind(rel)
    if kind is None:
        return
    ext = Path(rel).suffix.lower()
    if kind == "database" and ext in SQLITE_EXTS:
        yield from _sqlite_pieces(rel, path)
        return
    try:
        data = path.read_bytes() if path.stat().st_size <= MAX_BINARY_BYTES else b""
    except OSError:
        return
    if not data:
        return
    if ext == ".pdf":
        yield from _pdf_pieces(rel, data)
    elif ext in OFFICE_EXTS:
        yield from _zip_pieces(rel, data, 0, True, [MAX_TOTAL_BYTES])
    elif ext in ZIP_EXTS and data[:2] == b"PK":
        yield from _zip_pieces(rel, data, 0, False, [MAX_TOTAL_BYTES])
    elif kind == "binary" or ext in ZIP_EXTS:
        yield rel, _strings(data), False


def scan(rel: str, path: Path) -> Tuple[List, str]:
    """Return (findings, kind). Findings are FileErrorRecord objects with rule SECRET_IN_ARCHIVE."""
    from codeghost_core.analysis import secrets as _secrets
    from codeghost_core.analysis.universal_scanner import (
        SECRET_PATTERNS, FileErrorRecord, _PLACEHOLDER_CREDENTIAL, _redact_match,
    )
    kind = container_kind(rel) or "binary"
    found: List = []
    seen: set = set()
    for name, text, entropy in extract(rel, path):
        if not text or len(found) >= 200:
            continue
        for idx, line in enumerate(text.splitlines(), 1):
            line = line[:500]
            hits: List[Tuple[str, str, str]] = []              # (rule, message, secret text)
            for rule_id, pat, msg in SECRET_PATTERNS:
                m = pat.search(line)
                if m and rule_id == "SECRET_DB_URI_CREDENTIALS" and _PLACEHOLDER_CREDENTIAL.search(m.group(0)):
                    m = None
                if m:
                    hits.append((rule_id, msg, m.group(0)))
            if not hits:
                for h in _secrets.find_in_line(line, "config"):
                    if h.rule_id == "SECRET_HIGH_ENTROPY" and not entropy:
                        continue
                    hits.append((h.rule_id, "Hard-coded credential" if h.rule_id == "SECRET_HARDCODED_CREDENTIAL"
                                 else "A long random-looking string", h.value))
            for rule_id, msg, secret in hits:
                key = (name, rule_id, secret)
                if key in seen:
                    continue
                seen.add(key)
                shown = line.replace(secret, _redact_match(secret) if rule_id != "SECRET_HARDCODED_CREDENTIAL"
                                     and rule_id != "SECRET_HIGH_ENTROPY" else _secrets.redact(secret)).strip()[:160]
                severity = "warning" if rule_id == "SECRET_HIGH_ENTROPY" else "error"
                found.append(FileErrorRecord(
                    name, "archive-content", idx, 1, severity, "security", "SECRET_IN_ARCHIVE",
                    f"{msg} found inside {'an' if kind[0] in 'aeiou' else 'a'} {kind} ({rule_id}): the file cannot be edited in place. "
                    f"Rotate the secret, remove it from the source, and rebuild the file.",
                    shown))
    return found, kind
