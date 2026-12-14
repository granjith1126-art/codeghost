"""Turn a heal run into something the user can commit: a unified patch and the whole corrected repository as a zip.

Both are built from the pristine repository plus the final file contents the fixer produced, so they never include
build output or half-applied changes.
"""

from __future__ import annotations

import difflib
import io
import json
import subprocess
import tarfile
import zipfile
from pathlib import Path
from typing import Dict

SKIP_PARTS = {".git", "__pycache__"}


def _lines(text: str):
    return text.splitlines(keepends=True)


def _git_bytes(repo: Path, *args: str):
    try:
        proc = subprocess.run(["git", "-c", "core.autocrlf=false", "-C", str(repo), *args], capture_output=True, timeout=120)
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout if proc.returncode == 0 else None


def original_text(repo: Path, rel: str, rev: str = "HEAD") -> str:
    """File content exactly as committed (a Windows checkout may have converted it to CRLF), else the working copy."""
    blob = _git_bytes(repo, "show", f"{rev}:{rel}") if (Path(repo) / ".git").exists() else None
    if blob is None:
        path = Path(repo) / rel
        blob = path.read_bytes() if path.is_file() else b""
    return blob.decode("utf-8", errors="replace")


def match_eol(old: str, new: str) -> str:
    """Give ``new`` the line-ending style of ``old`` so the diff only shows real changes and applies on any OS."""
    crlf, lf = old.count("\r\n"), old.count("\n") - old.count("\r\n")
    flat = new.replace("\r\n", "\n")
    return flat.replace("\n", "\r\n") if crlf > lf else flat


def normalize_changes(repo: Path, changed: Dict[str, str], rev: str = "HEAD") -> Dict[str, str]:
    return {rel: match_eol(original_text(repo, rel, rev), text) for rel, text in changed.items()}


def build_patch(repo: Path, changed: Dict[str, str], rev: str = "HEAD") -> str:
    """``git apply`` / ``patch -p1`` compatible diff of ``changed`` (rel path -> new text) against the committed files."""
    out = []
    for rel in sorted(changed):
        old = original_text(repo, rel, rev)
        diff = list(difflib.unified_diff(_lines(old), _lines(match_eol(old, changed[rel])), f"a/{rel}", f"b/{rel}"))
        if not diff:
            continue
        out.append(f"diff --git a/{rel} b/{rel}\n")
        for line in diff:
            out.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
    return "".join(out)


def save_fix(fixed_dir: Path, repo: Path, changed: Dict[str, str], rev: str = "HEAD") -> int:
    """Persist the final contents next to the scan so downloads still work after a restart. Returns files changed."""
    fixed_dir = Path(fixed_dir)
    fixed_dir.mkdir(parents=True, exist_ok=True)
    changed = normalize_changes(repo, changed, rev)
    patch = build_patch(repo, changed, rev)
    (fixed_dir / "codeghost-fixes.patch").write_bytes(patch.encode("utf-8"))
    (fixed_dir / "files.json").write_text(json.dumps({"rev": rev, "files": changed}), encoding="utf-8")
    return len(changed)


def load_fix(fixed_dir: Path) -> Dict[str, str]:
    return load_fix_meta(fixed_dir)[1]


def load_fix_meta(fixed_dir: Path):
    """(rev, {path: new text}). Older saves held a bare {path: text} map."""
    path = Path(fixed_dir) / "files.json"
    if not path.is_file():
        return "HEAD", {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return (data["rev"], data["files"]) if "files" in data and "rev" in data else ("HEAD", data)


def _pristine_members(repo: Path, rev: str = "HEAD"):
    """(relative path, bytes) for every tracked file at ``rev`` exactly as committed, or every file on disk when there is no git history."""
    repo = Path(repo)
    if (repo / ".git").exists():
        tar_bytes = _git_bytes(repo, "archive", "--format=tar", rev)
        if tar_bytes is not None:
            with tarfile.open(fileobj=io.BytesIO(tar_bytes)) as tar:
                for m in tar:
                    if m.isfile():
                        yield m.name, tar.extractfile(m).read()
            return
        names = _git_bytes(repo, "ls-tree", "-r", "-z", "--name-only", rev)      # archive unavailable: read blobs one by one
        if names is not None:
            for rel in filter(None, names.decode("utf-8", errors="replace").split("\0")):
                blob = _git_bytes(repo, "show", f"{rev}:{rel}")
                if blob is not None:
                    yield rel, blob
            return
    for p in sorted(repo.rglob("*")):
        rel = p.relative_to(repo)
        if p.is_file() and not SKIP_PARTS.intersection(rel.parts):
            yield rel.as_posix(), p.read_bytes()


def write_fixed_zip(repo: Path, changed: Dict[str, str], dest: Path, top: str, rev: str = "HEAD") -> int:
    """Zip of the repository with ``changed`` applied, under one top-level folder ``top``. Returns files written."""
    seen, count = set(), 0
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
        for rel, data in _pristine_members(repo, rev):
            if SKIP_PARTS.intersection(Path(rel).parts):
                continue
            if rel in changed:
                data = changed[rel].encode("utf-8")
            seen.add(rel)
            z.writestr(f"{top}/{rel}", data)
            count += 1
        for rel, text in changed.items():
            if rel not in seen:
                z.writestr(f"{top}/{rel}", text.encode("utf-8"))
                count += 1
    return count
