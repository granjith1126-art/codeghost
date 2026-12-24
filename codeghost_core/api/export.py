"""Turn a heal run into something the user can commit: a unified patch and the whole corrected repository as a zip.

Both are built from the pristine repository plus the final file contents the fixer produced, so they never include
build output or half-applied changes.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import shutil
import stat
import subprocess
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Set, Tuple

from codeghost_core.gitsafe import git_env

SKIP_PARTS = {".git", "__pycache__"}


def _lines(text: str):
    return text.splitlines(keepends=True)


def _git_bytes(repo: Path, *args: str):
    try:
        proc = subprocess.run(["git", "-c", "core.autocrlf=false", "-C", str(repo), *args], capture_output=True, timeout=120, env=git_env(repo))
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


# ---------------------------------------------------------------------------------------------- the whole repository
FILE, EXECUTABLE, LINK, SUBMODULE, FOLDER = "file", "executable", "link", "submodule", "folder"
_GIT_MODES = {"100644": FILE, "100664": FILE, "100755": EXECUTABLE, "120000": LINK, "160000": SUBMODULE}
_ZIP_MODES = {FILE: stat.S_IFREG | 0o644, EXECUTABLE: stat.S_IFREG | 0o755, LINK: stat.S_IFLNK | 0o777}


@dataclass(frozen=True)
class Entry:
    """One thing in the repository. ``data`` is the file's bytes, or the target of a link."""
    path: str
    kind: str
    data: bytes = b""


@dataclass
class Delivery:
    """What the corrected copy holds, compared with the repository it was made from."""
    complete: bool = False                                  # everything that is part of the repository is there, byte for byte
    files: int = 0
    links: int = 0
    empty_folders: int = 0
    changed: List[str] = field(default_factory=list)        # the only files whose content differs from the original
    left_out: List[Dict[str, str]] = field(default_factory=list)     # [{path, reason}] not part of the repository, so not copied
    problems: List[str] = field(default_factory=list)       # anything lost or altered by mistake; empty when complete

    def to_dict(self) -> Dict:
        return dict(self.__dict__)


def _tracked(repo: Path, rev: str) -> Optional[List[Tuple[str, str, str]]]:
    """[(path, kind, object id)] of the commit, or None without git history. Not ``git archive``: that one leaves out
    whatever .gitattributes marks export-ignore."""
    raw = _git_bytes(repo, "ls-tree", "-r", "-z", "--full-tree", rev) if (repo / ".git").exists() else None
    if raw is None:
        return None
    out = []
    for row in filter(None, raw.split(b"\0")):
        meta, _, name = row.partition(b"\t")
        mode, _, oid = meta.decode("ascii").split()[:3]
        out.append((os.fsdecode(name), _GIT_MODES.get(mode, FILE), oid))
    return out


def _blobs(repo: Path, oids: List[str]) -> Iterator[bytes]:
    """The contents of many git objects, in order, from one git process."""
    if not oids:
        return
    proc = subprocess.Popen(["git", "-C", str(repo), "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, env=git_env(repo))
    try:
        for oid in oids:                                    # one at a time: writing them all first can fill both pipes
            proc.stdin.write(oid.encode("ascii") + b"\n")
            proc.stdin.flush()
            head = proc.stdout.readline().split()
            if len(head) != 3:
                raise OSError(f"git object {oid} could not be read")
            data = proc.stdout.read(int(head[2]))
            proc.stdout.read(1)
            yield data
    finally:
        proc.stdin.close()
        proc.stdout.close()
        proc.wait()


def _disk_entry(root: Path, rel: str, kind: Optional[str] = None) -> Optional[Entry]:
    """``kind`` is what git recorded, and wins: some file systems report every file as executable, or have no links."""
    path = root / rel
    try:
        if path.is_symlink():
            return Entry(rel, LINK, os.fsencode(os.readlink(path)))
        if path.is_file():
            kind = kind or (EXECUTABLE if os.name != "nt" and path.stat().st_mode & 0o100 else FILE)
            return Entry(rel, kind, path.read_bytes())
    except OSError:
        pass
    return None


def _walk_plain(root: Path, prefix: str = "") -> Iterator[Entry]:
    """Every file and link under a folder that has no usable git data (a checked-out submodule keeps its own ignore rules)."""
    base = root / prefix if prefix else root
    names = _git_bytes(base, "ls-files", "-z", "--cached", "--others", "--exclude-standard") if (base / ".git").exists() else None
    if names is not None:
        rels = [os.fsdecode(n) for n in names.split(b"\0") if n]
    else:
        rels = []
        for here, dirs, files in os.walk(base):
            linked = [d for d in dirs if os.path.islink(os.path.join(here, d))]
            dirs[:] = sorted(d for d in dirs if d not in SKIP_PARTS and d not in linked)
            rels += [Path(here, f).relative_to(base).as_posix() for f in sorted(files + linked) if f != ".git"]
    for rel in sorted(set(rels)):
        full = f"{prefix}/{rel}" if prefix else rel
        if (root / full).is_dir() and not (root / full).is_symlink():      # a submodule inside a submodule
            yield from _walk_plain(root, full.rstrip("/"))
            continue
        entry = _disk_entry(root, full)
        if entry:
            yield entry


def _empty_folders(repo: Path) -> List[str]:
    """Folders git cannot record. Ones the ignore rules cover are not part of the repository."""
    found = []
    for here, dirs, files in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in SKIP_PARTS]
        if not files and not os.listdir(here) and Path(here) != repo:
            found.append(Path(here).relative_to(repo).as_posix())
    if not found or not (repo / ".git").exists():
        return sorted(found)
    try:
        proc = subprocess.run(["git", "-C", str(repo), "check-ignore", "-z", "--stdin"], input=b"\0".join(os.fsencode(f + "/") for f in found),
                              capture_output=True, timeout=120, env=git_env(repo))
        ignored = {os.fsdecode(x).rstrip("/") for x in proc.stdout.split(b"\0") if x}
    except (OSError, subprocess.SubprocessError):
        ignored = set()
    return sorted(set(found) - ignored)


def repository_entries(repo: Path, rev: str = "HEAD", from_disk: bool = False) -> Iterator[Entry]:
    """Everything that belongs to the repository: files with their executable bit, links as links, submodule contents that
    are present, and empty folders.

    ``from_disk`` is for a folder on this machine: contents are then exactly the user's bytes, where git may store
    something else (converted line endings, a large-file pointer). Without it, contents are exactly what was committed."""
    repo = Path(repo)
    tracked = _tracked(repo, rev)
    if tracked is None:
        yield from _walk_plain(repo)
    else:
        blobs = _blobs(repo, [oid for _, kind, oid in tracked if kind != SUBMODULE])
        try:
            for rel, kind, _ in tracked:
                if kind == SUBMODULE:
                    inside = list(_walk_plain(repo, rel)) if (repo / rel).is_dir() else []
                    yield from inside or [Entry(rel, FOLDER)]                # not fetched: an empty folder, as git leaves it
                    continue
                data = next(blobs)
                yield (_disk_entry(repo, rel, kind) if from_disk else None) or Entry(rel, kind, data)
        finally:
            blobs.close()
    if from_disk:
        for rel in _empty_folders(repo):
            yield Entry(rel, FOLDER)


def _zip_info(name: str, kind: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name + "/" if kind == FOLDER else name, date_time=(1980, 1, 1, 0, 0, 0))
    info.create_system = 3                                                   # Unix, so the mode below is honoured everywhere
    if kind == FOLDER:
        info.external_attr = ((stat.S_IFDIR | 0o755) << 16) | 0x10
    else:
        info.external_attr = _ZIP_MODES[kind] << 16
        info.compress_type = zipfile.ZIP_DEFLATED
    return info


def _with_changes(entries: Iterator[Entry], changed: Dict[str, str]) -> Iterator[Entry]:
    """``entries`` with the fixes applied. A link is never replaced by a file."""
    seen: Set[str] = set()
    for e in entries:
        if SKIP_PARTS.intersection(Path(e.path).parts) or e.path in seen:
            continue
        seen.add(e.path)
        if e.path in changed and e.kind in (FILE, EXECUTABLE):
            text = match_eol(e.data.decode("utf-8", errors="replace"), changed[e.path])
            e = Entry(e.path, e.kind, text.encode("utf-8"))
        yield e
    for rel, text in changed.items():
        if rel not in seen:
            yield Entry(rel, FILE, text.encode("utf-8"))


def write_fixed_zip(repo: Path, changed: Dict[str, str], dest: Path, top: str, rev: str = "HEAD", from_disk: bool = False) -> int:
    """Zip of the repository with ``changed`` applied, under one top-level folder ``top``. Returns files and links written."""
    count = 0
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
        for e in _with_changes(repository_entries(repo, rev, from_disk), changed):
            try:
                z.writestr(_zip_info(f"{top}/{e.path}", e.kind), e.data)
            except UnicodeEncodeError:                                      # a name that is not UTF-8: check_delivery reports it
                continue
            count += e.kind != FOLDER
    return count


def _kind_of(info: zipfile.ZipInfo) -> str:
    mode = info.external_attr >> 16
    return FOLDER if info.is_dir() else LINK if stat.S_ISLNK(mode) else EXECUTABLE if mode & 0o100 else FILE


def extract_fixed_zip(zip_path: Path, dest: Path, top: str) -> None:
    """Unpack a ``write_fixed_zip`` archive into ``dest`` with links and executable bits (``ZipFile.extractall`` drops both).
    Links are made last, so nothing can be written through one."""
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    root, links = dest.resolve(), []
    with zipfile.ZipFile(zip_path) as z:
        for info in z.infolist():
            rel = info.filename[len(top) + 1:].rstrip("/")
            target = Path(os.path.normpath(root / rel)) if rel else root
            if root not in target.parents:                                  # never write outside the output folder
                continue
            kind = _kind_of(info)
            if kind == FOLDER:
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            if kind == LINK:
                links.append((target, z.read(info)))
                continue
            target.write_bytes(z.read(info))
            if kind == EXECUTABLE:
                target.chmod(target.stat().st_mode | 0o111)
    for target, data in links:
        if os.path.lexists(target):                                         # an archive not made by us: keep what is there
            continue
        try:
            os.symlink(os.fsdecode(data), target)
        except (OSError, NotImplementedError):                              # Windows without the privilege: what git does there
            target.write_bytes(data)


def check_delivery(repo: Path, changed: Dict[str, str], zip_path: Path, top: str, folder: Optional[Path] = None, rev: str = "HEAD",
                   from_disk: bool = False, left_out: Optional[List[Dict[str, str]]] = None) -> Delivery:
    """Read the written copy back and compare every file, link and folder with the repository it came from."""
    result = Delivery(left_out=list(left_out or []))
    expected: Dict[str, Tuple[str, str]] = {}
    for e in _with_changes(repository_entries(repo, rev, from_disk), changed):
        expected[e.path] = (e.kind, hashlib.sha256(e.data).hexdigest())
    result.files = sum(k in (FILE, EXECUTABLE) for k, _ in expected.values())
    result.links = sum(k == LINK for k, _ in expected.values())
    result.empty_folders = sum(k == FOLDER for k, _ in expected.values())
    result.changed = sorted(set(changed) & set(expected))
    with zipfile.ZipFile(zip_path) as z:
        zipped = {i.filename[len(top) + 1:].rstrip("/"): (_kind_of(i), hashlib.sha256(b"" if i.is_dir() else z.read(i)).hexdigest())
                  for i in z.infolist()}

    def compare(label: str, have: Dict[str, Tuple[str, str]]) -> None:
        for rel, want in expected.items():
            got = have.get(rel)
            if got != want:
                what = "is missing from" if got is None else "differs in"
                result.problems.append(f"{ascii(rel)[1:-1]} {what} the {label}")
        result.problems.extend(f"{ascii(rel)[1:-1]} was not in the repository but is in the {label}" for rel in sorted(set(have) - set(expected)))

    compare("zip", zipped)
    if folder is not None:
        on_disk: Dict[str, Tuple[str, str]] = {}
        for rel, (kind, _) in expected.items():
            e = _disk_entry(Path(folder), rel, kind if os.name == "nt" and kind != LINK else None)     # no executable bit on Windows
            if e is None and (Path(folder) / rel).is_dir():
                e = Entry(rel, FOLDER)
            if e is not None:
                if os.name == "nt" and kind == LINK and e.kind != LINK:
                    result.left_out.append({"path": rel, "reason": "written as a text file: this Windows account cannot create links (the zip has the link)"})
                    e = Entry(rel, LINK, e.data)
                on_disk[rel] = (e.kind, hashlib.sha256(e.data).hexdigest())
        compare("folder", on_disk)
    result.complete = not result.problems
    return result
