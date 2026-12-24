"""Fast function-level history mining for risk model v2.

Walks every non-merge commit of a Git repository ONCE (a single ``git log -p``
stream plus a ``git cat-file --batch`` process for file contents) and turns it
into function-level change events:

    ChangeEvent(epoch, author, file, function, lines, is_fix, sha)

A change is attributed to the function(s) whose line span in the PARENT
version of the file contains the changed lines. ``is_fix`` comes from the
existing commit-message ``BugDetector``.

Only Python source is mined; test, docs and example files are skipped so the
model predicts bugs in product code, not churn in tests.
"""

from __future__ import annotations

import ast
import bisect
import logging
import re
import subprocess
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

from codeghost_core.gitsafe import NO_DRIVERS, git_env
from codeghost_core.history.bug_detector import BugDetector
from codeghost_core.models.schemas import BugFixClassification

logger = logging.getLogger(__name__)

RECORD_SEP = "\x1e"
FIELD_SEP = "\x1f"
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
SKIP_PARTS = {"test", "tests", "testing", "testsuite", "docs", "doc", "examples", "example", "benchmarks", "scripts"}


def identity_path(path: str) -> str:
    """Stable path for function identity across a move into ``src/`` layout."""
    return path[4:] if path.startswith("src/") else path


def is_product_python_file(path: str) -> bool:
    """True for .py files that are not tests, docs, examples or setup scripts."""
    if not path.endswith(".py"):
        return False
    p = Path(path)
    if any(part.lower() in SKIP_PARTS for part in p.parts[:-1]):
        return False
    name = p.name.lower()
    if name.startswith("test_") or name.endswith("_test.py") or name in {"conftest.py", "setup.py", "noxfile.py"}:
        return False
    return True


@dataclass(frozen=True)
class FunctionSpan:
    qualname: str
    start: int
    end: int
    code: str


@dataclass(frozen=True)
class ChangeEvent:
    epoch: float
    author: str
    file_path: str
    function: str
    lines: int
    is_fix: bool
    sha: str


def extract_function_spans(source: str) -> List[FunctionSpan]:
    """Top-level functions and class methods with their line spans.

    Nested functions are folded into their enclosing function, so a change
    inside a closure counts against the function a developer would name.
    Returns [] for files that do not parse (e.g. Python 2 code in old history).
    """
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # old history has invalid escapes etc.
            tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return []
    lines = source.splitlines()
    spans: List[FunctionSpan] = []

    def add(node: ast.AST, qualname: str) -> None:
        start = min([node.lineno] + [d.lineno for d in getattr(node, "decorator_list", [])])
        end = getattr(node, "end_lineno", None) or node.lineno
        spans.append(FunctionSpan(qualname, start, end, "\n".join(lines[start - 1 : end])))

    def visit(body: List[ast.stmt], prefix: str) -> None:
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                add(node, f"{prefix}{node.name}")
            elif isinstance(node, ast.ClassDef):
                visit(node.body, f"{prefix}{node.name}.")

    visit(tree.body, "")
    spans.sort(key=lambda s: s.start)
    return spans


def functions_touching(spans: List[FunctionSpan], ranges: List[Tuple[int, int]]) -> Dict[str, int]:
    """Map changed old-side line ranges [start, end] to {function: lines_touched}."""
    # Spans never overlap (nested defs are folded in), so with spans sorted by
    # start their ends are sorted too: walk back from the last span starting
    # at or before ``hi`` until spans end before ``lo``.
    if not spans:
        return {}
    starts = [s.start for s in spans]
    touched: Dict[str, int] = {}
    for lo, hi in ranges:
        i = bisect.bisect_right(starts, hi) - 1
        while i >= 0 and spans[i].end >= lo:
            s = spans[i]
            overlap = min(hi, s.end) - max(lo, s.start) + 1
            if overlap > 0:
                touched[s.qualname] = touched.get(s.qualname, 0) + overlap
            i -= 1
    return touched


class GitBlobReader:
    """Reads file contents at any revision through one ``git cat-file --batch`` process."""

    def __init__(self, repo: Path):
        self._proc = subprocess.Popen(
            ["git", "-C", str(repo), "cat-file", "--batch"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            env=git_env(repo),
        )

    def read(self, rev: str, path: str) -> Optional[str]:
        assert self._proc.stdin and self._proc.stdout
        self._proc.stdin.write(f"{rev}:{path}\n".encode())
        self._proc.stdin.flush()
        header = self._proc.stdout.readline().decode().split()
        if len(header) < 3 or header[1] != "blob":
            return None
        size = int(header[2])
        data = self._proc.stdout.read(size + 1)[:-1]
        return data.decode("utf-8", errors="replace")

    def close(self) -> None:
        if self._proc.stdin:
            self._proc.stdin.close()
        self._proc.wait(timeout=30)

    def __enter__(self) -> "GitBlobReader":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, errors="replace", env=git_env(repo)
    ).stdout


def _iter_commit_patches(repo: Path) -> Iterator[Tuple[str, str, float, str, str, Dict[str, List[Tuple[int, int]]]]]:
    """Yield (sha, parent, epoch, author, message, {path: old-side ranges}) oldest first."""
    fmt = f"{RECORD_SEP}%H{FIELD_SEP}%P{FIELD_SEP}%at{FIELD_SEP}%ae{FIELD_SEP}%B{FIELD_SEP}"
    proc = subprocess.Popen(
        ["git", "-C", str(repo), "log", *NO_DRIVERS, "--no-merges", "--reverse", "--no-renames",
         "--diff-filter=M", "-p", "--unified=0", f"--format={fmt}", "--", "*.py"],
        stdout=subprocess.PIPE,
        text=True,
        errors="replace",
        env=git_env(repo),
    )
    assert proc.stdout
    buf: List[str] = []

    def flush(record: str):
        header, _, patch = record.rpartition(FIELD_SEP)
        parts = header.split(FIELD_SEP)
        if len(parts) < 5:
            return None
        sha, parents, at, author = parts[0], parts[1].split(), parts[2], parts[3]
        message = FIELD_SEP.join(parts[4:])
        if not parents:
            return None
        files: Dict[str, List[Tuple[int, int]]] = {}
        current: Optional[str] = None
        for line in patch.splitlines():
            if line.startswith("--- a/"):
                current = line[6:]
            elif line.startswith("--- "):
                current = None
            elif current and line.startswith("@@"):
                m = HUNK_RE.match(line)
                if m:
                    start = int(m.group(1))
                    count = int(m.group(2)) if m.group(2) is not None else 1
                    # Pure insertion: attribute to the line it follows.
                    lo, hi = (start, start + count - 1) if count > 0 else (max(start, 1), max(start, 1))
                    files.setdefault(current, []).append((lo, hi))
        return sha, parents[0], float(at), author.lower(), message, files

    for chunk in proc.stdout:
        if RECORD_SEP in chunk:
            pieces = chunk.split(RECORD_SEP)
            buf.append(pieces[0])
            for piece in pieces[1:]:
                if buf and "".join(buf).strip():
                    out = flush("".join(buf))
                    if out:
                        yield out
                buf = [piece]
        else:
            buf.append(chunk)
    if buf and "".join(buf).strip():
        out = flush("".join(buf))
        if out:
            yield out
    proc.wait()


def mine_change_events(repo: Path, detector: Optional[BugDetector] = None) -> List[ChangeEvent]:
    """Mine function-level change events for every non-merge commit, oldest first."""
    repo = Path(repo)
    detector = detector or BugDetector()
    events: List[ChangeEvent] = []
    span_cache: Dict[Tuple[str, str], List[FunctionSpan]] = {}
    with GitBlobReader(repo) as blobs:
        for sha, parent, epoch, author, message, files in _iter_commit_patches(repo):
            is_fix = detector.analyze(message).classification == BugFixClassification.BUG_FIX_CANDIDATE
            for path, ranges in files.items():
                if not is_product_python_file(path):
                    continue
                key = (parent, path)
                spans = span_cache.get(key)
                if spans is None:
                    source = blobs.read(parent, path)
                    spans = extract_function_spans(source) if source is not None else []
                    if len(span_cache) > 4096:
                        span_cache.clear()
                    span_cache[key] = spans
                for fn, n in functions_touching(spans, ranges).items():
                    events.append(ChangeEvent(epoch, author, identity_path(path), fn, n, is_fix, sha))
    logger.info("Mined %d function change events from %s", len(events), repo)
    return events


def commit_timeline(repo: Path, ref: str = "HEAD") -> List[Tuple[str, float]]:
    """(sha, commit epoch) along the first-parent history of ``ref``, oldest first."""
    out = _git(Path(repo), "log", "--first-parent", "--reverse", "--format=%H %ct", ref)
    timeline = []
    for line in out.splitlines():
        sha, ts = line.split()
        timeline.append((sha, float(ts)))
    return timeline


def snapshot_functions(repo: Path, sha: str, blobs: GitBlobReader) -> List[Tuple[str, FunctionSpan]]:
    """All (file, function) pairs in product Python files at commit ``sha``."""
    out = _git(Path(repo), "ls-tree", "-r", "--name-only", sha)
    result: List[Tuple[str, FunctionSpan]] = []
    for path in out.splitlines():
        if not is_product_python_file(path):
            continue
        source = blobs.read(sha, path)
        if source is None:
            continue
        for span in extract_function_spans(source):
            result.append((path, span))
    return result
