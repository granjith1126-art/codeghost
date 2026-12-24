"""The investigator: gathers evidence about one finding before anyone tries to fix it."""

from __future__ import annotations

import re
import subprocess
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from codeghost_core.analysis.codegraph import CodeGraph, Func
from codeghost_core.analysis.universal_scanner import _is_test_path
from codeghost_core.gitsafe import NO_DRIVERS, git_env

ENTRY = re.compile(
    r"@\w+\.(?:route|get|post|put|delete|patch|websocket|api_route)\s*\(|@(?:api_view|csrf_exempt|login_required)\b|"      # Python web frameworks
    r"@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b|@(?:Rest)?Controller\b|@WebServlet\b|\bdo(?:Get|Post|Put|Delete)\s*\(|"     # Java
    r"\b(?:app|router|server|api)\.(?:get|post|put|delete|patch|all|use)\s*\(|\(\s*req\s*,\s*res\b|export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|DELETE)\b|"  # JS
    r"http\.ResponseWriter|\bHandleFunc\s*\(|"                                                                                  # Go
    r"\bfn\s+main\s*\(|\bint\s+main\s*\(|\bdef\s+\w+\s*\(\s*request\b")


@dataclass
class Evidence:
    function: Optional[str]
    function_lines: Optional[Tuple[int, int]]
    direct_callers: int
    transitive_callers: int
    file_dependents: int
    entry_point: bool
    reachable: str
    has_tests: bool
    last_change: Optional[str]
    exposure: str

    def to_dict(self) -> dict:
        d = asdict(self)
        d["function_lines"] = list(self.function_lines) if self.function_lines else None
        return d


def _enclosing(graph: CodeGraph, path: str, line: int) -> Optional[Func]:
    best: Optional[Func] = None
    for f in graph.functions.values():
        if f.path == path and f.line <= line <= f.end and (best is None or (f.end - f.line) < (best.end - best.line)):
            best = f
    return best


def entry_points(graph: CodeGraph, sources: Dict[str, List[str]]) -> Set[str]:
    out: Set[str] = set()
    for f in graph.functions.values():
        lines = sources.get(f.path)
        if not lines:
            continue
        window = "\n".join(lines[max(0, f.line - 5):min(len(lines), f.line + 1)])
        if ENTRY.search(window) or (f.name == "main" and f.path.endswith((".go", ".rs", ".c", ".cc", ".cpp"))):
            out.add(f.id)
    return out


def _reach(graph: CodeGraph, starts: Set[str], high_only: bool) -> Set[str]:
    seen, queue = set(starts), deque(starts)
    while queue:
        cur = queue.popleft()
        for nxt, conf in graph.call_edges.get(cur, {}).items():
            if (not high_only or conf == "high") and nxt not in seen:
                seen.add(nxt)
                queue.append(nxt)
    return seen


class Investigator:
    def __init__(self, root: Path, graph: CodeGraph, sources: Dict[str, List[str]]):
        self.root, self.graph, self.sources = Path(root), graph, sources
        self.entries = entry_points(graph, sources)
        self._high = _reach(graph, self.entries, True)
        self._any = _reach(graph, self.entries, False)
        entry_files = {graph.functions[e].path for e in self.entries}
        self._entry_files = entry_files
        self._reach_files = set(entry_files)
        for ef in entry_files:
            self._reach_files |= graph.dependencies(ef)
        imported = {b for bs in graph.file_edges.values() for b in bs}
        self._php_pages = {p for p, l in graph.files.items() if l == "php" and p not in imported}
        self._shallow = self._is_shallow()

    def _is_shallow(self) -> bool:
        try:
            out = subprocess.run(["git", "rev-parse", "--is-shallow-repository"], cwd=self.root, capture_output=True, text=True, timeout=20,
                                 env=git_env(self.root)).stdout.strip()
            return out != "false"
        except (OSError, subprocess.SubprocessError):
            return True

    def _last_change(self, path: str, line: int) -> Optional[str]:
        if self._shallow:
            return None
        try:
            out = subprocess.run(["git", "log", *NO_DRIVERS, "-1", "--format=%cr by %an", "-L", f"{line},{line}:{path}", "--no-patch"], cwd=self.root,
                                 capture_output=True, text=True, timeout=30, env=git_env(self.root)).stdout.strip()
            return out or None
        except (OSError, subprocess.SubprocessError):
            return None

    def _has_tests(self, path: str) -> bool:
        stem = Path(path).stem.lower()
        tests = [p for p in self.graph.files if _is_test_path(p)]
        if any(stem and stem in Path(t).stem.lower() for t in tests):
            return True
        return any(_is_test_path(d) for d in self.graph.dependents(path))

    def investigate(self, finding: dict, with_history: bool = True) -> Evidence:
        path, line, sev = finding["file_path"], int(finding["line"]), finding.get("severity", "warning")
        fn = _enclosing(self.graph, path, line)
        callers = self.graph.callers(fn.id, depth=3) if fn else set()
        direct = {c for c, ts in self.graph.call_edges.items() if fn and fn.id in ts}
        deps = len(self.graph.dependents(path))
        if fn is not None:
            if fn.id in self.entries:
                reach, entry = "this function is itself a request handler or program entry point", True
            elif fn.id in self._high:
                reach, entry = "reachable from an entry point through direct calls", False
            elif fn.id in self._any:
                reach, entry = "reachable from an entry point only through guessed calls (name matches)", False
            else:
                reach, entry = "no call path from an entry point was found (may still be called dynamically)", False
        elif path in self._php_pages:
            reach, entry = "a PHP page that is requested directly (nothing includes it)", True
        elif path in self._reach_files:
            reach, entry = "file is imported by code that contains an entry point", False
        else:
            reach, entry = "not inside a function; no path from an entry point was found", False
        strong = entry or reach.startswith("reachable from an entry point through direct")
        weak = reach.startswith("reachable from an entry point only") or reach.startswith("file is imported")
        exposure = "high" if strong and sev == "error" else "medium" if (strong or (weak and sev == "error")) else "low"
        return Evidence(fn.qualname if fn else None, (fn.line, fn.end) if fn else None, len(direct), len(callers), deps, entry, reach,
                        self._has_tests(path), self._last_change(path, line) if with_history else None, exposure)
