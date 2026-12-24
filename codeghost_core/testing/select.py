"""Pick the tests a change can affect.

Two kinds of evidence, reported separately so the reader can judge them:

* ``import``: the test file imports (directly or through other files) a changed file, using the code graph.
* ``name``: the test file is named after the changed file (``test_x.py``, ``x.test.ts``, ``XTest.java``, ``x_test.go``) or
  sits next to it. This catches tests that reach the code through a framework instead of an import.

A test is a *candidate*, not a proof: dynamic imports, plugins and reflection are invisible here. Running the whole suite stays the
safe choice before a release.
"""
from __future__ import annotations

import ast
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Dict, Iterable, List, Optional, Set

from codeghost_core.analysis.codegraph import CodeGraph, build_graph
from codeghost_core.analysis.universal_scanner import _is_test_path
from codeghost_core.gitsafe import NO_DRIVERS, git_env

TEST_NAME = re.compile(r"(^test_.+\.py$|.+_test\.py$|.+\.(test|spec)\.[jt]sx?$|.+_test\.go$|.+Tests?\.java$|^Test.+\.java$|.+_test\.rs$|.+Test\.php$)")


def is_test_file(rel: str) -> bool:
    return bool(TEST_NAME.match(PurePosixPath(rel).name)) or _is_test_path(rel)


def pytest_testpaths(repo: Path) -> List[str]:
    """The folders pytest is configured to collect (`testpaths`), or [] when none is configured."""
    repo = Path(repo)
    try:
        try:
            import tomllib
        except ModuleNotFoundError:
            import tomli as tomllib
        data = tomllib.loads((repo / "pyproject.toml").read_text(encoding="utf-8"))
        tp = data.get("tool", {}).get("pytest", {}).get("ini_options", {}).get("testpaths")
        if tp:
            return [tp] if isinstance(tp, str) else [str(x) for x in tp]
    except (OSError, ValueError, ImportError):
        pass
    import configparser
    for name, section in (("pytest.ini", "pytest"), ("tox.ini", "pytest"), ("setup.cfg", "tool:pytest")):
        cp = configparser.ConfigParser()
        try:
            cp.read(repo / name, encoding="utf-8")
        except (configparser.Error, OSError):
            continue
        if cp.has_option(section, "testpaths"):
            return cp.get(section, "testpaths").split()
    return []


def runnable(rel: str) -> bool:
    """False for Python files that pytest would not collect by name (conftest.py, helpers, typing examples)."""
    if not rel.endswith(".py"):
        return True
    name = PurePosixPath(rel).name
    return bool(re.match(r"test_.*\.py$|.*_test\.py$", name))


def _stem(name: str) -> str:
    base = PurePosixPath(name).name
    base = re.sub(r"\.(test|spec)(?=\.)", "", base)
    base = re.sub(r"\.[^.]+$", "", base)
    base = re.sub(r"^test_|_test$|Tests?$|^Test(?=[A-Z])", "", base)
    return base.lower().replace("-", "_")



def import_distances(graph: CodeGraph, path: str) -> Dict[str, int]:
    """How many import hops each dependent of ``path`` is away (1 = imports it directly)."""
    rev = graph.reverse_files()
    dist: Dict[str, int] = {}
    frontier, d = [path], 0
    while frontier:
        d += 1
        nxt: List[str] = []
        for f in frontier:
            for x in rev.get(f, ()):
                if x != path and x not in dist:
                    dist[x] = d
                    nxt.append(x)
        frontier = nxt
    return dist


def changed_line_ranges(repo: Path, base: str) -> Dict[str, List[range]]:
    """Per file, the line numbers (new side) that differ from ``base``. Empty dict when git cannot say."""
    try:
        out = subprocess.run(["git", "diff", *NO_DRIVERS, "-U0", "--diff-filter=ACMR", base], cwd=str(repo), capture_output=True, text=True,
                             check=True, timeout=60, env=git_env(repo)).stdout
    except Exception:
        return {}
    ranges: Dict[str, List[range]] = {}
    cur = None
    for line in out.splitlines():
        if line.startswith("+++ b/"):
            cur = line[6:]
        elif line.startswith("@@") and cur:
            m = re.match(r"@@ -\S+ \+(\d+)(?:,(\d+))? @@", line)
            if m:
                start, n = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
                ranges.setdefault(cur, []).append(range(start, start + max(n, 1)))
    return ranges


def changed_symbols(source: str, lines: Iterable[int]) -> Optional[Set[str]]:
    """Names of the Python functions, methods and classes that contain the given lines.

    ``None`` means "cannot tell" (syntax error, or a line outside any definition such as a module-level edit, an import or a
    constant): the caller then falls back to file-level evidence instead of guessing.
    """
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return None
    spans = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            spans.append((node.lineno - len(node.decorator_list), getattr(node, "end_lineno", node.lineno), node.name))
    names: Set[str] = set()
    for ln in lines:
        inside = [sp for sp in spans if sp[0] <= ln <= sp[1]]
        if not inside:
            return None
        names.add(min(inside, key=lambda sp: sp[1] - sp[0])[2])          # the innermost definition holds the change
    return names


@dataclass
class Selection:
    changed: List[str]
    tests: List[Dict] = field(default_factory=list)          # {"path", "why": ["import"|"name"], "via": changed file}
    untested: List[Dict] = field(default_factory=list)       # changed source files with no candidate test
    changed_tests: List[str] = field(default_factory=list)   # changed files that are tests themselves (always run)
    ignored: List[str] = field(default_factory=list)         # changed files that are not source code
    focus: bool = False                                      # True: paths()/commands() list only the focused tests
    top: Optional[int] = None                                # a budget: paths()/commands() list only the N best-ranked tests

    def paths(self) -> List[str]:
        """Tests worth running, best first. Support files that live in a tests folder (conftest.py, typing/ examples, helpers) are
        not listed: pytest collects them when named explicitly and they can fail at import, which is not a test result."""
        paths = [t["path"] for t in self.tests if (not self.focus or t.get("focused")) and runnable(t["path"])]
        return paths[:self.top] if self.top else paths

    def commands(self) -> Dict[str, str]:
        """Commands a person can run, per language. Only suggestions; nothing is executed."""
        py = [p for p in self.paths() if p.endswith(".py")]
        js = [p for p in self.paths() if re.search(r"\.[jt]sx?$", p)]
        go = sorted({str(PurePosixPath(p).parent) or "." for p in self.paths() if p.endswith("_test.go")})
        java = sorted({PurePosixPath(p).stem for p in self.paths() if p.endswith(".java")})
        out: Dict[str, str] = {}
        if py:
            out["python"] = "python -m pytest " + " ".join(py)
        if js:
            out["javascript"] = "npx jest --findRelatedTests " + " ".join(self.changed_sources()) if self.changed_sources() else "npx jest " + " ".join(js)
        if go:
            out["go"] = "go test " + " ".join("./" + d if d != "." else "." for d in go)
        if java:
            out["java"] = "mvn test -Dtest=" + ",".join(java)
        return out

    def changed_sources(self) -> List[str]:
        return [c for c in self.changed if re.search(r"\.[jt]sx?$", c) and not is_test_file(c)]

    def to_dict(self) -> dict:
        return {"changed": self.changed, "tests": self.tests, "untested": self.untested, "changed_tests": self.changed_tests,
                "ignored": self.ignored, "commands": self.commands(), "focus": self.focus, "top": self.top,
                "focused_count": sum(1 for t in self.tests if t.get("focused")), "all_affected_count": len(self.tests)}


def changed_files(repo: Path, base: str) -> List[str]:
    """Files that differ between ``base`` and the working tree, as repository-relative posix paths."""
    def git(*a: str) -> str:
        return subprocess.run(["git", *a], cwd=str(repo), capture_output=True, text=True, check=True, timeout=60,
                              env=git_env(repo)).stdout
    names = set(git("diff", "--name-only", "--diff-filter=ACMR", base).split("\n"))
    names |= set(git("ls-files", "--others", "--exclude-standard").split("\n"))
    return sorted(n.strip() for n in names if n.strip())


def symbols_for_changes(repo: Path, base: str, changed: Iterable[str]) -> Dict[str, Set[str]]:
    """{file: names of the Python definitions the change touched}; files where that cannot be told are left out."""
    ranges = changed_line_ranges(repo, base)
    out: Dict[str, Set[str]] = {}
    for f in changed:
        if f.endswith(".py") and f in ranges:
            try:
                src = (Path(repo) / f).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            names = changed_symbols(src, [n for r in ranges[f] for n in r])
            if names:
                out[f] = names
    return out


def select_tests(repo: Path, changed: Iterable[str], graph: Optional[CodeGraph] = None, *,
                 symbols: Optional[Dict[str, Set[str]]] = None, focus: bool = False, top: Optional[int] = None) -> Selection:
    """Candidate tests for ``changed``.

    Every test that can reach a changed file is listed (``tiers`` below say how strong the evidence is); ``focused`` marks the
    short list worth running first:

    * ``symbol``      the test reaches the file AND mentions a function/class that the change touched (needs ``symbols``)
    * ``direct``      the test imports the file itself, or is named after it
    * ``transitive``  the test only reaches the file through other files (``distance`` = import hops)

    Focused = the strongest tier that has any test for that changed file (symbol, else direct, else the nearest transitive).
    In a tightly coupled project almost every test is transitive through the package root, so the full list can be nearly the
    whole suite; the focused list is what a person runs before pushing, and the full list is for a final run.
    """
    repo = Path(repo)
    graph = graph or build_graph(repo)
    symbols = symbols or {}
    changed = sorted({c.replace("\\", "/") for c in changed})
    sel = Selection(changed=changed, focus=focus, top=top)
    test_files = {f for f in graph.files if is_test_file(f)}
    roots = [r.strip("/").replace("\\", "/") for r in pytest_testpaths(repo)]
    if roots:      # `pytest` collects only these folders; example projects with their own tests would fail when named explicitly
        test_files = {f for f in test_files if not f.endswith(".py") or any(f == r or f.startswith(r + "/") for r in roots)}
    by_stem: Dict[str, List[str]] = {}
    for t in test_files:
        by_stem.setdefault(_stem(t), []).append(t)
    found: Dict[str, Dict] = {}
    text_cache: Dict[str, str] = {}

    def text_of(rel: str) -> str:
        if rel not in text_cache:
            try:
                text_cache[rel] = (repo / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                text_cache[rel] = ""
        return text_cache[rel]

    def add(test: str, why: str, via: str, tier: str = "", distance: int = 0, focused: bool = False) -> None:
        e = found.setdefault(test, {"path": test, "why": [], "via": [], "tier": tier, "distance": distance, "focused": False})
        if why not in e["why"]:
            e["why"].append(why)
        if via not in e["via"]:
            e["via"].append(via)
        rank = {"changed": 0, "symbol": 1, "direct": 2, "transitive": 3, "": 4}
        if rank.get(tier, 4) < rank.get(e["tier"], 4):
            e["tier"] = tier
        if distance and (not e["distance"] or distance < e["distance"]):
            e["distance"] = distance
        e["focused"] = e["focused"] or focused

    for c in changed:
        if c in test_files:
            sel.changed_tests.append(c)
            add(c, "changed", c, tier="changed", focused=True)
            continue
        if c not in graph.files:
            sel.ignored.append(c)
            continue
        dist = import_distances(graph, c)
        reach = {t: d for t, d in dist.items() if t in test_files}
        named = set(by_stem.get(_stem(c), ()))
        direct = {t for t, d in reach.items() if d == 1} | named
        syms = symbols.get(c)
        mention: Set[str] = set()
        if syms:
            pat = re.compile(r"\b(?:" + "|".join(re.escape(x) for x in sorted(syms)) + r")\b")
            mention = {t for t in set(reach) | named if pat.search(text_of(t))}
        if not (reach or named):
            sel.untested.append({"path": c, "dependents": len(graph.dependents(c))})
            continue
        if mention:
            winners, label = mention, "symbol"
        elif direct:
            winners, label = direct, "direct"
        else:
            nearest = min(reach.values())
            winners, label = {t for t, d in reach.items() if d == nearest}, "transitive"
        for t in set(reach) | named:
            d = reach.get(t, 0)
            tier = "symbol" if t in mention else ("direct" if t in direct else "transitive")
            if t in reach:
                add(t, "import", c, tier=tier, distance=d, focused=(t in winners))
            if t in named:
                add(t, "name", c, tier=tier, distance=d, focused=(t in winners))
    tier_rank = {"changed": 0, "symbol": 1, "direct": 2, "transitive": 3, "": 4}
    sel.tests = sorted(found.values(), key=lambda e: (("changed" not in e["why"]), not e["focused"], tier_rank.get(e["tier"], 4),
                                                       e["distance"] or 99, ("import" not in e["why"]), e["path"]))
    sel.untested.sort(key=lambda e: (-e["dependents"], e["path"]))
    return sel


def untested_files(repo: Path, graph: Optional[CodeGraph] = None, top: int = 20) -> List[Dict]:
    """Source files no test imports (even indirectly) and none is named after, ranked by how many files depend on them."""
    graph = graph or build_graph(Path(repo))
    test_files = {f for f in graph.files if is_test_file(f)}
    covered_stems = {_stem(t) for t in test_files}
    out = []
    for f in graph.files:
        if f in test_files or PurePosixPath(f).name in ("__init__.py", "setup.py", "conftest.py"):
            continue
        if any(d in test_files for d in graph.dependents(f)) or _stem(f) in covered_stems:
            continue
        out.append({"path": f, "dependents": len(graph.dependents(f)), "functions": sum(1 for fn in graph.functions.values() if fn.path == f)})
    out.sort(key=lambda e: (-e["dependents"], -e["functions"], e["path"]))
    return out[:top]
