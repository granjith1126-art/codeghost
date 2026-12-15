"""Pick the tests a change can affect.

Two kinds of evidence, reported separately so the reader can judge them:

* ``import``: the test file imports (directly or through other files) a changed file, using the code graph.
* ``name``: the test file is named after the changed file (``test_x.py``, ``x.test.ts``, ``XTest.java``, ``x_test.go``) or
  sits next to it. This catches tests that reach the code through a framework instead of an import.

A test is a *candidate*, not a proof: dynamic imports, plugins and reflection are invisible here. Running the whole suite stays the
safe choice before a release.
"""
from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Dict, Iterable, List, Optional, Set

from backend.analysis.codegraph import CodeGraph, build_graph
from backend.analysis.universal_scanner import _is_test_path

TEST_NAME = re.compile(r"(^test_.+\.py$|.+_test\.py$|.+\.(test|spec)\.[jt]sx?$|.+_test\.go$|.+Tests?\.java$|^Test.+\.java$|.+_test\.rs$|.+Test\.php$)")


def is_test_file(rel: str) -> bool:
    return bool(TEST_NAME.match(PurePosixPath(rel).name)) or _is_test_path(rel)


def _stem(name: str) -> str:
    base = PurePosixPath(name).name
    base = re.sub(r"\.(test|spec)(?=\.)", "", base)
    base = re.sub(r"\.[^.]+$", "", base)
    base = re.sub(r"^test_|_test$|Tests?$|^Test(?=[A-Z])", "", base)
    return base.lower().replace("-", "_")


@dataclass
class Selection:
    changed: List[str]
    tests: List[Dict] = field(default_factory=list)          # {"path", "why": ["import"|"name"], "via": changed file}
    untested: List[Dict] = field(default_factory=list)       # changed source files with no candidate test
    changed_tests: List[str] = field(default_factory=list)   # changed files that are tests themselves (always run)
    ignored: List[str] = field(default_factory=list)         # changed files that are not source code

    def paths(self) -> List[str]:
        return [t["path"] for t in self.tests]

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
                "ignored": self.ignored, "commands": self.commands()}


def changed_files(repo: Path, base: str) -> List[str]:
    """Files that differ between ``base`` and the working tree, as repository-relative posix paths."""
    def git(*a: str) -> str:
        return subprocess.run(["git", *a], cwd=str(repo), capture_output=True, text=True, check=True, timeout=60).stdout
    names = set(git("diff", "--name-only", "--diff-filter=ACMR", base).split("\n"))
    names |= set(git("ls-files", "--others", "--exclude-standard").split("\n"))
    return sorted(n.strip() for n in names if n.strip())


def select_tests(repo: Path, changed: Iterable[str], graph: Optional[CodeGraph] = None) -> Selection:
    repo = Path(repo)
    graph = graph or build_graph(repo)
    changed = sorted({c.replace("\\", "/") for c in changed})
    sel = Selection(changed=changed)
    test_files = {f for f in graph.files if is_test_file(f)}
    by_stem: Dict[str, List[str]] = {}
    for t in test_files:
        by_stem.setdefault(_stem(t), []).append(t)
    found: Dict[str, Dict] = {}

    def add(test: str, why: str, via: str) -> None:
        e = found.setdefault(test, {"path": test, "why": [], "via": []})
        if why not in e["why"]:
            e["why"].append(why)
        if via not in e["via"]:
            e["via"].append(via)

    for c in changed:
        if c in test_files:
            sel.changed_tests.append(c)
            add(c, "changed", c)
            continue
        if c not in graph.files:
            sel.ignored.append(c)
            continue
        hit = False
        for d in graph.dependents(c):
            if d in test_files:
                add(d, "import", c)
                hit = True
        stem = _stem(c)
        for t in by_stem.get(stem, ()):
            add(t, "name", c)
            hit = True
        if not hit:
            sel.untested.append({"path": c, "dependents": len(graph.dependents(c))})
    sel.tests = sorted(found.values(), key=lambda e: (("changed" not in e["why"]), ("import" not in e["why"]), e["path"]))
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
