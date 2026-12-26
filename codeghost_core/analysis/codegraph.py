"""Code Intelligence Graph: which file imports which, which function calls which, how far a change spreads, and where the cycles are.

How exact is it?
  * Python is parsed with the real ``ast`` module (definitions, imports with aliases and relative imports, calls with their qualifier).
  * JavaScript/TypeScript, Go, Java, PHP, Rust and C/C++ are read with regular expressions for definitions, imports/includes and calls.
    File-to-file edges are reliable where the language names the file (relative imports, ``#include "x.h"``, ``require 'x.php'``,
    Java imports, Go module paths, Rust ``mod``). Function-to-function edges are a best effort: a call is linked only when the target is
    in the same file, comes through an import, or is the only function of that name in the repository (marked ``low`` confidence).
  * Nothing is executed and nothing is downloaded.

``codeghost.py graph`` prints a summary and can write the whole graph as JSON.
"""

from __future__ import annotations

import ast
import json
import math
import os
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

from codeghost_core.analysis.universal_scanner import SKIP_SCAN_DIRS, _is_test_path

MAX_FILE_BYTES = 1_000_000
LANG_BY_EXT = {
    ".py": "python", ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".tsx": "js", ".mts": "js",
    ".go": "go", ".java": "java", ".php": "php", ".rs": "rust",
    ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".hpp": "c", ".hh": "c",
}
COMMON_NAMES = {"main", "init", "test", "setup", "run", "get", "set", "update", "delete", "create", "close", "open", "read", "write", "load",
                "save", "start", "stop", "name", "list", "find", "size", "type", "data", "self", "call", "args", "new", "add", "remove",
                "make", "build", "parse", "put", "post", "send", "next", "hash", "copy", "clear", "reset", "apply", "check", "handle",
                "render", "index", "show", "print", "format", "join", "split", "keys", "values", "items", "append", "extend", "insert"}


@dataclass
class Func:
    id: str
    path: str
    name: str
    qualname: str
    line: int
    end: int

    def to_dict(self) -> dict:
        return {"id": self.id, "file": self.path, "name": self.qualname, "line": self.line, "end": self.end}


@dataclass
class FileInfo:
    path: str
    lang: str
    defs: List[Func] = field(default_factory=list)
    file_imports: Set[str] = field(default_factory=set)                       # resolved repo files
    named: Dict[str, Tuple[str, str]] = field(default_factory=dict)            # local name -> (file, name in that file)
    modules: Dict[str, Set[str]] = field(default_factory=dict)                 # local alias -> files
    calls: List[Tuple[Optional[str], Optional[str], str, int]] = field(default_factory=list)   # (caller id, qualifier, name, line)


@dataclass
class CodeGraph:
    files: Dict[str, str]
    functions: Dict[str, Func]
    file_edges: Dict[str, Set[str]]
    call_edges: Dict[str, Dict[str, str]]          # caller -> {callee: "high" | "low"}
    skipped: int = 0

    # ------------------------------------------------------------------ queries
    def reverse_files(self) -> Dict[str, Set[str]]:
        rev: Dict[str, Set[str]] = defaultdict(set)
        for a, bs in self.file_edges.items():
            for b in bs:
                rev[b].add(a)
        return rev

    def dependents(self, path: str) -> Set[str]:
        """Every file that imports ``path`` directly or through other files: what a change to it can reach."""
        rev, seen, stack = self.reverse_files(), set(), [path]
        while stack:
            for d in rev.get(stack.pop(), ()):
                if d not in seen and d != path:
                    seen.add(d)
                    stack.append(d)
        return seen

    def dependencies(self, path: str) -> Set[str]:
        seen, stack = set(), [path]
        while stack:
            for d in self.file_edges.get(stack.pop(), ()):
                if d not in seen and d != path:
                    seen.add(d)
                    stack.append(d)
        return seen

    def callers(self, fid: str, depth: int = 3) -> Set[str]:
        rev: Dict[str, Set[str]] = defaultdict(set)
        for a, bs in self.call_edges.items():
            for b in bs:
                rev[b].add(a)
        seen, frontier = set(), {fid}
        for _ in range(depth):
            nxt = {c for f in frontier for c in rev.get(f, ()) if c not in seen and c != fid}
            seen |= nxt
            frontier = nxt
        return seen

    def cycles(self) -> List[List[str]]:
        """Groups of files that import each other in a loop (strongly connected components of two or more files)."""
        index, low, on, stack, out, counter = {}, {}, set(), [], [], [0]
        sys_limit = max(1000, len(self.files) * 2)

        def strong(v: str) -> None:
            work = [(v, iter(sorted(self.file_edges.get(v, ()))))]
            index[v] = low[v] = counter[0]; counter[0] += 1
            stack.append(v); on.add(v)
            while work:
                node, it = work[-1]
                advanced = False
                for w in it:
                    if w not in index:
                        index[w] = low[w] = counter[0]; counter[0] += 1
                        stack.append(w); on.add(w)
                        work.append((w, iter(sorted(self.file_edges.get(w, ())))))
                        advanced = True
                        break
                    if w in on:
                        low[node] = min(low[node], index[w])
                if advanced:
                    continue
                work.pop()
                if work:
                    low[work[-1][0]] = min(low[work[-1][0]], low[node])
                if low[node] == index[node]:
                    comp = []
                    while True:
                        w = stack.pop(); on.discard(w); comp.append(w)
                        if w == node:
                            break
                    if len(comp) > 1:
                        out.append(sorted(comp))

        for v in sorted(self.files):
            if v not in index:
                strong(v)
        del sys_limit
        return sorted(out, key=lambda c: (-len(c), c))

    def hubs(self, k: int = 10) -> List[Tuple[str, int]]:
        rev = self.reverse_files()
        return sorted(((p, len(rev.get(p, ()))) for p in self.files), key=lambda t: (-t[1], t[0]))[:k]

    def inherited(self, base: Dict[str, float], alpha: float = 0.5, rounds: int = 6) -> Dict[str, float]:
        """Risk a file picks up from what it depends on: its own risk plus ``alpha`` times the worst risk among its imports (repeated, so it
        travels a few steps, shrinking each step)."""
        r = {p: float(base.get(p, 0.0)) for p in self.files}
        for _ in range(rounds):
            new = {p: float(base.get(p, 0.0)) + alpha * max((r[d] for d in self.file_edges.get(p, ()) if d in r), default=0.0) for p in self.files}
            if all(abs(new[p] - r[p]) < 1e-9 for p in r):
                break
            r = new
        return r

    def priority(self, base: Dict[str, float]) -> List[dict]:
        """Rank files by own risk times how many files depend on them (a bug in a base module hurts more than one in a leaf)."""
        rev_count = {p: len(self.dependents(p)) for p in base if p in self.files}
        rows = [{"file": p, "own": b, "dependents": rev_count.get(p, 0), "score": round(b * (1 + math.log2(1 + rev_count.get(p, 0))), 3)} for p, b in base.items() if b > 0]
        return sorted(rows, key=lambda r: (-r["score"], r["file"]))

    def to_dict(self) -> dict:
        return {
            "files": [{"path": p, "language": l} for p, l in sorted(self.files.items())],
            "functions": [f.to_dict() for f in sorted(self.functions.values(), key=lambda f: (f.path, f.line))],
            "imports": [{"from": a, "to": b} for a, bs in sorted(self.file_edges.items()) for b in sorted(bs)],
            "calls": [{"from": a, "to": b, "confidence": c} for a, bs in sorted(self.call_edges.items()) for b, c in sorted(bs.items())],
        }

    def summary(self) -> dict:
        n_calls = sum(len(v) for v in self.call_edges.values())
        return {"files": len(self.files), "functions": len(self.functions), "import_edges": sum(len(v) for v in self.file_edges.values()),
                "call_edges": n_calls, "low_confidence_calls": sum(1 for v in self.call_edges.values() for c in v.values() if c == "low"),
                "cycles": len(self.cycles()), "most_depended_on": self.hubs(5)}


# ----------------------------------------------------------------------------------------------------------------- parsing
def _walk(root: Path) -> Iterable[Tuple[str, Path]]:
    for cur, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_SCAN_DIRS)
        for n in sorted(names):
            p = Path(cur) / n
            if p.suffix.lower() in LANG_BY_EXT and not p.is_symlink():
                yield p.relative_to(root).as_posix(), p


def _module_of(rel: str) -> str:
    parts = rel[:-3].split("/") if rel.endswith(".py") else rel.split("/")
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


class _PyIndex:
    def __init__(self, paths: Iterable[str]):
        self.by_module = {_module_of(p): p for p in paths if p.endswith(".py")}
        self.suffix: Dict[str, Set[str]] = defaultdict(set)
        for m, p in self.by_module.items():
            parts = m.split(".")
            for i in range(len(parts)):
                self.suffix[".".join(parts[i:])].add(p)

    def resolve(self, module: str, from_path: str, level: int = 0) -> Optional[str]:
        if level:
            base = from_path.split("/")[:-1]
            base = base[: len(base) - (level - 1)] if level > 1 else base
            cand = ".".join(base + ([module] if module else []))
            hit = self.by_module.get(cand) or self.by_module.get(cand + ".__init__")
            return hit
        if module in self.by_module:
            return self.by_module[module]
        hits = self.suffix.get(module, set())
        return next(iter(hits)) if len(hits) == 1 else None


    def ambiguous(self, module: str) -> Set[str]:
        """Every file a bare module name could mean, when `resolve` cannot pick one (`import flask` with both src/flask/__init__.py and a
        tests/.../flask.py helper). Used only to add import edges: a dependency edge too many selects an extra test, one too few hides one."""
        if not module or module in self.by_module:
            return set()
        hits = self.suffix.get(module, set())
        return set(hits) if len(hits) > 1 else set()


def _parse_python(rel: str, text: str, idx: _PyIndex) -> FileInfo:
    info = FileInfo(rel, "python")
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return info

    def visit(node: ast.AST, scope: List[str], owner: Optional[str], cls: Optional[str]) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = ".".join(scope + [child.name])
                fid = f"{rel}::{qual}"
                info.defs.append(Func(fid, rel, child.name, qual, child.lineno, getattr(child, "end_lineno", child.lineno) or child.lineno))
                visit(child, scope + [child.name], fid, cls)
            elif isinstance(child, ast.ClassDef):
                visit(child, scope + [child.name], owner, child.name)
            else:
                if isinstance(child, ast.Call):
                    f = child.func
                    if isinstance(f, ast.Name):
                        info.calls.append((owner, None, f.id, child.lineno))
                    elif isinstance(f, ast.Attribute):
                        q = f.value.id if isinstance(f.value, ast.Name) else None
                        info.calls.append((owner, q or "?", f.attr, child.lineno))
                visit(child, scope, owner, cls)

    visit(tree, [], None, None)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                target = idx.resolve(a.name, rel)
                if target:
                    info.file_imports.add(target)
                    info.modules.setdefault(a.asname or a.name.split(".")[0], set()).add(target)
                else:
                    info.file_imports |= idx.ambiguous(a.name)
        elif isinstance(node, ast.ImportFrom):
            target = idx.resolve(node.module or "", rel, node.level or 0)
            if not target and not node.level:
                info.file_imports |= idx.ambiguous(node.module or "")
            for a in node.names:
                sub = idx.resolve(f"{node.module}.{a.name}" if node.module else a.name, rel, node.level or 0)
                if sub and sub != rel:                      # `from pkg import module`
                    info.file_imports.add(sub)
                    info.modules.setdefault(a.asname or a.name, set()).add(sub)
                elif target:
                    info.file_imports.add(target)
                    info.named[a.asname or a.name] = (target, a.name)
            if target and not node.names:
                info.file_imports.add(target)
    info.file_imports.discard(rel)
    return info


JS_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts")


def _resolve_relative(rel: str, spec: str, files: Set[str], exts: Tuple[str, ...]) -> Optional[str]:
    base = os.path.normpath(os.path.join(os.path.dirname(rel), spec)).replace("\\", "/")
    if base.startswith(".."):
        return None
    for cand in [base] + [base + e for e in exts] + [f"{base}/index{e}" for e in exts]:
        if cand in files:
            return cand
    stem = re.sub(r"\.(?:js|jsx|mjs|cjs)$", "", base)
    for e in exts:
        if stem + e in files:
            return stem + e
    return None


def _strip_comments(text: str, line_markers=("//",)) -> List[str]:
    return [("" if l.lstrip().startswith(line_markers) or l.lstrip().startswith(("/*", "*")) else l) for l in text.splitlines()]


def _scan_calls(info: FileInfo, lines: List[str], skip_words: Set[str]) -> None:
    owner_at: List[Optional[str]] = [None] * (len(lines) + 2)
    for f in sorted(info.defs, key=lambda d: d.line):
        for ln in range(f.line, min(f.end, len(lines)) + 1):
            owner_at[ln] = f.id
    defined_lines = {f.line for f in info.defs}
    for ln, line in enumerate(lines, 1):
        for m in re.finditer(r"(?:\b([A-Za-z_$][\w$]*)\s*(?:\.|::|->)\s*)?\b([A-Za-z_$][\w$]*)\s*\(", line):
            q, n = m.group(1), m.group(2)
            if n in skip_words or (ln in defined_lines and line[:m.start()].strip().split(" ")[-1:] in (["function"], ["fn"], ["func"], ["def"])):
                continue
            info.calls.append((owner_at[ln], q, n, ln))


def _end_by_braces(lines: List[str], start: int) -> int:
    depth, seen = 0, False
    for i in range(start - 1, min(len(lines), start + 800)):
        s = re.sub(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`[^`]*`", "", lines[i])
        s = re.sub(r"//.*", "", s)
        depth += s.count("{") - s.count("}")
        seen = seen or "{" in s
        if seen and depth <= 0:
            return i + 1
    return start


KEYWORDS = {"if", "for", "while", "switch", "catch", "return", "function", "func", "fn", "sizeof", "new", "typeof", "await", "match", "else", "elif", "def", "class",
            "print", "println", "printf", "assert", "defer", "go", "using", "lock", "synchronized", "throw", "yield", "in", "and", "or", "not", "super", "this", "echo", "isset", "empty", "unset", "array", "list", "die", "exit"}


def _parse_js(rel: str, text: str, files: Set[str]) -> FileInfo:
    info, lines = FileInfo(rel, "js"), _strip_comments(text)
    for ln, line in enumerate(lines, 1):
        m = re.match(r"\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(", line) \
            or re.match(r"\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*(?::[^=]+)?=>", line) \
            or re.match(r"\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function\b", line) \
            or re.match(r"\s{2,}(?:public\s+|private\s+|protected\s+|static\s+|async\s+|get\s+|set\s+)*([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*(?::\s*[\w<>\[\]|, .]+)?\s*\{\s*$", line)
        if m and m.group(1) not in KEYWORDS:
            end = _end_by_braces(lines, ln) if "{" in line else ln
            info.defs.append(Func(f"{rel}::{m.group(1)}:{ln}", rel, m.group(1), m.group(1), ln, max(end, ln)))
    for m in re.finditer(r"""(?:import|export)\s+(?:type\s+)?(?:([\w$]+)\s*,?\s*)?(?:\{([^}]*)\}|\*\s+as\s+([\w$]+))?\s*from\s*['"]([^'"]+)['"]""", text):
        _js_import(info, rel, files, m.group(4), m.group(1), m.group(2), m.group(3))
    for m in re.finditer(r"""(?:const|let|var)\s+(?:([\w$]+)|\{([^}]*)\})\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)""", text):
        _js_import(info, rel, files, m.group(3), m.group(1), m.group(2), None, require=True)
    for m in re.finditer(r"""\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)|\bimport\s+['"]([^'"]+)['"]""", text):
        spec = m.group(1) or m.group(2)
        if spec.startswith("."):
            t = _resolve_relative(rel, spec, files, JS_EXTS)
            if t:
                info.file_imports.add(t)
    # Python-style ids need to be unique when two functions share a name in a file
    seen: Dict[str, int] = {}
    for d in info.defs:
        seen[d.qualname] = seen.get(d.qualname, 0) + 1
    _scan_calls(info, lines, KEYWORDS)
    info.file_imports.discard(rel)
    return info


def _js_import(info: FileInfo, rel: str, files: Set[str], spec: str, default: Optional[str], names: Optional[str], star: Optional[str], require: bool = False) -> None:
    if not spec.startswith("."):
        return
    target = _resolve_relative(rel, spec, files, JS_EXTS)
    if not target:
        return
    info.file_imports.add(target)
    if default:
        (info.modules if require else info.named).__setitem__(default, {target}) if require else info.named.__setitem__(default, (target, "default"))
    if star:
        info.modules[star] = {target}
    for part in (names or "").split(","):
        part = part.strip()
        if not part:
            continue
        m = re.match(r"(?:type\s+)?([\w$]+)(?:\s+as\s+([\w$]+))?$", part.replace(":", " as "))
        if m:
            info.named[m.group(2) or m.group(1)] = (target, m.group(1))


def _parse_go(rel: str, text: str, files: Set[str], module: Optional[str], dirs: Dict[str, List[str]]) -> FileInfo:
    info, lines = FileInfo(rel, "go"), _strip_comments(text)
    for ln, line in enumerate(lines, 1):
        m = re.match(r"func\s+(?:\(\s*\w*\s*\*?\s*(\w+)(?:\[[^\]]*\])?\s*\)\s*)?([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\(", line)
        if m:
            qual = f"{m.group(1)}.{m.group(2)}" if m.group(1) else m.group(2)
            info.defs.append(Func(f"{rel}::{qual}", rel, m.group(2), qual, ln, _end_by_braces(lines, ln)))
    block = "\n".join(re.findall(r"import\s*\(([^)]*)\)", text, re.S)) + "\n" + "\n".join(re.sub(r"^\s*import\s+", "", m) for m in re.findall(r"^\s*import\s+(?:\w+\s+)?\"[^\"]+\"", text, re.M))
    for m in re.finditer(r"(?:([\w.]+)\s+)?\"([^\"]+)\"", block):
        alias, path = m.group(1), m.group(2)
        if module and path.startswith(module + "/"):
            d = path[len(module) + 1:]
            targets = set(dirs.get(d, []))
            if targets:
                info.file_imports |= targets
                info.modules.setdefault(alias or path.rsplit("/", 1)[-1], set()).update(targets)
    own_dir = os.path.dirname(rel)
    for sibling in dirs.get(own_dir, []):
        if sibling != rel and not sibling.endswith("_test.go"):
            info.modules.setdefault("", set()).add(sibling)
    _scan_calls(info, lines, KEYWORDS)
    info.file_imports.discard(rel)
    return info


def _parse_java(rel: str, text: str, classes: Dict[str, str], by_pkg: Dict[str, List[str]]) -> FileInfo:
    info, lines = FileInfo(rel, "java"), _strip_comments(text)
    pkg = (re.search(r"^\s*package\s+([\w.]+)\s*;", text, re.M) or [None, ""])[1]
    for ln, line in enumerate(lines, 1):
        m = re.match(r"\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:(?:public|private|protected|static|final|abstract|synchronized|default)\s+)*(?:<[^>]+>\s+)?[\w<>\[\],.?\s]+?\s+([a-z_]\w*)\s*\([^;{]*\)\s*(?:throws [\w., ]+)?\s*\{", line)
        if m and m.group(1) not in KEYWORDS and not line.strip().startswith(("return", "new ", "else")):
            info.defs.append(Func(f"{rel}::{m.group(1)}:{ln}", rel, m.group(1), m.group(1), ln, _end_by_braces(lines, ln)))
    for m in re.finditer(r"^\s*import\s+(?:static\s+)?([\w.]+?)(?:\.\*)?\s*;", text, re.M):
        fq = m.group(1)
        target = classes.get(fq) or classes.get(fq.rsplit(".", 1)[0])
        if target:
            info.file_imports.add(target)
            info.modules.setdefault(fq.rsplit(".", 1)[-1], set()).add(target)
    for sibling in by_pkg.get(pkg, []):
        if sibling != rel:
            info.modules.setdefault(os.path.basename(sibling)[:-5], set()).add(sibling)
            if re.search(r"\b" + re.escape(os.path.basename(sibling)[:-5]) + r"\b", text):
                info.file_imports.add(sibling)
    _scan_calls(info, lines, KEYWORDS)
    info.file_imports.discard(rel)
    return info


def _parse_php(rel: str, text: str, files: Set[str]) -> FileInfo:
    info, lines = FileInfo(rel, "php"), _strip_comments(text, ("//", "#"))
    for ln, line in enumerate(lines, 1):
        m = re.match(r"\s*(?:(?:public|private|protected|static|final|abstract)\s+)*function\s+&?([A-Za-z_]\w*)\s*\(", line)
        if m:
            info.defs.append(Func(f"{rel}::{m.group(1)}:{ln}", rel, m.group(1), m.group(1), ln, _end_by_braces(lines, ln)))
    for m in re.finditer(r"""\b(?:include|require)(?:_once)?\s*\(?\s*(?:__DIR__\s*\.\s*)?['"]([^'"$]+)['"]""", text):
        spec = m.group(1).lstrip("/")
        t = _resolve_relative(rel, spec if not spec.startswith(".") else spec, files, ("",)) or next((f for f in files if f.endswith("/" + spec) or f == spec), None)
        if t:
            info.file_imports.add(t)
            info.modules.setdefault("", set()).add(t)
    _scan_calls(info, lines, KEYWORDS)
    info.file_imports.discard(rel)
    return info


def _parse_rust(rel: str, text: str, files: Set[str]) -> FileInfo:
    info, lines = FileInfo(rel, "rust"), _strip_comments(text)
    for ln, line in enumerate(lines, 1):
        m = re.match(r"\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_]\w*)", line)
        if m:
            info.defs.append(Func(f"{rel}::{m.group(1)}:{ln}", rel, m.group(1), m.group(1), ln, _end_by_braces(lines, ln)))
    here = os.path.dirname(rel)
    stem = os.path.basename(rel)[:-3]
    sub = here if stem in ("mod", "lib", "main") else f"{here}/{stem}".lstrip("/")
    for m in re.finditer(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;", text, re.M):
        for cand in (f"{sub}/{m.group(1)}.rs", f"{sub}/{m.group(1)}/mod.rs"):
            cand = cand.lstrip("/")
            if cand in files:
                info.file_imports.add(cand)
                info.modules[m.group(1)] = {cand}
                break
    crate_src = rel.split("/src/")[0] + "/src" if "/src/" in rel else ("src" if rel.startswith("src/") else here)
    for m in re.finditer(r"^\s*(?:pub\s+)?use\s+(?:crate|self|super)::([\w:]+)", text, re.M):
        parts = m.group(1).split("::")
        for k in range(len(parts), 0, -1):
            for cand in (f"{crate_src}/{'/'.join(parts[:k])}.rs", f"{crate_src}/{'/'.join(parts[:k])}/mod.rs"):
                if cand in files and cand != rel:
                    info.file_imports.add(cand)
                    info.modules[parts[k - 1]] = {cand}
                    break
            else:
                continue
            break
    _scan_calls(info, lines, KEYWORDS)
    info.file_imports.discard(rel)
    return info


def _parse_c(rel: str, text: str, files: Set[str]) -> FileInfo:
    info, lines = FileInfo(rel, "c"), _strip_comments(text)
    for ln, line in enumerate(lines, 1):
        m = re.match(r"^[A-Za-z_][\w\s\*:<>,&~]*?[\s\*&]+\**([A-Za-z_]\w*)\s*\([^;]*\)\s*(?:const\s*)?(?:noexcept\s*)?\{?\s*$", line)
        if m and m.group(1) not in KEYWORDS and not line.startswith(("#", "typedef", "return", "else")):
            nxt = lines[ln] if ln < len(lines) else ""
            if "{" in line or nxt.strip().startswith("{"):
                info.defs.append(Func(f"{rel}::{m.group(1)}:{ln}", rel, m.group(1), m.group(1), ln, _end_by_braces(lines, ln if "{" in line else ln + 1)))
    for m in re.finditer(r'^\s*#\s*include\s+"([^"]+)"', text, re.M):
        t = _resolve_relative(rel, m.group(1), files, ("",)) or next((f for f in files if f.endswith("/" + m.group(1)) or f == m.group(1)), None)
        if t:
            info.file_imports.add(t)
            info.modules.setdefault("", set()).add(t)
    stem = rel.rsplit(".", 1)[0]
    for ext in (".h", ".hpp", ".hh"):
        if stem + ext in files and stem + ext != rel:
            info.file_imports.add(stem + ext)
            info.modules.setdefault("", set()).add(stem + ext)
    _scan_calls(info, lines, KEYWORDS)
    info.file_imports.discard(rel)
    return info


# --------------------------------------------------------------------------------------------------------------------- build
def build_graph(root: Path, include_tests: bool = True) -> CodeGraph:
    root = Path(root).resolve()
    sources: Dict[str, str] = {}
    skipped = 0
    for rel, p in _walk(root):
        if not include_tests and _is_test_path(rel):
            continue
        try:
            if p.stat().st_size > MAX_FILE_BYTES:
                skipped += 1
                continue
            sources[rel] = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            skipped += 1
    files = set(sources)
    py_idx = _PyIndex(files)
    go_module = None
    gm = root / "go.mod"
    if gm.is_file():
        m = re.search(r"^module\s+(\S+)", gm.read_text(errors="replace"), re.M)
        go_module = m.group(1) if m else None
    go_dirs: Dict[str, List[str]] = defaultdict(list)
    for f in files:
        if f.endswith(".go") and not f.endswith("_test.go"):
            go_dirs[os.path.dirname(f)].append(f)
    classes: Dict[str, str] = {}
    by_pkg: Dict[str, List[str]] = defaultdict(list)
    for f, t in sources.items():
        if f.endswith(".java"):
            pk = re.search(r"^\s*package\s+([\w.]+)\s*;", t, re.M)
            name = os.path.basename(f)[:-5]
            classes[f"{pk.group(1)}.{name}" if pk else name] = f
            by_pkg[pk.group(1) if pk else ""].append(f)

    infos: Dict[str, FileInfo] = {}
    for rel, text in sources.items():
        lang = LANG_BY_EXT[Path(rel).suffix.lower()]
        try:
            if lang == "python":
                infos[rel] = _parse_python(rel, text, py_idx)
            elif lang == "js":
                infos[rel] = _parse_js(rel, text, files)
            elif lang == "go":
                infos[rel] = _parse_go(rel, text, files, go_module, go_dirs)
            elif lang == "java":
                infos[rel] = _parse_java(rel, text, classes, by_pkg)
            elif lang == "php":
                infos[rel] = _parse_php(rel, text, files)
            elif lang == "rust":
                infos[rel] = _parse_rust(rel, text, files)
            else:
                infos[rel] = _parse_c(rel, text, files)
        except RecursionError:
            skipped += 1

    functions: Dict[str, Func] = {f.id: f for i in infos.values() for f in i.defs}
    by_name: Dict[str, List[Func]] = defaultdict(list)
    by_file_name: Dict[Tuple[str, str], List[Func]] = defaultdict(list)
    for f in functions.values():
        by_name[f.name].append(f)
        by_file_name[(f.path, f.name)].append(f)

    call_edges: Dict[str, Dict[str, str]] = defaultdict(dict)

    def link(caller: str, targets: List[Func], conf: str) -> None:
        for t in targets:
            if t.id != caller and call_edges[caller].get(t.id) != "high":
                call_edges[caller][t.id] = conf

    for info in infos.values():
        for caller, qual, name, line in info.calls:
            if caller is None:
                continue
            hit: List[Func] = []
            if qual in (None, "self", "this", "cls", "Self", "$this", "static", "parent"):
                if name in info.named:
                    tf, tn = info.named[name]
                    hit = by_file_name.get((tf, tn), [])
                if not hit:
                    hit = by_file_name.get((info.path, name), [])
                if not hit:
                    for tf in sorted(info.modules.get("", ())):
                        hit += by_file_name.get((tf, name), [])
                if hit:
                    link(caller, hit[:3], "high")
                    continue
            elif qual in info.modules:
                for tf in sorted(info.modules[qual]):
                    hit += by_file_name.get((tf, name), [])
                if hit:
                    link(caller, hit[:3], "high")
                    continue
            if name not in COMMON_NAMES and len(name) >= 4 and name not in KEYWORDS:
                cands = by_name.get(name, [])
                if len(cands) == 1:
                    link(caller, cands, "low")

    file_edges = {p: set(i.file_imports) & files for p, i in infos.items()}
    return CodeGraph(files={p: i.lang for p, i in infos.items()}, functions=functions, file_edges=file_edges, call_edges=dict(call_edges), skipped=skipped)


# ------------------------------------------------------------------------------------------------------------- with findings
def severity_weight(sev: str) -> float:
    return {"error": 3.0, "warning": 1.0, "info": 0.2}.get(sev, 0.5)


def rank_with_findings(graph: CodeGraph, findings: Iterable) -> List[dict]:
    """Rank files by (weighted findings) x (how many files depend on them). ``findings`` need ``file_path`` and ``severity``."""
    base: Dict[str, float] = defaultdict(float)
    count: Dict[str, int] = defaultdict(int)
    for f in findings:
        base[f.file_path] += severity_weight(f.severity)
        count[f.file_path] += 1
    rows = graph.priority(dict(base))
    for r in rows:
        r["findings"] = count[r["file"]]
    return rows
