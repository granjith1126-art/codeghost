"""What a project needs before its tests can run: the language version and the packages. Read from its files; nothing of it is run.

A ``setup.py`` is Python code, so only what can be read from its text counts. Whatever is left out is named in ``notes``.
"""
from __future__ import annotations

import ast
import configparser
import json
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from codeghost_core.healing.environment import PY_OPTIONS

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

# Versions with an official image that has everything needed.
VERSIONS = {"pytest": ["3.8", "3.9", "3.10", "3.11", "3.12", "3.13"], "npm": ["18", "20", "22", "24"], "maven": ["8", "11", "17", "21", "25"], "go": ["1.23"]}
DEFAULT = {"pytest": "3.12", "npm": "22", "maven": "17", "go": "1.23"}
IMAGES = {"pytest": "python:{}-slim", "npm": "node:{}-slim", "maven": "maven:3.9-eclipse-temurin-{}", "go": "golang:{}"}
CORE, TEST, MORE = 0, 1, 2                                          # packages of the program, of its tests, of its other development tools
_TESTS = re.compile(r"^(?:.*[-_.])?(?:tests?|testing|pytest|unit)(?:[-_.].*)?$", re.I)
_DEV = re.compile(r"^(?:.*[-_.])?(?:dev|develop|development|ci|all|full)(?:[-_.].*)?$", re.I)
NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$", re.S)


@dataclass
class Needs:
    kind: str
    version: str
    packages: List[Tuple[int, str]] = field(default_factory=list)    # Python: (group, requirement)
    files: Dict[str, bytes] = field(default_factory=dict)            # the project's own lists, cleaned, for npm, Maven and Go
    notes: List[str] = field(default_factory=list)
    plugins: List[str] = field(default_factory=list)                 # Maven extensions: downloaded as packages, not started
    packaging: bool = False                                          # Maven: a packaging that comes from an extension
    refuse: str = ""                                                 # why this project cannot be prepared without running its scripts


def needs_of(kind: str, repo: Path) -> Needs:
    return {"pytest": _python, "npm": _node, "maven": _maven, "go": _go}[kind](Path(repo))


def _text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig", errors="replace") if path.is_file() and path.stat().st_size < 5_000_000 else ""
    except OSError:
        return ""


def _toml(path: Path) -> dict:
    try:
        return tomllib.loads(_text(path))
    except (tomllib.TOMLDecodeError, RecursionError):
        return {}


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _strings(value) -> List[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, (list, tuple)) else [value] if isinstance(value, str) else []


def canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def name_of(requirement: str) -> str:
    m = NAME.match(requirement)
    return canonical(m.group(1)) if m else ""


def _numbers(version: str) -> Tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", version)[:2])


# ------------------------------------------------------------------------------------------------ Python
@dataclass
class PythonProject:
    """What the project says about itself; also used to describe it to ``importlib.metadata`` inside the container."""
    name: str = ""
    version: str = ""
    requires_python: str = ""
    classifiers: List[str] = field(default_factory=list)
    needs: List[str] = field(default_factory=list)
    extras: Dict[str, List[str]] = field(default_factory=dict)
    entry_points: Dict[str, Dict[str, str]] = field(default_factory=dict)
    source_dirs: List[str] = field(default_factory=list)
    version_file: str = ""                                           # written by a build tool, so it is missing in a plain copy
    notes: List[str] = field(default_factory=list)


def _poetry(name: str, spec) -> Optional[str]:
    """One Poetry dependency as a normal requirement. None when it is not a package from the registry."""
    if isinstance(spec, list):
        spec = spec[0] if spec else "*"
    extras, marker = "", ""
    if isinstance(spec, dict):
        if not isinstance(spec.get("version"), str):
            return None
        extras = f"[{','.join(_strings(spec.get('extras')))}]" if spec.get("extras") else ""
        marker = f" ; {spec['markers']}" if isinstance(spec.get("markers"), str) else ""
        spec = spec["version"]
    out = []
    for part in str(spec).split("||")[-1].split(","):
        part = part.strip()
        m = re.match(r"^([~^])\s*(\d+(?:\.\d+)*)(.*)$", part)
        if m:
            nums = [int(n) for n in m.group(2).split(".")]
            keep = (next((i for i, n in enumerate(nums) if n), len(nums) - 1) + 1) if m.group(1) == "^" else min(2, len(nums))
            upper = nums[:keep]
            upper[-1] += 1
            out.append(f">={m.group(2)}{m.group(3)},<{'.'.join(map(str, upper))}")
        elif part and part != "*":
            out.append(part if part[0] in "<>=!~" else f"=={part}")
    return f"{name}{extras}{','.join(out)}{marker}"


def _setup_py(repo: Path, p: PythonProject) -> None:
    try:
        tree = ast.parse(_text(repo / "setup.py"))
    except (SyntaxError, ValueError, RecursionError):
        return
    known: Dict[str, object] = {}

    def value(node):
        if isinstance(node, ast.Name):
            return known.get(node.id)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            a, b = value(node.left), value(node.right)
            return a + b if type(a) is type(b) and isinstance(a, (list, str)) else None
        if isinstance(node, ast.Dict):
            keys = [value(k) if k is not None else None for k in node.keys]
            return {k: value(v) for k, v in zip(keys, node.values) if isinstance(k, str)}
        if isinstance(node, (ast.List, ast.Tuple)):
            return [v for v in (value(e) for e in node.elts) if v is not None]
        try:
            return ast.literal_eval(node)
        except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
            return None
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            known[node.targets[0].id] = value(node.value)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", "")) == "setup":
            args = {k.arg: value(k.value) for k in node.keywords if k.arg}
            for key, attr in (("name", "name"), ("version", "version"), ("python_requires", "requires_python")):
                if isinstance(args.get(key), str) and not getattr(p, attr):
                    setattr(p, attr, args[key])
            if any(k.arg == "install_requires" and args["install_requires"] is None for k in node.keywords):
                p.notes.append("setup.py computes its dependencies, so they could not be read without running it.")
            p.classifiers += _strings(args.get("classifiers"))
            p.needs += _strings(args.get("install_requires"))
            p.extras.setdefault("tests", []).extend(_strings(args.get("tests_require")))
            for extra, reqs in _dict(args.get("extras_require")).items():
                p.extras.setdefault(extra, []).extend(_strings(reqs))
            p.source_dirs += [d for d in _dict(args.get("package_dir")).values() if isinstance(d, str)]
            for group, eps in _dict(args.get("entry_points")).items():
                p.entry_points.setdefault(group, {}).update(dict(_pair(e) for e in _strings(eps) if "=" in e))


def _pair(line: str) -> Tuple[str, str]:
    key, _, val = line.partition("=")
    return key.strip(), val.strip()


def _setup_cfg(repo: Path, p: PythonProject) -> None:
    cfg = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        cfg.read_string(_text(repo / "setup.cfg"))
    except configparser.Error:
        return

    def lines(section: str, key: str) -> List[str]:
        return [x.strip() for x in cfg.get(section, key, fallback="").splitlines() if x.strip() and not x.strip().startswith("#")]
    p.name = p.name or cfg.get("metadata", "name", fallback="").strip()
    version = cfg.get("metadata", "version", fallback="").strip()
    p.version = p.version or ("" if version.startswith(("attr:", "file:")) else version)
    p.requires_python = p.requires_python or cfg.get("options", "python_requires", fallback="").strip()
    p.classifiers += lines("metadata", "classifiers")
    p.needs += lines("options", "install_requires")
    p.extras.setdefault("tests", []).extend(lines("options", "tests_require"))
    if cfg.has_section("options.extras_require"):
        for extra in cfg.options("options.extras_require"):
            p.extras.setdefault(extra, []).extend(lines("options.extras_require", extra))
    if cfg.has_section("options.entry_points"):
        for group in cfg.options("options.entry_points"):
            p.entry_points.setdefault(group, {}).update(dict(_pair(e) for e in lines("options.entry_points", group) if "=" in e))
    p.source_dirs += [_pair(x)[1] for x in lines("options", "package_dir") if "=" in x]


def _pyproject(repo: Path, p: PythonProject) -> None:
    data = _toml(repo / "pyproject.toml")
    proj, tool = _dict(data.get("project")), _dict(data.get("tool"))
    p.name, p.version = str(proj.get("name") or ""), str(proj.get("version") or "")
    p.requires_python = str(proj.get("requires-python") or "")
    p.classifiers += _strings(proj.get("classifiers"))
    p.needs += _strings(proj.get("dependencies"))
    for extra, reqs in _dict(proj.get("optional-dependencies")).items():
        p.extras.setdefault(extra, []).extend(_strings(reqs))
    groups = _dict(data.get("dependency-groups"))

    def group(name: str, seen: Tuple[str, ...] = ()) -> List[str]:
        out: List[str] = []
        for item in groups.get(name) if isinstance(groups.get(name), list) else []:
            if isinstance(item, str):
                out.append(item)
            elif isinstance(item, dict) and isinstance(item.get("include-group"), str) and item["include-group"] not in seen:
                out += group(item["include-group"], (*seen, name))
        return out
    for name in groups:
        p.extras.setdefault(name, []).extend(group(name))
    p.extras.setdefault("dev", []).extend(_strings(_dict(tool.get("uv")).get("dev-dependencies")))
    for name, reqs in _dict(_dict(tool.get("pdm")).get("dev-dependencies")).items():
        p.extras.setdefault(name, []).extend(_strings(reqs))
    envs = _dict(_dict(_dict(tool.get("hatch")).get("envs")))
    for name, env in envs.items():
        p.extras.setdefault("test" if name in ("default", "hatch-test") else name, []).extend(
            _strings(_dict(env).get("dependencies")) + _strings(_dict(env).get("extra-dependencies")))
    poetry = _dict(tool.get("poetry"))
    if poetry:
        p.name, p.version = p.name or str(poetry.get("name") or ""), p.version or str(poetry.get("version") or "")
        tables = [(None, _dict(poetry.get("dependencies"))), ("dev", _dict(poetry.get("dev-dependencies")))]
        tables += [(name, _dict(_dict(g).get("dependencies"))) for name, g in _dict(poetry.get("group")).items()]
        for extra, table in tables:
            for name, spec in table.items():
                if name.lower() == "python":
                    p.requires_python = p.requires_python or (_poetry("", spec) or "")
                    continue
                req = _poetry(name, spec)
                if req is None:
                    p.notes.append(f"`{name}` does not come from the package registry, so it was left out.")
                elif extra is None:
                    p.needs.append(req)
                else:
                    p.extras.setdefault(extra, []).append(req)
    for table, name in ((_dict(proj.get("scripts")), "console_scripts"), (_dict(poetry.get("scripts")), "console_scripts")):
        p.entry_points.setdefault(name, {}).update({k: v for k, v in table.items() if isinstance(v, str)})
    for table in (_dict(proj.get("entry-points")), _dict(poetry.get("plugins"))):
        for name, eps in table.items():
            p.entry_points.setdefault(name, {}).update({k: v for k, v in _dict(eps).items() if isinstance(v, str)})
    st = _dict(tool.get("setuptools"))
    p.source_dirs += _strings(_dict(_dict(st.get("packages")).get("find") if isinstance(st.get("packages"), dict) else {}).get("where"))
    p.source_dirs += [d for d in _dict(st.get("package-dir")).values() if isinstance(d, str)]
    p.source_dirs += [str(q["from"]) for q in poetry.get("packages") or [] if isinstance(q, dict) and isinstance(q.get("from"), str)]
    scm = _dict(tool.get("setuptools_scm"))
    vcs = _dict(_dict(_dict(_dict(tool.get("hatch")).get("build")).get("hooks")).get("vcs"))
    p.version_file = str(scm.get("version_file") or scm.get("write_to") or vcs.get("version-file") or "")


def python_project(repo: Path) -> PythonProject:
    p = PythonProject()
    _pyproject(repo, p)
    _setup_cfg(repo, p)
    if (repo / "setup.py").is_file():
        _setup_py(repo, p)
    dirs = ["src", "lib", *p.source_dirs]
    p.source_dirs = [d for d in dict.fromkeys(x.strip("./") for x in dirs) if d and ".." not in d.split("/") and (repo / d).is_dir()]
    if not p.version:                                                # often kept in the package itself
        for d in ["", *p.source_dirs]:
            for f in sorted((repo / d).glob("*/__init__.py")) + sorted((repo / d).glob("*/_version.py")) + sorted((repo / d).glob("*.py")):
                m = re.search(r"^(?:__version__|version)\s*(?::[^=]+)?=\s*['\"](\d[^'\"]*)['\"]", _text(f)[:200_000], re.M)
                if m and not p.version and f.parent.name not in ("tests", "test", "docs"):
                    p.version = m.group(1)
    return p


def _requirement_files(repo: Path) -> Iterable[Tuple[int, Path]]:
    for f in sorted([*repo.glob("*requirements*.txt"), *repo.glob("requirements/*.txt"), *repo.glob("test*/requirements*.txt"), *repo.glob("test*/*requirements.txt")]):
        words = re.split(r"[^a-z]+", f.relative_to(repo).as_posix().lower().removesuffix(".txt"))
        if f.name.lower() == "requirements.txt" and f.parent == repo or {"base", "main", "prod", "core", "common", "install"} & set(words):
            yield CORE, f
        elif {"test", "tests", "testing", "pytest", "unit"} & set(words):
            yield TEST, f
        elif {"dev", "develop", "development", "ci"} & set(words):
            yield MORE, f


def _read_requirements(path: Path, repo: Path, notes: List[str], seen: set) -> List[str]:
    path = path.resolve()
    if path in seen or repo.resolve() not in path.parents:
        return []
    seen.add(path)
    out: List[str] = []
    for line in re.sub(r"\\\r?\n", " ", _text(path)).splitlines():
        line = re.sub(r"(^|\s)#.*$", "", line).strip()
        m = re.match(r"^(?:-r|--requirement|-c|--constraint)[\s=]*(\S+)", line)
        if m:
            if not line.startswith(("-c", "--c")):                  # a list of versions, not of packages
                out += _read_requirements(path.parent / m.group(1), repo, notes, seen)
        elif re.match(r"^(?:-i|--index-url|--extra-index-url|-f|--find-links)\b", line):
            notes.append(f"{path.name} names another package registry; only the public one is used.")
        elif re.match(r"^(?:-e|--editable)\b", line):
            line = re.sub(r"^\S+[\s=]*", "", line)
            if line.startswith((".[", "./[")):                       # the project itself, with its extra packages
                out.append(line)
            elif line and not re.match(r"^\.(?:/|$)", line):
                notes.append(f"`{line[:80]}` does not come from the package registry, so it was left out.")
        elif line and not line.startswith("-"):
            out.append(re.sub(r"\s+--(?:hash|global-option|install-option|config-settings)\b.*$", "", line).strip())
    return out


def _tox(repo: Path) -> List[str]:
    cfg = configparser.ConfigParser(interpolation=None, strict=False)
    text = _text(repo / "tox.ini")
    try:
        cfg.read_string(text)
    except configparser.Error:
        return []
    out = []
    for line in cfg.get("testenv", "deps", fallback="").splitlines():
        line = re.sub(r"(^|\s)#.*$", "", line).strip()
        if line and "{" not in line and not line.startswith("-") and not re.match(r"^[\w!,-]+:\s", line):
            out.append(line)
    return out


def _plugin_options(repo: Path) -> List[str]:
    """Pytest plugins the project's own test options need, also when no list names them."""
    options = str(_dict(_dict(_dict(_toml(repo / "pyproject.toml").get("tool")).get("pytest")).get("ini_options")).get("addopts") or "")
    for name, section in (("pytest.ini", "pytest"), ("setup.cfg", "tool:pytest"), ("tox.ini", "pytest")):
        cfg = configparser.ConfigParser(interpolation=None, strict=False)
        try:
            cfg.read_string(_text(repo / name))
            options += " " + cfg.get(section, "addopts", fallback="")
        except configparser.Error:
            pass
    words = re.findall(r"[^\s'\",\[\]]+", options)
    return sorted({plugin for w in words for opt, plugin in PY_OPTIONS.items() if w == opt or (opt.startswith("--") and w.startswith(opt))})


def _allowed(version: str, spec: str) -> bool:
    have = _numbers(version)
    for op, want, star in re.findall(r"(>=|<=|==|!=|~=|>|<)\s*([\d.]*\d)(\.\*)?", spec):
        w = _numbers(want)
        exact = len(re.findall(r"\d+", want)) > 2
        w = (*w, 0)[:2]
        if op == ">=" and have < w or op == "<=" and have > w or op == "<" and (have > w or have == w and not exact) or \
                op == ">" and have <= w and not exact or op == "==" and have != w or op == "!=" and have == w and not exact or \
                op == "~=" and (have < w or have[0] != w[0]):
            return False
    return True


def _python_version(repo: Path, p: PythonProject, notes: List[str]) -> str:
    known = VERSIONS["pytest"]
    named = re.match(r"\s*(?:python-)?(\d+\.\d+)", _text(repo / ".python-version") or _text(repo / "runtime.txt"))
    if named and named.group(1) in known:
        return named.group(1)
    fits = [v for v in known if _allowed(v, p.requires_python)]
    if not fits:
        notes.append(f"The project asks for Python {p.requires_python.strip()}, which has no prepared version here; {DEFAULT['pytest']} is used.")
        return DEFAULT["pytest"]
    tested = [v for v in fits if f"Programming Language :: Python :: {v}" in p.classifiers]
    if tested and DEFAULT["pytest"] not in tested:                   # an older project: the newest version its authors name
        return tested[-1]
    return DEFAULT["pytest"] if DEFAULT["pytest"] in fits else fits[-1]


def _python(repo: Path) -> Needs:
    p = python_project(repo)
    notes = list(p.notes)
    found: List[Tuple[int, str]] = [(CORE, r) for r in p.needs]
    for extra, reqs in p.extras.items():
        if _TESTS.match(extra) or _DEV.match(extra):
            found += [(TEST if _TESTS.match(extra) else MORE, r) for r in reqs]
    for level, path in _requirement_files(repo):
        found += [(level, r) for r in _read_requirements(path, repo, notes, set())]
    pipfile = _toml(repo / "Pipfile")
    for level, table in ((CORE, "packages"), (MORE, "dev-packages")):
        found += [(level, r) for r in (_poetry(n, s) for n, s in _dict(pipfile.get(table)).items()) if r]
    found += [(TEST, r) for r in _tox(repo) + _plugin_options(repo) + ["pytest"]]
    if (repo / "test").is_dir() or (repo / "tests").is_dir():
        found += [(TEST, "pytest-asyncio")] if _uses(repo, r"^\s*@pytest\.mark\.asyncio") else []

    out: Dict[str, Tuple[int, str]] = {}
    me, todo = canonical(p.name) or "this-project", list(found)
    expanded = set()
    while todo:
        level, req = todo.pop(0)
        req = re.sub(r"^\./?(?=\[)", me, " ".join(req.split()))        # ".[http]" is "mypackage[http]"
        m = NAME.match(req)
        if not m:
            if req and not req.startswith("."):
                notes.append(f"`{req[:80]}` does not come from the package registry, so it was left out.")
            continue
        name = canonical(m.group(1))
        if name == me:                                               # "mypackage[http]": its own extra packages
            for extra in re.findall(r"[\w.-]+", m.group(2) or ""):
                if extra not in expanded:
                    expanded.add(extra)
                    todo += [(level, r) for r in p.extras.get(extra, [])]
            continue
        if m.group(3).startswith("@") or m.group(3).startswith("://") or "://" in req or re.match(r"^\S*/", req):
            notes.append(f"`{req[:80]}` does not come from the package registry, so it was left out.")
            continue
        key = name + (m.group(3).split(";", 1)[1] if ";" in m.group(3) else "")
        if key not in out or level < out[key][0] or (level == out[key][0] and len(req) > len(out[key][1])):
            out[key] = (min(level, out.get(key, (level,))[0]), req)
    return Needs("pytest", _python_version(repo, p, notes), packages=sorted(out.values()), notes=list(dict.fromkeys(notes)))


def _uses(repo: Path, pattern: str) -> bool:
    return any(re.search(pattern, _text(f), re.M) for d in ("test", "tests") for f in sorted((repo / d).rglob("*.py"))[:2000])


def python_files(repo: Path) -> Dict[str, bytes]:
    """What an installation would add: the project's own name, version, plugins and commands, written from what its files say."""
    p = python_project(repo)
    out: Dict[str, bytes] = {}
    version = p.version if re.match(r"^\d[\w.+!-]*$", p.version) else "0.0.0"
    if re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*$", p.name):
        base = f".codeghost/meta/{re.sub(r'[-_.]+', '_', p.name)}-{version}.dist-info"
        lines = [f"Requires-Dist: {r}" for r in p.needs if "\n" not in r]
        out[f"{base}/METADATA"] = "\n".join(["Metadata-Version: 2.1", f"Name: {p.name}", f"Version: {version}", *lines, ""]).encode()
        out[f"{base}/RECORD"] = b""
        eps = {g: e for g, e in p.entry_points.items() if e}
        out[f"{base}/entry_points.txt"] = "\n".join(line for g, e in eps.items() for line in (f"[{g}]", *(f"{k} = {v}" for k, v in e.items()), "")).encode()
    for script, where in p.entry_points.get("console_scripts", {}).items():
        m = re.match(r"^([\w.]+)\s*:\s*([\w.]+)", where)
        if m and re.match(r"^[\w.-]+$", script):
            out[f".codeghost/bin/{script}"] = (f"#!/usr/bin/env python\nimport sys\nimport {m.group(1)} as module\nsys.exit(module.{m.group(2)}())\n").encode()
    f = p.version_file
    if re.match(r"^[\w./-]+\.py$", f) and ".." not in f.split("/") and not f.startswith("/") and not (repo / f).exists():
        numbers = tuple(int(n) for n in re.findall(r"\d+", version)[:3])
        out[f] = f"__version__ = version = {version!r}\n__version_tuple__ = version_tuple = {numbers!r}\n".encode()
    return out


# ------------------------------------------------------------------------------------------------ Node
def _json(path: Path) -> dict:
    try:
        return _dict(json.loads(_text(path) or "{}"))
    except (ValueError, RecursionError):
        return {}


def _node_version(repo: Path, package: dict, notes: List[str]) -> str:
    known = VERSIONS["npm"]
    named = re.match(r"\s*v?(\d+)", _text(repo / ".nvmrc") or _text(repo / ".node-version"))
    if named:
        if named.group(1) in known:
            return named.group(1)
        newer = [v for v in known if int(v) >= int(named.group(1))] or known[-1:]
        notes.append(f"The project names Node {named.group(1)}; {newer[0]} is used.")
        return newer[0]
    engines = str(_dict(package.get("engines")).get("node") or "")
    if not engines or _node_fits(DEFAULT["npm"], engines):
        return DEFAULT["npm"]
    fits = [v for v in known if _node_fits(v, engines)]
    if not fits:
        notes.append(f"The project asks for Node {engines[:40]}, which has no prepared version here; {DEFAULT['npm']} is used.")
    return fits[-1] if fits else DEFAULT["npm"]


def _node_fits(version: str, engines: str) -> bool:
    have = int(version)
    for alternative in engines.split("||"):
        parts = re.findall(r"(>=|<=|>|<|\^|~|=)?\s*v?(\d+)", re.sub(r"(\d+)(?:\.[\dx*]+)+", r"\1", alternative))
        if all({">=": have >= int(n), ">": have >= int(n), "<=": have <= int(n), "<": have < int(n)}.get(op, have == int(n)) for op, n in parts):
            return True
    return False


_DEPS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")


def _node(repo: Path) -> Needs:
    root = _json(repo / "package.json")
    notes: List[str] = []
    out = Needs("npm", _node_version(repo, root, notes), notes=notes)
    spaces = root.get("workspaces")
    patterns = _strings(spaces.get("packages") if isinstance(spaces, dict) else spaces)
    manifests = {repo / "package.json"}
    for pattern in patterns:
        if not pattern.startswith("!") and ".." not in pattern.split("/") and not pattern.startswith("/"):
            try:
                manifests |= {f for f in repo.glob(pattern.strip("./").rstrip("/") + "/package.json") if "node_modules" not in f.parts}
            except (ValueError, NotImplementedError):
                pass
    if (repo / "pnpm-workspace.yaml").is_file():
        out.refuse = "The project is a pnpm workspace, which cannot be prepared yet."
        return out
    elsewhere = []
    for f in sorted(manifests):
        data = _json(f)
        for key in _DEPS:
            for name, spec in _dict(data.get(key)).items():
                if isinstance(spec, str) and re.match(r"^(?:git|https?:|file:|link:|github:|bitbucket:|gitlab:|[\w.-]+/[\w.-]+(?:#|$))", spec):
                    elsewhere.append(name)
        data.pop("scripts", None)                                    # npm is told not to run them; it does not even see them
        out.files[f.relative_to(repo).as_posix()] = json.dumps(data).encode()
    lock = next((n for n in ("npm-shrinkwrap.json", "package-lock.json") if (repo / n).is_file()), "")
    if lock:
        text = _text(repo / lock).replace("https://registry.yarnpkg.com/", "https://registry.npmjs.org/")
        elsewhere += [u for u in re.findall(r'"resolved":\s*"([^"]+)"', text) if re.match(r"^(?:git|https?:)", u) and not u.startswith("https://registry.npmjs.org/")]
        out.files["package-lock.json"] = text.encode()
    else:
        other = next((n for n in ("yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock") if (repo / n).is_file()), "")
        notes.append(f"{other} cannot be read by npm, so the newest versions that fit package.json are used." if other
                     else "There is no lock file, so the newest versions that fit package.json are used.")
    if elsewhere:
        out.refuse = f"`{elsewhere[0][:100]}` does not come from the package registry, so the project cannot be prepared."
    return out


# ------------------------------------------------------------------------------------------------ Java
def _xml(path: Path) -> Optional[ET.Element]:
    text = _text(path)
    if not text or "<!DOCTYPE" in text or "<!ENTITY" in text:         # entities can grow without end
        return None
    try:
        root = ET.fromstring(text.encode("utf-8"))
    except ET.ParseError:
        return None
    for e in root.iter():
        e.tag = e.tag.split("}")[-1] if isinstance(e.tag, str) else ""
    return root


_PACKAGING = {"jar", "war", "ear", "ejb", "pom", "rar", "maven-plugin"}


def _coordinates(e: ET.Element, values: Dict[str, str]) -> str:
    """group:name:version of an extension; '' when the version is not written down where it can be read."""
    parts = [(e.findtext(tag) or "").strip() for tag in ("groupId", "artifactId", "version")]
    parts = [re.sub(r"\$\{([^}]+)\}", lambda m: values.get(m.group(1), m.group(0)), p) for p in parts]
    return ":".join(parts) if all(re.match(r"^[\w.-]+$", p) for p in parts) else ""


def _without_extensions(text: str) -> str:
    """The same POM, but Maven does not load a plugin of the project into itself while preparing. The tests run with the real POM."""
    text = re.sub(r"<extensions>\s*true\s*</extensions>", "<extensions>false</extensions>", text)
    text = re.sub(r"<extensions>\s*(?:<!--.*?-->\s*)*<extension>.*?</extensions>", "", text, flags=re.S)
    return re.sub(r"<packaging>\s*([\w-]+)\s*</packaging>", lambda m: m.group(0) if m.group(1) in _PACKAGING else "<packaging>jar</packaging>", text)


def _maven(repo: Path) -> Needs:
    out = Needs("maven", DEFAULT["maven"])
    values: Dict[str, str] = {}
    extensions: List[ET.Element] = []
    todo, seen, asked = [repo / "pom.xml"], set(), []
    while todo and len(seen) < 500:
        f = todo.pop()
        f = f / "pom.xml" if f.is_dir() else f
        if f in seen or not f.is_file() or repo.resolve() not in f.resolve().parents:
            continue
        seen.add(f)
        pom = _xml(f)
        if pom is None:
            out.refuse = f"{f.relative_to(repo).as_posix()} could not be read."
            return out
        extensions += pom.iter("extension")
        props = pom.find("properties")
        for e in props if props is not None else []:
            values.setdefault(e.tag, (e.text or "").strip())
        for tag in ("maven.compiler.release", "maven.compiler.source", "maven.compiler.target", "java.version", "jdk.version", "javaVersion"):
            asked += [e.text or "" for e in (props if props is not None else []) if e.tag == tag]
        asked += [e.text or "" for plugin in pom.iter("plugin") for e in plugin.iter() if e.tag in ("release", "source", "target")
                  and (plugin.findtext("artifactId") or "").strip() == "maven-compiler-plugin"]
        todo += [f.parent / (m.text or "").strip() for m in pom.iter("module") if (m.text or "").strip()]
        out.packaging |= (pom.findtext("packaging") or "jar").strip() not in _PACKAGING
        out.files[f.relative_to(repo).as_posix()] = _without_extensions(_text(f)).encode()
    core = _xml(repo / ".mvn" / "extensions.xml")
    for e in extensions + (list(core.iter("extension")) if core is not None else []):
        name = _coordinates(e, values)
        if not name:
            out.refuse = f"The project uses the Maven extension `{(e.findtext('artifactId') or '?').strip()[:80]}`, and its version could not be read."
            return out
        out.plugins.append(name)
    out.plugins = sorted(set(out.plugins))
    # Profiles are switched on by files that exist, so the names count. The contents do not, and stay here.
    for path in sorted(repo.rglob("*"))[:50_000]:
        rel = path.relative_to(repo).as_posix()
        if path.suffix in (".java", ".kt", ".scala", ".groovy"):    # a new class must not mean a new preparation
            rel = f"{rel.rpartition('/')[0]}/.keep".lstrip("/")
        if path.is_file() and rel not in out.files and not rel.startswith((".mvn/", ".git/")) and "/target/" not in f"/{rel}":
            out.files[rel] = b""
    wanted = [int(m.group(1)) for m in (re.match(r"^\s*(?:1\.)?(\d+)\s*$", a) for a in asked) if m]
    if wanted:
        newest = max(wanted)                                         # JDK 21 cannot build for Java 7, and JDK 17 is the last that can
        fits = [v for v in VERSIONS["maven"] if int(v) >= newest]
        if not fits:
            out.notes.append(f"The project asks for Java {newest}, which has no prepared version here.")
        out.version = "8" if newest <= 7 else (fits or VERSIONS["maven"][-1:])[0]
    return out


# ------------------------------------------------------------------------------------------------ Go
def _go(repo: Path) -> Needs:
    out = Needs("go", DEFAULT["go"])
    out.files = {n: (repo / n).read_bytes() for n in ("go.mod", "go.sum") if (repo / n).is_file()}
    return out


