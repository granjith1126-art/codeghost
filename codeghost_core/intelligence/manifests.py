"""Dependency manifest parsers across major ecosystems (pure stdlib, read-only)."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import List

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib  # type: ignore[no-redef]

from codeghost_core.intelligence.models import DependencySpec

_REQ_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?)\s*([=<>!~]=?.*)?$")
_GO_MOD_RE = re.compile(r"^\s*([A-Za-z0-9_.\-/]+)\s+(v[0-9][^\s/]*)(?:\s*//.*)?$")
_GRADLE_DEP_RE = re.compile(r"""^\s*(?:implementation|api|compileOnly|runtimeOnly|testImplementation|compile)\s*\(?\s*['"]([^:'"]+):([^:'"]+):([^'"]+)['"]""")
_CSPROJ_PKG_RE = re.compile(r'<PackageReference\s+[^>]*Include="([^"]+)"(?:[^>]*Version="([^"]*)")?', re.I)
_GEM_RE = re.compile(r"""^\s*gem\s+['"]([^'"]+)['"](?:\s*,\s*['"]([^'"]+)['"])?""")


def _find_line(lines: List[str], needle: str, default: int = 1) -> int:
    for idx, line in enumerate(lines, 1):
        if needle in line:
            return idx
    return default


def parse_manifest_dependencies(rel_path: str, text: str) -> List[DependencySpec]:
    """Extract normalized DependencySpec entries from common dependency manifests."""
    p = Path(rel_path)
    name = p.name
    low = name.lower()
    lines = text.splitlines()
    out: List[DependencySpec] = []

    if low.startswith(("requirements", "constraints")) and low.endswith(".txt"):
        for idx, raw in enumerate(lines, 1):
            s = raw.split("#", 1)[0].strip()
            if not s or s.startswith(("-", "git+", "http:", "https:")):
                continue
            m = _REQ_RE.match(s)
            if m:
                pkg = m.group(1).split("[", 1)[0].strip()
                ver = (m.group(2) or "*").strip()
                out.append(DependencySpec("pypi", pkg, ver, rel_path, idx, "requirements"))
        return out

    if low == "pyproject.toml":
        try:
            data = tomllib.loads(text)
        except Exception:
            return out
        deps = list(data.get("project", {}).get("dependencies", []) or [])
        poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {}) or {}
        for dep in deps:
            if isinstance(dep, str):
                m = _REQ_RE.match(dep.split(";", 1)[0].strip())
                if m:
                    pkg = m.group(1).split("[", 1)[0].strip()
                    ver = (m.group(2) or "*").strip()
                    out.append(DependencySpec("pypi", pkg, ver, rel_path, _find_line(lines, pkg), "pyproject.toml"))
        for pkg, spec in poetry.items():
            if pkg.lower() == "python":
                continue
            ver = spec if isinstance(spec, str) else str(spec.get("version", "*")) if isinstance(spec, dict) else "*"
            out.append(DependencySpec("pypi", pkg, ver, rel_path, _find_line(lines, pkg), "pyproject.toml"))
        return out

    if low == "package.json":
        try:
            data = json.loads(text)
        except ValueError:
            return out
        for section, kind in (("dependencies", "package.json"), ("devDependencies", "package.json:dev"), ("peerDependencies", "package.json:peer")):
            block = data.get(section)
            if isinstance(block, dict):
                for pkg, ver in block.items():
                    out.append(DependencySpec("npm", str(pkg), str(ver), rel_path, _find_line(lines, f'"{pkg}"'), kind))
        return out

    if low in ("pom.xml", ".pom") or low.endswith(".pom"):
        try:
            root = ET.fromstring(text.encode("utf-8", errors="replace"))
        except ET.ParseError:
            return out
        for dep in root.iter():
            if dep.tag.endswith("dependency"):
                gid = aid = ver = ""
                for child in dep:
                    tag = child.tag.rsplit("}", 1)[-1]
                    val = (child.text or "").strip()
                    if tag == "groupId":
                        gid = val
                    elif tag == "artifactId":
                        aid = val
                    elif tag == "version":
                        ver = val
                if gid and aid:
                    out.append(DependencySpec("maven", f"{gid}:{aid}", ver or "*", rel_path, _find_line(lines, aid), "pom.xml"))
        return out

    if low in ("build.gradle", "build.gradle.kts"):
        for idx, line in enumerate(lines, 1):
            m = _GRADLE_DEP_RE.match(line)
            if m:
                out.append(DependencySpec("gradle", f"{m.group(1)}:{m.group(2)}", m.group(3), rel_path, idx, low))
        return out

    if low == "go.mod":
        in_require = False
        for idx, raw in enumerate(lines, 1):
            s = raw.strip()
            if s.startswith("require ("):
                in_require = True
                continue
            if in_require and s == ")":
                in_require = False
                continue
            target = s[len("require "):].strip() if s.startswith("require ") else (s if in_require else "")
            if target:
                m = _GO_MOD_RE.match(target)
                if m:
                    out.append(DependencySpec("go", m.group(1), m.group(2), rel_path, idx, "go.mod"))
        return out

    if low == "cargo.toml":
        try:
            data = tomllib.loads(text)
        except Exception:
            return out
        for pkg, spec in (data.get("dependencies") or {}).items():
            ver = spec if isinstance(spec, str) else str(spec.get("version", "*")) if isinstance(spec, dict) else "*"
            out.append(DependencySpec("cargo", pkg, ver, rel_path, _find_line(lines, pkg), "Cargo.toml"))
        return out

    if low == "composer.json":
        try:
            data = json.loads(text)
        except ValueError:
            return out
        for section in ("require", "require-dev"):
            block = data.get(section)
            if isinstance(block, dict):
                for pkg, ver in block.items():
                    if pkg == "php" or pkg.startswith("ext-"):
                        continue
                    out.append(DependencySpec("composer", pkg, str(ver), rel_path, _find_line(lines, pkg), "composer.json"))
        return out

    if low == "gemfile":
        for idx, line in enumerate(lines, 1):
            m = _GEM_RE.match(line)
            if m:
                out.append(DependencySpec("rubygems", m.group(1), m.group(2) or "*", rel_path, idx, "Gemfile"))
        return out

    if low.endswith(".csproj"):
        for idx, line in enumerate(lines, 1):
            m = _CSPROJ_PKG_RE.search(line)
            if m:
                out.append(DependencySpec("nuget", m.group(1), m.group(2) or "*", rel_path, idx, ".csproj"))
        return out

    return out
