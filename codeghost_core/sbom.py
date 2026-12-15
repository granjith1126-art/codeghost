"""Software bill of materials (CycloneDX 1.5 JSON): every dependency CodeGhost can read from the repository, with the
vulnerabilities it knows about.

Read from: pom.xml (literal versions), requirements*.txt (exact pins), package.json (declared versions), lockfiles
(package-lock.json, yarn.lock, pnpm-lock.yaml, poetry.lock, Pipfile.lock, Cargo.lock, go.sum) and go.mod.
When a package appears both in a manifest and a lockfile, the lockfile version (what is really installed) wins.
"""

from __future__ import annotations

import json
import re
import uuid
from pathlib import Path
from typing import Dict, List, Tuple
from urllib.parse import quote

from codeghost_core.analysis.dependency_vulns import (LOCKFILES, Dep, find_vulnerability, parse_go_mod, parse_lockfile)

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "target", "dist", "build", "vendor"}
_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([0-9][^\s;#,]*)")
_NPM = re.compile(r'^\s*"([^"]+)"\s*:\s*"[\^~=v<>\s]*(\d+\.\d+\.\d+[^"]*)"\s*,?\s*$')
_TAG = re.compile(r"<\s*(groupId|artifactId|version)\s*>\s*([^<\s][^<]*?)\s*<\s*/\s*\1\s*>")


def _pom_deps(text: str, source: str) -> List[Dep]:
    out: List[Dep] = []
    block: Dict[str, Tuple[int, str]] = {}
    inside = False
    for n, line in enumerate(text.splitlines(), 1):
        if "<dependency>" in line:
            inside, block = True, {}
        if inside:
            for m in _TAG.finditer(line):
                block[m.group(1)] = (n, m.group(2))
        if "</dependency>" in line and inside:
            g, a, v = block.get("groupId"), block.get("artifactId"), block.get("version")
            if g and a and v and not v[1].startswith("${"):
                out.append(Dep("maven", f"{g[1]}:{a[1]}", v[1], v[0], source, False))
            inside = False
    return out


def collect_dependencies(repo: Path) -> List[Dep]:
    repo = Path(repo)
    found: List[Dep] = []
    for path in sorted(repo.rglob("*")):
        if not path.is_file() or SKIP_DIRS & set(path.relative_to(repo).parts[:-1]):
            continue
        base, rel = path.name.lower(), path.relative_to(repo).as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if base == "pom.xml":
            found += _pom_deps(text, rel)
        elif base.endswith(".txt") and base.startswith(("requirements", "constraints")):
            for n, line in enumerate(text.splitlines(), 1):
                m = _REQ.match(line)
                if m:
                    found.append(Dep("pypi", m.group(1), m.group(2), n, rel, False))
        elif base == "package.json":
            for n, line in enumerate(text.splitlines(), 1):
                m = _NPM.match(line)
                if m:
                    found.append(Dep("npm", m.group(1), m.group(2), n, rel, False))
        elif base == "go.mod":
            found += [Dep(d.kind, d.name, d.version, d.line, rel, False) for d in parse_go_mod(text)]
        elif base in LOCKFILES:
            found += [Dep(d.kind, d.name, d.version, d.line, rel, True) for d in parse_lockfile(base, text)]
    # one component per (kind, name): the lockfile version beats the manifest's
    unique: Dict[Tuple[str, str, str], Dep] = {}
    for d in found:
        unique.setdefault((d.kind, d.name.lower(), d.version), d)
    return sorted(unique.values(), key=lambda d: (d.kind, d.name.lower(), d.version))


def purl(dep: Dep) -> str:
    v = quote(dep.version, safe="")
    if dep.kind == "pypi":
        return f"pkg:pypi/{re.sub(r'[-_.]+', '-', dep.name).lower()}@{v}"
    if dep.kind == "npm":
        name = dep.name.replace("@", "%40", 1) if dep.name.startswith("@") else dep.name
        return f"pkg:npm/{name}@{v}"
    if dep.kind == "maven":
        group, _, artifact = dep.name.partition(":")
        return f"pkg:maven/{group}/{artifact}@{v}"
    if dep.kind == "go":
        return f"pkg:golang/{dep.name}@v{v}"
    return f"pkg:cargo/{dep.name}@{v}"


def build_sbom(repo: Path, name: str = "", commit: str = "") -> Dict:
    deps = collect_dependencies(repo)
    components, vulns = [], []
    for d in deps:
        ref = purl(d)
        comp = {"type": "library", "bom-ref": ref, "name": d.name, "version": d.version, "purl": ref,
                "properties": [{"name": "codeghost:source", "value": f"{d.source}:{d.line}"},
                               {"name": "codeghost:locked", "value": str(d.locked).lower()}]}
        if d.kind == "maven" and ":" in d.name:
            comp["group"], comp["name"] = d.name.split(":", 1)
        components.append(comp)
        entry = find_vulnerability(d.kind, d.name, d.version)
        if entry:
            vulns.append({
                "id": (entry.ids[0] if entry.ids else f"CODEGHOST-{d.kind}-{d.name}-{d.version}"),
                "source": {"name": "OSV" if entry.ids else "CodeGhost built-in table"},
                "description": entry.summary,
                "recommendation": f"Upgrade to {entry.fixed_in}" if entry.fixed_in else "No fixed version known",
                "affects": [{"ref": ref}],
                **({"references": [{"id": i, "source": {"name": "OSV"}} for i in entry.ids[1:]]} if len(entry.ids) > 1 else {}),
            })
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'{name}@{commit}')}",
        "metadata": {"component": {"type": "application", "name": name or "repository", "version": commit[:12] or "unknown"},
                     "tools": {"components": [{"type": "application", "name": "CodeGhost"}]}},
        "components": components,
        "vulnerabilities": vulns,
    }


def write_sbom(repo: Path, dest: Path, name: str = "", commit: str = "") -> Dict:
    bom = build_sbom(repo, name, commit)
    dest.write_text(json.dumps(bom, indent=1), encoding="utf-8")
    return {"components": len(bom["components"]), "vulnerabilities": len(bom["vulnerabilities"]), "path": str(dest)}
