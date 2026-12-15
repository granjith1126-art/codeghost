"""Known-vulnerable dependency versions (offline table, no network or external service).

This is a curated list of well-known, widely published problems, not a full vulnerability database. Each entry
says which versions are affected, a short description, and - only when a drop-in upgrade exists - the version
the fixer may bump to. Upgrades that need code changes (``snakeyaml`` 2.x, ``h2`` 2.x, ``poi`` 4.x, ...) are
reported but never applied automatically.
"""

from __future__ import annotations

import functools
import json
import os
import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple


@dataclass(frozen=True)
class VulnerableDependency:
    group: str                    # Maven groupId; "pypi" / "npm" for the other ecosystems
    artifact: str
    fixed_in: str                 # versions below this are affected
    summary: str
    upgrade_to: Optional[str]     # safe drop-in upgrade, or None when it needs code changes
    ids: Tuple[str, ...] = ()     # advisory ids (GHSA-..., CVE-...) when the entry comes from the OSV database


_ENTRIES = [
    VulnerableDependency("log4j", "log4j", "999", "end-of-life Log4j 1.x, CVE-2019-17571 (deserialization RCE); migrate to Log4j 2 or reload4j", None),
    VulnerableDependency("org.apache.logging.log4j", "log4j-core", "2.17.1", "CVE-2021-44228 (Log4Shell RCE) and follow-ups", "2.17.1"),
    VulnerableDependency("com.fasterxml.jackson.core", "jackson-databind", "2.9.10.8", "multiple deserialization RCE CVEs (e.g. CVE-2019-14540, CVE-2020-8840)", "2.9.10.8"),
    VulnerableDependency("org.yaml", "snakeyaml", "2.0", "CVE-2022-1471 (arbitrary object instantiation); needs code changes for 2.x", None),
    VulnerableDependency("commons-collections", "commons-collections", "3.2.2", "CVE-2015-7501 (deserialization RCE gadget chain)", "3.2.2"),
    VulnerableDependency("commons-beanutils", "commons-beanutils", "1.9.4", "CVE-2019-10086 (class property injection)", "1.9.4"),
    VulnerableDependency("org.apache.commons", "commons-text", "1.10.0", "CVE-2022-42889 (Text4Shell RCE)", "1.10.0"),
    VulnerableDependency("org.apache.commons", "commons-compress", "1.21", "CVE-2019-12402 and later (denial of service)", "1.21"),
    VulnerableDependency("commons-fileupload", "commons-fileupload", "1.5", "CVE-2023-24998 (denial of service)", "1.5"),
    VulnerableDependency("commons-io", "commons-io", "2.7", "CVE-2021-29425 (path traversal)", "2.7"),
    VulnerableDependency("io.netty", "netty-all", "4.1.42", "CVE-2019-16869 (HTTP request smuggling)", "4.1.42.Final"),
    VulnerableDependency("org.apache.struts", "struts2-core", "2.5.22", "CVE-2019-0230 (OGNL remote code execution)", "2.5.30"),
    VulnerableDependency("mysql", "mysql-connector-java", "5.1.47", "CVE-2018-3258 (unauthorised data access)", "5.1.49"),
    VulnerableDependency("org.postgresql", "postgresql", "42.2.25", "CVE-2022-21724 (unchecked class instantiation)", "42.2.25"),
    VulnerableDependency("org.hibernate.validator", "hibernate-validator", "6.0.18", "CVE-2019-10219 (XSS in validation messages)", "6.0.18.Final"),
    VulnerableDependency("xerces", "xercesImpl", "2.12.0", "CVE-2012-0881 (hash collision denial of service)", "2.12.2"),
    VulnerableDependency("dom4j", "dom4j", "2.1.1", "CVE-2018-1000632 (XML injection); needs the dom4j 2.x migration", None),
    VulnerableDependency("org.apache.poi", "poi", "4.1.1", "CVE-2019-12415 (XXE); needs the POI 4.x migration", None),
    VulnerableDependency("org.apache.poi", "poi-ooxml", "4.1.1", "CVE-2019-12415 (XXE); needs the POI 4.x migration", None),
    VulnerableDependency("com.h2database", "h2", "2.0.206", "CVE-2021-42392 (JNDI remote code execution); needs the H2 2.x migration", None),
    VulnerableDependency("org.jsoup", "jsoup", "1.14.2", "CVE-2021-37714 (denial of service)", "1.15.3"),
    VulnerableDependency("org.apache.httpcomponents", "httpclient", "4.5.13", "CVE-2020-13956 (improper URI handling)", "4.5.14"),
    VulnerableDependency("com.google.code.gson", "gson", "2.8.9", "CVE-2022-25647 (denial of service via deserialization)", "2.8.9"),
    VulnerableDependency("org.thymeleaf", "thymeleaf", "3.0.12", "CVE-2021-43466 (server-side template injection)", "3.0.12.RELEASE"),
]
TABLE: Dict[Tuple[str, str], VulnerableDependency] = {(e.group, e.artifact): e for e in _ENTRIES}

_PYPI = [
    ("pyyaml", "5.4", "CVE-2020-14343 (arbitrary code execution through yaml.load)", "5.4.1"),
    ("requests", "2.31.0", "CVE-2023-32681 (Proxy-Authorization header leak)", "2.31.0"),
    ("urllib3", "1.26.18", "CVE-2023-45803 (request body kept on redirect)", "1.26.18"),
    ("jinja2", "3.1.3", "CVE-2024-22195 (XSS through the xmlattr filter)", "3.1.3"),
    ("flask", "2.2.5", "CVE-2023-30861 (session cookie disclosure behind caching proxies)", "3.0.3"),
    ("werkzeug", "3.0.3", "CVE-2024-34069 (debugger remote code execution)", "3.0.3"),
    ("django", "3.2.25", "multiple CVEs (SQL injection, denial of service) fixed in the 3.2.25 security release", "3.2.25"),
    ("pillow", "10.0.1", "CVE-2023-4863 (libwebp heap overflow)", None),
    ("cryptography", "42.0.0", "CVE-2023-50782 (RSA decryption timing oracle)", "42.0.0"),
    ("paramiko", "3.4.0", "CVE-2023-48795 (Terrapin SSH prefix truncation)", "3.4.0"),
    ("sqlalchemy", "1.2.18", "CVE-2019-7164 (SQL injection through order_by)", "1.2.18"),
    ("lxml", "4.9.1", "CVE-2022-2309 (NULL pointer dereference)", "4.9.1"),
    ("pyjwt", "2.4.0", "CVE-2022-29217 (algorithm confusion)", "2.4.0"),
    ("gunicorn", "22.0.0", "CVE-2024-1135 (HTTP request smuggling)", "22.0.0"),
    ("tornado", "6.3.3", "CVE-2023-28370 (open redirect)", "6.3.3"),
    ("aiohttp", "3.9.2", "CVE-2024-23334 (path traversal in static routes)", "3.9.2"),
    ("setuptools", "65.5.1", "CVE-2022-40897 (ReDoS in package_index)", "65.5.1"),
]
_NPM = [
    ("lodash", "4.17.21", "CVE-2021-23337 (command injection) and prototype pollution", "4.17.21"),
    ("minimist", "1.2.6", "CVE-2021-44906 (prototype pollution)", "1.2.6"),
    ("axios", "1.6.0", "CVE-2023-45857 (CSRF token leak)", "1.6.0"),
    ("express", "4.19.2", "CVE-2024-29041 (open redirect)", "4.19.2"),
    ("jsonwebtoken", "9.0.0", "CVE-2022-23529 (insecure key handling)", "9.0.0"),
    ("node-fetch", "2.6.7", "CVE-2022-0235 (cookie / header leak on redirect)", "2.6.7"),
    ("moment", "2.29.4", "CVE-2022-31129 (ReDoS)", "2.29.4"),
    ("handlebars", "4.7.7", "CVE-2021-23369 (remote code execution via templates)", "4.7.7"),
    ("underscore", "1.12.1", "CVE-2021-23358 (arbitrary code execution via template)", "1.12.1"),
    ("ws", "7.4.6", "CVE-2021-32640 (ReDoS)", "7.4.6"),
    ("jquery", "3.5.0", "CVE-2020-11022 (XSS in htmlPrefilter)", "3.5.0"),
    ("serialize-javascript", "3.1.0", "CVE-2020-7660 (remote code execution)", "3.1.0"),
    ("ejs", "3.1.7", "CVE-2022-29078 (remote code execution via template options)", "3.1.7"),
    ("json5", "2.2.2", "CVE-2022-46175 (prototype pollution)", "2.2.2"),
    ("semver", "7.5.2", "CVE-2022-25883 (ReDoS)", "7.5.2"),
    ("braces", "3.0.3", "CVE-2024-4068 (resource exhaustion)", "3.0.3"),
    ("nth-check", "2.0.1", "CVE-2021-3803 (ReDoS)", "2.0.1"),
    ("postcss", "8.4.31", "CVE-2023-44270 (line-return parsing error)", "8.4.31"),
    ("cross-spawn", "7.0.5", "CVE-2024-21538 (ReDoS)", "7.0.5"),
]
for _eco, _rows in (("pypi", _PYPI), ("npm", _NPM)):
    for _name, _fixed, _summary, _upgrade in _rows:
        TABLE[(_eco, _name)] = VulnerableDependency(_eco, _name, _fixed, _summary, _upgrade)


_OSV_ECO = {"pypi": "PyPI", "npm": "npm", "maven": "Maven", "go": "Go", "cargo": "crates.io"}


def find_vulnerability(kind: str, name: str, version: str) -> Optional[VulnerableDependency]:
    """Is ``name`` ``version`` known to be vulnerable? ``kind`` is pypi | npm | maven (name is group:artifact) | go | cargo.

    Uses the OSV database when ``python codeghost.py update-db`` has been run, then the small built-in table."""
    from codeghost_core.analysis import osv
    eco = _OSV_ECO[kind]
    db = osv.get_db()
    if db is not None and db.has(eco):
        matches = db.query(eco, name, version)
        if matches:
            fixes = [m.fixed for m in matches if m.fixed]
            fixed = max(fixes, key=functools.cmp_to_key(lambda a, b: osv.compare(eco, a, b))) if fixes else None
            fixed_for_upgrade = None                # some advisory has no known fix: no safe drop-in exists
            if all(m.fixed for m in matches):
                # the fixed version of one advisory can still be inside the range of another: climb until clean
                target = fixed
                for _ in range(8):
                    again = db.query(eco, name, target)
                    if not again:
                        fixed_for_upgrade = fixed = target
                        break
                    if not all(m.fixed for m in again):
                        break
                    target = max((m.fixed for m in again),
                                 key=functools.cmp_to_key(lambda a, b: osv.compare(eco, a, b)))
            first = matches[0]
            ids = tuple(dict.fromkeys(i for m in matches for i in [m.id] + [a for a in m.aliases if a.startswith("CVE-")]))
            sev = next((m.severity for m in sorted(matches, key=lambda m: ("CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW", "").index(m.severity)
                                                   if m.severity in ("CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW") else 5)), "")
            more = f" (+{len(matches) - 1} more advisories)" if len(matches) > 1 else ""
            summary = f"{sev + ' ' if sev else ''}{first.id}{' (' + first.aliases[0] + ')' if first.aliases else ''}: {first.summary}{more}"
            group, artifact = name.split(":", 1) if kind == "maven" and ":" in name else (kind, name)
            return VulnerableDependency(group, artifact, fixed or "", summary, fixed_for_upgrade, ids)
    if kind == "pypi":
        entry = TABLE.get(("pypi", re.sub(r"[-_.]+", "-", name).lower()))
    elif kind == "npm":
        entry = TABLE.get(("npm", name))
    elif kind == "maven" and ":" in name:
        entry = TABLE.get(tuple(name.split(":", 1)))
    else:
        entry = None
    return entry if entry and is_affected(entry, version) else None


def version_tuple(version: str) -> Tuple[int, ...]:
    """``4.1.36.Final`` -> (4, 1, 36); ``2.9.9`` -> (2, 9, 9). Qualifiers are ignored."""
    nums = []
    for part in re.split(r"[.\-]", version.strip()):
        m = re.match(r"^(\d+)", part)
        if not m:
            break
        nums.append(int(m.group(1)))
    return tuple(nums)


def is_affected(entry: VulnerableDependency, version: str) -> bool:
    current = version_tuple(version)
    if not current:
        return False
    width = max(len(current), len(version_tuple(entry.fixed_in)))
    pad = lambda t: t + (0,) * (width - len(t))  # noqa: E731
    return pad(current) < pad(version_tuple(entry.fixed_in))


_TAG = re.compile(r"<\s*(groupId|artifactId|version)\s*>\s*([^<\s][^<]*?)\s*<\s*/\s*\1\s*>")


def scan_pom(lines: List[str]) -> List[Tuple[int, VulnerableDependency, str]]:
    """Return (1-based line of the <version> tag, entry, version) for every affected literal dependency version."""
    found: List[Tuple[int, VulnerableDependency, str]] = []
    block: Optional[Dict[str, Tuple[int, str]]] = None
    for number, line in enumerate(lines, 1):
        if "<dependency>" in line:
            block = {}
        if block is not None:
            for m in _TAG.finditer(line):
                block[m.group(1)] = (number, m.group(2))
        if "</dependency>" in line and block is not None:
            g, a, v = block.get("groupId"), block.get("artifactId"), block.get("version")
            if g and a and v and not v[1].startswith("${"):
                entry = find_vulnerability("maven", f"{g[1]}:{a[1]}", v[1])
                if entry:
                    found.append((v[0], entry, v[1]))
            block = None
    return found


def allow_major_upgrades() -> bool:
    """Opt in with ``--allow-major-upgrades`` (or CODEGHOST_ALLOW_MAJOR_UPGRADES=1): bump to the fixed version even across a major version."""
    return os.environ.get("CODEGHOST_ALLOW_MAJOR_UPGRADES", "").lower() in ("1", "true", "yes")


def is_major_change(entry: VulnerableDependency, version: str) -> bool:
    cur, new = version_tuple(version), version_tuple(entry.upgrade_to or "")
    return bool(cur and new and cur[0] != new[0])


def safe_upgrade(entry: VulnerableDependency, version: str) -> Optional[str]:
    """The drop-in upgrade for ``version``; None when it would change the major version (needs a human) unless opted in."""
    if not entry.upgrade_to:
        return None
    if is_major_change(entry, version) and not allow_major_upgrades():
        return None
    return entry.upgrade_to


def _label(entry: VulnerableDependency) -> str:
    return entry.artifact if entry.group in ("pypi", "npm", "go", "cargo") else f"{entry.group}:{entry.artifact}"


def describe(entry: VulnerableDependency, version: str) -> str:
    """Finding message; the fixer reads the "Upgrade to X." sentence."""
    up = safe_upgrade(entry, version)
    tail = f" Upgrade to {up}." if up else " Needs a manual upgrade."
    if up and is_major_change(entry, version):
        tail += " This is a major version change: run your tests."
    return f"{_label(entry)} {version} is vulnerable: {entry.summary}.{tail}"


_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([0-9][^\s;#,]*)")


def scan_requirements(lines: List[str]) -> List[Tuple[int, VulnerableDependency, str]]:
    """Affected exact pins (``name==version``) in a pip requirements file."""
    found: List[Tuple[int, VulnerableDependency, str]] = []
    for number, line in enumerate(lines, 1):
        m = _REQ.match(line)
        if not m:
            continue
        entry = find_vulnerability("pypi", m.group(1), m.group(2))
        if entry:
            found.append((number, entry, m.group(2)))
    return found


_NPM_LINE = re.compile(r'^\s*"([^"]+)"\s*:\s*"([\^~=v]*)(\d+\.\d+\.\d+[^"]*)"\s*,?\s*$')


def scan_package_json(lines: List[str]) -> List[Tuple[int, VulnerableDependency, str]]:
    """Affected declared versions in package.json dependency maps (ranges like ``^1.2.3`` use their lower bound)."""
    found: List[Tuple[int, VulnerableDependency, str]] = []
    for number, line in enumerate(lines, 1):
        m = _NPM_LINE.match(line)
        if not m:
            continue
        entry = find_vulnerability("npm", m.group(1), m.group(3))
        if entry:
            found.append((number, entry, m.group(3)))
    return found


# ------------------------------------------------------------------------------------------------ lockfiles, go.mod
@dataclass(frozen=True)
class Dep:
    kind: str            # pypi | npm | maven | go | cargo
    name: str
    version: str
    line: int
    source: str          # file the dependency was read from
    locked: bool         # from a lockfile (resolved, often transitive) rather than a manifest


LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock",
             "cargo.lock", "go.sum"}
_BLOCK_NAME = re.compile(r'^name\s*=\s*"([^"]+)"')
_BLOCK_VER = re.compile(r'^version\s*=\s*"([^"]+)"')


def _find_line(lines: List[str], needle: str, start: int = 0) -> int:
    for i in range(start, len(lines)):
        if needle in lines[i]:
            return i + 1
    return 1


def parse_lockfile(base: str, text: str) -> List[Dep]:
    """Packages pinned in a lockfile. ``base`` is the lowercase file name."""
    lines = text.splitlines()
    out: List[Dep] = []
    if base in ("package-lock.json", "npm-shrinkwrap.json"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return []
        for key, info in (data.get("packages") or {}).items():
            if key and isinstance(info, dict) and info.get("version") and "node_modules/" in key:
                name = key.rsplit("node_modules/", 1)[1]
                out.append(Dep("npm", name, info["version"], _find_line(lines, f'"{key}"'), base, True))

        def walk(deps: Dict) -> None:                      # lockfile v1
            for name, info in (deps or {}).items():
                if isinstance(info, dict) and info.get("version"):
                    out.append(Dep("npm", name, info["version"], _find_line(lines, f'"{name}"'), base, True))
                    walk(info.get("dependencies") or {})
        if not data.get("packages"):
            walk(data.get("dependencies") or {})
    elif base == "pipfile.lock":
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return []
        for section in ("default", "develop"):
            for name, info in (data.get(section) or {}).items():
                ver = str((info or {}).get("version", "")).lstrip("=")
                if ver:
                    out.append(Dep("pypi", name, ver, _find_line(lines, f'"{name}"'), base, True))
    elif base in ("poetry.lock", "cargo.lock"):
        kind = "pypi" if base == "poetry.lock" else "cargo"
        name = None
        for i, line in enumerate(lines, 1):
            if line.strip() == "[[package]]":
                name = None
                continue
            m = _BLOCK_NAME.match(line)
            if m:
                name = m.group(1)
                continue
            m = _BLOCK_VER.match(line)
            if m and name:
                out.append(Dep(kind, name, m.group(1), i, base, True))
                name = None
    elif base == "yarn.lock":
        name = None
        for i, line in enumerate(lines, 1):
            if line and not line.startswith((" ", "#")) and line.rstrip().endswith(":"):
                m = re.match(r'^"?(@?[^@\s",]+)@', line)
                name = m.group(1) if m else None
            elif name:
                m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?', line)
                if m:
                    out.append(Dep("npm", name, m.group(1), i, base, True))
                    name = None
    elif base == "pnpm-lock.yaml":
        for i, line in enumerate(lines, 1):
            m = re.match(r"^\s{2}'?/?(@?[^@\s']+)@(\d[^:'(\s]*)", line)
            if m:
                out.append(Dep("npm", m.group(1), m.group(2), i, base, True))
    elif base == "go.sum":
        seen = set()
        for i, line in enumerate(lines, 1):
            parts = line.split()
            if len(parts) >= 2 and not parts[1].endswith("/go.mod") and (parts[0], parts[1]) not in seen:
                seen.add((parts[0], parts[1]))
                out.append(Dep("go", parts[0], parts[1].lstrip("v"), i, base, True))
    return out


_GO_REQ = re.compile(r"^\s*(?:require\s+)?([A-Za-z0-9][\w.\-/~]*\.[\w.\-/~]+)\s+v(\d[^\s/]*)")


def parse_go_mod(text: str) -> List[Dep]:
    out: List[Dep] = []
    in_block = False
    for i, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("require ("):
            in_block = True
            continue
        if in_block and stripped == ")":
            in_block = False
            continue
        if in_block or stripped.startswith("require "):
            m = _GO_REQ.match(line)
            if m:
                out.append(Dep("go", m.group(1), m.group(2), i, "go.mod", False))
    return out


def scan_deps(deps: List[Dep]) -> List[Tuple[int, VulnerableDependency, str, Dep]]:
    seen = set()
    found = []
    for d in deps:
        if (d.kind, d.name, d.version) in seen:
            continue
        seen.add((d.kind, d.name, d.version))
        entry = find_vulnerability(d.kind, d.name, d.version)
        if entry:
            found.append((d.line, entry, d.version, d))
    return found


def locked_hint(dep: Dep) -> str:
    return {"npm": f"npm update {dep.name} (or yarn upgrade {dep.name})", "pypi": f"poetry update {dep.name} (or pipenv update {dep.name})",
            "cargo": f"cargo update -p {dep.name}", "go": f"go get {dep.name}@latest"}.get(dep.kind, "update it in the lockfile")
