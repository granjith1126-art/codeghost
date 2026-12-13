"""Known-vulnerable dependency versions (offline table, no network or external service).

This is a curated list of well-known, widely published problems, not a full vulnerability database. Each entry
says which versions are affected, a short description, and - only when a drop-in upgrade exists - the version
the fixer may bump to. Upgrades that need code changes (``snakeyaml`` 2.x, ``h2`` 2.x, ``poi`` 4.x, ...) are
reported but never applied automatically.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple


@dataclass(frozen=True)
class VulnerableDependency:
    group: str
    artifact: str
    fixed_in: str                 # versions below this are affected
    summary: str
    upgrade_to: Optional[str]     # safe drop-in upgrade, or None when it needs code changes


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
                entry = TABLE.get((g[1], a[1]))
                if entry and is_affected(entry, v[1]):
                    found.append((v[0], entry, v[1]))
            block = None
    return found
