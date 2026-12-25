"""Tell "this machine is not set up for the project" apart from "the software has a bug".

A test that cannot be imported because a package is not installed says nothing about the code. Counting it as a failing
test makes CodeGhost look for a bug that is not there. ``diagnose`` reads what a test tool printed and names what is
missing; when it finds nothing, the failure is treated as the software's own.

It only reads text and file names; it never installs or runs anything.
"""

from __future__ import annotations

import os
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set

MISSING_PACKAGE, MISSING_TOOL, WRONG_VERSION, UNREACHABLE = "missing_package", "missing_tool", "wrong_version", "unreachable"


@dataclass
class EnvProblem:
    kind: str                    # missing_package | missing_tool | wrong_version | unreachable | not_prepared
    name: str                    # the package, program or version concerned
    message: str                 # one sentence for a person, with what to do
    declared: Optional[bool] = None      # missing_package: named in the project's dependency files? False may be a typo in the code
    tests: List[str] = field(default_factory=list)     # tests that could not run because of it

    def to_dict(self) -> Dict:
        return asdict(self)


# Import name -> name on PyPI, where they differ.
PY_DIST = {"yaml": "PyYAML", "cv2": "opencv-python", "PIL": "Pillow", "sklearn": "scikit-learn", "bs4": "beautifulsoup4", "dateutil": "python-dateutil",
           "dotenv": "python-dotenv", "jwt": "PyJWT", "Crypto": "pycryptodome", "serial": "pyserial", "git": "GitPython", "attr": "attrs",
           "MySQLdb": "mysqlclient", "psycopg2": "psycopg2-binary", "OpenSSL": "pyOpenSSL", "google.protobuf": "protobuf", "zmq": "pyzmq"}
# Modules old projects import that newer Pythons no longer have.
PY_REMOVED = {"distutils": "3.12", "imp": "3.12", "asyncore": "3.12", "asynchat": "3.12", "smtpd": "3.12", "cgi": "3.13", "crypt": "3.13",
              "telnetlib": "3.13", "pipes": "3.13", "nntplib": "3.13", "imghdr": "3.13", "binhex": "3.11", "formatter": "3.10", "parser": "3.10"}
PY_FIXTURES = {"mocker": "pytest-mock", "benchmark": "pytest-benchmark", "httpx_mock": "pytest-httpx", "requests_mock": "requests-mock",
               "aiohttp_client": "pytest-aiohttp", "qtbot": "pytest-qt", "httpserver": "pytest-httpserver", "freezer": "pytest-freezer"}
PY_OPTIONS = {"--cov": "pytest-cov", "-n": "pytest-xdist", "--numprocesses": "pytest-xdist", "--dist": "pytest-xdist", "--timeout": "pytest-timeout",
              "--asyncio-mode": "pytest-asyncio", "--reruns": "pytest-rerunfailures", "--benchmark": "pytest-benchmark", "--ds": "pytest-django"}
DEPENDENCY_FILES = ("requirements*.txt", "requirements/*.txt", "pyproject.toml", "setup.py", "setup.cfg", "Pipfile", "tox.ini", "environment.yml",
                    "environment.yaml", "poetry.lock", "uv.lock", "Pipfile.lock")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "site-packages", "__pycache__", ".tox", ".codeghost-home", ".codeghost-tmp"}

NO_MODULE_RE = re.compile(r"(?:(?:ModuleNotFoundError|ImportError): |python[\w.]*(?:\.exe)?: )No module named ['\"]?([A-Za-z_][\w.]*)['\"]?")
SHARED_LIB_RE = re.compile(r"ImportError: (\S+?\.(?:so|dylib|dll)[\w.]*): cannot open shared object file")
CHILD_RE = re.compile(r"_execute_child.*?FileNotFoundError: \[(?:Errno 2|WinError 2)\][^\n]*?(?:: '([^'\n]+)')?\s*$", re.S | re.M)
FIXTURE_RE = re.compile(r"fixture '(\w+)' not found")
OPTIONS_RE = re.compile(r"unrecognized arguments: ([^\n]+)")
PIP_RE = re.compile(r"No matching distribution found for ([\w.\[\]-]+)")
SHELL_RE = re.compile(r"(?:^|\n)(?:/bin/)?(?:ba|da|z)?sh: (?:(?:line )?\d+: )?([\w@./+-]+): (?:command )?not found|'([\w@./+-]+)' is not recognized as an internal")
NODE_RE = re.compile(r"Cannot find (?:module|package) ['\"]([^'\"]+)['\"]")
GO_RE = re.compile(r"cannot find module providing package (\S+?)[:;\s]|no required module provides package (\S+?)[:;\s]")
GO_VERSION_RE = re.compile(r"go\.mod requires go >= ([\d.]+)")
JAVA_VERSION_RE = re.compile(r"(?:invalid target release: |release version |invalid source release: )([\d.]+)")
MAVEN_ARTIFACT_RE = re.compile(r"(?:Could not (?:find|transfer) artifact|The following artifacts could not be resolved:|Plugin) ([\w.-]+:[\w.-]+(?::[\w.-]+)*)")
MAVEN_BLOCK_RE = re.compile(r"Could not (?:resolve dependencies|transfer artifact|find artifact)|PluginResolutionException|Unresolveable build extension|"
                            r"could not be resolved", re.I)
NETWORK_RE = re.compile(r"Temporary failure in name resolution|Could not resolve host|getaddrinfo (?:ENOTFOUND|EAI_AGAIN)|dial tcp|UnknownHostException|"
                        r"Network is unreachable|Name or service not known|No route to host|NewConnectionError|ENETUNREACH|certificate verify failed|x509: certificate", re.I)


def _walk(repo: Path) -> Iterable[Path]:
    for here, dirs, files in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        yield Path(here)
        for f in files:
            yield Path(here, f)


def _python_modules(repo: Path) -> Set[str]:
    """Names the repository itself could provide: its .py files and folders with Python in them."""
    names: Set[str] = set()
    for p in _walk(repo):
        if p.suffix in (".py", ".pyx", ".pyi", ".c", ".so", ".pyd"):
            names.add(p.name.split(".")[0])
            if p.suffix in (".py", ".pyx"):
                names.update(p.relative_to(repo).parts[:-1])
    return names


def _declared(repo: Path, *names: str) -> bool:
    text = ""
    for pattern in DEPENDENCY_FILES:
        for f in repo.glob(pattern):
            try:
                text += f.read_text(encoding="utf-8", errors="replace") + "\n"
            except OSError:
                pass
    flat = re.sub(r"[-_.]+", "-", text.lower())
    return any(re.search(r"(?<![a-z0-9-])" + re.escape(re.sub(r"[-_.]+", "-", n.lower())) + r"(?![a-z0-9-])", flat) for n in names)


def _python_package(repo: Path, module: str, own: Set[str]) -> Optional[EnvProblem]:
    top = module.split(".")[0]
    at_root = any((repo / d / n).exists() for d in ("", "src", "lib") for n in (top, top + ".py"))
    if top in own and (at_root or not _declared(repo, top, PY_DIST.get(top, top))):
        return None                                              # the project's own module: a real import error
    if top in PY_REMOVED:
        have = ".".join(map(str, sys.version_info[:2]))
        return EnvProblem(WRONG_VERSION, "Python", f"The code imports `{top}`, which Python {PY_REMOVED[top]} removed (this is Python {have}). "
                                                   "Run it with an older Python, or migrate the import.")
    if top in getattr(sys, "stdlib_module_names", ()):
        return EnvProblem(MISSING_TOOL, top, f"This Python was built without the standard module `{top}`. Use a complete Python installation.")
    dist = PY_DIST.get(top, top)
    declared = _declared(repo, top, dist)
    return EnvProblem(MISSING_PACKAGE, dist, f"The Python package `{dist}` is not installed. " + (
        "The project declares it: install the project's dependencies (--install-deps, or pip install them)." if declared else
        "The project's dependency files do not name it either: declare and install it, or correct the import if it is a typing mistake."), declared)


def _python(repo: Path, text: str, own: Set[str]) -> Optional[EnvProblem]:
    m = PIP_RE.search(text)
    if m:
        return EnvProblem(UNREACHABLE, m.group(1), f"`{m.group(1)}` could not be downloaded from the Python package index (no network, a proxy, or no version for this Python).")
    m = SHARED_LIB_RE.search(text)
    if m:
        return EnvProblem(MISSING_TOOL, m.group(1), f"The system library `{m.group(1)}` is not installed.")
    mods = NO_MODULE_RE.findall(text)
    if mods:                                                     # the last one is the exception that was raised
        return _python_package(repo, mods[-1].rstrip("."), own)
    m = CHILD_RE.search(text)
    if m and m.group(1) and not ("/" in m.group(1) or "\\" in m.group(1)):
        return EnvProblem(MISSING_TOOL, m.group(1), f"The program `{m.group(1)}` is not installed or not on PATH.")
    m = FIXTURE_RE.search(text)
    if m and m.group(1) in PY_FIXTURES:
        plugin = PY_FIXTURES[m.group(1)]
        return EnvProblem(MISSING_PACKAGE, plugin, f"The pytest plugin `{plugin}` is not installed (the tests use its `{m.group(1)}` fixture).", _declared(repo, plugin))
    if "async def functions are not natively supported" in text:
        return EnvProblem(MISSING_PACKAGE, "pytest-asyncio", "No pytest plugin for async tests is installed (for example `pytest-asyncio`).",
                          _declared(repo, "pytest-asyncio", "anyio", "pytest-trio"))
    m = OPTIONS_RE.search(text)
    if m:
        for word in m.group(1).split():
            for opt, plugin in PY_OPTIONS.items():
                if word == opt or (opt.startswith("--") and word.startswith(opt)):
                    return EnvProblem(MISSING_PACKAGE, plugin, f"The pytest plugin `{plugin}` is not installed (the project's pytest options use `{word}`).",
                                      _declared(repo, plugin))
    return None


def _node(repo: Path, text: str) -> Optional[EnvProblem]:
    installed = (repo / "node_modules").is_dir()
    for name in NODE_RE.findall(text):
        if name.startswith((".", "/", "node:")) or re.match(r"[A-Za-z]:[\\/]", name):
            continue                                             # the project's own file
        pkg = "/".join(name.split("/")[:2 if name.startswith("@") else 1])
        declared = _json_names(repo / "package.json", pkg)
        return EnvProblem(MISSING_PACKAGE, pkg, f"The Node package `{pkg}` is not installed. " + (
            "Install the project's dependencies (--install-deps, or npm ci)." if declared else
            "package.json does not name it either: add it, or correct the import."), declared)
    m = SHELL_RE.search(text)
    if m:
        tool = m.group(1) or m.group(2)
        return EnvProblem(MISSING_PACKAGE if not installed else MISSING_TOOL, tool, f"The program `{tool}` is not installed. "
                          "Install the project's dependencies (--install-deps, or npm ci).", _json_names(repo / "package.json", tool))
    return None


def _json_names(path: Path, name: str) -> bool:
    try:
        return f'"{name}"' in path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False


def _go(text: str) -> Optional[EnvProblem]:
    m = GO_VERSION_RE.search(text)
    if m:
        return EnvProblem(WRONG_VERSION, "Go", f"The project needs Go {m.group(1)} or newer.")
    if NETWORK_RE.search(text):
        return EnvProblem(UNREACHABLE, "Go modules", "Go could not download the project's modules (no network, or a proxy is needed).")
    m = GO_RE.search(text)
    if m and "to add it" not in text and "go get" not in text:   # "go get x" means go.mod itself lacks it: the project's bug
        return EnvProblem(MISSING_PACKAGE, m.group(1) or m.group(2), f"The Go module `{m.group(1) or m.group(2)}` is not available.")
    return None


def _maven(text: str) -> Optional[EnvProblem]:
    if "No compiler is provided in this environment" in text:
        return EnvProblem(MISSING_TOOL, "JDK", "Maven found a Java runtime but no compiler. Install a JDK and point JAVA_HOME at it.")
    m = JAVA_VERSION_RE.search(text)
    if m:
        return EnvProblem(WRONG_VERSION, "JDK", f"The installed JDK cannot build for Java {m.group(1)}. Use a JDK that supports it.")
    if MAVEN_BLOCK_RE.search(text):
        m = MAVEN_ARTIFACT_RE.search(text)
        name = m.group(1) if m else "Maven dependencies"
        return EnvProblem(UNREACHABLE if NETWORK_RE.search(text) or "offline" in text else MISSING_PACKAGE, name,
                          f"Maven could not get `{name}`. Check the network, the repository settings and the version in pom.xml.")
    return None


def diagnose(kind: str, repo: Path, text: str, own: Optional[Set[str]] = None) -> Optional[EnvProblem]:
    """What is missing on this machine according to ``text`` (the output of a ``kind`` run: pytest, npm, go or maven),
    or None when nothing says so and the failure is the software's."""
    repo = Path(repo)
    if kind == "pytest":
        return _python(repo, text, own if own is not None else _python_modules(repo))
    return {"npm": lambda: _node(repo, text), "go": lambda: _go(text), "maven": lambda: _maven(text)}.get(kind, lambda: None)()


def needs_internet(text: str) -> Optional[EnvProblem]:
    """For a run in a closed container: what a test prints when it wanted to reach an address outside."""
    if NETWORK_RE.search(text):
        return EnvProblem(UNREACHABLE, "internet", "Some tests need the internet, which the closed container does not have.")
    return None


def merge(problems: Iterable[EnvProblem]) -> List[EnvProblem]:
    """One entry per missing thing, with every test it blocked."""
    out: Dict[tuple, EnvProblem] = {}
    for p in problems:
        have = out.setdefault((p.kind, p.name), p)
        if have is not p:
            have.tests += [t for t in p.tests if t not in have.tests]
    return list(out.values())


# (file that marks the ecosystem, the program its tests need, how to name both)
_ECOSYSTEMS = (("go.mod", "go", "Go", "Go tests"), ("pom.xml", "mvn", "Maven", "Maven tests"))
_NOT_SUPPORTED = (("Cargo.toml", "Rust (cargo)"), ("build.gradle", "Gradle"), ("build.gradle.kts", "Gradle"), ("CMakeLists.txt", "CMake"),
                  ("Gemfile", "Ruby"), ("composer.json", "PHP"), ("*.csproj", ".NET"), ("*.sln", ".NET"))


def missing_runner(repo: Path, which) -> Optional[EnvProblem]:
    """The project has tests CodeGhost can run, but the program that runs them is not installed."""
    for marker, tool, name, what in _ECOSYSTEMS:
        if (repo / marker).is_file() and not which(tool):
            return EnvProblem(MISSING_TOOL, tool, f"{what} were found ({marker}), but {name} is not installed or not on PATH, so they were not run.")
    if npm_test_script(repo) and not which("npm"):
        return EnvProblem(MISSING_TOOL, "npm", "A test script was found (package.json), but Node.js/npm is not installed or not on PATH, so it was not run.")
    return None


def npm_test_script(repo: Path) -> str:
    import json
    try:
        script = (json.loads((repo / "package.json").read_text(encoding="utf-8")).get("scripts") or {}).get("test", "")
    except (OSError, ValueError, AttributeError):
        return ""
    return script if isinstance(script, str) and "no test specified" not in script else ""


def unsupported_runner(repo: Path) -> str:
    """The build system of a project whose tests CodeGhost cannot run yet, or ''."""
    return next((name for marker, name in _NOT_SUPPORTED if any(repo.glob(marker))), "")
