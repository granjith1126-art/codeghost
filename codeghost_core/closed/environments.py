"""Puts a project's packages into a Docker volume, once. Afterwards its tests run without the internet.

Only lists of packages go into the preparing container, never the project's code. Python packages are taken only as ready-made wheels and
npm runs no scripts, so no install script of a package runs either. Maven's own plugin for downloading does run.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import subprocess
import time
import uuid
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Dict, FrozenSet, List, Optional, Sequence, Tuple

from codeghost_core.closed import container, maven
from codeghost_core.closed.needs import CORE, IMAGES, MORE, NAME, TEST, Needs, canonical, name_of, needs_of, python_files, python_project
from codeghost_core.closed.registry import Registry, split_host
from codeghost_core.files import replace_file

_PINNED = re.compile(r"[A-Za-z0-9][\w.-]*==[\w.!+-]+$")
RECIPE = 7                                 # part of every key: raise it when a change here makes old environments wrong
SECONDS = 1200
NODE_SCRATCH = (".cache", ".vite", ".vite-temp", ".vitest")
PLACE = {"pytest": "/deps", "npm": "/work/node_modules", "maven": "/deps", "go": "/deps"}


@dataclass
class Environment:
    kind: str
    ready: bool = False
    reason: str = ""                                 # why it is not ready
    unreachable: bool = False                        # a registry did not answer: trying again later can help
    version: str = ""
    image: str = ""
    image_id: str = ""
    volume: str = ""
    key: str = ""
    notes: List[str] = field(default_factory=list)
    packages: List[str] = field(default_factory=list)
    downloads: List[Dict] = field(default_factory=list)
    created: str = ""
    reused: bool = False
    seconds: float = 0.0

    @property
    def volumes(self) -> List[Tuple[str, str]]:
        return [(self.volume, PLACE[self.kind])] if self.volume else []

    @property
    def replaces(self) -> FrozenSet[str]:
        """What of the project's own folder is left out, because the prepared packages take its place."""
        return frozenset({"node_modules"} if self.kind == "npm" else {".venv", "venv"} if self.kind == "pytest" else {"target"} if self.kind == "maven" else ())

    @property
    def scratch(self) -> List[str]:
        """Folders among the packages that tools write to. They are in memory, and empty again for the next run."""
        return [f"/work/node_modules/{d}" for d in NODE_SCRATCH] if self.kind == "npm" else []

    @property
    def variables(self) -> Dict[str, str]:
        return {
            "pytest": {"PATH": "/deps/venv/bin:/usr/local/bin:/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": "/work"},
            "npm": {"NO_UPDATE_NOTIFIER": "1", "npm_config_update_notifier": "false", "npm_config_cache": "/tmp/npm", "CI": "true"},
            "maven": {"MAVEN_CONFIG": "", "JAVA_TOOL_OPTIONS": "-Duser.home=/tmp/home"},
            "go": {"GOMODCACHE": "/deps/mod", "GOPROXY": "off", "GOFLAGS": "-mod=mod", "GOTOOLCHAIN": "local", "GOCACHE": "/tmp/go-build", "GONOSUMDB": "*"},
        }[self.kind]

    def files(self, workdir: Path) -> Dict[str, bytes]:
        return python_files(workdir) if self.kind == "pytest" else {}

    def settings(self, workdir: Path) -> Dict[str, str]:
        out = dict(self.variables)
        if self.kind == "pytest":
            out["PYTHONPATH"] = ":".join(["/work", *(f"/work/{d}" for d in python_project(workdir).source_dirs), "/work/.codeghost/meta"])
        return out

    def inside(self, command: List[str]) -> List[str]:
        """The command as it is called in the container. This computer's paths mean nothing there."""
        if self.kind == "pytest":
            return ["python", *command[1:]]
        if self.kind == "maven":
            return ["sh", "-c", maven.LOCAL + 'exec mvn "$@"', "mvn", "-o", "-Dmaven.repo.local=/tmp/m2", *maven.NO_CHECKS, *command[1:]]
        return command

    def to_dict(self) -> Dict:
        return asdict(self)


def records_dir() -> Path:
    return Path(os.environ.get("CODEGHOST_ENVIRONMENTS") or Path.home() / ".codeghost" / "environments")


def _docker(*args: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def _image_id(image: str) -> str:
    p = _docker("image", "inspect", "--format", "{{.Id}}", image)
    return p.stdout.strip() if p.returncode == 0 else ""


def image_digest(image: str) -> str:
    """``name@sha256:...``: the same image on every computer. '' when it was built here and never came from a registry."""
    p = _docker("image", "inspect", "--format", "{{range .RepoDigests}}{{.}} {{end}}", image)
    return (p.stdout.split() or [""])[0] if p.returncode == 0 else ""


def _get_image(env: Environment, offline: bool, log: Callable[[str], None]) -> bool:
    env.image_id = _image_id(env.image)
    if env.image_id:
        return True
    if offline:
        env.reason = f"The container image {env.image} is not on this computer yet. Prepare the project once with the internet."
        return False
    log(f"Downloading the container image {env.image} (one time)")
    p = _docker("pull", "--quiet", env.image, timeout=1800)
    env.image_id = _image_id(env.image)
    if not env.image_id:
        env.unreachable, env.reason = True, f"The container image {env.image} could not be downloaded: {(p.stderr or p.stdout).strip()[-200:]}"
    return bool(env.image_id)


def _key(needs: Needs, image_id: str) -> str:
    h = hashlib.sha256(json.dumps([RECIPE, needs.kind, image_id, needs.packages, needs.plugins]).encode())
    for name, data in sorted(needs.files.items()):
        h.update(f"\0{name}\0{len(data)}\0".encode() + data)
    return h.hexdigest()


def _recorded(key: str) -> Optional[Environment]:
    try:
        env = Environment(**json.loads((records_dir() / f"{key}.json").read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError):
        return None
    return env if env.ready and _docker("volume", "inspect", env.volume).returncode == 0 else None


def prepare(kind: str, workdir: Path, log: Callable[[str], None] = lambda m: None, offline: Optional[bool] = None,
            same_as: Optional[Dict] = None) -> Environment:
    """The environment for ``workdir``: the one prepared earlier for the same packages, or a new one. ``same_as`` is the container of an
    evidence record: then the same image and, for Python, exactly the same package versions."""
    if offline is None:
        offline = os.environ.get("CODEGHOST_OFFLINE", "") == "1"
    needs = needs_of(kind, workdir)
    env = Environment(kind=kind, version=needs.version, notes=list(needs.notes))
    env.image = os.environ.get(f"CODEGHOST_DOCKER_IMAGE_{kind.upper()}") or IMAGES[kind].format(needs.version)
    if needs.refuse:
        env.reason = needs.refuse
        return env
    if same_as:
        old = _recorded(str(same_as.get("environment", "")))
        if old and old.kind == kind and old.packages == same_as.get("packages") and image_digest(old.image_id) == same_as.get("image_digest"):
            old.reused = True
            return old
        # Only another version of the image CodeGhost would take anyway: a record may come from somebody else.
        if str(same_as.get("image_digest", "")).startswith(env.image.partition(":")[0] + "@sha256:"):
            env.image = same_as["image_digest"]
        if kind == "pytest":
            needs.packages = [(CORE, p) for p in same_as.get("packages", []) if _PINNED.match(p)]
    if not _get_image(env, offline, log):
        return env
    env.key = _key(needs, env.image_id)
    old = _recorded(env.key)
    if old:
        old.reused = True
        return old
    if offline:
        env.reason = "The project's packages are not on this computer yet. Prepare the project once with the internet (codeghost prepare)."
        return env
    log(f"Preparing the project's packages ({env.image}, one time)")
    started = time.monotonic()
    env.volume = f"codeghost-env-{env.key[:12]}-{uuid.uuid4().hex[:6]}"
    try:
        _make(env, needs)
    except subprocess.TimeoutExpired:
        env.reason = "Docker did not answer in time."
    finally:
        if not env.ready:                                            # also after Ctrl-C: half an environment is never used
            _docker("volume", "rm", "-f", env.volume)
            env.volume = ""
    env.seconds = round(time.monotonic() - started, 1)
    if env.ready:
        env.created = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        records_dir().mkdir(parents=True, exist_ok=True)
        replace_file(records_dir() / f"{env.key}.json", json.dumps(env.to_dict(), indent=1).encode("utf-8"), shared=True)
    return env


def _make(env: Environment, needs: Needs) -> None:
    _docker("volume", "create", "--label", "codeghost=environment", env.volume)
    # A new volume belongs to root; the preparing container does not run as root.
    own = _docker("run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--user", "0:0", "--cap-drop", "ALL", "--cap-add", "CHOWN",
                  "--security-opt", "no-new-privileges", "--log-driver", "none", "--label", "codeghost=run", "--mount", f"type=volume,src={env.volume},dst=/deps,volume-nocopy",
                  "--entrypoint", "chown", env.image_id, container.USER, "/deps", timeout=120)
    if own.returncode != 0:
        env.reason = f"Docker could not prepare a volume: {own.stderr.strip()[-200:]}"
        return
    with _Way(env) as way:
        if not way.registry:
            env.reason = way.problem
            return
        {"pytest": _make_python, "npm": _make_node, "maven": _make_maven, "go": _make_go}[env.kind](env, needs, way)
        env.downloads = way.registry.downloads
        if not env.ready and way.registry.problems and not env.reason:
            env.unreachable, env.reason = True, f"The package registry did not answer: {way.registry.problems[-1]}"
        elif not env.ready and way.registry.left <= 0:
            env.reason = "The project's packages are too large to prepare (over 3 GB)."
        env.reason = "" if env.ready else env.reason or f"The packages could not be prepared: {_last_error(way.output)}"


def _last_error(output: str) -> str:
    lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
    errors = [ln for ln in lines if re.search(r"\b(?:ERROR|ERR!|error|fatal)\b", ln) and not re.search(r"complete log of this run|\[Help|re-run Maven", ln)]
    return " ".join((errors or lines)[:3])[:400]


class _Way:
    """The network the preparing container gets, with the registry server on it."""

    def __init__(self, env: Environment):
        self.env, self.registry, self.network, self.problem, self.output = env, None, "", "", ""
        self._made = ""

    def __enter__(self) -> "_Way":
        desktop = platform.system() != "Linux" or "Docker Desktop" in _docker("info", "--format", "{{.OperatingSystem}}").stdout
        if desktop:                                                  # its containers live in a virtual machine that knows this computer by name
            self._try("bridge", "127.0.0.1", "host.docker.internal")
        else:
            self._made = f"codeghost-{uuid.uuid4().hex[:10]}"
            made = _docker("network", "create", "--internal", "--label", "codeghost=run", self._made)
            gateway = _docker("network", "inspect", "-f", "{{range .IPAM.Config}}{{.Gateway}} {{end}}", self._made).stdout.split() if made.returncode == 0 else []
            if not (gateway and self._try(self._made, gateway[0], gateway[0])):
                # A firewall can keep containers from reaching this computer. Its own network always can.
                self._try("host", "127.0.0.1", "127.0.0.1")
        if not self.registry:
            self.problem = "The preparing container could not reach this computer. A firewall may block it."
        return self

    def _try(self, network: str, bind: str, seen_as: str) -> bool:
        try:
            registry = Registry(self.env.kind, bind, seen_as).__enter__()
        except OSError:
            return False
        self.network, host_port = network, split_host(registry.url)
        # An address outside the package paths is refused by the server itself: an answer proves that the way is open.
        code, _, _, _ = self._run(_REACH, ["%s" % host_port[0], str(host_port[1])], {}, 60)
        if code == 0:
            self.registry = registry
            return True
        registry.__exit__()
        return False

    def __exit__(self, *_) -> None:
        if self.registry:
            self.registry.__exit__()
        if self._made:
            _docker("network", "rm", self._made)

    def _run(self, script: str, args: List[str], files: Dict[str, bytes], seconds: int, variables: Optional[Dict[str, str]] = None) -> Tuple[int, bytes, str, bool]:
        limits = container.Limits()
        cmd = [*container.base_command(container.new_name(), limits, self.network, limits.disk),
               "--tmpfs", f"/work:rw,exec,nosuid,nodev,uid=10001,gid=10001,mode=755,size={limits.disk}", "--workdir", "/work",
               "--mount", f"type=volume,src={self.env.volume},dst={PLACE[self.env.kind]},volume-nocopy",
               *[a for k, v in (variables or {}).items() for a in ("-e", f"{k}={v}")], self.env.image_id, "-c",
               'cd /work && tar -xf - || exit 97\nmkdir -p "$HOME"\n' + script, "sh", *args]
        return container.stream(cmd, container.pack_files(files), seconds)

    def run(self, script: str, files: Dict[str, bytes], more: Sequence[str] = (), variables: Optional[Dict[str, str]] = None) -> Tuple[int, str]:
        """(exit code, what the tool said). Standard output comes back too: the scripts print the list of packages there."""
        code, out, self.output, timed_out = self._run(script, [self.registry.url, *more], files, SECONDS, variables)
        self.printed = out.decode("utf-8", "replace")
        if timed_out:
            self.env.reason = f"Preparing the packages did not finish within {SECONDS // 60} minutes."
        return code, self.output


# bash and node images differ in their tools; every one of them has one of these
_REACH = """h=$1; p=$2
if command -v bash >/dev/null 2>&1; then timeout 10 bash -c "exec 3<>/dev/tcp/$h/$p"; else timeout 10 sh -c "nc -z $h $p"; fi"""


# ------------------------------------------------------------------------------------------------ one function per kind
_PIP = """python -m venv --clear /deps/venv >&2 || exit 96
/deps/venv/bin/python -m pip install --no-input --disable-pip-version-check --only-binary :all: --no-cache-dir --progress-bar off \\
  --retries 2 --index-url "$1/simple/" --trusted-host "$(echo "$1" | sed 's|^http://||; s|:.*||')" -r packages.txt >&2 || exit 1
/deps/venv/bin/python -m pip freeze --disable-pip-version-check"""


def _make_python(env: Environment, needs: Needs, way: "_Way") -> None:
    wanted = list(needs.packages)
    for _ in range(12):
        listing = "\n".join(dict.fromkeys(r for _, r in wanted)) + "\n"
        code, said = way.run(_PIP, {"packages.txt": listing.encode()})
        if code == 0:
            env.packages, env.ready = way.printed.split("\n")[:-1], True
            return
        if env.reason or way.registry.problems:
            return
        smaller = _relax(wanted, said, env)
        if smaller is None:
            return
        wanted = smaller


def _relax(wanted: List[Tuple[int, str]], said: str, env: Environment) -> Optional[List[Tuple[int, str]]]:
    """The next smaller list to try after pip refused one, or None. Every change is noted: the tests then run with something else."""
    m = re.search(r"No matching distribution found for ([A-Za-z0-9][\w.-]*)", said)
    if m:
        name, names = canonical(m.group(1)), {name_of(r) for _, r in wanted}
        if name not in names:                                        # a package needed by one of the packages
            by = re.search(r"satisfies the requirement " + re.escape(m.group(1)) + r"[^\n]*\(from ([A-Za-z0-9][\w.-]*?)(?:[=<>!~\[ ]|\)|-\d)", said)
            if not by or canonical(by.group(1)) not in names:
                return None
            env.notes.append(f"`{canonical(by.group(1))}` was left out: it needs `{name}`, which has no ready-made package for this version.")
            return [(g, r) for g, r in wanted if name_of(r) != canonical(by.group(1))]
        out, changed = [], False
        exists = re.search(r"satisfies the requirement " + re.escape(m.group(1)) + r"[^\n]*from versions: (?!none)", said)
        for g, r in wanted:
            if name_of(r) != name:
                out.append((g, r))
                continue
            parts = NAME.match(r)
            marker = parts.group(3).partition(";")[1:]
            loose = f"{parts.group(1)}{parts.group(2) or ''}{' ' + ''.join(marker) if marker[0] else ''}"
            if exists and re.search(r"[<>=!~]", parts.group(3).partition(";")[0]):
                out.append((g, loose))
                env.notes.append(f"`{r}` has no ready-made package for Python {env.version}; another version is used.")
                changed = True
            else:
                env.notes.append(f"`{name}` was left out: it has no ready-made package, and its install script is not run.")
                changed = True
        return out if changed else None
    if re.search(r"ResolutionImpossible|conflicting dependencies|resolution-too-deep|Invalid requirement", said):
        bad = re.search(r"Invalid requirement: '([^']+)'", said)
        if bad:
            env.notes.append(f"`{bad.group(1)[:80]}` could not be read, so it was left out.")
            return [(g, r) for g, r in wanted if r != bad.group(1)] if any(r == bad.group(1) for _, r in wanted) else None
        worst = max(g for g, _ in wanted)
        if worst == MORE:
            env.notes.append("The packages for development tools conflict with the others, so they were left out.")
            return [(g, r) for g, r in wanted if g != MORE]
        if worst == TEST and any(g == CORE for g, _ in wanted):
            pins = [(g, r) for g, r in wanted if g == TEST and "==" in r]
            if pins:
                env.notes.append("The exact versions of the test packages conflict with the others, so newer ones are used.")
                return [(g, NAME.match(r).group(1) + (NAME.match(r).group(2) or "") if (g, r) in pins else r) for g, r in wanted]
    return None


_NPM = """export npm_config_registry="$1/" npm_config_cache=/tmp/npm npm_config_ignore_scripts=true npm_config_audit=false npm_config_fund=false \\
  npm_config_update_notifier=false npm_config_fetch_retries=1 npm_config_fetch_retry_mintimeout=500 npm_config_fetch_retry_maxtimeout=1000
if [ -f package-lock.json ]; then npm ci --no-progress >&2 || npm ci --no-progress --legacy-peer-deps >&2 || exit 1
else npm install --no-progress >&2 || npm install --no-progress --legacy-peer-deps >&2 || exit 1; fi
mkdir -p """ + " ".join(f"node_modules/{d}" for d in NODE_SCRATCH) + """
npm ls --all --parseable --long 2>/dev/null | sed 's/^[^:]*://; s/:.*//' | sort -u"""


def _make_node(env: Environment, needs: Needs, way: "_Way") -> None:
    code, _ = way.run(_NPM, needs.files)
    env.ready = code == 0
    env.packages = [ln for ln in way.printed.splitlines() if "@" in ln]


_JAVA = {"MAVEN_CONFIG": "", "JAVA_TOOL_OPTIONS": "-Duser.home=/tmp/home"}


def _make_maven(env: Environment, needs: Needs, way: "_Way") -> None:
    code, _ = way.run(maven.READ, needs.files, variables=_JAVA)
    if code != 0:
        return
    try:
        projects = maven.projects_in(way.printed)
    except ET.ParseError:
        env.reason = "Maven could not write down what the project needs."
        return
    newest = needs.packaging                                       # the version is only known once Maven has chosen it
    code, _ = way.run(maven.FETCH, maven.questions(projects, needs.plugins), ["newest" if newest else ""], _JAVA)
    if code == 0:
        surefire = re.findall(r"^maven-surefire-plugin-(\d[\w.-]*)\.jar$", way.printed, re.M) if newest else []
        optional = maven.optional_packages(way.printed)
        if surefire or optional:
            code, _ = way.run(maven.FETCH, maven.questions([], optional, surefire), variables=_JAVA)
    env.packages = way.printed.split(maven.MARK)[0].split()
    env.ready = code == 0


def _make_go(env: Environment, needs: Needs, way: "_Way") -> None:
    script = 'GOPROXY="$1" GOFLAGS=-modcacherw GONOSUMDB="*" GOTOOLCHAIN=local GOCACHE=/tmp/go-build GOMODCACHE=/deps/mod go mod download -json >&2'
    code, _ = way.run(script, needs.files)
    env.ready = code == 0


# ------------------------------------------------------------------------------------------------ housekeeping
def prepared() -> List[Environment]:
    out = []
    for f in sorted(records_dir().glob("*.json")) if records_dir().is_dir() else []:
        env = _recorded(f.stem)
        if env:
            out.append(env)
    return out


def remove_all() -> int:
    """Delete every prepared environment. Images stay: other programs may use them."""
    names = _docker("volume", "ls", "-q", "--filter", "label=codeghost=environment").stdout.split()
    done = [n for n in names if _docker("volume", "rm", n).returncode == 0]
    for f in records_dir().glob("*.json") if records_dir().is_dir() else []:
        if _recorded(f.stem) is None:
            f.unlink(missing_ok=True)
    return len(done)
