"""Helpers for running a repository's own code (its tests) with as little reach into the host as possible.

Two levels, and what each one does and does not stop:

* ``sandbox="none"`` (a subprocess on this machine): the environment is reduced to a short allow-list (no tokens or API
  keys), HOME and the temp directories point into the throwaway copy, symlinks that lead outside the copy are removed
  before anything runs, and a timeout kills the whole process tree. It does NOT stop code that deliberately opens an
  absolute path or the network: the process still runs as you.
* ``sandbox="docker"``: a closed container (``codeghost_core/closed``): no network, no folder of this machine, no environment of
  this machine, not root, all capabilities dropped, and limits on time, memory, processes and disk.
"""
from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Callable, Dict, List, Optional

SAFE_ENV_KEYS = {"PATH", "HOME", "LANG", "LC_ALL", "PYTHONPATH", "TMPDIR", "TEMP", "TMP",
                 # Windows needs these for Python and subprocesses to start
                 "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "USERPROFILE", "APPDATA", "LOCALAPPDATA"}
# Where each build tool lives and how it is configured; none of these is a credential.
TOOL_ENV_KEYS = {"JAVA_HOME", "GOROOT", "GOFLAGS", "GOPROXY", "MAVEN_HOME", "M2_HOME", "M2", "MAVEN_OPTS", "NODE_PATH", "VIRTUAL_ENV", "CI"}


def copy_without_escaping_links(src: Path, dst: Path, ignore: Optional[Callable] = None) -> List[str]:
    """Copy ``src`` to ``dst`` keeping symlinks as links, then delete every link whose target is outside ``dst``
    (an absolute link to a host file, or ``../../`` out of the tree). Returns the removed links (relative paths)."""
    shutil.copytree(src, dst, ignore=ignore, symlinks=True)
    root = dst.resolve()
    removed: List[str] = []
    for dirpath, dirnames, filenames in os.walk(dst):
        for name in dirnames + filenames:
            p = Path(dirpath) / name
            if not p.is_symlink():
                continue
            try:
                target = p.resolve()
                inside = target == root or root in target.parents
            except (OSError, RuntimeError):                  # a loop or an unreadable link
                inside = False
            if not inside:
                removed.append(p.relative_to(dst).as_posix())
                p.unlink()
    return removed


def confined_env(workdir: Path, extra_keys: Optional[set] = None, base: Optional[Path] = None, tools: str = "") -> Dict[str, str]:
    """Allow-listed environment with HOME and temp directories inside ``base`` (default ``workdir``; created if needed).

    Every way the project's own code runs on this machine must use this, so ``~`` never means the user's home folder.
    Pass a ``base`` outside ``workdir`` when the copy is rebuilt between runs, so tool caches in HOME survive.
    ``tools`` ("go" or "maven") keeps libraries this machine already downloaded usable."""
    keep = SAFE_ENV_KEYS | (extra_keys or set())
    env = {k: v for k, v in os.environ.items() if k in keep}
    real_home = Path.home()
    base = Path(base or workdir)
    home = base / ".codeghost-home"
    tmp = base / ".codeghost-tmp"
    home.mkdir(exist_ok=True)
    tmp.mkdir(exist_ok=True)
    env.update({"HOME": str(home), "USERPROFILE": str(home), "TMPDIR": str(tmp), "TEMP": str(tmp), "TMP": str(tmp),
                "PYTHONDONTWRITEBYTECODE": "1"})
    for key in ("APPDATA", "LOCALAPPDATA"):                   # Windows: also part of the user's profile
        if key in env:
            env[key] = str(home)
    # Moving HOME hides a user-level site-packages (pip install --user pytest); keep it importable.
    import site
    user_site = site.getusersitepackages() if site.ENABLE_USER_SITE else ""
    paths = [str(workdir), str(workdir / "src"), user_site]
    env["PYTHONPATH"] = os.pathsep.join(p for p in paths if p and Path(p).exists())
    if tools == "go":
        env.update(_go_downloads(env, real_home))
    elif tools == "maven":                                    # Java takes the home folder from the user database, not from HOME
        env["JAVA_TOOL_OPTIONS"] = f'"-Duser.home={home}"' if " " in str(home) else f"-Duser.home={home}"
    return env


def _go_downloads(env: Dict[str, str], real_home: Path) -> Dict[str, str]:
    """Let Go use modules this machine already downloaded, which it looks for under HOME. Without this a
    project that builds offline today would stop building."""
    out: Dict[str, str] = {}
    go_path = os.environ.get("GOMODCACHE") or str(Path((os.environ.get("GOPATH") or str(real_home / "go")).split(os.pathsep)[0]) / "pkg" / "mod")
    downloads = Path(go_path) / "cache" / "download"
    if downloads.is_dir():                                    # read-only use: Go copies what it needs into its own cache
        out["GOPROXY"] = f"{downloads.as_uri()},{env.get('GOPROXY', 'https://proxy.golang.org,direct')}"
    out["GOFLAGS"] = (env.get("GOFLAGS", "") + " -modcacherw").strip()      # or the throwaway cache could not be deleted
    return out


def maven_repository() -> List[str]:
    """Maven arguments that keep using the libraries already downloaded. Only that folder is named, not the settings next to
    it: ``~/.m2/settings.xml`` can hold passwords."""
    local = Path.home() / ".m2" / "repository"
    return [f"-Dmaven.repo.local={local}"] if local.is_dir() else []
