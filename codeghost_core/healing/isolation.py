"""Helpers for running a repository's own code (its tests) with as little reach into the host as possible.

Two levels, and what each one does and does not stop:

* ``sandbox="none"`` (a subprocess on this machine): the environment is reduced to a short allow-list (no tokens or API
  keys), HOME and the temp directories point into the throwaway copy, symlinks that lead outside the copy are removed
  before anything runs, and a timeout kills the whole process tree. It does NOT stop code that deliberately opens an
  absolute path or the network: the process still runs as you.
* ``sandbox="docker"``: the copy is the only host folder the container sees, with all capabilities dropped,
  no-new-privileges, memory and process limits. The network stays on so pytest and dependencies can be installed.
"""
from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Callable, Dict, List, Optional

from codeghost_core.healing.runner import SAFE_ENV_KEYS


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


def confined_env(workdir: Path, extra_keys: Optional[set] = None) -> Dict[str, str]:
    """Allow-listed environment with HOME and temp directories inside ``workdir`` (created if needed)."""
    keep = SAFE_ENV_KEYS | (extra_keys or set())
    env = {k: v for k, v in os.environ.items() if k in keep}
    home = workdir / ".codeghost-home"
    tmp = workdir / ".codeghost-tmp"
    home.mkdir(exist_ok=True)
    tmp.mkdir(exist_ok=True)
    env.update({"HOME": str(home), "USERPROFILE": str(home), "TMPDIR": str(tmp), "TEMP": str(tmp), "TMP": str(tmp),
                "PYTHONDONTWRITEBYTECODE": "1"})
    # Moving HOME hides a user-level site-packages (pip install --user pytest); keep it importable.
    import site
    user_site = site.getusersitepackages() if site.ENABLE_USER_SITE else ""
    paths = [str(workdir), str(workdir / "src"), user_site]
    env["PYTHONPATH"] = os.pathsep.join(p for p in paths if p and Path(p).exists())
    return env
