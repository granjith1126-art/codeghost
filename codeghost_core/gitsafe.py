"""Run git in somebody else's checkout without running what that checkout configures.

A folder brings its own ``.git/config`` and ``.git/hooks``. Git starts programs named there for commands as harmless as
``git status`` (``core.fsmonitor``), ``git add`` (``filter.*.clean``) or ``git diff`` (``diff.*.textconv``). Asking CodeGhost to
read a folder is not permission to run them, so they are switched off for every git command CodeGhost starts. The user's own
settings (``~/.gitconfig``) and the folder's harmless settings, such as line endings, still count.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Tuple

_FILTER = r"filter\..*\.(?:clean|smudge|process)"
# A setting that names a program -> what it becomes when the checkout itself sets it.
_PROGRAMS = (
    (_FILTER, ""), (r"merge\..*\.driver", ""),
    (r"core\.(?:askpass|gitproxy|alternaterefscommand)", ""), (r"core\.sshcommand", "ssh"), (r"credential\.(?:.*\.)?helper", ""),
    (r"remote\..*\.uploadpack", "git-upload-pack"), (r"remote\..*\.receivepack", "git-receive-pack"),
    (r"(?:commit|tag|push)\.gpgsign", "false"), (r"log\.showsignature", "false"), (r"protocol\.ext\.allow", "never"),
)
NO_DRIVERS = ("--no-ext-diff", "--no-textconv")          # for every ``git diff`` and ``git log -p`` (``git blame`` takes the second)


def git_env(folder: Optional[Path] = None, env: Optional[Dict[str, str]] = None, settings: Tuple[Tuple[str, str], ...] = ()) -> Dict[str, str]:
    """The environment for one git command in ``folder``. ``settings`` are more ``(key, value)`` pairs for that command."""
    env = dict(os.environ if env is None else env)
    first = int(env.get("GIT_CONFIG_COUNT") or 0)
    pairs: List[Tuple[str, str]] = [*settings, ("core.fsmonitor", "false"), ("core.hooksPath", os.devnull)]
    if folder is not None:
        for key in _own_settings(Path(folder)):
            pairs += [(key, value) for pattern, value in _PROGRAMS if re.fullmatch(pattern, key, re.I | re.S)]
            if re.fullmatch(_FILTER, key, re.I | re.S):          # git refuses a file whose filter does nothing, unless told that this is fine
                pairs.append((key.rpartition(".")[0] + ".required", "false"))
    for n, (key, value) in enumerate(pairs, first):
        env[f"GIT_CONFIG_KEY_{n}"], env[f"GIT_CONFIG_VALUE_{n}"] = key, value
    env["GIT_CONFIG_COUNT"] = str(first + len(pairs))
    return env


def _own_settings(folder: Path) -> List[str]:
    """Names of the settings the checkout brings itself. Reading them runs nothing."""
    names: List[str] = []
    for scope in ("--local", "--worktree"):
        try:
            out = subprocess.run(["git", "config", scope, "--includes", "--name-only", "-z", "--list"], cwd=folder, capture_output=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            continue
        if out.returncode == 0:
            names += [os.fsdecode(n) for n in out.stdout.split(b"\0") if n]
    return list(dict.fromkeys(names))
