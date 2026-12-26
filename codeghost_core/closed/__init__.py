"""The closed runner: a repository's own code runs in a container that has nothing to reach.

* ``needs.py`` reads which language version and packages a project asks for. It reads files; it runs nothing.
* ``environments.py`` puts those packages into a Docker volume, once, with the internet. No code of the repository is there, and no install
  script of a package runs. ``registry.py`` is the only way out, and it leads to the package registries only.
* ``container.py`` runs the tests: no network, no folder of this computer, no tokens, and limits on time, memory, processes and disk.

``run_tests_closed`` is what the rest of CodeGhost calls. When no container can be used, nothing runs.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Callable, List, Optional

from codeghost_core.closed.container import Finished, Limits, run_closed, unavailable
from codeghost_core.closed.environments import Environment, prepare

__all__ = ["Environment", "Finished", "Limits", "default_sandbox", "prepare", "run_closed", "run_tests_closed", "unavailable"]


def default_sandbox() -> str:
    """Where a repository's code runs when the person did not say: in a container. ``CODEGHOST_SANDBOX=none`` is the person's choice to
    run it on this machine, for example because this machine is itself a throwaway container."""
    return "none" if os.environ.get("CODEGHOST_SANDBOX", "").strip().lower() == "none" else "docker"


def run_tests_closed(kind: str, workdir: Path, command: List[str], timeout: int, log: Callable[[str], None] = lambda m: None,
                     offline: Optional[bool] = None, limits: Optional[Limits] = None, environment: Optional[Environment] = None) -> Finished:
    """Prepare the project's environment if that has not been done yet, then run ``command`` on a copy of ``workdir`` in a closed container.
    The test reports are written back into ``workdir``; nothing else is."""
    why = unavailable()
    if why:
        return Finished(ran=False, note=why)
    env = environment or prepare(kind, Path(workdir), log=log, offline=offline)
    if not env.ready:
        return Finished(ran=False, note=env.reason, environment=env)
    done = run_closed(env, Path(workdir), command, timeout, limits)
    done.environment = env
    return done
