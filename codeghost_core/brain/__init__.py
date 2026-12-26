"""One place that receives a request, plans its steps, checks what they may do, runs them and records what came out.

It is a set of fixed rules, not a language model: it does not learn and it does not reason. The work is done by the modules
listed in ``tools.py``; the command line, the website and the old ``main.py`` commands all come through here.
"""

from __future__ import annotations

import logging
import os
import shutil
import stat
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable, Dict, Iterable, Optional

from codeghost_core.brain.planner import plan
from codeghost_core.brain.task import PERMISSIONS, TASK_FILE, Step, Task
from codeghost_core.brain.tools import TOOLS
from codeghost_core.errors import PipelineError

logger = logging.getLogger(__name__)
MAX_TRIES = 3                                # of one step, over all resumes of a task
WORKSPACE_PREFIX = "codeghost_run_"


class BrainError(PipelineError):
    """The request cannot be carried out as given. The message is meant to be shown as is."""


class PermissionNeeded(BrainError):
    pass


def new_task(action: str, target: str, options: Optional[Dict] = None, permissions: Iterable[str] = (), request: str = "",
             needs: Optional[Dict[str, str]] = None) -> Task:
    """Plan a request. ``permissions`` are the caller's own; nothing in the plan or the repository can add one.
    ``needs`` adds a requirement to a step whose options make it protected (for example ``tests --rerun``)."""
    unknown = set(permissions) - set(PERMISSIONS)
    if unknown:
        raise ValueError(f"unknown permission {sorted(unknown)}")
    options = dict(options or {})
    steps = [Step(name, needs=(needs or {}).get(name) or TOOLS[name].needed(options)) for name in plan(action, options)]
    return Task(action=action, target=target, options=options, permissions=sorted(set(permissions)), plan=steps, request=request)


def check_permissions(task: Task) -> None:
    """Before anything runs: a task that would stop halfway for a missing permission does not start."""
    for step in task.plan:
        if step.status != "done" and step.needs and step.needs not in task.permissions:
            raise PermissionNeeded(f"This request would {PERMISSIONS[step.needs]}, and you have not allowed that. "
                                   f"Allow it with --allow {step.needs}, or leave that part out.")


def carry_out(task: Task, job, folder: Optional[Path] = None, tools: Optional[Dict[str, Callable]] = None,
              after_step: Callable[[str], None] = lambda name: None):
    """Run the steps that are not done yet, in order. ``job`` carries the data between steps and is saved after each one;
    ``folder`` is where the record is kept (None: nowhere). ``tools`` brings functions for steps that have no fixed module."""
    check_permissions(task)

    def keep(status: str) -> None:
        task.status = status
        task.commit = getattr(job, "commit", "") or task.commit
        task.fixes = getattr(job, "states", None) or task.fixes
        task.save(folder)

    task.status = "running"
    task.save(folder)
    for step in task.plan:
        if step.status == "done":
            continue
        if step.needs and step.needs not in task.permissions:        # the plan was checked above; this guards the step itself
            raise PermissionNeeded(f"The step '{step.name}' may not run: it would {PERMISSIONS[step.needs]}.")
        if step.tries >= MAX_TRIES:
            task.status = "failed"
            task.save(folder)
            raise BrainError(f"The step '{step.name}' was tried {step.tries} times and did not finish. Start the request again.")
        run = (tools or {}).get(step.name) or TOOLS[step.name].load()
        step.status, step.error, started = "running", "", time.time()
        step.tries += 1
        task.save(folder)
        try:
            step.evidence = run(job) or {}
            job.done[step.name] = step.evidence              # saved together with the step's data: a crash cannot separate the two
            job.save()
        except BaseException as exc:
            stopped = isinstance(exc, (KeyboardInterrupt, SystemExit))
            # A stopped step stays "running": reopen() must know that it had started.
            step.status, step.error = "running" if stopped else "failed", "" if stopped else f"{type(exc).__name__}: {exc}"[:500]
            task.status = "stopped" if stopped else "failed"
            step.seconds = round(step.seconds + time.time() - started, 1)
            task.save(folder)
            raise
        step.status = "done"
        step.seconds = round(step.seconds + time.time() - started, 1)
        keep("running")
        try:
            after_step(step.name)
        except BaseException:
            task.status = "stopped"
            task.save(folder)
            raise
    task.finished_at = time.time()
    keep("done")
    return job


class Command:
    """The job of a command that is a single step: call the function, keep what it returns."""

    def __init__(self, function: Callable):
        self.function, self.result, self.done = function, None, {}

    def __call__(self, _job) -> Dict:
        self.result = self.function()
        return {}

    def save(self) -> None:
        pass


def run_command(action: str, target: str, function: Callable, permissions: Iterable[str] = (), needs: Iterable[str] = ()):
    """Carry out a request that one existing function answers, and return that function's result."""
    job = Command(function)
    needs = list(needs)
    task = new_task(action, target, permissions=permissions)
    missing = [n for n in needs if n not in task.permissions]
    if missing:
        task.plan[0].needs = missing[0]
    elif needs and not task.plan[0].needs:
        task.plan[0].needs = needs[0]
    carry_out(task, job, tools={action: job})
    return job.result


# ------------------------------------------------------------------------------------------------ stopped tasks
def make_workspace(task: Task) -> Path:
    path = Path(tempfile.mkdtemp(prefix=WORKSPACE_PREFIX))
    (path / "task-id").write_text(task.id, encoding="utf-8")
    task.workspace = str(path)
    return path


def workspace_of(task: Task) -> Optional[Path]:
    """The task's own temporary folder, if it is still there. A record can be edited by anyone who can write to the output
    folder, so the path counts only when it is a CodeGhost folder that carries this task's id."""
    if not task.workspace:
        return None
    path = Path(task.workspace)
    try:
        ok = (path.name.startswith(WORKSPACE_PREFIX) and not path.is_symlink() and path.parent.resolve() == Path(tempfile.gettempdir()).resolve()
              and (path / "task-id").read_text(encoding="utf-8") == task.id)
    except OSError:
        return None
    return path if ok else None


class Claim:
    """Marks a workspace as in use, so that two runs never work on one task at the same time (both would write into the folder, and
    both would publish). The operating system lets go of it when the process ends, however it ends."""

    def __init__(self, workspace: Path):
        self._file = open(Path(workspace) / "in-use", "a+b")
        try:
            if os.name == "nt":
                import msvcrt
                self._file.seek(0)
                msvcrt.locking(self._file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self._file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self._file.close()
            raise BrainError("Another CodeGhost run is still working on the request in this output folder. "
                             "Wait for it, or stop it first. To start something else, choose another folder with --out.")

    def release(self) -> None:
        self._file.close()


def remove_tree(path: Path) -> None:
    """Remove a folder of ours, also when git made files in it read-only (Windows refuses to delete those)."""
    def retry(function, name, _error) -> None:
        try:
            os.chmod(name, stat.S_IWRITE)
            function(name)
        except OSError as exc:
            logger.warning("could not remove %s: %s", name, exc)
    shutil.rmtree(path, **({"onexc": retry} if sys.version_info >= (3, 12) else {"onerror": retry}))


def drop_workspace(task: Task) -> None:
    path = workspace_of(task)
    if path is not None:
        remove_tree(path)
    task.workspace = ""


def stopped_task(folder: Path) -> Optional[Task]:
    """The unfinished task recorded in this output folder, or None."""
    if not (Path(folder) / TASK_FILE).is_file():
        return None
    try:
        task = Task.load(folder)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        logger.warning("unreadable task record in %s: %s", folder, exc)
        return None
    return None if task.status == "done" else task


def reopen(task: Task, permissions: Iterable[str], finished: Optional[Dict[str, Dict]] = None) -> Task:
    """Prepare a stopped task to continue. The permissions come from the person who resumes it, never from the record.
    ``finished`` (step -> evidence) comes with the saved data: a step in it is complete even if the record missed that."""
    task.permissions = sorted(set(permissions))
    for step in task.plan:
        if step.name in (finished or {}) and step.status != "done":
            step.status, step.error, step.evidence = "done", "", finished[step.name]
        step.needs = TOOLS[step.name].needed(task.options) or step.needs
        if step.status in ("running", "failed"):
            if not TOOLS[step.name].repeatable:
                raise BrainError(f"The step '{step.name}' had already started when the task stopped, and it may have reached GitHub. "
                                 "Look there first. The files in the output folder are complete.")
            step.status = "waiting"
    return task
