"""The record of one request: what was asked, what is allowed, the steps, and what each step found.

``task.json`` in the output folder is this record. It holds no token and no file contents. The data that steps hand to each
other (the copy of the repository, the changed files) is kept in a private temporary folder until the task ends, so that a
stopped task can continue from its last finished step.
"""

from __future__ import annotations

import json
import os
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

TASK_FILE = "task.json"

# ---- what a request may do beyond reading a copy and writing its own output folder. Only the caller can grant these.
RUN_CODE = "run-code"                    # run the repository's own code (its tests)
WRITE_FOLDER = "write-folder"            # change files in the user's own folder
PUBLISH = "publish"                      # push a branch, open a pull request, post a review
PERMISSIONS = {
    RUN_CODE: "run the repository's own code",
    WRITE_FOLDER: "write into your own folder",
    PUBLISH: "push to GitHub or post there",
}

# ---- how far one fix got. One vocabulary for the command line, the website and the reports.
PROPOSED, APPLIED, TESTED = "proposed", "applied", "tested"
VERIFIED, PARTIALLY_VERIFIED, UNVERIFIED = "verified", "partially_verified", "unverified"
RESULT_STATES = {
    PROPOSED: "a change exists, but it is not in the corrected copy",
    APPLIED: "the change is in the corrected copy; nothing has checked it yet",
    TESTED: "the project's tests ran with the change, and they do not support it",
    VERIFIED: "the problem was there before, is gone now, and the project's tests ran and passed",
    PARTIALLY_VERIFIED: "the problem is gone and no new one appeared, but no project test confirmed the change",
    UNVERIFIED: "the change is in the corrected copy, but its check could not run",
}


@dataclass
class Step:
    name: str
    needs: Optional[str] = None          # a key of PERMISSIONS
    status: str = "waiting"              # waiting | running | done | failed
    tries: int = 0
    seconds: float = 0.0
    evidence: Dict = field(default_factory=dict)      # what the step found, in numbers and file names
    error: str = ""


@dataclass
class Task:
    action: str
    target: str
    options: Dict = field(default_factory=dict)
    permissions: List[str] = field(default_factory=list)
    plan: List[Step] = field(default_factory=list)
    request: str = ""                    # the person's own sentence, when there was one
    commit: str = ""
    status: str = "planned"              # planned | running | stopped | failed | done
    fixes: List[Dict] = field(default_factory=list)   # every fix with its result state, checks made and checks missing
    workspace: str = ""                  # where the data between steps is kept while the task is open
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    created_at: float = field(default_factory=time.time)
    finished_at: Optional[float] = None

    def step(self, name: str) -> Step:
        return next(s for s in self.plan if s.name == name)

    def to_dict(self) -> Dict:
        return asdict(self)

    def save(self, folder: Optional[Path]) -> None:
        if folder is not None:
            write_json(Path(folder) / TASK_FILE, self.to_dict())

    @classmethod
    def load(cls, folder: Path) -> "Task":
        raw = json.loads((Path(folder) / TASK_FILE).read_text(encoding="utf-8"))
        raw["plan"] = [Step(**s) for s in raw["plan"]]
        return cls(**raw)


def write_json(path: Path, data) -> None:
    """Replace the file in one move: a stop in the middle of writing never leaves half a record."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
    for wait in (0.02, 0.1, 0.5, None):
        try:
            return os.replace(tmp, path)
        except PermissionError:              # Windows, while somebody reads the old file
            if wait is None:
                raise
            time.sleep(wait)


def count_states(fixes: List[Dict]) -> Dict[str, int]:
    return {s: n for s in RESULT_STATES if (n := sum(1 for f in fixes if f["state"] == s))}
