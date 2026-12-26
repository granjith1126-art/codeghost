"""The tools a plan can use. Each one is an existing CodeGhost module; this list says where it is and what it needs.

A tool receives the job (``codeghost_core.pipeline.Job``) and returns its evidence as a small dictionary.
"""

from __future__ import annotations

from dataclasses import dataclass
from importlib import import_module
from typing import Callable, Dict, Optional, Tuple

from codeghost_core.brain.task import PUBLISH, RUN_CODE, WRITE_FOLDER


@dataclass(frozen=True)
class Tool:
    does: str
    where: str = ""                      # "module:function"; empty when the caller brings the function
    needs: Optional[str] = None
    needs_with: Optional[Tuple[str, str]] = None        # (option, permission): protected only when the request has this option
    repeatable: bool = True              # False: never started twice by a resume, because the outside world saw the first try

    def needed(self, options: Dict) -> Optional[str]:
        return self.needs or (self.needs_with[1] if self.needs_with and options.get(self.needs_with[0]) else None)

    def load(self) -> Callable:
        module, name = self.where.split(":")
        return getattr(import_module(module), name)


_P = "codeghost_core.pipeline:"
TOOLS: Dict[str, Tool] = {
    "get": Tool("get a private copy of the repository", _P + "step_get"),
    "scan": Tool("read every file and list the findings", _P + "step_scan"),
    "record_baseline": Tool("record the findings as known", _P + "step_record_baseline", needs=WRITE_FOLDER),
    "repair_tests": Tool("run the project's tests and repair the failing ones", _P + "step_repair_tests", needs=RUN_CODE),
    "fix": Tool("fix the findings in the copy", _P + "step_fix", needs_with=("verify_tests", RUN_CODE)),       # tries the model's patches with the tests
    "test_fixes": Tool("run the project's tests before and after, undo fixes that break one", _P + "step_test_fixes", needs=RUN_CODE),
    "ask_person": Tool("ask the person about each open finding", _P + "step_ask_person"),
    "check": Tool("read every changed file again and give each fix its result state", _P + "step_check"),
    "deliver": Tool("write the patch and the corrected repository", _P + "step_deliver"),
    "write_folder": Tool("write the fixes into the person's folder", _P + "step_write_folder", needs=WRITE_FOLDER),
    "report": Tool("write the reports", _P + "step_report"),
    "publish": Tool("open a pull request with the fixes", _P + "step_publish", needs=PUBLISH, repeatable=False),
    "investigate": Tool("collect evidence for each finding and check the patch on a fresh copy", "codeghost_core.agents.orchestrator:step_investigate"),
    # the website: it keeps its own clones and shows progress on a page
    "risk": Tool("rank functions by their history of bug fixes"),
    "show": Tool("prepare the results page"),
    "keep": Tool("store the fixes for review and download"),
    # commands that are one step
    "graph": Tool("build the import and call graph"),
    "intel": Tool("describe the repository"),
    "tests": Tool("select tests, find untested files and flaky tests"),
    "prepare": Tool("prepare the project's packages for the closed container"),
    "replay": Tool("run the tests of a stored repair again and compare", needs=RUN_CODE),
    "monitor": Tool("compare a scan with the last one"),
    "review": Tool("report what a change introduced"),
    "legacy-heal": Tool("repair failing tests (old command)", needs=RUN_CODE),
    "legacy-explain": Tool("explain one function's risk (old command)"),
    "legacy-fix": Tool("suggest a fix for one function (old command)", needs=RUN_CODE),
    "legacy-pr": Tool("suggest a fix for one function and prepare a pull request (old command)", needs=RUN_CODE),
    "legacy-scan": Tool("explain one function's risk and suggest a fix (old command)", needs=RUN_CODE),
}
