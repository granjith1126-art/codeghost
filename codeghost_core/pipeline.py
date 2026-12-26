"""Headless CodeGhost: scan a repository, fix what it finds, write the corrected repo. No web UI, no server.

    result = run_fix("https://github.com/owner/repo", out_dir="codeghost-out")

Used by ``python codeghost.py fix <repo>`` (see ``codeghost_core/cli.py``) and importable from any script or AI coding agent.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
from dataclasses import replace, asdict, dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional

from codeghost_core.config import DEFAULT_BASELINE, Config, ConfigError, apply_filters, load_baseline, load_config, write_baseline
from codeghost_core.analysis.universal_scanner import scan_repository_all_files
from codeghost_core.api.export import check_delivery, extract_fixed_zip, save_fix, write_fixed_zip
from codeghost_core.api.report import to_markdown, to_sarif
from codeghost_core.errors import PipelineError
from codeghost_core.files import replace_file
from codeghost_core.gitsafe import git_env
from codeghost_core.healing.languages import SUPPORTED_FOR_HEALING, detect_language

logger = logging.getLogger(__name__)

GITHUB_SHORT_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
GIT_IDENT = ["-c", "user.name=CodeGhost", "-c", "user.email=codeghost@localhost", "-c", "commit.gpgsign=false"]


@dataclass
class FixRun:
    target: str
    name: str
    commit: str
    language: Optional[str]
    files_scanned: int
    findings_before: int           # errors + warnings found by the scan
    errors_before: int
    findings_fixed: int
    findings_remaining: int
    files_changed: int
    tests_fixed: int = 0
    tests_failing_before: int = 0  # failures of the software; tests this machine cannot run are in ``environment``
    environment: List[Dict] = field(default_factory=list)        # what this machine lacks to run the project's tests
    status: str = "no_findings"    # no_findings | healed | partially_healed | not_healed | environment_blocked
    model: Optional[str] = None
    model_note: str = ""
    model_error: str = field(default="", repr=False)             # shown by the website; ``model_note`` says it for the command line
    manual_review: List[Dict] = field(default_factory=list)       # findings that need a human decision
    unfixed: List[Dict] = field(default_factory=list)             # findings no fix could be verified for
    approved: int = 0                                              # fixes a person approved (--ask)
    declined: int = 0                                              # fixes a person turned down
    outputs: Dict[str, str] = field(default_factory=dict)
    seconds: float = 0.0
    applied_in_place: bool = False
    suppressed: Dict[str, int] = field(default_factory=dict)      # findings hidden by config, comments or the baseline
    baseline_written: str = ""
    sbom: Dict = field(default_factory=dict)                    # components / vulnerabilities in sbom.cdx.json
    tests_gate: Dict = field(default_factory=dict)              # result of --verify-tests
    delivery: Dict = field(default_factory=dict)                # corrected copy compared with the original, file by file
    fix_diffs: List[Dict] = field(default_factory=list, repr=False)   # [{file_path, line, rule_id, diff}] of accepted fixes
    fixes: List[Dict] = field(default_factory=list)              # every fix in the corrected copy: confidence, explanation, result state
    result_states: Dict[str, int] = field(default_factory=dict)  # fixes per state (codeghost_core/brain/task.py: RESULT_STATES)
    in_place_note: str = ""                                      # why the fixes were not written into the folder
    reviews: List[Dict] = field(default_factory=list, repr=False)     # reviewer verdicts (investigate command), in memory only

    def to_dict(self) -> Dict:
        d = asdict(self)
        d.pop("reviews", None)
        d.pop("model_error", None)
        d.pop("fix_diffs", None)                    # in-memory only: full diffs belong in the patch, not in summary.json
        return d


GIT_MISSING = ("git is not installed or not on PATH, and CodeGhost needs it. Install it from https://git-scm.com/downloads "
               "(or with your package manager, for example `apt install git`, `brew install git` or `winget install Git.Git`), "
               "open a new terminal and try again.")


def normalize_target(target: str) -> str:
    """``owner/repo`` -> https URL; URLs and local paths pass through."""
    t = target.strip()
    if Path(t).exists():
        return str(Path(t).resolve())
    if GITHUB_SHORT_RE.match(t):
        return f"https://github.com/{t}"
    if t.startswith(("https://", "http://", "git@", "ssh://", "file://")):
        return t
    raise PipelineError(f"'{target}' is not a folder on this machine or a repository link. "
                        "Use a path, 'owner/repo', or a full URL such as https://github.com/owner/repo.")


def _repo_name(target: str) -> str:
    """A short, safe folder name for a repository link or a path. Never contains a path separator or a drive letter, so
    joining it to a temporary directory can never resolve to the user's own folder (a Windows path such as C:\\a\\b used to)."""
    base = re.split(r"[\\/]+", target.rstrip("/\\"))[-1].split(":")[-1]
    base = re.sub(r"\.git$", "", base)
    base = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip(".") or "repo"
    return base


def _git(*args: str, cwd: Optional[Path] = None, token: Optional[str] = None, timeout: int = 900) -> str:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never"}     # never hang waiting for a password
    settings = ()
    if token:       # passed through the environment so it never shows up in a process list or a URL
        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        settings = (("http.https://github.com/.extraheader", f"AUTHORIZATION: basic {basic}"),)
    cmd = ["git", *args]
    if not shutil.which("git"):
        raise PipelineError(GIT_MISSING)
    env = git_env(cwd, env, settings)
    try:
        return subprocess.run(cmd, cwd=cwd, check=True, capture_output=True, text=True, errors="replace",
                              timeout=timeout, env=env).stdout
    except subprocess.CalledProcessError as exc:
        err = exc.stderr or ""
        if "SEC_E_UNTRUSTED_ROOT" in err or "schannel" in err.lower():          # Windows certificate store quirk
            return subprocess.run(["git", "-c", "http.sslBackend=openssl", *args], cwd=cwd, check=True, capture_output=True,
                                  text=True, errors="replace", timeout=timeout, env=env).stdout
        raise


def prepare_workdir(target: str, work: Path, token: Optional[str] = None, full_history: bool = False,
                    ref: Optional[str] = None, skip: Optional[Path] = None) -> str:
    """Put a pristine copy of the repository in ``work`` as a git checkout and return its commit. Never touches the original.
    ``skip`` is a folder inside it to leave out (CodeGhost's own output folder)."""
    if "://" in target or target.startswith("git@"):
        args = ["clone", "--quiet"]
        if not full_history and not ref:
            args += ["--depth", "1"]
        try:
            _git(*args, "--", target, str(work), token=token)
            if ref:
                _git("checkout", "--quiet", ref, cwd=work, token=token)
        except subprocess.CalledProcessError as exc:
            err = (exc.stderr or "").lower()
            if "not found" in err or "could not read username" in err or "authentication" in err or "terminal prompts disabled" in err:
                raise PipelineError("Repository not found, or it is private" + (", or the token was rejected or lacks access to it" if token else "")
                                    + ". For a private repository set GITHUB_TOKEN (or pass --token), or clone it yourself and pass the folder path.")
            raise PipelineError(f"git clone failed: {(exc.stderr or '').strip()[-300:]}")
        except subprocess.TimeoutExpired:
            raise PipelineError("Cloning timed out. Clone the repository yourself and pass the folder path.")
        return _git("rev-parse", "HEAD", cwd=work).strip()

    src = Path(target)
    if not src.is_dir():
        raise PipelineError(f"{target} is not a folder.")
    try:
        shutil.copytree(src, work, symlinks=True, ignore=_copy_filter(src, skip))
        if (src / ".git").is_file():
            # A linked worktree or a submodule: its .git file points at the user's own git data, so using it here would
            # commit to THEIR branch. Give the copy its own history instead.
            bare = work.parent / (work.name + ".history")
            _git("clone", "--quiet", "--no-checkout", "--no-hardlinks", "--", str(src), str(bare))
            shutil.move(str(bare / ".git"), str(work / ".git"))
            shutil.rmtree(bare, ignore_errors=True)
    except shutil.Error as exc:
        first = exc.args[0][0] if exc.args and exc.args[0] else ("?", "?", str(exc))
        raise PipelineError(f"Could not copy {len(exc.args[0]) if exc.args else 1} file(s), for example {first[0]}: {first[2]}")
    except subprocess.CalledProcessError as exc:
        raise PipelineError(f"Could not read the folder's git history: {(exc.stderr or '').strip()[-300:]}")
    if not (work / ".git").exists():
        _git("init", "--quiet", cwd=work)
    # Record the working tree exactly as it is now (uncommitted edits included), so the patch is relative to what the user has.
    # The user's own commit hooks came along with .git; ``git_env`` keeps them from running for this internal snapshot.
    try:
        _git("add", "-A", cwd=work)
    except subprocess.CalledProcessError as exc:
        raise PipelineError(f"git could not read the folder: {(exc.stderr or '').strip()[-300:]}")
    status = _git("status", "--porcelain", cwd=work)
    has_head = subprocess.run(["git", "rev-parse", "--verify", "HEAD"], cwd=work, capture_output=True, env=git_env(work)).returncode == 0
    if status.strip() or not has_head:
        _git(*GIT_IDENT, "commit", "--quiet", "--allow-empty", "-m", "codeghost snapshot", cwd=work)
    return _git("rev-parse", "HEAD", cwd=work).strip()


INSTALLED_DIRS = {"node_modules", ".venv", "venv", "__pycache__"}       # put there by a package manager or the interpreter
OUTPUT_DIRS = {"target", "dist", "build"}                                # usually build output, but some repositories keep sources there


def _own_folders(src: Path) -> Optional[set]:
    """Every folder that holds a file git tracks or would add, or None when ``src`` is not a git checkout."""
    if not (src / ".git").exists():
        return None
    try:
        names = _git("ls-files", "-z", "--cached", "--others", "--exclude-standard", cwd=src)
    except (OSError, subprocess.SubprocessError):
        return None
    return {str(p) for n in names.split("\0") if n for p in Path(n).parents}


def _output_inside(src: Path, out: Path) -> Optional[Path]:
    """The folder to leave out of the copy when the output goes inside the repository itself (``fix .`` does that by
    default), or None. Never a folder that holds anything else."""
    src, out = src.resolve(), out.resolve()
    if src not in out.parents:
        return None
    names = {p.name for p in out.iterdir()} if out.exists() else set()
    if names and not {"summary.json", "report.sarif"} <= names and names != {"task.json"}:      # task.json alone: a request stopped early
        return None
    while out.parent != src and out.parent.exists() and all(p == out for p in out.parent.iterdir()):
        out = out.parent
    return out


def _copy_filter(src: Path, leave: Optional[Path] = None) -> Callable:
    """Which folders not to copy. One named ``build`` or ``node_modules`` is skipped only when it is not part of the
    repository; without git to say so, only folders of installed packages are."""
    own = _own_folders(src)

    def skip(here: str, names: List[str]) -> set:
        out = set()
        for n in names:
            path = Path(here) / n
            if leave is not None and n == leave.name and path.resolve() == leave:
                out.add(n)
                continue
            try:
                mode = path.lstat().st_mode
            except OSError:
                continue
            if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
                out.add(n)                                              # a socket or pipe has no content to copy
            elif stat.S_ISDIR(mode) and n in INSTALLED_DIRS | OUTPUT_DIRS:
                part = str(path.relative_to(src)) in own if own is not None else n in OUTPUT_DIRS
                if not part and next(os.scandir(path), None) is not None:       # an empty one costs nothing to keep
                    out.add(n)
            elif n == ".git" and Path(here) == src and not stat.S_ISDIR(mode):
                out.add(n)
        return out
    return skip


def _left_out(src: Path, work: Path, leave: Optional[Path] = None) -> List[Dict[str, str]]:
    """What is in the user's folder but not in the corrected copy, and why. Nothing is left out silently."""
    rows: List[Dict[str, str]] = []
    skip = _copy_filter(src, leave)
    for here, dirs, files in os.walk(src):
        gone = skip(here, dirs + files) - {".git"}
        for n in sorted(gone):
            reason = ("CodeGhost's own output" if (Path(here) / n).resolve() == leave else
                      "installed packages or caches: reinstall them" if n in INSTALLED_DIRS else
                      "build output ignored by git" if n in OUTPUT_DIRS else "not a regular file")
            rows.append({"path": (Path(here) / n).relative_to(src).as_posix(), "reason": reason})
        dirs[:] = [d for d in dirs if d not in gone and d != ".git"]
    ignored = _git("ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory", cwd=work)
    rows += [{"path": n.rstrip("/"), "reason": "ignored by git, so not part of the repository (it may hold secrets)"}
             for n in ignored.split("\0") if n]
    return sorted(rows, key=lambda r: r["path"])


@dataclass
class Job:
    """What the steps of one request hand to each other. ``save`` keeps it on disk, so a stopped request can continue."""
    target: str                                                 # resolved: a link or an absolute path
    name: str
    out: Path
    work: Path                                                  # private temporary folder (or the website's own task folder)
    repo: Path                                                  # the pristine copy; no step changes it
    options: Dict = field(default_factory=dict)
    own_output: Optional[str] = None                            # CodeGhost's output folder inside the repository: not part of the copy
    commit: str = ""
    language: Optional[str] = None
    run: Optional[FixRun] = None
    findings: List[Dict] = field(default_factory=list)
    fingerprints: List[str] = field(default_factory=list)       # of every finding, for a new baseline
    test_changed: Dict[str, str] = field(default_factory=dict)  # files changed to repair failing tests
    changed: Dict[str, str] = field(default_factory=dict)       # every changed file
    attempts: List = field(default_factory=list)                # FindingAttempt
    test_repairs: List[Dict] = field(default_factory=list)      # accepted repairs of failing tests
    states: List[Dict] = field(default_factory=list)            # each fix with its result state
    done: Dict[str, Dict] = field(default_factory=dict)         # finished step -> its evidence
    fix_totals: Dict = field(default_factory=dict)              # the fixer's own count, shown by the website
    tests: Dict = field(default_factory=dict)                   # result of repairing failing tests
    spent: float = 0.0                                          # seconds used before a stop
    # not saved: the caller gives these again when a stopped request continues
    token: Optional[str] = None
    log: Callable[[str], None] = lambda msg: None
    ask: Optional[Callable] = None
    reviewer: Optional[Callable] = None
    progress: Optional[Callable[[int, int], None]] = None
    risk: Optional[Dict] = None                                 # (file, function) -> risk, to try the likeliest function first
    skip_polyglot: tuple = ()
    commit_counts: Optional[Dict[str, int]] = None
    settings_note: str = ""
    pull_request: str = ""
    publish_error: str = ""
    report: object = None                                       # the scanner's full report (website)
    result: Optional[Dict] = None                               # what the investigation returns

    KEPT = ("target", "name", "options", "own_output", "commit", "language", "findings", "fingerprints", "test_changed", "changed",
            "test_repairs", "states", "done", "fix_totals", "tests", "pull_request", "publish_error")

    def __post_init__(self) -> None:
        self.started = time.time()

    @property
    def is_local(self) -> bool:
        return Path(self.target).is_dir()

    @property
    def todo(self) -> List[Dict]:
        return [f for f in self.findings if f["severity"] in ("error", "warning")]

    def seconds(self) -> float:
        return round(self.spent + time.time() - self.started, 1)

    def save(self) -> None:
        from codeghost_core.brain.task import write_json
        write_json(self.work / "job.json", {**{k: getattr(self, k) for k in self.KEPT}, "out": str(self.out), "repo": str(self.repo),
                                            "spent": self.seconds(), "run": asdict(self.run) if self.run else None,
                                            "attempts": [asdict(a) for a in self.attempts]})

    @classmethod
    def load(cls, work: Path) -> "Job":
        from codeghost_core.healing.findings_fix import FindingAttempt
        raw = json.loads((Path(work) / "job.json").read_text(encoding="utf-8"))
        run, attempts = raw.pop("run"), raw.pop("attempts")
        return cls(work=Path(work), out=Path(raw.pop("out")), repo=Path(raw.pop("repo")), run=FixRun(**run) if run else None,
                   attempts=[FindingAttempt(**a) for a in attempts], **raw)

    def model(self):
        """The local model, or None (the reason is in ``run.model_note``). Loaded only when a step needs it."""
        if not self.options.get("use_model", True):
            return None
        try:
            from codeghost_core.healing.local_model import load_shared_model
            model = load_shared_model()
            if self.run.model and self.run.model != model.name:
                self.run.model_note = f"This request was started with the local model {self.run.model} and continued with {model.name}."
                self.log(self.run.model_note)
            self.run.model = model.name
            return model
        except (FileNotFoundError, RuntimeError, OSError, ImportError) as exc:
            self.run.model_error = str(exc)[:160]
            if not self.run.model_note:
                self.run.model_note = (f"Local model not available ({str(exc)[:120]}); used built-in rules only. "
                                       "Run `python codeghost.py setup` once to install it.")
                self.log(self.run.model_note)
            return None


# ---------------------------------------------------------------------------------------------------------- the steps
# The plan (codeghost_core/brain/planner.py) decides which of these run and in which order. Each returns its evidence.
def step_get(job: Job) -> Dict:
    from codeghost_core.brain import remove_tree
    o = job.options
    job.log(f"Getting {job.target}")
    if job.repo.exists():                                       # a copy that a stop left half finished
        remove_tree(job.repo)
    job.commit = prepare_workdir(job.target, job.repo, token=job.token, full_history=bool(o.get("full_history") or o.get("history")),
                                 ref=o.get("ref"), skip=Path(job.own_output) if job.own_output else None)
    job.language = detect_language(job.repo)
    return {"commit": job.commit, "language": job.language}


def step_scan(job: Job) -> Dict:
    o, log, repo = job.options, job.log, job.repo
    log("Reading every file")
    report = scan_repository_all_files(repo, skip_polyglot_languages=set(job.skip_polyglot), commit_counts_by_file=job.commit_counts,
                                       cache_dir=Path(o["cache_dir"]) if o.get("cache_dir") else None)
    job.report = report
    findings = [asdict(e) for e in report.errors]
    if o.get("history"):
        from codeghost_core.analysis.secrets import scan_history
        log("Looking through the git history for secrets")
        past = [h for h in scan_history(repo) if not h.still_present]      # still-present ones are reported by the normal scan
        for h in past:
            findings.append({
                "file_path": h.path, "file_type": "text", "line": h.line, "column": 1, "severity": "error", "category": "security",
                "rule_id": "SECRET_IN_HISTORY", "fp": h.fingerprint,
                "message": (f"A secret ({h.rule_id.replace('SECRET_', '').replace('_', ' ').lower()}) was committed in {h.commit[:10]} "
                            f"({h.date[:10]}) and later removed, but it is still in the git history. Rotate it, then purge history "
                            f"(git filter-repo) if the repository was ever shared."),
                "snippet": h.redacted,
            })
        log(f"History: {len(past)} secret(s) that are gone from the current files but still in past commits")
    try:
        cfg = load_config(repo)
    except ConfigError as exc:
        if not o.get("tolerate_bad_settings"):
            raise PipelineError(str(exc))
        cfg, job.settings_note = Config(), f"The repository's settings were not used: {exc}"
    if o.get("min_severity"):
        cfg.min_severity = o["min_severity"]
    baseline = o.get("baseline")
    baseline_ref = baseline or cfg.baseline or (DEFAULT_BASELINE if (repo / DEFAULT_BASELINE).is_file() else None)
    known: set = set()
    if baseline_ref:
        bp = Path(baseline_ref)
        try:
            known = load_baseline(bp if bp.is_absolute() or (baseline and bp.is_file()) else repo / baseline_ref)
        except ConfigError as exc:
            if not o.get("tolerate_bad_settings"):
                raise PipelineError(str(exc))
            job.settings_note = f"The repository's list of known findings was not used: {exc}"
    findings, suppressed, job.fingerprints = apply_filters(repo, findings, cfg, None if o.get("update_baseline") else known)
    line_filter = o.get("line_filter")
    if line_filter is not None:                  # review mode: only findings on lines that changed
        lines = {rel: set(rows) for rel, rows in line_filter.items()}
        findings = [f for f in findings if f["line"] in lines.get(f["file_path"], ())]
    job.findings = findings
    errors_now = sum(1 for f in findings if f["severity"] == "error")
    warnings_now = sum(1 for f in findings if f["severity"] == "warning")
    log(f"{report.files_scanned} files read, {errors_now} errors, {warnings_now} warnings"
        + (f" ({sum(suppressed.values())} hidden by config/baseline)" if suppressed else ""))
    n = len(job.todo)
    job.run = FixRun(target=job.target, name=job.name, commit=job.commit, language=job.language, files_scanned=report.files_scanned,
                     findings_before=n, errors_before=errors_now, findings_fixed=0, findings_remaining=n, files_changed=0,
                     status="not_healed" if n else "no_findings", suppressed=suppressed)
    return {"files": report.files_scanned, "errors": errors_now, "warnings": warnings_now, "hidden": suppressed}


def step_record_baseline(job: Job) -> Dict:
    baseline = job.options.get("baseline")
    dest = Path(baseline) if baseline else (Path(job.target) / DEFAULT_BASELINE if job.is_local else job.out / DEFAULT_BASELINE)
    n = write_baseline(dest, job.fingerprints)
    job.run.baseline_written = str(dest)
    job.log(f"Baseline written: {n} known finding(s) in {dest}")
    return {"known": n, "file": str(dest)}


def _evidence(job: Job):
    """Where the evidence of this request goes. The source is named without a token, and a folder of this computer without its path."""
    from codeghost_core.evidence import Evidence
    target = re.sub(r"(?<=://)[^/@]*@", "", job.target) if not job.is_local else ""
    return Evidence(job.out / "evidence", {"name": job.name, "target": target, "commit": job.commit})


def step_repair_tests(job: Job) -> Dict:
    """Repair failing Python/Java tests. EXECUTES the repository's code."""
    o, run = job.options, job.run
    model = job.model()
    if job.language not in SUPPORTED_FOR_HEALING:
        return {"ran": False, "why": f"no test repair for {job.language or 'this kind of repository'}"}
    from codeghost_core.closed import default_sandbox
    from codeghost_core.healing.loop import HealingLoop
    docker = (o.get("sandbox") or default_sandbox()) == "docker"
    job.log("Running the project's tests " + ("in a closed container" if docker else "on this computer") + " (this executes the repository's code)")
    evidence = _evidence(job)
    shutil.rmtree(evidence.folder, ignore_errors=True)
    t = HealingLoop(model, max_attempts=o.get("max_attempts", 6), language=job.language, use_docker=docker,
                    risk_scores=job.risk, candidates=o.get("candidates", 3), log=job.log, evidence=evidence).heal(job.repo)
    if evidence.written:
        run.outputs["evidence"] = str(evidence.folder)
    run.tests_failing_before = len(t.initial_failures)
    run.tests_fixed = len(t.initial_failures) - len(t.remaining_failures)
    run.environment = t.environment
    job.test_changed = dict(t.changed_files)
    job.changed = dict(job.test_changed)
    attempts = [asdict(a) for a in t.attempts]
    job.tests = {"attempts": attempts, "initial": t.initial_failures, "remaining": t.remaining_failures, "build_error": t.build_error,
                 "flaky": t.flaky}
    job.test_repairs = [a for a in attempts if a["outcome"] == "accepted"]
    for p in run.environment:
        job.log(f"Not a software failure: {p['message']}")
    return {"ran": bool(job.tests), "failing_before": run.tests_failing_before, "repaired": run.tests_fixed, "missing_here": len(run.environment)}


def _fixer(job: Job, trials=None):
    from codeghost_core.healing.findings_fix import FindingsFixer

    def progress(checked: int, accepted: int) -> None:
        if checked % 10 == 0:
            job.log(f"Fixing: {checked} attempted, {accepted} fixed")

    return FindingsFixer(job.model(), on_progress=job.progress or progress, candidates=job.options.get("candidates", 3), reviewer=job.reviewer,
                         show_source=True, trials=trials)


def _fix_base(job: Job, changed: Dict[str, str]) -> Path:
    """A second copy with ``changed`` in it, so overlapping edits in one file combine instead of clashing."""
    from codeghost_core.healing.findings_fix import IGNORE
    base = job.work / "fixbase" / job.repo.name
    shutil.rmtree(base.parent, ignore_errors=True)
    shutil.copytree(job.repo, base, symlinks=True, ignore=IGNORE)
    for rel, text in changed.items():
        (base / rel).parent.mkdir(parents=True, exist_ok=True)
        (base / rel).write_bytes(text.encode("utf-8"))
    return base


def step_fix(job: Job) -> Dict:
    if not job.todo and not job.options.get("run_tests"):
        return {"fixed": 0}
    base = _fix_base(job, job.test_changed)
    trials = None
    if job.options.get("verify_tests") and job.options.get("use_model", True) and job.todo:            # this step then needs RUN_CODE: see brain/tools.py
        from codeghost_core.healing.test_gate import PatchTrials
        trials = PatchTrials(base, sandbox=job.options.get("sandbox"), install_deps=bool(job.options.get("install_deps")), log=job.log)
    fixer = _fixer(job, trials)
    job.log("Fixing findings")
    fx = fixer.fix(base, [] if job.options.get("ask_all") else job.todo)          # --ask-all: nothing is applied before a person says yes
    shutil.rmtree(base.parent, ignore_errors=True)
    job.run.reviews = fixer.review_log
    job.attempts = fx.attempts
    job.changed = {**job.test_changed, **fx.changed_files}
    job.fix_totals = {"total": fx.total, "fixed": fx.fixed, "compile_checked": fx.compile_checked}
    return {"attempted": len(fx.attempts), "accepted": sum(a.outcome == "accepted" for a in fx.attempts), "files": sorted(fx.changed_files),
            **({"test_runs": trials.runs, "refused_patches": len(fixer.rejections)} if trials else {})}


def step_test_fixes(job: Job) -> Dict:
    """Run the project's tests before and after, and undo fixes that break one. EXECUTES the repository's code."""
    run, log = job.run, job.log
    fixed_files = {rel: text for rel, text in job.changed.items() if text != job.test_changed.get(rel)}
    if not fixed_files:
        return {"status": "skipped", "why": "no fixes to test"}
    from codeghost_core.healing.test_gate import gate_changes
    kept, gate = gate_changes(job.repo, fixed_files, sandbox=job.options.get("sandbox"),
                              install_deps=bool(job.options.get("install_deps")), log=log)
    run.tests_gate = gate.to_dict()
    folder = job.out / "evidence" / "fixes"
    shutil.rmtree(folder, ignore_errors=True)
    if kept and gate.runs and gate.status in ("passed", "reverted"):
        from codeghost_core.evidence import Run, attempts_of
        from codeghost_core.healing.patcher import unified_diff
        originals = {rel: (job.repo / rel).read_bytes().decode("utf-8", errors="replace") for rel in kept if (job.repo / rel).is_file()}
        _evidence(job).keep("fixes", job.repo, originals, kept, "".join(unified_diff(rel, originals.get(rel, ""), text) for rel, text in sorted(kept.items())),
                            [Run.of(r) for r in gate.runs], job.model() if any(a.source.startswith("model:") for a in job.attempts) else None, kind="fixed findings",
                            attempts=attempts_of(job.attempts), undone=gate.reverted)
        run.outputs["evidence"] = str(job.out / "evidence")
    known_missing = {(p["kind"], p["name"]) for p in run.environment}
    run.environment = run.environment + [p for p in gate.environment if (p["kind"], p["name"]) not in known_missing]
    if gate.reverted:
        log(f"Tests: undid the fixes in {len(gate.reverted)} file(s) that broke passing tests")
    elif gate.status == "skipped":
        log(f"Tests: {gate.note}")
    else:
        log("Tests: all previously passing tests still pass with the fixes")
    undone = {r["file_path"] for r in gate.reverted}
    job.attempts = [a for a in job.attempts if not (a.outcome == "accepted" and a.file_path in undone)] + \
        [replace(a, outcome="reverted_by_tests") for a in job.attempts if a.outcome == "accepted" and a.file_path in undone]
    job.changed = {**job.test_changed, **kept}
    return {"suite": gate.suite, "status": gate.status, "passed_before": gate.baseline_passed, "undone": sorted(undone)}


def step_ask_person(job: Job) -> Dict:
    """What the rules and the model could not settle by themselves is put to a person, one finding at a time."""
    if not job.todo and not job.options.get("run_tests"):
        return {"approved": 0}
    if job.ask is None:
        raise PipelineError("This request asks a person about each fix, so it needs an interactive terminal.")
    base = _fix_base(job, job.changed)
    job.log("Asking about every proposed fix" if job.options.get("ask_all") else "Asking about the findings that need a decision")
    fixer = _fixer(job)
    fixer.learn_conventions(base)
    changed = dict(job.changed)
    approved = fixer.interactive(base, changed, sorted({f["file_path"] for f in job.todo}), job.ask)
    shutil.rmtree(base.parent, ignore_errors=True)
    job.changed = changed
    job.attempts = job.attempts + approved
    job.run.approved = sum(1 for a in approved if a.outcome == "accepted")
    job.run.declined = sum(1 for a in approved if a.outcome == "declined")
    return {"approved": job.run.approved, "declined": job.run.declined}


def _fix_state(job: Job, attempt, unreadable: set) -> Optional[Dict]:
    """The result state of one change, with the checks behind it and the ones that are missing. None when there is no change."""
    from codeghost_core.brain import task as t
    gate = job.run.tests_gate
    row = {"file_path": attempt.file_path, "line": attempt.line, "rule_id": attempt.rule_id, "source": attempt.source, "checks": [], "missing": []}
    if attempt.outcome == "reverted_by_tests":
        return {**row, "state": t.TESTED, "why": "it broke a passing test, so it was undone", "checks": [f"{gate['suite']}: failed"]}
    if attempt.outcome == "breaks_tests":
        return {**row, "state": t.TESTED, "why": "it broke a passing test, so it was not used", "checks": ["project tests with this change alone: failed"]}
    if attempt.outcome in ("declined", "rejected"):
        return {**row, "state": t.PROPOSED, "why": "turned down by the person" if attempt.outcome == "declined" else "turned down in review"}
    if attempt.outcome != "accepted":
        return None
    if attempt.file_path in unreadable:
        return {**row, "state": t.UNVERIFIED, "why": "the scanner could not analyse the changed file", "missing": ["second scan", "project tests"]}
    row["checks"] = ["the finding is gone and no new kind of finding appeared"]
    if gate.get("status") in ("passed", "reverted") and not attempt.source.startswith("approved:"):       # approvals come after the test run
        return {**row, "state": t.VERIFIED, "why": "the finding is gone and the project's tests passed with the change",
                "checks": row["checks"] + [f"{gate['suite']}: passed"]}
    if gate.get("status") == "unstable":
        return {**row, "state": t.TESTED, "why": "the project's tests gave changing results", "checks": row["checks"] + [f"{gate['suite']}: unstable"]}
    return {**row, "state": t.PARTIALLY_VERIFIED, "missing": ["project tests"],
            "why": (gate.get("note") or "the project's tests did not run") if gate else "the project's tests were not run"}


def step_check(job: Job) -> Dict:
    """What is left is decided by re-reading every changed file, not by matching line numbers (they move as fixes land)."""
    from codeghost_core.brain.task import VERIFIED, count_states
    from codeghost_core.healing.findings_fix import MANUAL_RULES, detect_file_errors
    run, todo, attempts = job.run, job.todo, job.attempts
    run.files_changed = len(job.changed)
    if todo or job.options.get("run_tests"):
        run.fix_diffs = [{"file_path": a.file_path, "line": a.line, "rule_id": a.rule_id, "diff": a.diff} for a in attempts if a.outcome == "accepted"]
        left = [f for f in todo if f["file_path"] not in job.changed]
        unreadable: set = set()
        for rel in sorted(job.changed):
            found = detect_file_errors(rel, job.changed[rel].encode("utf-8"))[2]
            if any(e.rule_id in ("FILE_READ_ERROR", "ANALYSIS_LIMITATION") for e in found):
                unreadable.add(rel)
            left += [{k: getattr(e, k) for k in ("file_path", "line", "rule_id", "severity", "message")}
                     for e in found if e.severity in ("error", "warning")]
        states = [(a, _fix_state(job, a, unreadable)) for a in attempts]
        job.states = [s for _, s in states if s]
        job.states += [{"file_path": r["file_path"], "line": None, "rule_id": "FAILING_TEST", "source": r["source"], "state": VERIFIED,
                        "why": f"{r['target_test']} failed before and passes now, and no passing test broke",
                        "checks": ["project tests: passed"], "missing": []} for r in job.test_repairs]
        run.result_states = count_states(job.states)
        run.fixes = sorted(
            ({"file_path": a.file_path, "line": a.line, "rule_id": a.rule_id, "source": a.source,
              "confidence": a.confidence, "explanation": a.explanation, "candidates": a.candidates, "verified": a.verified,
              "state": s["state"], "state_why": s["why"]}
             for a, s in states if a.outcome == "accepted"), key=lambda r: (r["confidence"], r["file_path"], r["line"]))
        why: Dict = {}
        for a in attempts:             # best explanation per (file, rule): a human decision beats any other outcome
            key = (a.file_path, a.rule_id)
            if why.get(key) != "manual_review":
                why[key] = a.outcome
        run.findings_remaining = len(left)
        run.findings_fixed = max(0, len(todo) - len(left))
        run.manual_review, run.unfixed = [], []
        for f in left:
            row = {k: f[k] for k in ("file_path", "line", "rule_id", "severity", "message")}
            reason = why.get((f["file_path"], f["rule_id"]), "not attempted")
            if f["rule_id"] in MANUAL_RULES:
                reason = "manual_review"
            (run.manual_review if reason == "manual_review" else run.unfixed).append({**row, "why": reason})

    total_fixed = run.findings_fixed + run.tests_fixed
    total = run.findings_before + run.tests_failing_before
    run.status = ("environment_blocked" if total == 0 and run.environment else "no_findings" if total == 0 else "healed" if total_fixed >= total else
                  "partially_healed" if total_fixed else "not_healed")
    return {"status": run.status, "fixed": run.findings_fixed, "left": run.findings_remaining, "states": run.result_states}


def step_deliver(job: Job) -> Dict:
    run, out, repo, changed = job.run, job.out, job.repo, job.changed
    if not changed:
        return {"files": 0}
    save_fix(out, repo, changed, job.commit)
    (out / "files.json").unlink(missing_ok=True)          # internal bookkeeping for the web app, not an output
    zip_path = out / "corrected-repo.zip"
    write_fixed_zip(repo, changed, zip_path, job.name, job.commit, from_disk=job.is_local)
    run.outputs["patch"] = str(out / "codeghost-fixes.patch")
    run.outputs["zip"] = str(zip_path)
    tree = out / "corrected-repo" if job.options.get("write_tree", True) else None
    if tree is not None:
        if tree.exists():
            shutil.rmtree(tree)
        extract_fixed_zip(zip_path, tree, job.name)
        run.outputs["folder"] = str(tree)
    job.log("Checking the corrected copy against the original, file by file")
    own_output = Path(job.own_output) if job.own_output else None
    run.delivery = check_delivery(repo, changed, zip_path, job.name, folder=tree, rev=job.commit, from_disk=job.is_local,
                                  left_out=_left_out(Path(job.target), repo, own_output) if job.is_local else None).to_dict()
    return {"files": len(changed), "complete": run.delivery["complete"]}


def step_write_folder(job: Job) -> Dict:
    """Write the fixes into the person's own folder, unless they changed one of those files in the meantime."""
    if not job.changed:
        return {"files": 0}
    src = Path(job.target)
    moved = [rel for rel in sorted(job.changed) if (src / rel).is_file() != (job.repo / rel).is_file()
             or ((src / rel).is_file() and (src / rel).read_bytes() not in ((job.repo / rel).read_bytes(), job.changed[rel].encode("utf-8")))]
    if moved:
        written = [rel for rel in sorted(job.changed) if rel not in moved and (src / rel).read_bytes() == job.changed[rel].encode("utf-8")]
        if written:                                             # only after a stop in the middle of this step
            job.run.in_place_note = (f"Only part of the fixes is in your folder: {', '.join(written[:3])}{' and more' if len(written) > 3 else ''} "
                                     f"had been written before the stop, and {', '.join(moved[:3])}{' and more' if len(moved) > 3 else ''} changed since. "
                                     "The other files were left as they are. The patch has all fixes.")
            job.log(job.run.in_place_note)
            return {"files": 0, "changed_meanwhile": moved, "written_before_the_stop": written}
        job.run.in_place_note = (f"The fixes were NOT written into your folder: {', '.join(moved[:3])}{' and more' if len(moved) > 3 else ''} "
                                 "changed while CodeGhost was working. Use the patch instead.")
        job.log(job.run.in_place_note)
        return {"files": 0, "changed_meanwhile": moved}
    _apply_in_place(src, job.changed)
    job.run.applied_in_place = True
    return {"files": len(job.changed)}


def step_report(job: Job) -> Dict:
    run, out, log = job.run, job.out, job.log
    if not job.changed:
        for stale in ("codeghost-fixes.patch", "corrected-repo.zip"):
            (out / stale).unlink(missing_ok=True)
        shutil.rmtree(out / "corrected-repo", ignore_errors=True)
    if job.options.get("sbom"):
        from codeghost_core.sbom import write_sbom
        run.sbom = write_sbom(job.repo, out / "sbom.cdx.json", job.name, job.commit)
        run.outputs["sbom"] = run.sbom["path"]
        log(f"SBOM: {run.sbom['components']} components, {run.sbom['vulnerabilities']} with known vulnerabilities")
    scan_dict = {
        "name": job.name, "repo_url": job.target if "://" in job.target else "", "head_sha": job.commit,
        "summary": {"total_files_scanned": run.files_scanned}, "file_errors": job.findings, "heal": {"summary": _summary_line(run)},
    }
    md = to_markdown(scan_dict)
    if run.fixes:
        md += "\n## Fixes applied (least confident first: read these first)\n\n| Confidence | File | Rule | Fixed by | What and why |\n|---|---|---|---|---|\n"
        md += "".join(f"| {r['confidence']:.2f} | `{r['file_path']}:{r['line']}` | {r['rule_id']} | {r['source']} | {r['explanation']} |\n"
                      for r in run.fixes)
    (out / "report.md").write_text(md, encoding="utf-8")
    (out / "report.sarif").write_text(json.dumps(to_sarif(scan_dict), indent=1), encoding="utf-8")
    (out / "findings.json").write_text(json.dumps(job.findings, indent=1), encoding="utf-8")
    run.outputs.update(report=str(out / "report.md"), sarif=str(out / "report.sarif"), findings=str(out / "findings.json"),
                       task=str(out / "task.json"))
    run.seconds = job.seconds()
    (out / "summary.json").write_text(json.dumps(run.to_dict(), indent=1), encoding="utf-8")
    run.outputs["summary"] = str(out / "summary.json")
    return {"outputs": sorted(run.outputs)}


def step_publish(job: Job) -> Dict:
    """A pull request that could not be opened is recorded, not raised: the corrected repository and the patch are written."""
    from codeghost_core.pr_publish import NothingToPublish, PublishError, publish_pull_request
    try:
        job.pull_request = publish_pull_request(job.run, token=job.token, branch=job.options.get("pr_branch", "codeghost/fixes"), log=job.log)
    except NothingToPublish as exc:
        return {"opened": False, "why": str(exc)}
    except PublishError as exc:
        job.publish_error = str(exc)
        return {"opened": False, "error": str(exc)}
    return {"opened": True, "url": job.pull_request}


# ------------------------------------------------------------------------------------------------------- entry points
def start_request(action: str, target: str, out_dir: Optional[str] = None, *, options: Optional[Dict] = None, permissions=(), token: Optional[str] = None,
                  ask: Optional[Callable] = None, reviewer: Optional[Callable] = None, name: Optional[str] = None, request: str = "",
                  keep_when_stopped: bool = False, log: Callable[[str], None] = lambda msg: None,
                  after_step: Callable[[str], None] = lambda name: None) -> Job:
    """Plan and carry out one request on ``target`` (a link, ``owner/repo`` or a folder). ``permissions`` says what it may do
    beyond reading (see ``codeghost_core.brain.task``). With ``keep_when_stopped`` a stopped request can be continued with
    ``resume_request``; without it nothing is left behind."""
    from codeghost_core import brain
    options = {k: v for k, v in (options or {}).items() if v is not None}
    resolved = normalize_target(target)
    if options.get("in_place") and not Path(resolved).is_dir():
        raise PipelineError("--in-place only works on a folder on this machine. For a link, use the patch or corrected-repo output.")
    task = brain.new_task(action, resolved, options, permissions, request)
    brain.check_permissions(task)
    name = name or _repo_name(resolved)
    out = Path(out_dir) if out_dir else Path.cwd() / "codeghost-out" / _repo_name(resolved)
    earlier = brain.stopped_task(out)
    if earlier is not None:
        left = brain.workspace_of(earlier)
        if left is not None:
            brain.Claim(left).release()                         # refuses while that request is still running
        brain.drop_workspace(earlier)                           # a new request in the same folder replaces the stopped one
    own_output = _output_inside(Path(resolved), out) if Path(resolved).is_dir() else None       # before anything is written to it
    out.mkdir(parents=True, exist_ok=True)
    work = brain.make_workspace(task)
    job = Job(target=resolved, name=name, out=out, work=work, repo=work / name, options=options,
              own_output=str(own_output) if own_output else None)
    return _carry_out(task, job, token, ask, reviewer, keep_when_stopped, log, after_step)


def resume_request(out_dir: str, *, permissions=(), token: Optional[str] = None, ask: Optional[Callable] = None, keep_when_stopped: bool = True,
                   log: Callable[[str], None] = lambda msg: None, after_step: Callable[[str], None] = lambda name: None) -> Job:
    """Continue the request that was stopped in this output folder, from its last finished step."""
    from codeghost_core import brain
    out = Path(out_dir)
    task = brain.stopped_task(out)
    if task is None:
        raise PipelineError(f"There is no stopped request in {out}.")
    work = brain.workspace_of(task)
    claim = brain.Claim(work) if work is not None else None
    try:
        task = brain.stopped_task(out)                          # read again: another run may have finished it a moment ago
        if task is None:
            raise PipelineError(f"There is no stopped request in {out}.")
        job = Job.load(work) if work is not None and (work / "job.json").is_file() else None
        brain.reopen(task, permissions, job.done if job else None)
        brain.check_permissions(task)
        # Refused before anything runs, so the request can still be continued from a terminal.
        if ask is None and any(s.name == "ask_person" and s.status != "done" for s in task.plan):
            raise PipelineError("This request asks a person about each fix, so continue it in an interactive terminal.")
    except BaseException:
        if claim is not None:
            claim.release()
        raise
    if job is None:
        # The temporary folder is gone (a restart cleans it) or nothing was finished: the same request, from the beginning.
        # The record alone is no proof that CodeGhost wrote it, so it may not choose files on this machine.
        named = [o for o in ("baseline", "cache_dir", "model_path") if task.options.get(o)]
        if claim is not None:
            claim.release()
            brain.drop_workspace(task)
        elif named:
            raise PipelineError(f"The saved data of this request is gone, and its record names files on this machine ({', '.join(named)}). "
                                "Give the original command again.")
        log(f"Nothing to continue from, so the request starts again from its first step: {task.action} {task.target}")
        again = start_request(task.action, task.target, str(out), options=task.options, permissions=permissions, token=token, ask=ask,
                              reviewer=_reviewer_for(task.action), name=_name_for(task.action), request=task.request,
                              keep_when_stopped=keep_when_stopped, log=log, after_step=after_step)
        return again
    task.options = job.options
    log(f"Continuing after: {', '.join(s.name for s in task.plan if s.status == 'done')}")
    return _carry_out(task, job, token, ask, _reviewer_for(task.action), keep_when_stopped, log, after_step, claim)


def _reviewer_for(action: str) -> Optional[Callable]:
    if action != "investigate":
        return None
    from codeghost_core.agents.reviewer import review
    return review


def _name_for(action: str) -> Optional[str]:
    return "repo" if action == "investigate" else None


def _carry_out(task, job: Job, token, ask, reviewer, keep_when_stopped: bool, log, after_step, claim=None) -> Job:
    from codeghost_core import brain
    job.token = token or os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    job.ask, job.reviewer, job.log = ask, reviewer, log
    claim = claim or brain.Claim(job.work)
    before = {}
    for option, variable in (("allow_major_upgrades", "CODEGHOST_ALLOW_MAJOR_UPGRADES"), ("model_path", "CODEGHOST_MODEL_PATH")):
        if task.options.get(option):
            before[variable] = os.environ.get(variable)
            os.environ[variable] = "1" if option == "allow_major_upgrades" else str(task.options[option])
    keep = False
    try:
        return brain.carry_out(task, job, job.out, after_step=after_step)
    except (PipelineError, brain.BrainError):
        raise                                                   # the person has to change something; continuing would not help
    except BaseException:
        # Something may already be on GitHub: that cannot be continued, so there is nothing to keep.
        keep = keep_when_stopped and all(brain.TOOLS[s.name].repeatable for s in task.plan if s.status in ("running", "failed"))
        raise
    finally:
        for variable, value in before.items():                  # what one request was given does not count for the next one in this process
            os.environ.pop(variable) if value is None else os.environ.update({variable: value})
        claim.release()
        if not keep:
            brain.drop_workspace(task)
            task.save(job.out)


def run_fix(
    target: str,
    out_dir: Optional[str] = None,
    *,
    in_place: bool = False,
    scan_only: bool = False,
    use_model: bool = True,
    run_tests: bool = False,
    token: Optional[str] = None,
    full_history: bool = False,
    ref: Optional[str] = None,
    write_tree: bool = True,
    max_attempts: int = 6,
    baseline: Optional[str] = None,
    update_baseline: bool = False,
    min_severity: Optional[str] = None,
    candidates: int = 3,
    verify_tests: bool = False,
    history: bool = False,
    line_filter: Optional[Dict[str, set]] = None,
    sbom: bool = False,
    sandbox: Optional[str] = None,                          # None: a closed container, unless CODEGHOST_SANDBOX=none
    install_deps: bool = False,
    ask: Optional[Callable] = None,
    ask_all: bool = False,
    reviewer: Optional[Callable] = None,
    cache_dir: Optional[str] = None,
    log: Callable[[str], None] = lambda msg: None,
) -> FixRun:
    """Scan ``target`` (URL, ``owner/repo`` or folder) and fix what can be fixed.

    Writes to ``out_dir``: ``codeghost-fixes.patch``, ``corrected-repo.zip``, ``corrected-repo/``, ``report.md``,
    ``report.sarif``, ``findings.json``, ``summary.json`` and ``task.json``. With ``in_place`` (folders only) the fixes are
    also written into the original folder. ``run_tests`` additionally repairs failing Python/Java tests, which *executes the
    repository's own code*, so it is off by default. Passing these arguments is the caller's permission for them.
    """
    options = dict(in_place=in_place, run_tests=run_tests, full_history=full_history, ref=ref, max_attempts=max_attempts,
                   baseline=baseline, update_baseline=update_baseline, min_severity=min_severity, candidates=candidates, verify_tests=verify_tests,
                   history=history, sbom=sbom, sandbox=sandbox, install_deps=install_deps, ask=ask is not None, ask_all=ask_all and ask is not None,
                   cache_dir=cache_dir)
    options = {k: v for k, v in options.items() if v not in (None, False)}       # the record shows only what was asked for
    options.update(use_model=use_model, write_tree=write_tree)
    if line_filter is not None:
        options["line_filter"] = {rel: sorted(lines) for rel, lines in line_filter.items()}
    return start_request("scan" if scan_only else "fix", target, out_dir, options=options, permissions=permissions_for(options),
                         token=token, ask=ask, reviewer=reviewer, log=log).run


def permissions_for(options: Dict) -> List[str]:
    """What a caller allows by setting these options itself (a command-line flag, a function argument)."""
    from codeghost_core.brain.task import PUBLISH, RUN_CODE, WRITE_FOLDER
    return ([RUN_CODE] if options.get("run_tests") or options.get("verify_tests") else []) + \
        ([WRITE_FOLDER] if options.get("in_place") or options.get("update_baseline") else []) + ([PUBLISH] if options.get("pr") else [])


def _apply_in_place(src: Path, changed: Dict[str, str]) -> None:
    root = src.resolve()
    for rel, text in changed.items():
        target = (root / rel).resolve()
        if root not in target.parents:
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            replace_file(target, text.encode("utf-8"))
        except PermissionError:                                 # a folder that takes no new files, or a file another program holds open
            target.write_bytes(text.encode("utf-8"))


def _summary_line(run: FixRun) -> str:
    if run.status == "no_findings":
        return "No errors or warnings found."
    if run.status == "environment_blocked":
        return "No errors or warnings found, but the project's tests could not run on this machine (see below)."
    parts = [f"{run.status}: fixed {run.findings_fixed}/{run.findings_before} detected errors in {run.files_changed} file(s)"]
    if run.tests_failing_before:
        parts.append(f"and {run.tests_fixed}/{run.tests_failing_before} failing tests")
    if run.manual_review:
        parts.append(f"{len(run.manual_review)} need a human decision")
    return " ".join(parts)


def human_summary(run: FixRun) -> str:
    lines = [f"CodeGhost: {run.name} @ {run.commit[:10]}  ({run.files_scanned} files read, {run.seconds}s)",
             f"  {_summary_line(run)}"]
    if run.suppressed:
        lines.append("  Hidden: " + ", ".join(f"{v} by {k.replace('_', ' ')}" for k, v in run.suppressed.items()))
    if run.baseline_written:
        lines.append(f"  Baseline written: {run.baseline_written}")
    if run.model_note:
        lines.append(f"  Note: {run.model_note}")
    if run.model:
        lines.append(f"  Local model: {run.model}")
    for key, label in (("sbom", "SBOM (CycloneDX)"), ("folder", "Corrected repository"), ("zip", "Corrected zip"), ("patch", "Patch (git apply)"),
                       ("evidence", "Evidence for repairs"), ("report", "Report"), ("summary", "Summary JSON")):
        if key in run.outputs:
            lines.append(f"  {label}: {run.outputs[key]}")
    if run.delivery:
        d = run.delivery
        lines.append(f"  Corrected copy checked file by file: {d['files']} files, {d['links']} links, {d['empty_folders']} empty folders; "
                     + (f"only the {len(d['changed'])} fixed file(s) differ from the original" if d["complete"] else
                        f"{len(d['problems'])} PROBLEM(S), for example: {d['problems'][0]}"))
        if d["left_out"]:
            lines.append(f"  Not copied ({len(d['left_out'])}, see summary.json): "
                         + "; ".join(f"{r['path']} ({r['reason']})" for r in d["left_out"][:3]))
    if run.tests_gate:
        g = run.tests_gate
        lines.append(f"  Project's tests ({g['suite'] or 'none run'}): {g['status']}" + (f". {g['note']}" if g["note"] else ""))
    if run.environment:
        lines.append("  This machine is not fully set up for the project (these are not software failures):")
        lines += [f"    - {p['message']}" + (f" Blocks {len(p['tests'])} test file(s) or test(s)." if p["tests"] else "") for p in run.environment[:10]]
    if run.applied_in_place:
        lines.append("  Fixes were also written into your folder (review with `git diff`).")
    if run.in_place_note:
        lines.append(f"  {run.in_place_note}")
    if run.manual_review:
        lines.append("  Needs a human decision:")
        lines += [f"    - {u['file_path']}:{u['line']} {u['rule_id']}: {u['message'][:90]}" for u in run.manual_review[:10]]
    if run.unfixed:
        lines.append(f"  Not fixed ({len(run.unfixed)}), see report.md:")
        lines += [f"    - {u['file_path']}:{u['line']} {u['rule_id']}" for u in run.unfixed[:10]]
    return "\n".join(lines)
