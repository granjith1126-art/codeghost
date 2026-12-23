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

from codeghost_core.config import DEFAULT_BASELINE, ConfigError, apply_filters, load_baseline, load_config, write_baseline
from codeghost_core.analysis.universal_scanner import scan_repository_all_files
from codeghost_core.api.export import check_delivery, extract_fixed_zip, save_fix, write_fixed_zip
from codeghost_core.api.report import to_markdown, to_sarif
from codeghost_core.healing.languages import SUPPORTED_FOR_HEALING, detect_language

logger = logging.getLogger(__name__)

GITHUB_SHORT_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
GIT_IDENT = ["-c", "user.name=CodeGhost", "-c", "user.email=codeghost@localhost", "-c", "commit.gpgsign=false"]


class PipelineError(RuntimeError):
    """A problem the user can act on (bad URL, private repo, ...). The message is meant to be shown as is."""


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
    fixes: List[Dict] = field(default_factory=list)              # every verified fix with its confidence and explanation
    reviews: List[Dict] = field(default_factory=list, repr=False)     # reviewer verdicts (investigate command), in memory only

    def to_dict(self) -> Dict:
        d = asdict(self)
        d.pop("reviews", None)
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
    if token:       # passed through the environment so it never shows up in a process list or a URL
        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        env.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.https://github.com/.extraheader",
                   GIT_CONFIG_VALUE_0=f"AUTHORIZATION: basic {basic}")
    cmd = ["git", *args]
    if not shutil.which("git"):
        raise PipelineError(GIT_MISSING)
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
    # The user's own commit hooks came along with .git and must not run for this internal snapshot.
    no_hooks = ["-c", f"core.hooksPath={work / '.git' / 'codeghost-no-hooks'}"]
    try:
        _git("add", "-A", cwd=work)
    except subprocess.CalledProcessError as exc:
        raise PipelineError(f"git could not read the folder: {(exc.stderr or '').strip()[-300:]}")
    status = _git("status", "--porcelain", cwd=work)
    has_head = subprocess.run(["git", "rev-parse", "--verify", "HEAD"], cwd=work, capture_output=True).returncode == 0
    if status.strip() or not has_head:
        _git(*GIT_IDENT, *no_hooks, "commit", "--quiet", "--allow-empty", "-m", "codeghost snapshot", cwd=work)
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
    if out.exists() and any(out.iterdir()) and not ((out / "summary.json").is_file() and (out / "report.sarif").is_file()):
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
    sandbox: str = "none",
    install_deps: bool = False,
    ask: Optional[Callable] = None,
    ask_all: bool = False,
    reviewer: Optional[Callable] = None,
    cache_dir: Optional[str] = None,
    log: Callable[[str], None] = lambda msg: None,
) -> FixRun:
    """Scan ``target`` (URL, ``owner/repo`` or folder) and fix what can be fixed.

    Writes to ``out_dir``: ``codeghost-fixes.patch``, ``corrected-repo.zip``, ``corrected-repo/``, ``report.md``,
    ``report.sarif``, ``findings.json`` and ``summary.json``. With ``in_place`` (folders only) the fixes are also written
    into the original folder. ``run_tests`` additionally repairs failing Python/Java tests, which *executes the repository's
    own code*, so it is off by default.
    """
    started = time.time()
    scan_only = scan_only or update_baseline          # writing a baseline records findings, it does not change code
    token = token or os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    resolved = normalize_target(target)
    is_local = Path(resolved).is_dir()
    if in_place and not is_local:
        raise PipelineError("--in-place only works on a folder on this machine. For a link, use the patch or corrected-repo output.")
    name = _repo_name(resolved)
    out = Path(out_dir) if out_dir else Path.cwd() / "codeghost-out" / name
    own_output = _output_inside(Path(resolved), out) if is_local else None
    out.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="codeghost_run_") as tmp:
        repo = Path(tmp) / name
        log(f"Getting {resolved}")
        commit = prepare_workdir(resolved, repo, token=token, full_history=full_history or history, ref=ref, skip=own_output)

        language = detect_language(repo)
        log("Reading every file")
        report = scan_repository_all_files(repo, skip_polyglot_languages=set(),
                                           cache_dir=Path(cache_dir) if cache_dir else None)
        findings = [asdict(e) for e in report.errors]
        if history:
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
            raise PipelineError(str(exc))
        if min_severity:
            cfg.min_severity = min_severity
        baseline_ref = baseline or cfg.baseline or (DEFAULT_BASELINE if (repo / DEFAULT_BASELINE).is_file() else None)
        known: set = set()
        if baseline_ref:
            bp = Path(baseline_ref)
            try:
                known = load_baseline(bp if bp.is_absolute() or (baseline and bp.is_file()) else repo / baseline_ref)
            except ConfigError as exc:
                raise PipelineError(str(exc))
        findings, suppressed, all_fps = apply_filters(repo, findings, cfg, None if update_baseline else known)
        if line_filter is not None:                  # review mode: only findings on lines that changed
            findings = [f for f in findings if f["line"] in line_filter.get(f["file_path"], ())]
        todo = [f for f in findings if f["severity"] in ("error", "warning")]
        errors_now = sum(1 for f in findings if f["severity"] == "error")
        log(f"{report.files_scanned} files read, {errors_now} errors, {sum(1 for f in findings if f['severity'] == 'warning')} warnings"
            + (f" ({sum(suppressed.values())} hidden by config/baseline)" if suppressed else ""))

        scan_dict = {
            "name": name, "repo_url": resolved if "://" in resolved else "", "head_sha": commit,
            "summary": {"total_files_scanned": report.files_scanned}, "file_errors": findings, "heal": {},
        }
        run = FixRun(target=resolved, name=name, commit=commit, language=language, files_scanned=report.files_scanned,
                     findings_before=len(todo), errors_before=errors_now, findings_fixed=0,
                     findings_remaining=len(todo), files_changed=0)

        run.suppressed = suppressed
        if update_baseline:
            dest = Path(baseline) if baseline else (Path(resolved) / DEFAULT_BASELINE if is_local else out / DEFAULT_BASELINE)
            n = write_baseline(dest, all_fps)
            run.baseline_written = str(dest)
            log(f"Baseline written: {n} known finding(s) in {dest}")
        changed: Dict[str, str] = {}
        attempts = []
        if not scan_only and (todo or run_tests):
            from codeghost_core.healing.findings_fix import MANUAL_RULES, FindingsFixer
            model = None
            if use_model:
                try:
                    from codeghost_core.healing.local_model import load_shared_model
                    model = load_shared_model()
                    run.model = model.name
                except (FileNotFoundError, RuntimeError, OSError, ImportError) as exc:
                    run.model_note = (f"Local model not available ({str(exc)[:120]}); used built-in rules only. "
                                      "Run `python codeghost.py setup` once to install it.")
                    log(run.model_note)

            test_changed: Dict[str, str] = {}
            if run_tests and language in SUPPORTED_FOR_HEALING:
                from codeghost_core.healing.loop import HealingLoop
                if sandbox == "docker" and language != "python":
                    # Never run the code on this machine when a container was asked for.
                    run.environment = [{"kind": "missing_tool", "name": "docker runner", "declared": None, "tests": [],
                                        "message": f"Repairing failing {language} tests inside Docker is not supported yet, so they were not run."}]
                else:
                    log("Running the project's tests (this executes the repository's code)")
                    t = HealingLoop(model, max_attempts=max_attempts, language=language, use_docker=sandbox == "docker").heal(repo)
                    run.tests_failing_before = len(t.initial_failures)
                    run.tests_fixed = len(t.initial_failures) - len(t.remaining_failures)
                    run.environment = t.environment
                    test_changed = dict(t.changed_files)
                for p in run.environment:
                    log(f"Not a software failure: {p['message']}")

            from codeghost_core.healing.findings_fix import IGNORE
            base = Path(tmp) / "fixbase"
            shutil.copytree(repo, base, symlinks=True, ignore=IGNORE)
            for rel, text in test_changed.items():
                (base / rel).write_bytes(text.encode("utf-8"))

            def progress(checked: int, accepted: int) -> None:
                if checked % 10 == 0:
                    log(f"Fixing: {checked} attempted, {accepted} fixed")

            log("Fixing findings")
            fixer = FindingsFixer(model, on_progress=progress, candidates=candidates, reviewer=reviewer)
            fx = fixer.fix(base, [] if (ask_all and ask is not None) else todo)     # --ask-all: nothing is applied before a person says yes
            run.reviews = fixer.review_log
            fixed_files = fx.changed_files
            if verify_tests and fixed_files:
                from codeghost_core.healing.test_gate import gate_changes
                fixed_files, gate = gate_changes(repo, fixed_files, sandbox=sandbox, install_deps=install_deps, log=log)
                run.tests_gate = gate.to_dict()
                known_missing = {(p["kind"], p["name"]) for p in run.environment}
                run.environment = run.environment + [p for p in gate.environment if (p["kind"], p["name"]) not in known_missing]
                if gate.reverted:
                    log(f"Tests: undid the fixes in {len(gate.reverted)} file(s) that broke passing tests")
                elif gate.status == "skipped":
                    log(f"Tests: {gate.note}")
                else:
                    log("Tests: all previously passing tests still pass with the fixes")
                undone = {r["file_path"] for r in gate.reverted}
                fx.attempts = [a for a in fx.attempts if not (a.outcome == "accepted" and a.file_path in undone)] + \
                    [replace(a, outcome="reverted_by_tests") for a in fx.attempts if a.outcome == "accepted" and a.file_path in undone]
            changed = {**test_changed, **fixed_files}
            attempts = fx.attempts
            if ask is not None:
                # What the rules and the model could not settle by themselves is put to a person, one finding at a time.
                for rel, text in changed.items():
                    (base / rel).parent.mkdir(parents=True, exist_ok=True)
                    (base / rel).write_bytes(text.encode("utf-8"))
                open_files = sorted({f["file_path"] for f in todo})
                log("Asking about every proposed fix" if ask_all else "Asking about the findings that need a decision")
                approved = fixer.interactive(base, changed, open_files, ask)
                attempts = attempts + approved
                fx.attempts = attempts
                run.approved = sum(1 for a in approved if a.outcome == "accepted")
                run.declined = sum(1 for a in approved if a.outcome == "declined")
            run.fix_diffs = [{"file_path": a.file_path, "line": a.line, "rule_id": a.rule_id, "diff": a.diff}
                             for a in fx.attempts if a.outcome == "accepted"]
            run.fixes = sorted(
                ({"file_path": a.file_path, "line": a.line, "rule_id": a.rule_id, "source": a.source,
                  "confidence": a.confidence, "explanation": a.explanation, "candidates": a.candidates, "verified": a.verified}
                 for a in fx.attempts if a.outcome == "accepted"), key=lambda r: (r["confidence"], r["file_path"], r["line"]))
            # What is left is decided by re-reading every changed file, not by matching line numbers (they move as fixes land).
            from codeghost_core.healing.findings_fix import detect_file_errors
            changed_set = set(changed)
            left = [f for f in todo if f["file_path"] not in changed_set]
            for rel in sorted(changed_set):
                left += [{k: getattr(e, k) for k in ("file_path", "line", "rule_id", "severity", "message")}
                         for e in detect_file_errors(rel, changed[rel].encode("utf-8"))[2] if e.severity in ("error", "warning")]
            why: Dict = {}
            for a in fx.attempts:             # best explanation per (file, rule): a human decision beats any other outcome
                key = (a.file_path, a.rule_id)
                if why.get(key) != "manual_review":
                    why[key] = a.outcome
            run.findings_remaining = len(left)
            run.findings_fixed = max(0, len(todo) - len(left))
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
        run.files_changed = len(changed)

        # ---- outputs
        if changed:
            save_fix(out, repo, changed, commit)
            (out / "files.json").unlink(missing_ok=True)          # internal bookkeeping for the web app, not an output
            zip_path = out / "corrected-repo.zip"
            write_fixed_zip(repo, changed, zip_path, name, commit, from_disk=is_local)
            run.outputs["patch"] = str(out / "codeghost-fixes.patch")
            run.outputs["zip"] = str(zip_path)
            tree = out / "corrected-repo" if write_tree else None
            if tree is not None:
                if tree.exists():
                    shutil.rmtree(tree)
                extract_fixed_zip(zip_path, tree, name)
                run.outputs["folder"] = str(tree)
            log("Checking the corrected copy against the original, file by file")
            run.delivery = check_delivery(repo, changed, zip_path, name, folder=tree, rev=commit, from_disk=is_local,
                                          left_out=_left_out(Path(resolved), repo, own_output) if is_local else None).to_dict()
            if in_place:
                _apply_in_place(Path(resolved), changed)
                run.applied_in_place = True
        else:
            for stale in ("codeghost-fixes.patch", "corrected-repo.zip"):
                (out / stale).unlink(missing_ok=True)
            shutil.rmtree(out / "corrected-repo", ignore_errors=True)

        if sbom:
            from codeghost_core.sbom import write_sbom
            run.sbom = write_sbom(repo, out / "sbom.cdx.json", name, commit)
            run.outputs["sbom"] = run.sbom["path"]
            log(f"SBOM: {run.sbom['components']} components, {run.sbom['vulnerabilities']} with known vulnerabilities")
        scan_dict["heal"] = {"summary": _summary_line(run)}
        md = to_markdown(scan_dict)
        if run.fixes:
            md += "\n## Fixes applied (least confident first: read these first)\n\n| Confidence | File | Rule | Fixed by | What and why |\n|---|---|---|---|---|\n"
            md += "".join(f"| {r['confidence']:.2f} | `{r['file_path']}:{r['line']}` | {r['rule_id']} | {r['source']} | {r['explanation']} |\n"
                          for r in run.fixes)
        (out / "report.md").write_text(md, encoding="utf-8")
        (out / "report.sarif").write_text(json.dumps(to_sarif(scan_dict), indent=1), encoding="utf-8")
        (out / "findings.json").write_text(json.dumps(findings, indent=1), encoding="utf-8")
        run.outputs.update(report=str(out / "report.md"), sarif=str(out / "report.sarif"), findings=str(out / "findings.json"))
        run.seconds = round(time.time() - started, 1)
        (out / "summary.json").write_text(json.dumps(run.to_dict(), indent=1), encoding="utf-8")
        run.outputs["summary"] = str(out / "summary.json")
        return run


def _apply_in_place(src: Path, changed: Dict[str, str]) -> None:
    root = src.resolve()
    for rel, text in changed.items():
        target = (root / rel).resolve()
        if root not in target.parents:
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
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
                       ("report", "Report"), ("summary", "Summary JSON")):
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
    if run.manual_review:
        lines.append("  Needs a human decision:")
        lines += [f"    - {u['file_path']}:{u['line']} {u['rule_id']}: {u['message'][:90]}" for u in run.manual_review[:10]]
    if run.unfixed:
        lines.append(f"  Not fixed ({len(run.unfixed)}), see report.md:")
        lines += [f"    - {u['file_path']}:{u['line']} {u['rule_id']}" for u in run.unfixed[:10]]
    return "\n".join(lines)
