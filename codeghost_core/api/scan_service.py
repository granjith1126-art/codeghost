"""Scan jobs for the web UI: clone -> mine history -> score -> serve results."""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import threading
import time
import uuid
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from codeghost_core.analysis.universal_scanner import scan_repository_all_files
from codeghost_core.healing.languages import SUPPORTED_FOR_HEALING, UNSUPPORTED_LANGUAGE_MESSAGE, detect_language
from codeghost_core.risk.history_miner import identity_path, mine_change_events
from codeghost_core.risk.scoring import score_repository

logger = logging.getLogger(__name__)

DATA_DIR = Path(os.environ.get("CODEGHOST_DATA_DIR", Path(__file__).resolve().parents[1] / "data" / "web"))
GITHUB_URL_RE = re.compile(r"^https://github\.com/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+?)(?:\.git)?/?$")
HIGH_RISK_PROBABILITY = 0.06  # about 2x the average function (~3% across the 10 training repos)
STAGES = ["queued", "cloning", "mining", "scoring", "done"]
MAX_REPO_MB = int(os.environ.get("CODEGHOST_MAX_REPO_MB", "500"))                  # refuse bigger clones
RETENTION_HOURS = float(os.environ.get("CODEGHOST_RETENTION_HOURS", "0"))          # 0 = keep everything (local use)
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def test_execution_allowed() -> bool:
    """Running a repository's own tests executes its code. Safe on your own laptop, dangerous on a public server,
    so it is on only for loopback binds unless CODEGHOST_ALLOW_TEST_EXECUTION=1 is set (do that only inside a sandbox)."""
    flag = os.environ.get("CODEGHOST_ALLOW_TEST_EXECUTION")
    if flag is not None:
        return flag == "1"
    return os.environ.get("HOST", "127.0.0.1") in LOOPBACK_HOSTS


def _dir_mb(path: Path) -> float:
    total = 0
    for p in Path(path).rglob("*"):
        try:
            if p.is_file() and not p.is_symlink():
                total += p.stat().st_size
        except OSError:
            pass
    return total / 1_000_000


class ScanError(ValueError):
    pass


@dataclass
class Scan:
    id: str
    repo_url: str
    name: str
    status: str = "queued"  # one of STAGES or "failed"
    progress: float = 0.0
    message: str = "Waiting to start"
    created_at: float = field(default_factory=time.time)
    finished_at: Optional[float] = None
    head_sha: Optional[str] = None
    language: Optional[str] = None  # dominant language detected in the repo
    summary: Dict = field(default_factory=dict)
    functions: List[Dict] = field(default_factory=list)
    files: List[Dict] = field(default_factory=list)
    file_types: Dict[str, int] = field(default_factory=dict)
    file_errors: List[Dict] = field(default_factory=list)
    all_files: List[Dict] = field(default_factory=list)
    heal: Optional[Dict] = None

    def public(self, with_results: bool = True) -> Dict:
        data = asdict(self)
        data.pop("functions")
        if not with_results:
            data.pop("files")
            data.pop("file_errors")
            data.pop("all_files")
            data.pop("heal")
        return data


def parse_repo_url(url: str) -> tuple[str, str]:
    url = url.strip()
    m = GITHUB_URL_RE.match(url)
    if m:
        return f"https://github.com/{m['owner']}/{m['repo']}.git", f"{m['owner']}/{m['repo']}"
    if os.environ.get("CODEGHOST_ALLOW_LOCAL") == "1" and Path(url).is_dir() and (Path(url) / ".git").exists():
        return str(Path(url).resolve()), Path(url).resolve().name
    raise ScanError("Enter a public GitHub repository URL like https://github.com/owner/repo")


class ScanService:
    def __init__(self, data_dir: Path = DATA_DIR, max_parallel: int = 2):
        self.data_dir = Path(data_dir)
        (self.data_dir / "scans").mkdir(parents=True, exist_ok=True)
        (self.data_dir / "clones").mkdir(parents=True, exist_ok=True)
        self.scans: Dict[str, Scan] = {}
        self._lock = threading.Lock()
        self._slots = threading.Semaphore(max_parallel)
        self._heal_slots = threading.Semaphore(int(os.environ.get("CODEGHOST_MAX_HEALS", "1")))   # CPU/RAM heavy
        self._events: Dict[str, list] = {}
        self._subjects: Dict[str, Dict[str, str]] = {}
        self._load()
        self.cleanup()

    # ------------------------------------------------------------------ storage
    def cleanup(self) -> int:
        """Delete scans, clones and fixes older than CODEGHOST_RETENTION_HOURS (disabled when 0). Returns scans removed."""
        if RETENTION_HOURS <= 0:
            return 0
        import shutil
        cutoff, removed = time.time() - RETENTION_HOURS * 3600, 0
        for scan in list(self.scans.values()):
            if scan.status in ("done", "failed") and (scan.finished_at or scan.created_at) < cutoff:
                for d in (self.data_dir / "clones" / scan.id, self.data_dir / "fixed" / scan.id):
                    shutil.rmtree(d, ignore_errors=True)
                (self.data_dir / "scans" / f"{scan.id}.json").unlink(missing_ok=True)
                with self._lock:
                    self.scans.pop(scan.id, None)
                removed += 1
        return removed

    def _load(self) -> None:
        for f in sorted((self.data_dir / "scans").glob("*.json")):
            try:
                raw = json.loads(f.read_text())
                scan = Scan(**raw)
                if scan.status not in ("done", "failed"):
                    scan.status, scan.message = "failed", "Server restarted during the scan"
                if scan.heal and scan.heal.get("status") == "running":
                    scan.heal = {"status": "error", "message": "Server restarted during the heal run; run it again."}
                self.scans[scan.id] = scan
            except Exception as exc:  # corrupt file: skip it
                logger.warning("could not load %s: %s", f, exc)

    def _save(self, scan: Scan) -> None:
        (self.data_dir / "scans" / f"{scan.id}.json").write_text(json.dumps(asdict(scan)))

    def clone_dir(self, scan: Scan) -> Path:
        if not scan.repo_url.startswith("https://"):
            return Path(scan.repo_url)
        legacy = self.data_dir / "clones" / scan.name.replace("/", "__")        # scans made before clones were per-scan
        own = self.data_dir / "clones" / scan.id
        return legacy if legacy.exists() and not own.exists() and scan.finished_at else own

    # ------------------------------------------------------------------ jobs
    def start(self, repo_url: str) -> Scan:
        url, name = parse_repo_url(repo_url)
        scan = Scan(id=uuid.uuid4().hex[:12], repo_url=url, name=name)
        with self._lock:
            self.scans[scan.id] = scan
        self._save(scan)
        threading.Thread(target=self._run, args=(scan,), daemon=True).start()
        return scan

    def _set(self, scan: Scan, status: str, progress: float, message: str) -> None:
        scan.status, scan.progress, scan.message = status, progress, message
        self._save(scan)

    def _git(self, *args: str, cwd: Optional[Path] = None, timeout: int = 600) -> str:
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never"}     # private repos fail fast, no prompt
        try:
            return subprocess.run(
                ["git", "-c", "credential.helper=", *args],
                cwd=cwd,
                check=True,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout,
                env=env,
            ).stdout
        except subprocess.CalledProcessError as exc:
            err_text = exc.stderr or ""
            if "SEC_E_UNTRUSTED_ROOT" in err_text or "schannel" in err_text.lower():
                return subprocess.run(
                    ["git", "-c", "credential.helper=", "-c", "http.sslBackend=openssl", *args],
                    cwd=cwd,
                    check=True,
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=timeout,
                    env=env,
                ).stdout
            raise

    def _file_commit_counts(self, repo: Path) -> Dict[str, int]:
        try:
            out = self._git("log", "--no-merges", "--name-only", "--format=", cwd=repo, timeout=120)
        except subprocess.CalledProcessError:
            return {}
        counts: Counter = Counter()
        for line in out.splitlines():
            clean = line.strip()
            if clean:
                counts[clean] += 1
        return dict(counts)

    def _run(self, scan: Scan) -> None:
        with self._slots:
            try:
                repo = self.clone_dir(scan)
                self._set(scan, "cloning", 0.05, f"Cloning {scan.name}")
                if scan.repo_url.startswith("https://"):
                    if (repo / ".git").exists():
                        self._git("fetch", "--quiet", "origin", cwd=repo)
                        self._git("reset", "--quiet", "--hard", "FETCH_HEAD", cwd=repo)
                    else:
                        try:
                            self._git("clone", "--quiet", "--", scan.repo_url, str(repo))
                        except subprocess.CalledProcessError as exc:
                            err = (exc.stderr or "").lower()
                            if "not found" in err or "could not read username" in err or "authentication" in err:
                                raise ScanError("Repository not found, or it is private. Only public GitHub repositories can be scanned.")
                            raise ScanError(f"git clone failed: {(exc.stderr or '').strip()[-200:]}")
                        except subprocess.TimeoutExpired:
                            raise ScanError("Cloning timed out: the repository is too large for this server.")
                    size_mb = _dir_mb(repo)
                    if size_mb > MAX_REPO_MB:
                        import shutil
                        shutil.rmtree(repo, ignore_errors=True)
                        raise ScanError(f"Repository is {size_mb:.0f} MB; this server's limit is {MAX_REPO_MB} MB.")
                scan.head_sha = self._git("rev-parse", "HEAD", cwd=repo).strip()
                scan.language = detect_language(repo)

                self._set(scan, "mining", 0.30, "Reading all file types & mining commit history")
                commit_counts = self._file_commit_counts(repo)
                subjects = {}
                try:
                    subjects = dict(
                        line.split("\x1f", 1)
                        for line in self._git("log", "--no-merges", "--format=%H\x1f%s", cwd=repo).splitlines()
                        if "\x1f" in line
                    )
                except subprocess.CalledProcessError:
                    pass

                events = []
                results = []
                if any(p.is_file() for p in repo.rglob("*.py")):
                    try:
                        events = mine_change_events(repo)
                        self._set(scan, "scoring", 0.60, "Scoring functions with risk model v2")
                        results = score_repository(repo, scan.name, events=events)
                    except Exception as exc:
                        logger.warning("Python risk_v2 scoring partial fallback for %s: %s", scan.name, exc)

                self._set(scan, "scoring", 0.80, "Scanning all file types & identifying errors")
                report = scan_repository_all_files(
                    repo,
                    skip_polyglot_languages={"python"} if results else set(),
                    commit_counts_by_file=commit_counts,
                )

                self._events[scan.id] = events
                self._subjects[scan.id] = subjects
                self._finish(scan, repo, results, events, report)
            except Exception as exc:
                logger.exception("scan %s failed", scan.id)
                scan.finished_at = time.time()
                self._set(scan, "failed", scan.progress, f"Scan failed: {exc}"[:300])

    def _finish(self, scan: Scan, repo: Path, results, events, report=None) -> None:
        fixes = [e for e in events if e.is_fix]
        functions = []
        for i, r in enumerate(results):
            functions.append({
                "id": i, "function": r.function, "file_path": r.file_path, "language": "python",
                "start_line": r.start_line, "end_line": r.end_line, "lines_of_code": r.lines_of_code,
                "probability": r.probability, "score": r.score, "reasons": r.reasons,
                "past_fixes": sum(1 for e in fixes if e.file_path == identity_path(r.file_path) and e.function == r.function),
                "scoring_mode": "risk_v2",
            })

        if report and report.polyglot_functions:
            next_id = len(functions)
            for pf in report.polyglot_functions:
                pf_row = dict(pf)
                pf_row["id"] = next_id
                next_id += 1
                functions.append(pf_row)

        by_file: Dict[str, List[Dict]] = defaultdict(list)
        for f in functions:
            by_file[f["file_path"]].append(f)

        file_err_counts: Dict[str, int] = Counter()
        if report:
            for e in report.errors:
                if e.severity == "error":
                    file_err_counts[e.file_path] += 1

        files = sorted(
            ({"file_path": path, "functions": len(fs), "max_score": max(x["score"] for x in fs),
              "max_probability": max(x["probability"] for x in fs),
              "expected_fixes": round(sum(x["probability"] for x in fs), 2),
              "error_count": file_err_counts.get(path, 0),
              "language": fs[0].get("language", "unknown"),
              "top_function_id": max(fs, key=lambda x: x["probability"])["id"]} for path, fs in by_file.items()),
            key=lambda x: (-x["expected_fixes"], -x["error_count"], x["file_path"]),
        )
        bench = load_benchmark()
        scan.functions, scan.files = functions, files
        if report:
            scan.file_types = report.file_types
            scan.file_errors = [asdict(e) for e in report.errors]
            scan.all_files = [asdict(inv) for inv in report.inventory]
        else:
            scan.file_types = {}
            scan.file_errors = []
            scan.all_files = []

        scan.summary = {
            "functions": len(functions),
            "files": len(files),
            "total_files_scanned": report.files_scanned if report else len(files),
            "file_types": report.file_types if report else {},
            "errors_total": report.error_count if report else 0,
            "warnings_total": report.warning_count if report else 0,
            "errors_by_type": report.errors_by_type if report else {},
            "high_risk": sum(1 for f in functions if f["probability"] >= HIGH_RISK_PROBABILITY),
            "high_risk_threshold": HIGH_RISK_PROBABILITY,
            "bug_fix_commits": len({e.sha for e in fixes}),
            "commits_mined": len({e.sha for e in events}),
            "expected_fixes_6mo": round(sum(f["probability"] for f in functions), 1),
            "self_healing_supported": scan.language in SUPPORTED_FOR_HEALING if scan.language else False,
            "benchmark": bench,
        }
        scan.finished_at = time.time()
        self._set(scan, "done", 1.0, "Scan complete")

    def _finish_unsupported(self, scan: Scan) -> None:
        heals = scan.language in SUPPORTED_FOR_HEALING
        scan.functions, scan.files = [], []
        scan.summary = {
            "functions": 0, "files": 0, "unsupported_language": scan.language,
            "message": UNSUPPORTED_LANGUAGE_MESSAGE.format(language=scan.language or "unknown"),
            "self_healing_supported": heals,
        }
        scan.finished_at = time.time()
        msg = (f"{scan.language.title()} repository detected: risk scoring isn't available for it yet, "
               + ("but self-healing is -- open Self-heal to run its tests." if heals
                  else "and self-healing doesn't support it yet either."))
        self._set(scan, "done", 1.0, msg)

    # ------------------------------------------------------------------ queries
    # ------------------------------------------------------------------ per-fix review
    def _save_fix_list(self, scan: Scan, offset: int, attempts, test_changed: Dict[str, str], open_findings=None) -> None:
        """Remember every verified fix on its own so the user can accept or reject them one by one."""
        d = self.data_dir / "fixed" / scan.id
        d.mkdir(parents=True, exist_ok=True)
        fixes = [{"id": offset + a.number, "file_path": a.file_path, "line": a.line, "rule_id": a.rule_id, "source": a.source,
                  "confidence": a.confidence, "explanation": a.explanation, "diff": a.diff}
                 for a in attempts if a.outcome == "accepted"]
        (d / "fixes.json").write_text(json.dumps({"fixes": fixes, "base": test_changed, "open": open_findings or []}), encoding="utf-8")

    def fix_list(self, scan_id: str) -> Dict:
        self.get(scan_id)
        path = self.data_dir / "fixed" / scan_id / "fixes.json"
        if not path.is_file():
            return {"fixes": []}
        saved = json.loads(path.read_text(encoding="utf-8"))
        return {"fixes": saved["fixes"], "open": saved.get("open", [])}

    def _open_findings(self, scan: Scan, final_changed: Dict[str, str]) -> List[Dict]:
        """Findings still open after the automatic pass: these wait for a person's decision."""
        from codeghost_core.healing.findings_fix import detect_file_errors, guidance_for
        rows: List[Dict] = [dict(e) for e in (scan.file_errors or [])
                            if e["severity"] in ("error", "warning") and e["file_path"] not in final_changed]
        for rel, text in final_changed.items():
            rows += [dict(e.__dict__) for e in detect_file_errors(rel, text.encode("utf-8"))[2] if e.severity in ("error", "warning")]
        return [{"file_path": r["file_path"], "line": r["line"], "rule_id": r["rule_id"], "severity": r["severity"],
                 "message": r["message"], "snippet": r.get("snippet", ""), "guidance": guidance_for(r["rule_id"])}
                for r in rows][:500]

    def propose(self, scan_id: str, file_path: str, line: int, rule_id: str, env: Optional[str] = None) -> Dict:
        """Build a verified fix for one open finding. It is saved as an unselected fix: the person approves it by ticking it."""
        from codeghost_core.healing.findings_fix import FindingsFixer, classify_file_type, detect_file_errors
        scan = self.get(scan_id)
        d = self.data_dir / "fixed" / scan_id
        if not (d / "fixes.json").is_file():
            raise ScanError("Run the heal step first")
        saved = json.loads((d / "fixes.json").read_text(encoding="utf-8"))
        repo = self.clone_dir(scan).resolve()
        path = (repo / file_path).resolve()
        if repo not in path.parents or not path.is_file():
            raise ScanError("That finding is inside a packed or binary file, which cannot be edited. See the guidance for it.")
        text = (saved.get("base") or {}).get(file_path)
        if text is None:
            text = path.read_bytes().decode("utf-8", errors="replace")
        errs = [e.__dict__ for e in detect_file_errors(file_path, text.encode("utf-8"))[2] if e.severity in ("error", "warning")]
        cands = [e for e in errs if e["rule_id"] == rule_id]
        if not cands:
            raise ScanError("That finding is no longer in the file")
        f = min(cands, key=lambda e: abs(e["line"] - line))
        model = None
        try:
            from codeghost_core.healing.local_model import load_shared_model
            model = load_shared_model()
        except (FileNotFoundError, RuntimeError, OSError, ImportError):
            pass
        prop = FindingsFixer(model).propose(file_path, text, f, classify_file_type(file_path), errs, env=env)
        out = {"has_edit": prop.has_edit, "outcome": prop.outcome, "guidance": prop.guidance, "asks_name": prop.asks_name,
               "model": getattr(model, "name", None), "fix": None}
        if prop.has_edit:
            fixes = [x for x in saved["fixes"] if not (x.get("proposed") and x["file_path"] == file_path and x["rule_id"] == rule_id
                                                       and abs(x["line"] - f["line"]) <= 0)]
            entry = {"id": max([x["id"] for x in saved["fixes"]] + [0]) + 1, "file_path": file_path, "line": f["line"],
                     "rule_id": rule_id, "source": prop.source, "confidence": prop.confidence,
                     "explanation": prop.explanation, "diff": prop.diff, "proposed": True}
            fixes.append(entry)
            saved["fixes"] = fixes
            (d / "fixes.json").write_text(json.dumps(saved), encoding="utf-8")
            out["fix"] = entry
        return out

    def selected_changes(self, scan_id: str, ids: List[int]):
        """(rev, {path: text}, skipped ids) for the fixes the user accepted."""
        from codeghost_core.api.export import load_fix_meta, normalize_changes
        from codeghost_core.api.selection import select_fixes
        scan = self.get(scan_id)
        d = self.data_dir / "fixed" / scan_id
        if not (d / "fixes.json").is_file():
            raise ScanError("Run the heal step first")
        saved = json.loads((d / "fixes.json").read_text(encoding="utf-8"))
        rev, _ = load_fix_meta(d)
        repo = self.clone_dir(scan)
        base: Dict[str, str] = dict(saved.get("base") or {})
        for fx in saved["fixes"]:
            if fx["file_path"] not in base:
                p = repo / fx["file_path"]
                base[fx["file_path"]] = p.read_bytes().decode("utf-8", errors="replace") if p.is_file() else ""
        changed, skipped = select_fixes(base, saved["fixes"], set(ids))
        for rel, text in (saved.get("base") or {}).items():          # fixes from the failing-test step are always part of it
            changed.setdefault(rel, text)
        return rev, normalize_changes(repo, changed, rev), skipped

    def history(self) -> List[Dict]:
        """Finished scans grouped by repository, oldest first, with what is new and what was resolved since the scan before."""
        import re as _re

        def fps(scan: Scan) -> set:
            return {(e["file_path"], e["rule_id"], _re.sub(r"\s+", " ", (e.get("snippet") or e.get("message") or "").strip()))
                    for e in scan.file_errors or [] if e.get("severity") in ("error", "warning")}

        groups: Dict[str, List[Scan]] = {}
        for scan in self.list():
            if scan.status == "done":
                groups.setdefault(scan.name, []).append(scan)
        out = []
        for name, scans in groups.items():
            scans.sort(key=lambda s: s.created_at)
            rows, previous = [], None
            for sc in scans:
                now = fps(sc)
                errors = sum(1 for e in sc.file_errors or [] if e.get("severity") == "error")
                rows.append({"id": sc.id, "created_at": sc.created_at, "head_sha": sc.head_sha, "errors": errors,
                             "warnings": sum(1 for e in sc.file_errors or [] if e.get("severity") == "warning"),
                             "files": (sc.summary or {}).get("total_files_scanned"),
                             "new": len(now - previous) if previous is not None else None,
                             "resolved": len(previous - now) if previous is not None else None,
                             "healed": (sc.heal or {}).get("findings_fixed")})
                previous = now
            out.append({"name": name, "repo_url": scans[-1].repo_url, "scans": rows})
        return sorted(out, key=lambda g: g["scans"][-1]["created_at"], reverse=True)

    def get(self, scan_id: str) -> Scan:
        scan = self.scans.get(scan_id)
        if not scan:
            raise KeyError(scan_id)
        return scan

    def list(self) -> List[Scan]:
        return sorted(self.scans.values(), key=lambda s: -s.created_at)

    def function_detail(self, scan_id: str, fid: int) -> Dict:
        scan = self.get(scan_id)
        if not (0 <= fid < len(scan.functions)):
            raise KeyError(fid)
        fn = dict(scan.functions[fid])
        repo = self.clone_dir(scan)
        source = (repo / fn["file_path"]).read_text(encoding="utf-8", errors="replace").splitlines()
        blame = self._blame(repo, fn["file_path"], fn["start_line"], fn["end_line"])
        events = self._events.get(scan_id)
        if events is None:
            events = mine_change_events(repo)
            self._events[scan_id] = events
        subjects = self._subjects.get(scan_id) or {}
        if not subjects:
            subjects = dict(line.split("\x1f", 1) for line in
                            self._git("log", "--no-merges", "--format=%H\x1f%s", cwd=repo).splitlines() if "\x1f" in line)
            self._subjects[scan_id] = subjects
        fix_shas = {e.sha for e in events if e.is_fix}
        key = (identity_path(fn["file_path"]), fn["function"])
        history = [e for e in events if (e.file_path, e.function) == key]
        fn["lines"] = [
            {"number": n, "text": source[n - 1] if n - 1 < len(source) else "",
             "last_commit": blame.get(n, {}).get("sha"),
             "last_changed_by_fix": blame.get(n, {}).get("sha") in fix_shas}
            for n in range(fn["start_line"], fn["end_line"] + 1)
        ]
        if history:
            fn["history"] = [
                {"sha": e.sha, "date": e.epoch, "is_fix": e.is_fix, "lines": e.lines, "subject": subjects.get(e.sha, "")}
                for e in sorted(history, key=lambda e: -e.epoch)[:20]
            ]
        else:
            # Polyglot / non-Python file-level git commit fallback
            fn["history"] = self._file_git_history(repo, fn["file_path"])
        fn["file_errors"] = [
            e for e in (scan.file_errors or [])
            if e.get("file_path") == fn["file_path"] and fn["start_line"] <= int(e.get("line", 0)) <= fn["end_line"]
        ]
        fn["repo_url"] = f"https://github.com/{scan.name}" if scan.repo_url.startswith("https://") else None
        fn["head_sha"] = scan.head_sha
        return fn

    def _file_git_history(self, repo: Path, rel_path: str) -> List[Dict]:
        try:
            out = self._git("log", "--no-merges", "-n", "10", "--format=%H\x1f%ct\x1f%s", "--", rel_path, cwd=repo, timeout=30)
        except subprocess.CalledProcessError:
            return []
        items: List[Dict] = []
        for line in out.splitlines():
            parts = line.split("\x1f", 2)
            if len(parts) == 3:
                sha, ts, msg = parts
                low = msg.lower()
                is_fix = any(w in low for w in ("fix", "bug", "crash", "error", "patch", "resolve"))
                items.append({"sha": sha, "date": float(ts), "is_fix": is_fix, "lines": 1, "subject": msg})
        return items

    def _blame(self, repo: Path, path: str, start: int, end: int) -> Dict[int, Dict]:
        try:
            out = self._git("blame", "--porcelain", "-L", f"{start},{end}", "HEAD", "--", path, cwd=repo, timeout=60)
        except subprocess.CalledProcessError:
            return {}
        result: Dict[int, Dict] = {}
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 3 and len(parts[0]) == 40 and all(c in "0123456789abcdef" for c in parts[0]):
                result[int(parts[2])] = {"sha": parts[0]}
        return result

    # ------------------------------------------------------------------ healing
    def start_heal(self, scan_id: str, max_attempts: int = 6) -> Dict:
        scan = self.get(scan_id)
        if scan.status != "done":
            raise ScanError("Finish the scan before healing")
        if scan.heal and scan.heal.get("status") == "running":
            return scan.heal
        scan.heal = {"status": "running", "message": "Running tests", "started_at": time.time()}
        self._save(scan)
        threading.Thread(target=self._heal, args=(scan, max_attempts), daemon=True).start()
        return scan.heal

    def _heal(self, scan: Scan, max_attempts: int) -> None:
        """Repair failing tests (Python/Java) and fix statically detected errors (every file type)."""
        from codeghost_core.healing.findings_fix import FindingsFixer
        from codeghost_core.healing.local_model import load_shared_model
        from codeghost_core.healing.loop import HealingLoop

        scan.heal = {"status": "running", "message": "Waiting for a free worker", "started_at": scan.heal.get("started_at")}
        with self._heal_slots:
            self._heal_locked(scan, max_attempts, load_shared_model, HealingLoop, FindingsFixer)

    def _heal_locked(self, scan: Scan, max_attempts: int, load_shared_model, HealingLoop, FindingsFixer) -> None:
        scan.heal = {"status": "running", "message": "Running tests", "started_at": scan.heal.get("started_at")}
        try:
            model, model_name, model_error = None, None, None
            try:
                model = load_shared_model()
                model_name = model.name
            except (FileNotFoundError, RuntimeError, OSError) as exc:
                model_error = str(exc)[:160]
                logger.warning("local model unavailable: %s", exc)
            repo = self.clone_dir(scan)

            # 1) failing tests (only for languages that have a test runner adapter)
            test_attempts, initial, remaining, test_diff, test_status, build_error = [], [], [], "", "already_passing", ""
            environment: List[Dict] = []
            test_changed: Dict[str, str] = {}
            tests_enabled = test_execution_allowed()
            if scan.language in SUPPORTED_FOR_HEALING and tests_enabled:
                risk = {(f["file_path"], f["function"]): f["score"] / 10 for f in scan.functions}
                t = HealingLoop(model, max_attempts=max_attempts, risk_scores=risk, language=scan.language).heal(repo)
                test_attempts = [asdict(a) for a in t.attempts]
                initial, remaining, test_diff, test_status = t.initial_failures, t.remaining_failures, t.diff, t.status
                build_error, environment = t.build_error, t.environment
                test_changed = dict(t.changed_files)

            # 2) detected errors (secrets, weak crypto, risky config, ...): no failing test needed
            scan.heal = {"status": "running", "message": "Fixing detected errors", "started_at": scan.heal.get("started_at")}
            def progress(checked: int, accepted: int) -> None:
                scan.heal = {**scan.heal, "message": f"Fixing detected errors: {checked} attempted, {accepted} fixed so far"}

            # findings are fixed on top of the test fixes, so overlapping edits in one file combine instead of clashing
            import shutil, tempfile
            from codeghost_core.api.export import build_patch, save_fix
            from codeghost_core.healing.findings_fix import IGNORE
            with tempfile.TemporaryDirectory(prefix="codeghost_base_") as base_tmp:
                base = Path(base_tmp) / repo.name
                shutil.copytree(repo, base, symlinks=True, ignore=IGNORE)
                for rel, new_text in test_changed.items():
                    (base / rel).write_bytes(new_text.encode("utf-8"))
                fx = FindingsFixer(model, on_progress=progress).fix(base, scan.file_errors or [])
            final_changed = {**test_changed, **fx.changed_files}
            files_changed = save_fix(self.data_dir / "fixed" / scan.id, repo, final_changed, scan.head_sha or "HEAD") if final_changed else 0
            self._save_fix_list(scan, len(test_attempts), fx.attempts, test_changed, self._open_findings(scan, final_changed))
            final_diff = build_patch(repo, final_changed, scan.head_sha or "HEAD") if final_changed else ""
            n = len(test_attempts)
            finding_attempts = [{
                "number": n + a.number, "source": a.source, "target_test": f"{a.rule_id} @ {a.file_path}:{a.line}",
                "file_path": a.file_path, "function": None, "diff": a.diff, "outcome": a.outcome, "failed_after": [],
            } for a in fx.attempts]

            tests_fixed = len(initial) - len(remaining)
            total, fixed = len(initial) + fx.total, tests_fixed + fx.fixed
            if total == 0:
                status = "environment_blocked" if environment else "already_passing"
            else:
                status = "healed" if fixed == total else ("partially_healed" if fixed else "not_healed")
            summary = f"{status}: fixed {fx.fixed}/{fx.total} detected errors"
            if initial:
                summary += f" and {tests_fixed}/{len(initial)} failing tests"
            if environment:
                summary += " (tests could not run here, which is not a software failure: " + " ".join(p["message"] for p in environment[:3]) + ")"
            if fx.compile_checked:
                summary += " (Java patches verified with javac)"
            if build_error:
                first = next((ln for ln in build_error.splitlines() if "ERROR" in ln), build_error.splitlines()[-1])
                summary += f" Build failed: {first.strip()[:200]}"
            if scan.language in SUPPORTED_FOR_HEALING and not tests_enabled:
                summary += " Failing tests were not run: running a repository's tests executes its code, which is disabled on this server."
            if model_error:
                summary += f" (rules only, local model unavailable: {model_error})"
            scan.heal = {
                "status": status, "model": model_name, "summary": summary,
                "initial_failures": initial, "remaining_failures": remaining,
                "attempts": test_attempts + finding_attempts, "diff": final_diff, "files_changed": files_changed,
                "findings_total": fx.total, "findings_fixed": fx.fixed, "compile_checked": fx.compile_checked,
                "build_error": build_error, "environment": environment, "finished_at": time.time(),
            }
        except Exception as exc:
            logger.exception("heal failed")
            scan.heal = {"status": "error", "message": str(exc)[:300], "finished_at": time.time()}
        self._save(scan)


def load_benchmark() -> Dict:
    path = Path(__file__).resolve().parents[2] / "reports" / "risk_v2" / "results.json"
    try:
        r = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    t = r["temporal"]
    return {
        "recall_at_20pct_loc": t["logistic_regression"]["recall_at_20pct_loc"],
        "random_recall_at_20pct_loc": t["baseline: random"]["recall_at_20pct_loc"],
        "roc_auc": t["logistic_regression"]["roc_auc"],
        "repos": len(r["dataset"]),
        "rows": sum(v["rows"] for v in r["dataset"].values()),
    }
