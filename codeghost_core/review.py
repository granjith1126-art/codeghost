"""Pull-request review mode: report only what the change introduced, as review comments with one-click suggestions.

``review_repo`` scans a checkout, keeps the findings that sit on lines changed since ``base`` and, where a verified automatic
fix replaces exactly one line, turns it into a GitHub ``suggestion`` block. ``post_review`` sends the comments to a pull
request (never more than ``max_comments``; comments already posted by an earlier run are skipped)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set

from codeghost_core.config import fingerprint
from codeghost_core.gitsafe import NO_DRIVERS, git_env

MARKER = "<!-- codeghost:{fp} -->"
ICON = {"error": "🔴", "warning": "🟠", "info": "🔵"}


class ReviewError(RuntimeError):
    pass


def _git(repo: Path, *args: str) -> str:
    try:
        return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True, errors="replace", timeout=120,
                              env=git_env(repo)).stdout
    except subprocess.CalledProcessError as exc:
        raise ReviewError((exc.stderr or "git failed").strip()[-300:])
    except FileNotFoundError:
        raise ReviewError("git is not installed")


def changed_lines(repo: Path, base: str) -> Dict[str, Set[int]]:
    """{file: line numbers that are new or changed in the working tree compared with where it branched off ``base``}."""
    try:
        anchor = _git(repo, "merge-base", base, "HEAD").strip() or base
    except ReviewError:
        anchor = base                                  # shallow clone without a common ancestor: compare with the tip of base
    diff = _git(repo, "-c", "core.quotepath=off", "diff", "-U0", "--no-color", *NO_DRIVERS, "--diff-filter=AMR", anchor)
    out: Dict[str, Set[int]] = {}
    path: Optional[str] = None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else None
        elif line.startswith("@@") and path:
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if m:
                start, count = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
                out.setdefault(path, set()).update(range(start, start + count))
    return out


def single_line_suggestion(diff: str, old_line: str) -> Optional[str]:
    """The replacement text when ``diff`` changes exactly one line (and that line is ``old_line``); else None."""
    minus = [l[1:] for l in diff.splitlines() if l.startswith("-") and not l.startswith("---")]
    plus = [l[1:] for l in diff.splitlines() if l.startswith("+") and not l.startswith("+++")]
    if len(minus) == 1 and len(plus) == 1 and minus[0].rstrip() == old_line.rstrip():
        return plus[0]
    return None


@dataclass
class Comment:
    path: str
    line: int
    severity: str
    rule_id: str
    body: str
    fingerprint: str
    suggestion: bool = False


@dataclass
class ReviewResult:
    base: str
    findings: int = 0
    errors: int = 0
    with_fix: int = 0
    comments: List[Comment] = field(default_factory=list)
    summary: str = ""
    outputs: Dict[str, str] = field(default_factory=dict)
    posted: int = 0
    skipped_existing: int = 0
    seconds: float = 0.0


def _comment_body(f: dict, fp: str, suggestion: Optional[str], fix: Optional[dict]) -> str:
    head = f"{ICON.get(f['severity'], '⚪')} **CodeGhost** · {f['severity']} · `{f['rule_id']}`\n\n{f['message']}\n"
    if suggestion is not None:
        head += f"\n```suggestion\n{suggestion}\n```\n"
    elif fix:
        head += "\nAn automatic fix exists, but it touches more than this line. Run `python codeghost.py fix .` to get it.\n"
    if fix:
        head += f"\n<sub>Fix confidence {fix['confidence']:.2f}. Read it before you accept it.</sub>\n"
    return head + MARKER.format(fp=fp)


def review_repo(repo: str, base: str, out_dir: Optional[str] = None, *, min_severity: Optional[str] = None, with_fixes: bool = True,
                max_comments: int = 50, log: Callable[[str], None] = lambda m: None) -> ReviewResult:
    from codeghost_core.pipeline import run_fix
    root = Path(repo).resolve()
    if not (root / ".git").exists():
        raise ReviewError(f"{root} is not a git checkout; review needs history to know what changed.")
    lines_by_file = changed_lines(root, base)
    out = Path(out_dir) if out_dir else Path.cwd() / "codeghost-out" / (root.name + "-review")
    out.mkdir(parents=True, exist_ok=True)
    res = ReviewResult(base=base)
    if not lines_by_file:
        res.summary = f"No added or changed lines compared with {base}."
        (out / "review.md").write_text(res.summary + "\n", encoding="utf-8")
        (out / "review.json").write_text("[]", encoding="utf-8")
        res.outputs = {"markdown": str(out / "review.md"), "json": str(out / "review.json")}
        return res
    log(f"{sum(len(v) for v in lines_by_file.values())} changed line(s) in {len(lines_by_file)} file(s) compared with {base}")
    run = run_fix(str(root), str(out), scan_only=not with_fixes, use_model=False, write_tree=False, min_severity=min_severity,
                  line_filter=lines_by_file, log=log)
    rows = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    fixes = {(d["file_path"], d["line"], d["rule_id"]): d for d in run.fix_diffs}
    meta = {(r["file_path"], r["line"], r["rule_id"]): r for r in run.fixes}
    cache: Dict[str, List[str]] = {}
    rank = {"error": 0, "warning": 1, "info": 2}
    for f in sorted(rows, key=lambda r: (rank.get(r["severity"], 3), r["file_path"], r["line"])):
        path = f["file_path"]
        if path not in cache:
            try:
                cache[path] = (root / path).read_text(encoding="utf-8", errors="replace").split("\n")
            except OSError:
                cache[path] = []
        text = cache[path][f["line"] - 1] if 0 < f["line"] <= len(cache[path]) else ""
        fp = f.get("fp") or fingerprint(path, f["rule_id"], text)
        key = (path, f["line"], f["rule_id"])
        suggestion = single_line_suggestion(fixes[key]["diff"], text) if key in fixes else None
        res.comments.append(Comment(path, f["line"], f["severity"], f["rule_id"], _comment_body(f, fp, suggestion, meta.get(key)),
                                    fp, suggestion is not None))
        res.with_fix += key in fixes
    res.findings = len(res.comments)
    res.errors = sum(1 for c in res.comments if c.severity == "error")
    res.summary = review_summary(res, max_comments)
    (out / "review.md").write_text(res.summary + "\n\n" + "\n\n---\n\n".join(f"`{c.path}:{c.line}`\n\n{c.body}" for c in res.comments) + "\n", encoding="utf-8")
    (out / "review.json").write_text(json.dumps([c.__dict__ for c in res.comments], indent=1), encoding="utf-8")
    res.outputs = {"markdown": str(out / "review.md"), "json": str(out / "review.json"), "sarif": str(out / "report.sarif")}
    return res


def review_summary(res: ReviewResult, max_comments: int = 50) -> str:
    if not res.comments:
        return "**CodeGhost** found nothing to flag on the lines this change touches."
    shown = min(len(res.comments), max_comments)
    text = (f"**CodeGhost** reviewed the lines this change touches: {res.findings} finding(s), {res.errors} of them errors, "
            f"{res.with_fix} with an automatic fix ({sum(c.suggestion for c in res.comments)} as one-click suggestions).")
    if res.findings > shown:
        text += f" The first {shown} are commented inline; the rest are in the report."
    return text


# ----------------------------------------------------------------------------------------------------- GitHub
def _api(method: str, path: str, token: str, payload: Optional[dict] = None):
    base = os.environ.get("CODEGHOST_GITHUB_API", "https://api.github.com").rstrip("/")
    req = urllib.request.Request(base + path, method=method, data=json.dumps(payload).encode() if payload is not None else None,
                                 headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                                          "X-GitHub-Api-Version": "2022-11-28", "Content-Type": "application/json",
                                          "User-Agent": "codeghost"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        body = resp.read().decode("utf-8") or "null"
        return json.loads(body)


def repo_slug(repo: Path, explicit: Optional[str] = None) -> str:
    slug = explicit or os.environ.get("GITHUB_REPOSITORY")
    if slug:
        return slug
    try:
        url = _git(repo, "remote", "get-url", "origin").strip()
    except ReviewError:
        url = ""
    m = re.search(r"github\.com[:/]+([^/]+/[^/]+?)(?:\.git)?$", url)
    if not m:
        raise ReviewError("Cannot tell which GitHub repository this is. Pass --repo owner/name.")
    return m.group(1)


def post_review(res: ReviewResult, slug: str, pr_number: int, token: str, head_sha: Optional[str] = None, max_comments: int = 50,
                log: Callable[[str], None] = lambda m: None) -> int:
    """Post the review. Returns the number of inline comments sent."""
    if not res.comments:
        return 0
    seen: Set[str] = set()
    for page in range(1, 6):
        try:
            chunk = _api("GET", f"/repos/{slug}/pulls/{pr_number}/comments?per_page=100&page={page}", token)
        except urllib.error.HTTPError as exc:
            raise ReviewError(f"GitHub refused the request ({exc.code}). The token needs pull-requests: write.")
        for c in chunk or []:
            m = re.search(r"<!-- codeghost:([0-9a-f]+) -->", c.get("body") or "")
            if m:
                seen.add(m.group(1))
        if not chunk or len(chunk) < 100:
            break
    fresh = [c for c in res.comments if c.fingerprint not in seen]
    res.skipped_existing = len(res.comments) - len(fresh)
    if not fresh:
        log("Everything was already commented on by an earlier run")
        return 0
    batch = fresh[:max_comments]
    payload = {"body": review_summary(res, max_comments), "event": "COMMENT",
               "comments": [{"path": c.path, "line": c.line, "side": "RIGHT", "body": c.body} for c in batch]}
    if head_sha:
        payload["commit_id"] = head_sha
    try:
        _api("POST", f"/repos/{slug}/pulls/{pr_number}/reviews", token, payload)
        res.posted = len(batch)
    except urllib.error.HTTPError as exc:
        if exc.code != 422:
            raise ReviewError(f"GitHub refused the review ({exc.code}).")
        # a comment pointed at a line GitHub does not show in the diff: send one ordinary comment instead
        lines = "\n".join(f"- {ICON.get(c.severity, '')} `{c.path}:{c.line}` `{c.rule_id}`" for c in batch)
        _api("POST", f"/repos/{slug}/issues/{pr_number}/comments", token, {"body": f"{review_summary(res, max_comments)}\n\n{lines}"})
        res.posted = 0
    return res.posted
