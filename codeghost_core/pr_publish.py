"""Open a GitHub pull request with CodeGhost's fixes (``codeghost fix <repo> --pr``).

Needs a GitHub token (``GITHUB_TOKEN``/``--token``) with access to the repository. If you cannot push to it, CodeGhost forks it
and opens the pull request from your fork. The token is passed to git through the environment, never put in a URL or log.
"""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable, Dict, Optional

from codeghost_core.pipeline import GIT_IDENT, FixRun, _git

API = "https://api.github.com"
URL_RE = re.compile(r"^https://github\.com/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+?)(?:\.git)?/?$")


class PublishError(RuntimeError):
    pass


class NothingToPublish(PublishError):
    """No fix was produced: not a failure, there is simply no pull request to open."""


def _api(method: str, path: str, token: str, body: Optional[dict] = None) -> Dict:
    req = urllib.request.Request(
        f"{API}{path}", method=method, data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json", "User-Agent": "codeghost",
                 "X-GitHub-Api-Version": "2022-11-28", **({"Content-Type": "application/json"} if body is not None else {})},
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")[:300]
        raise PublishError(f"GitHub API {method} {path} -> {exc.code}: {detail}")
    except urllib.error.URLError as exc:
        raise PublishError(f"Could not reach GitHub: {exc.reason}")


def pull_request_body(run: FixRun) -> str:
    lines = [
        "Automated fixes from [CodeGhost](https://github.com/granjith1126-art/codeghost), which scanned every file in the repository and "
        "verified each patch (the finding disappears, no new finding appears).",
        "",
        f"- Findings fixed: **{run.findings_fixed} of {run.findings_before}** in **{run.files_changed}** file(s)",
    ]
    if run.tests_failing_before:
        lines.append(f"- Failing tests repaired: **{run.tests_fixed} of {run.tests_failing_before}**")
    if run.manual_review:
        lines += ["", "Needs a human decision (not changed):"]
        lines += [f"- `{u['file_path']}:{u['line']}` {u['rule_id']}: {u['message'][:100]}" for u in run.manual_review[:15]]
    lines += ["", "Review the diff before merging: fixes written by a small local model can be wrong even when they pass the checks."]
    return "\n".join(lines)


def publish_pull_request(run: FixRun, token: Optional[str], branch: str = "codeghost/fixes",
                         log: Callable[[str], None] = lambda m: None, api: Callable = _api) -> str:
    if not token:
        raise PublishError("A GitHub token is required (set GITHUB_TOKEN or pass --token).")
    m = URL_RE.match(run.target)
    if not m:
        raise PublishError("--pr only works when the target is a GitHub link or owner/repo.")
    patch = run.outputs.get("patch")
    if run.files_changed == 0 or not patch or not Path(patch).is_file():
        raise NothingToPublish("There are no fixes to publish.")
    owner, name = m["owner"], m["repo"]

    info = api("GET", f"/repos/{owner}/{name}", token)
    base_branch = info.get("default_branch", "main")
    if branch == base_branch:
        raise PublishError(f"Refusing to push automated fixes directly to protected/default branch '{base_branch}'.")
    perms = info.get("permissions") or {}
    # A user token reports what it may do. The token GitHub gives a workflow run reports every permission as false even
    # though it can push (seen in a real run), so "nothing is true" is no information: try pushing, and fork only if that is refused.
    can_push = bool(perms.get("push")) or not any(perms.values())
    clone_url, head_ref = info["clone_url"], branch
    fork = None

    def use_fork() -> None:
        nonlocal clone_url, head_ref, fork
        log("No push access: forking the repository")
        fork = api("POST", f"/repos/{owner}/{name}/forks", token, {})
        clone_url = fork["clone_url"]
        head_ref = f"{fork['owner']['login']}:{branch}"
        for _ in range(30):                      # the fork takes a few seconds to exist
            try:
                api("GET", f"/repos/{fork['full_name']}", token)
                break
            except PublishError:
                time.sleep(2)

    if not can_push:
        use_fork()

    def free_branch(head_repo: str) -> str:
        """Never overwrite somebody else's branch: only a branch CodeGhost itself made may be updated."""
        try:
            existing = api("GET", f"/repos/{head_repo}/branches/{branch}", token)
        except PublishError:
            return branch                        # 404: the branch does not exist yet
        message = ((existing.get("commit") or {}).get("commit") or {}).get("message", "")
        if message.startswith("CodeGhost:"):
            return branch
        other = f"{branch}-{int(time.time())}"
        log(f"A branch with that name already exists and is not CodeGhost's; using {other} instead")
        return other

    def head_for(branch_name: str) -> str:
        return f"{fork['owner']['login']}:{branch_name}" if fork else branch_name

    branch = free_branch(fork["full_name"] if fork else f"{owner}/{name}")
    head_ref = head_for(branch)

    with tempfile.TemporaryDirectory(prefix="codeghost_pr_") as tmp:
        work = Path(tmp) / "repo"
        try:
            _git("clone", "--quiet", "--depth", "1", "--branch", base_branch, "--", info["clone_url"], str(work), token=token)
            if run.commit and _git("rev-parse", "HEAD", cwd=work).strip() != run.commit:
                try:
                    _git("fetch", "--quiet", "--depth", "1", "origin", run.commit, cwd=work, token=token)
                    _git("checkout", "--quiet", run.commit, cwd=work)
                except subprocess.CalledProcessError:
                    log("The repository moved on since the scan; applying the patch to the latest commit.")
            _git("checkout", "--quiet", "-b", branch, cwd=work)
            _git("apply", "--whitespace=nowarn", str(Path(patch).resolve()), cwd=work)
            _git("add", "-A", cwd=work)
            _git(*GIT_IDENT, "commit", "--quiet", "-m", "CodeGhost: fix detected errors", cwd=work)
            log(f"Pushing branch {branch}")
            try:
                _git("push", "--quiet", "--force", clone_url, f"{branch}:{branch}", cwd=work, token=token)
            except subprocess.CalledProcessError as exc:
                refused = any(w in (exc.stderr or "").lower() for w in ("403", "denied", "not permitted", "permission", "authentication", "forbidden"))
                if fork is not None or not refused:
                    raise
                use_fork()                       # the push was refused: this token cannot write here, so use a fork
                new_branch = free_branch(fork["full_name"])
                if new_branch != branch:
                    _git("branch", "-m", new_branch, cwd=work)
                    branch = new_branch
                head_ref = head_for(branch)
                log(f"Pushing branch {branch}")
                _git("push", "--quiet", "--force", clone_url, f"{branch}:{branch}", cwd=work, token=token)
        except subprocess.CalledProcessError as exc:
            raise PublishError((exc.stderr or str(exc)).strip()[-300:])

    lookup = f"/repos/{owner}/{name}/pulls?state=open&head={head_ref if ':' in head_ref else owner + ':' + head_ref}"
    try:                                       # a re-run only updated the branch of a pull request that is already open
        found = api("GET", lookup, token)
    except PublishError:
        found = []
    if isinstance(found, list) and found:
        log("An open pull request for this branch already exists; its branch was updated")
        return found[0]["html_url"]
    try:
        pr = api("POST", f"/repos/{owner}/{name}/pulls", token, {
            "title": "CodeGhost: fix detected errors", "head": head_ref, "base": base_branch,
            "body": pull_request_body(run), "maintainer_can_modify": True,
        })
    except PublishError as exc:
        if "not permitted to create or approve pull requests" in str(exc):
            raise PublishError(str(exc) + "  The branch " + branch + " was pushed. Turn on Settings > Actions > General > Workflow permissions > "
                               "\"Allow GitHub Actions to create and approve pull requests\", or pass a personal access token as the action's token input.")
        raise
    return pr["html_url"]
