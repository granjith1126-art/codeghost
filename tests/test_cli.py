"""Headless command line: scan + fix a folder or link, write the corrected repo, never start a server."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from codeghost_core import cli
from codeghost_core.pipeline import PipelineError, normalize_target

ROOT = Path(__file__).resolve().parents[1]

FAKE_KEY = "sk_" + "live_" + "abcdefghijklmnop1234567890"      # assembled at runtime so no real-looking key sits in the repo
APP = '''import os

API_KEY = "%s"


def load(path):
    try:
        return open(path).read()
    except:
        return ""
''' % FAKE_KEY


def _project(tmp_path: Path, with_git: bool) -> Path:
    p = tmp_path / "proj"
    p.mkdir()
    (p / "app.py").write_text(APP, encoding="utf-8")
    (p / "requirements.txt").write_text("requests==2.18.1\n", encoding="utf-8")
    if with_git:
        for args in (["init", "-q"], ["config", "user.name", "T"], ["config", "user.email", "t@l"], ["add", "."], ["commit", "-q", "-m", "init"]):
            subprocess.run(["git", "-C", str(p), *args], check=True)
    return p


@pytest.mark.parametrize("with_git", [True, False])
def test_fix_writes_patch_zip_reports_and_leaves_original_alone(tmp_path, capsys, with_git):
    proj, out = _project(tmp_path, with_git), tmp_path / "out"
    code = cli.main(["fix", str(proj), "--out", str(out), "--no-model", "--quiet", "--json"])
    assert code == 0
    data = json.loads(capsys.readouterr().out)          # --json: stdout is exactly one JSON document
    assert data["status"] in ("healed", "partially_healed") and data["findings_fixed"] >= 2 and data["files_changed"] >= 2
    for name in ("codeghost-fixes.patch", "corrected-repo.zip", "report.md", "report.sarif", "findings.json", "summary.json"):
        assert (out / name).is_file(), name
    assert not (out / "files.json").exists()
    fixed = (out / "corrected-repo" / "app.py").read_text(encoding="utf-8")
    assert FAKE_KEY not in fixed and "except Exception:" in fixed
    assert "requests==2.31.0" in (out / "corrected-repo" / "requirements.txt").read_text(encoding="utf-8")
    assert (proj / "app.py").read_text(encoding="utf-8") == APP            # the original is untouched without --in-place
    # the patch applies to a plain copy of the original files
    check = tmp_path / "check"
    check.mkdir()
    (check / "app.py").write_text(APP, encoding="utf-8")
    (check / "requirements.txt").write_text("requests==2.18.1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(check), "init", "-q"], check=True)
    assert subprocess.run(["git", "-C", str(check), "apply", "--check", str(out / "codeghost-fixes.patch")]).returncode == 0


def test_in_place_writes_into_the_folder(tmp_path):
    proj = _project(tmp_path, True)
    assert cli.main(["fix", str(proj), "--out", str(tmp_path / "o"), "--no-model", "--quiet", "--in-place"]) == 0
    assert FAKE_KEY not in (proj / "app.py").read_text(encoding="utf-8")


def test_scan_only_changes_nothing(tmp_path, capsys):
    proj, out = _project(tmp_path, True), tmp_path / "out"
    assert cli.main(["scan", str(proj), "--out", str(out), "--quiet", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["findings_before"] >= 3 and data["findings_fixed"] == 0 and data["files_changed"] == 0
    assert not (out / "codeghost-fixes.patch").exists() and not (out / "corrected-repo.zip").exists()
    assert (out / "report.md").is_file()


def test_strict_exit_code_when_findings_remain(tmp_path):
    proj = _project(tmp_path, True)
    assert cli.main(["scan", str(proj), "--out", str(tmp_path / "o"), "--quiet", "--strict"]) == cli.EXIT_PARTIAL


def test_clean_repo_reports_no_findings(tmp_path, capsys):
    proj = tmp_path / "clean"
    proj.mkdir()
    (proj / "ok.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    assert cli.main(["fix", str(proj), "--out", str(tmp_path / "o"), "--no-model", "--quiet", "--json", "--strict"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "no_findings"


def test_bad_target_is_a_clean_error(tmp_path, capsys):
    assert cli.main(["fix", "not a repo", "--out", str(tmp_path / "o")]) == 1
    assert "not a folder" in capsys.readouterr().err


def test_target_forms():
    assert normalize_target("owner/repo") == "https://github.com/owner/repo"
    assert normalize_target("https://github.com/a/b.git") == "https://github.com/a/b.git"
    with pytest.raises(PipelineError):
        normalize_target("nope nope")


def test_clone_from_a_git_url_and_private_repo_message(tmp_path, capsys):
    src = _project(tmp_path, True)
    out = tmp_path / "out"
    assert cli.main(["fix", f"file://{src}", "--out", str(out), "--no-model", "--quiet"]) == 0
    assert (out / "codeghost-fixes.patch").is_file()
    assert cli.main(["fix", f"file://{tmp_path}/missing", "--out", str(tmp_path / "o2"), "--quiet"]) == 1


def test_command_line_never_starts_a_server():
    out = subprocess.run([sys.executable, str(ROOT / "codeghost.py"), "--help"], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0 and "serve" in out.stdout and "fix" in out.stdout


def test_pull_request_pushes_a_branch_and_calls_the_api(tmp_path):
    from codeghost_core.pipeline import run_fix
    from codeghost_core.pr_publish import publish_pull_request

    origin = tmp_path / "origin.git"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(origin)], check=True)
    seed = _project(tmp_path, True)
    subprocess.run(["git", "-C", str(seed), "branch", "-M", "main"], check=True)
    subprocess.run(["git", "-C", str(seed), "push", "-q", str(origin), "main"], check=True)
    run = run_fix(str(seed), str(tmp_path / "out"), use_model=False)
    run.target = "https://github.com/acme/proj"
    calls = []

    def fake_api(method, path, token, body=None):
        calls.append((method, path, body))
        if method == "GET" and "/branches/" in path:
            from codeghost_core.pr_publish import PublishError
            raise PublishError("GitHub API GET -> 404")                  # the branch does not exist yet
        if method == "GET":
            return {"default_branch": "main", "permissions": {"push": True}, "clone_url": str(origin)}
        return {"html_url": "https://github.com/acme/proj/pull/7"}

    url = publish_pull_request(run, token="t", branch="codeghost/fixes", api=fake_api)
    assert url.endswith("/pull/7")
    pr = calls[-1]
    assert pr[0] == "POST" and pr[1] == "/repos/acme/proj/pulls" and pr[2]["head"] == "codeghost/fixes" and pr[2]["base"] == "main"
    pushed = subprocess.run(["git", "-C", str(origin), "show", "codeghost/fixes:app.py"], capture_output=True, text=True).stdout
    assert FAKE_KEY not in pushed and "except Exception:" in pushed


# ---- false positives found by running CodeGhost on its own repository
def test_pathlib_joins_and_string_formatting_are_not_divisions(tmp_path):
    from codeghost_core.analysis.universal_scanner import detect_file_errors
    code = ('from pathlib import Path\nROOT = Path(".")\np = ROOT / "frontend" / "dist"\nq = ROOT / name\n'
            'msg = "%s items" % count\nok = total / len(items)\nbad = total / count\n')
    errs = [e for e in detect_file_errors("a.py", code.encode())[2] if e.rule_id == "UNGUARDED_DIVISION"]
    assert sorted(e.line for e in errs) == [6, 7]          # only the real divisions by len(...) and a count


def test_a_regex_that_describes_secrets_is_not_a_secret(tmp_path):
    from codeghost_core.analysis.universal_scanner import detect_file_errors
    line = '    ("X", re.compile(r"(?:mysql://|redis://)[^/\\s:@]+:[^@\\s]+@"), "db uri"),\n'
    assert not [e for e in detect_file_errors("scanner.py", line.encode())[2] if e.rule_id.startswith("SECRET_")]


def test_fake_secrets_in_tests_are_reported_but_not_rewritten(tmp_path):
    t = tmp_path / "tests"
    t.mkdir()
    (t / "test_x.py").write_text('KEY = "%s"\n' % FAKE_KEY, encoding="utf-8")
    out = tmp_path / "out"
    assert cli.main(["fix", str(tmp_path), "--out", str(out), "--no-model", "--quiet"]) == 0
    assert (t / "test_x.py").read_text(encoding="utf-8") == 'KEY = "%s"\n' % FAKE_KEY
    assert not (out / "codeghost-fixes.patch").exists()


def test_summary_and_report_list_each_fix_with_confidence_and_explanation(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    (repo / "a.py").write_text("try:\n    pass\nexcept:\n    pass\n", encoding="utf-8")
    out = tmp_path / "out"
    assert cli.main(["fix", str(repo), "--out", str(out), "--no-model", "--quiet"]) == 0
    s = json.loads((out / "summary.json").read_text())
    assert s["fixes"][0]["confidence"] == 0.95 and "Checked" in s["fixes"][0]["explanation"]
    assert "Fixes applied" in (out / "report.md").read_text()


def test_pr_requested_but_not_opened_exits_nonzero_and_nothing_to_publish_does_not(tmp_path, monkeypatch, capsys):
    from codeghost_core import cli
    (tmp_path / "a.py").write_text("import yaml\ndef f(s):\n    return yaml.load(s)\n", encoding="utf-8")
    for var in ("GITHUB_TOKEN", "GH_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    out = tmp_path / "o1"
    code = cli.main(["fix", str(tmp_path), "--pr", "--no-model", "--quiet", "--out", str(out)])
    assert code == 1 and "token is required" in capsys.readouterr().err        # a --pr that did not happen must not look green
    from codeghost_core import pr_publish
    monkeypatch.setattr(pr_publish, "publish_pull_request", lambda *a, **k: (_ for _ in ()).throw(pr_publish.NothingToPublish("There are no fixes to publish.")))
    code = cli.main(["fix", str(tmp_path), "--pr", "--no-model", "--quiet", "--out", str(tmp_path / "o2")])
    assert code == 0 and "no pull request opened" in capsys.readouterr().err   # nothing to fix: no PR and no failure


def _pr_setup(tmp_path):
    from codeghost_core.pipeline import run_fix
    origin = tmp_path / "origin.git"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(origin)], check=True)
    seed = _project(tmp_path, True)
    subprocess.run(["git", "-C", str(seed), "branch", "-M", "main"], check=True)
    subprocess.run(["git", "-C", str(seed), "push", "-q", str(origin), "main"], check=True)
    run = run_fix(str(seed), str(tmp_path / "out"), use_model=False)
    run.target = "https://github.com/acme/proj"
    return origin, run


def test_a_branch_that_is_not_codeghosts_is_never_overwritten(tmp_path):
    from codeghost_core.pr_publish import publish_pull_request
    origin, run = _pr_setup(tmp_path)
    calls = []

    def api(method, path, token, body=None):
        calls.append((method, path, body))
        if method == "GET" and "/branches/" in path:
            return {"commit": {"commit": {"message": "someone's own work"}}}
        if method == "GET":
            return {"default_branch": "main", "permissions": {"push": True}, "clone_url": str(origin)}
        return {"html_url": "https://github.com/acme/proj/pull/8"}

    publish_pull_request(run, token="t", branch="codeghost/fixes", api=api)
    head = calls[-1][2]["head"]
    assert head.startswith("codeghost/fixes-") and head != "codeghost/fixes"
    branches = subprocess.run(["git", "-C", str(origin), "branch", "--list"], capture_output=True, text=True).stdout
    assert "codeghost/fixes-" in branches and "codeghost/fixes\n" not in branches


def test_a_rerun_updates_codeghosts_branch_and_returns_the_open_pull_request(tmp_path):
    from codeghost_core.pr_publish import PublishError, publish_pull_request
    origin, run = _pr_setup(tmp_path)

    def api(method, path, token, body=None):
        if method == "GET" and "/branches/" in path:
            return {"commit": {"commit": {"message": "CodeGhost: fix detected errors"}}}
        if method == "GET" and "/pulls" in path:
            return [{"html_url": "https://github.com/acme/proj/pull/3"}]
        if method == "GET":
            return {"default_branch": "main", "permissions": {"push": True}, "clone_url": str(origin)}
        raise PublishError("GitHub API POST /repos/acme/proj/pulls -> 422: A pull request already exists for acme:codeghost/fixes.")

    assert publish_pull_request(run, token="t", branch="codeghost/fixes", api=api).endswith("/pull/3")


def test_repo_name_never_contains_a_path_separator_or_drive(tmp_path):
    from codeghost_core.pipeline import _repo_name
    cases = {
        "https://github.com/me/my-project": "my-project",
        "https://github.com/me/my-project.git": "my-project",
        "git@github.com:me/proj.git": "proj",
        "me/proj": "proj",
        "C:\\Users\\Me\\AppData\\Local\\Temp\\cg-smoke-1\\target": "target",
        "C:\\Users\\Me\\repo\\": "repo",
        "/home/me/repo/": "repo",
        "..": "repo",
        "": "repo",
    }
    for given, want in cases.items():
        got = _repo_name(given)
        assert got == want, (given, got)
        assert "/" not in got and "\\" not in got and ":" not in got
        assert (tmp_path / got).parent == tmp_path        # joining can never escape the temporary folder


def _hook_refusing_pushes(bare):
    hook = bare / "hooks" / "pre-receive"
    hook.write_text("#!/bin/sh\necho 'remote: Permission to acme/proj denied (403)' >&2\nexit 1\n")
    hook.chmod(0o755)


def test_a_workflow_token_that_reports_no_permissions_still_pushes_directly(tmp_path):
    """Seen in a real GitHub Actions run: the workflow token's repository lookup reports every permission as false."""
    from codeghost_core.pr_publish import publish_pull_request
    origin, run = _pr_setup(tmp_path)
    calls = []

    def api(method, path, token, body=None):
        calls.append((method, path))
        if method == "GET" and "/branches/" in path:
            from codeghost_core.pr_publish import PublishError
            raise PublishError("404")
        if method == "GET":
            return {"default_branch": "main", "clone_url": str(origin),
                    "permissions": {"admin": False, "maintain": False, "push": False, "triage": False, "pull": False}}
        return {"html_url": "https://github.com/acme/proj/pull/4"}

    assert publish_pull_request(run, token="t", branch="codeghost/fixes", api=api).endswith("/pull/4")
    assert not any(path.endswith("/forks") for _m, path in calls)
    assert "codeghost/fixes" in subprocess.run(["git", "-C", str(origin), "branch", "--list"], capture_output=True, text=True).stdout


def test_a_refused_push_falls_back_to_a_fork_and_a_reader_is_sent_to_a_fork_at_once(tmp_path):
    from codeghost_core.pr_publish import PublishError, publish_pull_request
    for reported, label in (({"pull": True, "push": False}, "known reader"), ({}, "unknown, push refused")):
        base = tmp_path / label.replace(" ", "-").replace(",", "")
        base.mkdir()
        origin, run = _pr_setup(base)
        fork = base / "fork.git"
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(fork)], check=True)
        if not reported:
            _hook_refusing_pushes(origin)          # the upstream refuses writes; the fork accepts them
        calls = []

        def api(method, path, token, body=None, origin=origin, fork=fork, reported=reported, calls=calls):
            calls.append((method, path, body))
            if method == "GET" and "/branches/" in path:
                raise PublishError("404")
            if method == "POST" and path.endswith("/forks"):
                return {"full_name": "me/proj", "clone_url": str(fork), "owner": {"login": "me"}}
            if method == "GET" and path == "/repos/me/proj":
                return {"default_branch": "main"}
            if method == "GET":
                return {"default_branch": "main", "clone_url": str(origin), "permissions": reported}
            return {"html_url": "https://github.com/acme/proj/pull/5"}

        assert publish_pull_request(run, token="t", branch="codeghost/fixes", api=api).endswith("/pull/5"), label
        assert any(p.endswith("/forks") for _m, p, _b in calls), label
        assert calls[-1][2]["head"] == "me:codeghost/fixes", label
        assert "codeghost/fixes" in subprocess.run(["git", "-C", str(fork), "branch", "--list"], capture_output=True, text=True).stdout, label


def test_the_repository_setting_error_names_the_setting_and_a_rerun_still_finds_the_open_pull_request(tmp_path):
    from codeghost_core.pr_publish import PublishError, publish_pull_request
    origin, run = _pr_setup(tmp_path)
    refused = PublishError('GitHub API POST /repos/acme/proj/pulls -> 403: {"message":"GitHub Actions is not permitted to create or approve pull requests."}')

    def api_factory(open_prs):
        def api(method, path, token, body=None):
            if method == "GET" and "/branches/" in path:
                return {"commit": {"commit": {"message": "CodeGhost: fix detected errors"}}}
            if method == "GET" and "/pulls" in path:
                return open_prs
            if method == "GET":
                return {"default_branch": "main", "clone_url": str(origin), "permissions": {}}
            raise refused
        return api

    try:
        publish_pull_request(run, token="t", branch="codeghost/fixes", api=api_factory([]))
        raise AssertionError("expected a PublishError")
    except PublishError as exc:
        assert "Allow GitHub Actions to create and approve pull requests" in str(exc) and "was pushed" in str(exc)
    url = publish_pull_request(run, token="t", branch="codeghost/fixes", api=api_factory([{"html_url": "https://github.com/acme/proj/pull/9"}]))
    assert url.endswith("/pull/9")
