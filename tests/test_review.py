import json
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from codeghost_core import cli, review


def git(repo, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=repo, check=True, capture_output=True)


OLD = '''def old(x):
    try:
        return x
    except:
        pass


def total(values):
    return sum(values) / len(values)
'''

NEW = OLD + '''

def added(path):
    try:
        return open(path).read()
    except:
        return None
'''


@pytest.fixture()
def pr_repo(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    (repo / "app.py").write_text(OLD)
    git(repo, "add", "-A"); git(repo, "commit", "-qm", "base")
    git(repo, "checkout", "-qb", "feature")
    (repo / "app.py").write_text(NEW)
    (repo / "new.js").write_text("const h = require('crypto').createHash('md5');\n")
    git(repo, "add", "-A"); git(repo, "commit", "-qm", "feature")
    return repo


def test_changed_lines_come_from_the_diff(pr_repo):
    ch = review.changed_lines(pr_repo, "main")
    assert ch["app.py"] == set(range(10, 17)) and ch["new.js"] == {1}


def test_only_findings_on_changed_lines_are_reported(pr_repo, tmp_path):
    res = review.review_repo(str(pr_repo), "main", str(tmp_path / "o"))
    got = sorted((c.path, c.line, c.rule_id) for c in res.comments)
    assert ("app.py", 15, "BARE_EXCEPT") in got and ("new.js", 1, "JS_WEAK_CRYPTO") in got
    assert not any(c.line < 10 for c in res.comments if c.path == "app.py")         # the old bare except and the old division are not this PR's
    assert res.findings == len(got)


def test_a_one_line_fix_becomes_a_suggestion_block(pr_repo, tmp_path):
    res = review.review_repo(str(pr_repo), "main", str(tmp_path / "o"))
    c = next(c for c in res.comments if c.rule_id == "BARE_EXCEPT")
    assert c.suggestion and "```suggestion\n    except Exception:\n```" in c.body and "<!-- codeghost:" in c.body
    j = next(c for c in res.comments if c.rule_id == "JS_WEAK_CRYPTO")
    assert "createHash('sha256')" in j.body


def test_scan_only_review_has_no_suggestions(pr_repo, tmp_path):
    res = review.review_repo(str(pr_repo), "main", str(tmp_path / "o"), with_fixes=False)
    assert res.findings >= 2 and not any(c.suggestion for c in res.comments)


def test_nothing_changed_nothing_reported(pr_repo, tmp_path):
    res = review.review_repo(str(pr_repo), "feature", str(tmp_path / "o"))
    assert res.findings == 0 and "No added or changed lines" in res.summary


def test_not_a_git_checkout_is_an_error(tmp_path):
    (tmp_path / "x").mkdir()
    with pytest.raises(review.ReviewError):
        review.review_repo(str(tmp_path / "x"), "main")


def test_cli_review_and_strict_exit_code(pr_repo, tmp_path, capsys):
    out = tmp_path / "o"
    assert cli.main(["review", str(pr_repo), "--base", "main", "--out", str(out), "--quiet", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["findings"] >= 2 and (out / "review.md").exists() and (out / "report.sarif").exists()
    assert cli.main(["review", str(pr_repo), "--base", "main", "--out", str(out), "--quiet", "--strict"]) == 0
    # BARE_EXCEPT is a warning and the weak hash a warning: no error-level finding, so strict stays 0
    assert cli.main(["review", str(pr_repo), "--base", "main", "--out", str(out), "--quiet", "--strict", "--min-severity", "error"]) == 0


def test_strict_fails_when_an_error_is_on_a_changed_line(pr_repo, tmp_path):
    (pr_repo / "bad.js").write_text("const a = eval(userInput);\n")
    git(pr_repo, "add", "-A"); git(pr_repo, "commit", "-qm", "eval")
    assert cli.main(["review", str(pr_repo), "--base", "main", "--out", str(tmp_path / "o"), "--quiet", "--strict"]) == 10


# ---------------------------------------------------------------------------------------------- posting to a fake GitHub
class FakeGitHub(BaseHTTPRequestHandler):
    existing = []
    posted = []
    reject_review = False

    def log_message(self, *a):
        pass

    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        assert self.headers["Authorization"] == "Bearer tok-123"
        self._send(200, FakeGitHub.existing if "page=1" in self.path else [])

    def do_POST(self):
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeGitHub.posted.append((self.path, payload))
        if self.path.endswith("/reviews") and FakeGitHub.reject_review:
            return self._send(422, {"message": "line must be part of the diff"})
        self._send(200, {"id": 1})


@pytest.fixture()
def github(monkeypatch):
    FakeGitHub.existing, FakeGitHub.posted, FakeGitHub.reject_review = [], [], False
    srv = HTTPServer(("127.0.0.1", 0), FakeGitHub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("CODEGHOST_GITHUB_API", f"http://127.0.0.1:{srv.server_port}")
    yield FakeGitHub
    srv.shutdown()


def test_post_sends_one_review_with_inline_comments(pr_repo, tmp_path, github):
    res = review.review_repo(str(pr_repo), "main", str(tmp_path / "o"))
    n = review.post_review(res, "me/proj", 7, "tok-123", head_sha="abc123")
    path, payload = github.posted[0]
    assert path == "/repos/me/proj/pulls/7/reviews" and n == res.findings
    assert payload["event"] == "COMMENT" and payload["commit_id"] == "abc123"
    assert all(c["side"] == "RIGHT" and c["line"] > 0 for c in payload["comments"])
    assert any("```suggestion" in c["body"] for c in payload["comments"])


def test_comments_already_posted_are_not_repeated(pr_repo, tmp_path, github):
    res = review.review_repo(str(pr_repo), "main", str(tmp_path / "o"))
    github.existing = [{"body": f"old\n<!-- codeghost:{res.comments[0].fingerprint} -->"}]
    review.post_review(res, "me/proj", 7, "tok-123")
    sent = github.posted[0][1]["comments"]
    assert len(sent) == res.findings - 1 and res.skipped_existing == 1
    github.posted.clear()
    github.existing = [{"body": f"<!-- codeghost:{c.fingerprint} -->"} for c in res.comments]
    assert review.post_review(res, "me/proj", 7, "tok-123") == 0 and github.posted == []


def test_a_rejected_line_falls_back_to_a_plain_comment(pr_repo, tmp_path, github):
    github.reject_review = True
    res = review.review_repo(str(pr_repo), "main", str(tmp_path / "o"))
    review.post_review(res, "me/proj", 7, "tok-123")
    assert github.posted[-1][0] == "/repos/me/proj/issues/7/comments" and "app.py" in github.posted[-1][1]["body"]


def test_max_comments_is_respected(pr_repo, tmp_path, github):
    res = review.review_repo(str(pr_repo), "main", str(tmp_path / "o"))
    review.post_review(res, "me/proj", 7, "tok-123", max_comments=1)
    assert len(github.posted[0][1]["comments"]) == 1


def test_cli_post_needs_a_token_and_a_pr_number(pr_repo, tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    assert cli.main(["review", str(pr_repo), "--base", "main", "--out", str(tmp_path / "o"), "--quiet", "--post"]) == 2


def test_cli_post_end_to_end(pr_repo, tmp_path, github, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "tok-123")
    monkeypatch.setenv("GITHUB_REPOSITORY", "me/proj")
    assert cli.main(["review", str(pr_repo), "--base", "main", "--out", str(tmp_path / "o"), "--quiet", "--post", "--pr-number", "9"]) == 0
    assert github.posted[0][0] == "/repos/me/proj/pulls/9/reviews"


def test_repo_slug_comes_from_the_origin_remote(pr_repo, monkeypatch):
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    git(pr_repo, "remote", "add", "origin", "https://github.com/me/proj.git")
    assert review.repo_slug(pr_repo) == "me/proj"
    git(pr_repo, "remote", "set-url", "origin", "git@github.com:me/other.git")
    assert review.repo_slug(pr_repo) == "me/other"
