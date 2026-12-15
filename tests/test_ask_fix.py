"""Findings that need a human decision: a fix is proposed, shown, and applied only after a yes."""
from pathlib import Path

import pytest

from codeghost_core.ask_cli import make_asker
from codeghost_core.healing.findings_fix import FindingsFixer, classify_file_type, detect_file_errors
from codeghost_core.pipeline import run_fix

TF = '''resource "aws_security_group_rule" "ssh" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
'''


class _Model:
    name = "scripted"

    def generate(self, prompt, max_tokens=768, temperature=0.2):
        assert "TF_OPEN_TO_WORLD" in prompt
        return "```hcl\n  to_port     = 22\n  protocol    = \"tcp\"\n  cidr_blocks = [\"10.0.0.0/8\"]\n}\n```"


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "main.tf").write_text(TF)
    return tmp_path


def _use_model(monkeypatch):
    import codeghost_core.healing.local_model as lm
    monkeypatch.setattr(lm, "load_shared_model", lambda *a, **k: _Model())


def test_automatic_pass_leaves_a_manual_finding_alone(repo, monkeypatch):
    _use_model(monkeypatch)
    run = run_fix(str(repo), str(repo / "out"), write_tree=False)
    assert run.findings_fixed == 0 and [m["rule_id"] for m in run.manual_review] == ["TF_OPEN_TO_WORLD"]


def test_yes_applies_the_proposal_and_no_does_not(repo, monkeypatch):
    _use_model(monkeypatch)
    shown = []

    def yes(p):
        shown.append(p)
        return "yes", None

    run = run_fix(str(repo), str(repo / "out-yes"), write_tree=False, ask=yes)
    assert shown and shown[0].has_edit and "10.0.0.0/8" in shown[0].diff and shown[0].source.startswith("model:")
    assert run.approved == 1 and run.findings_fixed == 1 and not run.manual_review
    assert "10.0.0.0/8" in (repo / "out-yes" / "codeghost-fixes.patch").read_text()
    assert (repo / "main.tf").read_text() == TF                     # the original is never touched

    run = run_fix(str(repo), str(repo / "out-no"), write_tree=False, ask=lambda p: ("no", None))
    assert run.declined == 1 and run.findings_fixed == 0
    patch = repo / "out-no" / "codeghost-fixes.patch"
    assert not patch.exists() or "10.0.0.0/8" not in patch.read_text()


def test_quit_stops_asking(repo, monkeypatch):
    _use_model(monkeypatch)
    calls = []
    run_fix(str(repo), str(repo / "out"), write_tree=False, ask=lambda p: calls.append(p) or ("quit", None))
    assert len(calls) == 1


def test_without_a_model_a_finding_with_no_rule_gets_guidance_not_an_edit(repo):
    work = repo
    seen = []
    FindingsFixer(model=None).interactive(work, {}, ["main.tf"], lambda p: seen.append(p) or ("skip", None))
    assert seen and not seen[0].has_edit and "CIDR" in seen[0].guidance


def test_a_secret_can_be_moved_to_a_variable_the_person_names(tmp_path):
    src = 'password = "Zx9!kQ72mLpw"\n'
    (tmp_path / "app.py").write_text(src)
    errs = [e.__dict__ for e in detect_file_errors("app.py", src.encode())[2] if e.severity in ("error", "warning")]
    fx = FindingsFixer(model=None)
    default = fx.propose("app.py", src, errs[0], classify_file_type("app.py"), errs)
    named = fx.propose("app.py", src, errs[0], classify_file_type("app.py"), errs, env="MY_DB_PASS")
    assert default.has_edit and default.asks_name and "PASSWORD" in default.new_text
    assert 'os.environ.get("MY_DB_PASS"' in named.new_text and "Zx9!kQ72mLpw" not in named.new_text


def test_terminal_asker_answers():
    answers = iter(["x", "e", "bad name", "e", "TOKEN_X", "a"])
    out = []
    ask = make_asker(read=lambda prompt: next(answers), write=out.append)
    from codeghost_core.healing.findings_fix import Proposal
    p = Proposal("a.py", 3, "SECRET_JWT", "msg", "snip", "accepted", "--- a\n+++ b\n-x\n+y\n", "new", "rule:x", 0.9, "why", "g", True)
    assert ask(p) == ("env", "TOKEN_X")          # an invalid answer and an invalid name are asked again
    assert ask(p) == ("yes", None)               # "a": this and every later fix is applied
    assert ask(p) == ("yes", None)
    none = Proposal("a.py", 1, "TF_OPEN_TO_WORLD", "m", guidance="narrow it")
    assert ask(none) == ("skip", None) and any("narrow it" in line for line in out)


# ----------------------------------------------------------------------------------- the website flow
fastapi = pytest.importorskip("fastapi")
import subprocess  # noqa: E402
import time  # noqa: E402

from fastapi.testclient import TestClient  # noqa: E402


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEGHOST_ALLOW_LOCAL", "1")
    monkeypatch.setenv("CODEGHOST_MAX_HEALS", "1")
    from codeghost_core.api import app as app_module
    from codeghost_core.api.scan_service import ScanService
    app_module.service = ScanService(data_dir=tmp_path / "web")
    yield TestClient(app_module.app)
    app_module.service = None


def _wait(client, scan_id, heal, done):
    end = time.time() + 120
    while time.time() < end:
        data = client.get(f"/api/scans/{scan_id}" + ("/heal" if heal else "")).json()
        if data["status"] in done:
            return data
        time.sleep(0.3)
    raise AssertionError("timeout")


def test_website_proposes_a_fix_and_only_a_ticked_one_is_applied(client, tmp_path, monkeypatch):
    _use_model(monkeypatch)
    repo = tmp_path / "r"
    repo.mkdir()
    for args in (("init", "-q", "-b", "main"),):
        subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)
    (repo / "main.tf").write_text(TF)
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "i"], cwd=repo, check=True, capture_output=True)
    sid = client.post("/api/scans", json={"repo_url": str(repo)}).json()["id"]
    _wait(client, sid, False, ("done", "failed"))
    client.post(f"/api/scans/{sid}/heal")
    _wait(client, sid, True, ("healed", "partially_healed", "not_healed", "already_passing", "error"))

    data = client.get(f"/api/scans/{sid}/heal/fixes").json()
    assert data["fixes"] == [] and [o["rule_id"] for o in data["open"]] == ["TF_OPEN_TO_WORLD"]
    assert "CIDR" in data["open"][0]["guidance"]

    bad = client.post(f"/api/scans/{sid}/heal/propose", json={"file_path": "main.tf", "line": 6, "rule_id": "TF_OPEN_TO_WORLD", "env": "bad name"})
    assert bad.status_code == 400
    gone = client.post(f"/api/scans/{sid}/heal/propose", json={"file_path": "app.jar!/x", "line": 1, "rule_id": "SECRET_IN_ARCHIVE"})
    assert gone.status_code == 409

    r = client.post(f"/api/scans/{sid}/heal/propose", json={"file_path": "main.tf", "line": 6, "rule_id": "TF_OPEN_TO_WORLD"}).json()
    assert r["has_edit"] and r["fix"]["proposed"] and "10.0.0.0/8" in r["fix"]["diff"]
    again = client.post(f"/api/scans/{sid}/heal/propose", json={"file_path": "main.tf", "line": 6, "rule_id": "TF_OPEN_TO_WORLD"}).json()
    assert len(client.get(f"/api/scans/{sid}/heal/fixes").json()["fixes"]) == 1          # asking twice does not duplicate it

    fid = again["fix"]["id"]
    patch = client.get(f"/api/scans/{sid}/heal/patch?ids={fid}").text
    assert "10.0.0.0/8" in patch                                                          # ticked: part of the download
    assert "10.0.0.0/8" not in client.get(f"/api/scans/{sid}/heal/patch?ids=").text      # not ticked: not applied


# ---- --ask-all: nothing is applied, not even a "safe" rule fix, until a person says yes ----
SECRETS = 'import hashlib\nAPI_PASSWORD = "hunter2hunter2xyz"\nDEBUG_SALT = "abcdefghijklmnop1234567890"\n'


def _secrets_repo(tmp_path):
    (tmp_path / "app.py").write_text(SECRETS)
    return tmp_path


def test_ask_all_asks_before_every_fix_and_declining_changes_nothing(tmp_path):
    repo = _secrets_repo(tmp_path)
    asked = []
    run = run_fix(str(repo), str(repo / "out"), write_tree=False, use_model=False, ask=lambda p: asked.append(p) or ("no", None), ask_all=True)
    assert asked and all(p.has_edit for p in asked)                  # every automatic-fixable finding was put to the person with a diff
    assert run.findings_fixed == 0 and run.declined == len(asked) and run.approved == 0
    patch = repo / "out" / "codeghost-fixes.patch"
    assert not patch.exists() or patch.read_text().strip() == ""
    assert (repo / "app.py").read_text() == SECRETS


def test_ask_all_applies_only_what_was_approved(tmp_path):
    repo = _secrets_repo(tmp_path)
    seen = []

    def first_yes_rest_no(p):
        seen.append(p.line)
        return ("yes", None) if len(seen) == 1 else ("no", None)

    run = run_fix(str(repo), str(repo / "out"), write_tree=False, use_model=False, ask=first_yes_rest_no, ask_all=True)
    assert run.approved == 1 and run.declined == len(seen) - 1
    patch = (repo / "out" / "codeghost-fixes.patch").read_text()
    assert patch.count("os.environ") == 1                              # exactly one secret was moved
    assert (repo / "app.py").read_text() == SECRETS


def test_without_ask_all_the_safe_fixes_are_applied_first(tmp_path):
    repo = _secrets_repo(tmp_path)
    asked = []
    run = run_fix(str(repo), str(repo / "out"), write_tree=False, use_model=False, ask=lambda p: asked.append(p) or ("no", None))
    assert run.findings_fixed >= 1 and asked == []                    # plain --ask only asks about what the automatic pass could not settle
