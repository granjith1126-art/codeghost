"""The website goes through the central brain too: same findings, same patch, same rules about what may run."""
import subprocess
import time

import pytest

from codeghost_core import brain, cli
from codeghost_core.brain.task import Task
from tests.test_brain import project  # noqa: F401 - a fixture

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402


@pytest.fixture
def web(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEGHOST_ALLOW_LOCAL", "1")
    monkeypatch.setenv("CODEGHOST_ALLOW_TEST_EXECUTION", "0")
    monkeypatch.setenv("CODEGHOST_MODEL_PATH", str(tmp_path / "no-model.gguf"))
    from codeghost_core.api import app as app_module
    from codeghost_core.api.scan_service import ScanService
    monkeypatch.setattr(app_module, "RATE_SCANS_PER_HOUR", 0)      # the tests share one client
    app_module.service = ScanService(data_dir=tmp_path / "web")
    yield TestClient(app_module.app)
    app_module.service = None


def _until(web, url, running):
    end = time.time() + 120
    while time.time() < end:
        data = web.get(url).json()
        if data["status"] not in running:
            return data
        time.sleep(0.05)
    raise AssertionError("timeout")


def _scan(web, project):
    sid = web.post("/api/scans", json={"repo_url": str(project)}).json()["id"]
    return sid, _until(web, f"/api/scans/{sid}", ("queued", "cloning", "mining", "scoring"))


def _heal(web, sid):
    web.post(f"/api/scans/{sid}/heal")
    return _until(web, f"/api/scans/{sid}/heal", ("running", "not_started"))


def test_website_and_command_line_give_the_same_patch(web, project, tmp_path):
    (project / "dos.py").write_bytes(b"import yaml\r\n\r\n\r\ndef f(s):\r\n    return yaml.load(s)\r\n")
    (project / "legacy").mkdir()
    (project / "legacy" / "old.py").write_text("import yaml\n\n\ndef f(s):\n    return yaml.load(s)\n")
    (project / ".codeghost.yml").write_text("ignore_paths:\n  - legacy/\n")
    subprocess.run(["git", "-C", str(project), "add", "."], check=True)
    subprocess.run(["git", "-C", str(project), "commit", "-qm", "more"], check=True)
    assert cli.main(["fix", str(project), "--no-model", "--quiet", "--out", str(tmp_path / "o")]) == 0
    sid, scan = _scan(web, project)
    assert scan["status"] == "done" and scan["summary"]["hidden"]["ignored_path"] == 1
    assert "legacy/old.py" not in {e["file_path"] for e in web.get(f"/api/scans/{sid}/errors").json()["items"]}
    heal = _heal(web, sid)
    assert heal["result_states"] == {"partially_verified": 3}
    assert {f["state"] for f in web.get(f"/api/scans/{sid}/heal/fixes").json()["fixes"]} == {"partially_verified"}
    want = (tmp_path / "o" / "codeghost-fixes.patch").read_bytes()
    assert web.get(f"/api/scans/{sid}/heal/patch").content == want and b"\r\n" in want and b"legacy" not in want


def test_website_hides_known_findings(web, project):
    assert cli.main(["scan", str(project), "--update-baseline", "--quiet", "--out", str(project.parent / "o")]) == 0
    _, scan = _scan(web, project)
    assert scan["summary"]["hidden"] == {"baseline": 3} and scan["summary"]["errors_total"] + scan["summary"]["warnings_total"] == 0


def test_website_runs_no_repository_code_unless_the_server_allows_it(web, project, monkeypatch):
    from codeghost_core.healing import loop
    monkeypatch.setattr(loop.HealingLoop, "heal", lambda *a, **k: pytest.fail("the tests were run"))
    sid, _ = _scan(web, project)
    assert "disabled on this server" in _heal(web, sid)["summary"]


def test_website_opens_a_repository_whose_settings_are_broken(web, project):
    (project / ".codeghost.yml").write_text("min_severity: nonsense\n")
    _, scan = _scan(web, project)
    assert scan["status"] == "done" and "not used" in scan["summary"]["settings_note"]


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
def test_website_fix_run_continues_after_a_server_stop(web, project, monkeypatch):
    from codeghost_core import pipeline
    from codeghost_core.api import app as app_module
    real_check, real_fix, fixed = pipeline.step_check, pipeline.step_fix, []

    def die(job):
        raise SystemExit                                        # ends the worker thread the way a stopped server does
    sid, _ = _scan(web, project)
    monkeypatch.setattr(pipeline, "step_check", die)
    web.post(f"/api/scans/{sid}/heal")
    folder = app_module.service.data_dir / "tasks" / sid / "fix"
    end = time.time() + 60
    while time.time() < end and getattr(brain.stopped_task(folder), "status", "") != "stopped":
        time.sleep(0.05)
    monkeypatch.setattr(pipeline, "step_check", real_check)
    monkeypatch.setattr(pipeline, "step_fix", lambda job: fixed.append(1) or real_fix(job))
    app_module.service.get(sid).heal = None
    assert _heal(web, sid)["findings_fixed"] == 2 and not fixed                                       # the finished step was not repeated
    assert Task.load(folder).status == "done" and not (folder / "job.json").exists()
