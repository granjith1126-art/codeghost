"""Ticking a fix that builds on one you left out must not silently give you an empty download."""
import subprocess
import time

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

SRC = 'API_PASSWORD = "hunter2hunter2xyz"\nSALT_SECRET = "abcdefghijklmnop1234567890"\n'


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEGHOST_ALLOW_LOCAL", "1")
    monkeypatch.setenv("CODEGHOST_MAX_HEALS", "1")
    from codeghost_core.api import app as app_module
    from codeghost_core.api.scan_service import ScanService
    app_module.service = ScanService(data_dir=tmp_path / "web")
    yield TestClient(app_module.app)
    app_module.service = None


def _wait(client, path, done):
    end = time.time() + 120
    while time.time() < end:
        data = client.get(path).json()
        if data["status"] in done:
            return data
        time.sleep(0.3)
    raise AssertionError("timeout")


def test_dependent_fix_alone_is_an_error_not_an_empty_file(client, tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    (repo / "app.py").write_text(SRC)
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "i"], cwd=repo, check=True, capture_output=True)
    sid = client.post("/api/scans", json={"repo_url": str(repo)}).json()["id"]
    _wait(client, f"/api/scans/{sid}", ("done", "failed"))
    client.post(f"/api/scans/{sid}/heal")
    _wait(client, f"/api/scans/{sid}/heal", ("healed", "partially_healed", "not_healed", "error"))
    fixes = client.get(f"/api/scans/{sid}/heal/fixes").json()["fixes"]
    assert len(fixes) == 2
    first, second = sorted(f["id"] for f in fixes)

    both = client.get(f"/api/scans/{sid}/heal/patch?ids={first},{second}")
    assert both.status_code == 200 and both.text.count("os.environ") == 2 and "X-CodeGhost-Skipped" not in both.headers
    alone_first = client.get(f"/api/scans/{sid}/heal/patch?ids={first}")
    assert alone_first.status_code == 200 and "os.environ" in alone_first.text

    alone_second = client.get(f"/api/scans/{sid}/heal/patch?ids={second}")           # builds on `import os` added by the first fix
    assert alone_second.status_code == 409 and f"#{second}" in alone_second.json()["detail"]
    assert client.get(f"/api/scans/{sid}/heal/download?ids={second}").status_code == 409
    preview = client.post(f"/api/scans/{sid}/heal/preview", json={"ids": [second]}).json()
    assert preview["skipped"] == [second] and preview["files_changed"] == 0           # what the panel uses to warn before download
    assert (repo / "app.py").read_text() == SRC                                       # never touched
