"""API tests against a local repo (CODEGHOST_ALLOW_LOCAL=1)."""

import time

import pytest

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from tests.test_risk_v2 import repo  # noqa: E402,F401  (fixture)


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEGHOST_ALLOW_LOCAL", "1")
    from backend.api import app as app_module
    from backend.api.scan_service import ScanService

    app_module.service = ScanService(data_dir=tmp_path / "web")
    yield TestClient(app_module.app)
    app_module.service = None


def wait_done(client, scan_id, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        data = client.get(f"/api/scans/{scan_id}").json()
        if data["status"] in ("done", "failed"):
            return data
        time.sleep(0.2)
    raise AssertionError("scan did not finish")


def test_rejects_non_github_urls(client):
    r = client.post("/api/scans", json={"repo_url": "https://evil.example.com/x/y"})
    assert r.status_code == 400


def test_scan_lifecycle(client, repo):
    r = client.post("/api/scans", json={"repo_url": str(repo)})
    assert r.status_code == 202
    scan_id = r.json()["id"]

    with client.websocket_connect(f"/api/scans/{scan_id}/ws") as ws:
        states = []
        while True:
            msg = ws.receive_json()
            states.append(msg["status"])
            if msg["status"] in ("done", "failed"):
                break
    assert states[-1] == "done"

    scan = wait_done(client, scan_id)
    assert scan["summary"]["functions"] == 3
    assert scan["summary"]["bug_fix_commits"] == 1
    assert {f["file_path"] for f in scan["files"]} == {"pkg/net.py", "pkg/other.py"}

    funcs = client.get(f"/api/scans/{scan_id}/functions").json()
    assert funcs["total"] == 3
    parse = next(f for f in funcs["items"] if f["function"] == "parse")
    assert parse["past_fixes"] == 1

    detail = client.get(f"/api/scans/{scan_id}/functions/{parse['id']}").json()
    assert detail["lines"][0]["text"].startswith("def parse")
    assert any(line["last_changed_by_fix"] for line in detail["lines"])
    assert [h["is_fix"] for h in detail["history"]] == [True, False]
    assert detail["history"][0]["subject"].startswith("Fix crash")

    assert client.get(f"/api/scans/{scan_id}/functions/999").status_code == 404
    assert client.get("/api/scans").json()[0]["id"] == scan_id


def test_heal_endpoint_runs_loop(client, repo):
    scan_id = client.post("/api/scans", json={"repo_url": str(repo)}).json()["id"]
    wait_done(client, scan_id)
    assert client.get(f"/api/scans/{scan_id}/heal").json() == {"status": "not_started"}
    assert client.post(f"/api/scans/{scan_id}/heal").json()["status"] == "running"
    deadline = time.time() + 60
    while time.time() < deadline:
        heal = client.get(f"/api/scans/{scan_id}/heal").json()
        if heal["status"] != "running":
            break
        time.sleep(0.3)
    assert heal["status"] == "already_passing"  # fixture project has no failing tests
