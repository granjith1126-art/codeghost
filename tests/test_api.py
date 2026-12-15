"""API tests against a local repo (CODEGHOST_ALLOW_LOCAL=1)."""

import time

import pytest

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from tests.test_risk_v2 import repo  # noqa: E402,F401  (fixture)


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEGHOST_ALLOW_LOCAL", "1")
    from codeghost_core.api import app as app_module
    from codeghost_core.api.scan_service import ScanService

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


def test_polyglot_non_python_repo_scans_all_file_types_and_errors(client, tmp_path):
    """Non-Python repos must scan every file type, extract polyglot functions, and report all errors."""
    import subprocess

    poly = tmp_path / "poly_app"
    poly.mkdir()
    (poly / "app.ts").write_text(
        "export function compute(x: number): number {\n  if (x > 0) { return x * 2; }\n  return 0;\n}\n",
        encoding="utf-8",
    )
    (poly / "broken.json").write_text('{"port": }', encoding="utf-8")
    (poly / "index.html").write_text("<div><span>oops</div>", encoding="utf-8")
    subprocess.run(["git", "-C", str(poly), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(poly), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(poly), "config", "user.email", "test@local"], check=True)
    subprocess.run(["git", "-C", str(poly), "add", "."], check=True)
    subprocess.run(["git", "-C", str(poly), "commit", "-q", "-m", "init"], check=True)

    scan_id = client.post("/api/scans", json={"repo_url": str(poly)}).json()["id"]
    scan = wait_done(client, scan_id)
    assert scan["status"] == "done"
    assert scan["summary"]["functions"] >= 1
    assert scan["summary"]["errors_total"] >= 2
    assert "json" in scan["file_types"] and "typescript" in scan["file_types"] and "html" in scan["file_types"]

    errs = client.get(f"/api/scans/{scan_id}/errors").json()
    rule_ids = {e["rule_id"] for e in errs["items"]}
    assert {"JSON_SYNTAX_ERROR", "HTML_STRUCTURE_ERROR"} <= rule_ids

    files_inv = client.get(f"/api/scans/{scan_id}/files").json()
    assert files_inv["total"] == 3
