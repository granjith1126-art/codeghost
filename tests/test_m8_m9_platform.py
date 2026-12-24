"""Tests for Milestones 8 (Continuous Security Intelligence) and 9 (Platform API)."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from codeghost_core import monitor
from codeghost_core.pr_publish import PublishError, publish_pull_request
from codeghost_core.pipeline import FixRun


def test_m8_monitor_historical_intelligence_and_reopened_detection():
    s0 = {"version": 1, "history": [], "open": {}}
    scan1 = {
        "commit": "1111111",
        "name": "demo/repo",
        "findings": [
            {"file_path": "a.py", "line": 10, "rule_id": "SQLI", "severity": "error", "snippet": "execute(q)", "message": "sqli"},
            {"file_path": "a.py", "line": 20, "rule_id": "XSS", "severity": "warning", "snippet": "render(x)", "message": "xss"},
        ],
    }
    res1 = monitor.compare(s0, scan1, now="2026-12-01T00:00:00+00:00")
    s1 = monitor.record(s0, res1)

    # Run 2 fixes XSS
    scan2 = {
        "commit": "2222222",
        "name": "demo/repo",
        "findings": [
            {"file_path": "a.py", "line": 10, "rule_id": "SQLI", "severity": "error", "snippet": "execute(q)", "message": "sqli"},
        ],
    }
    res2 = monitor.compare(s1, scan2, now="2026-12-02T00:00:00+00:00")
    assert len(res2["resolved"]) == 1
    assert res2["intelligence"]["resolved_cumulative"] == 1
    s2 = monitor.record(s1, res2)

    # Run 3 re-introduces XSS -> flagged as regression / reopened!
    scan3 = {
        "commit": "3333333",
        "name": "demo/repo",
        "findings": scan1["findings"],
    }
    res3 = monitor.compare(s2, scan3, now="2026-12-03T00:00:00+00:00")
    assert res3["intelligence"]["reopened_count"] == 1
    assert res3["reopened"][0]["rule_id"] == "XSS"
    assert res3["intelligence"]["hotspot_modules"][0]["file_path"] == "a.py"
    assert res3["intelligence"]["recurring_rules"][0]["rule_id"] == "SQLI"


def test_m8_pr_publish_refuses_default_branch(tmp_path: Path):
    patch = tmp_path / "p.patch"
    patch.write_text("--- a/x.py\n+++ b/x.py\n", encoding="utf-8")
    run = FixRun(
        target="https://github.com/o/r", name="o/r", commit="abc123", language="python",
        files_scanned=1, findings_before=1, errors_before=1, findings_fixed=1, findings_remaining=0,
        files_changed=1, outputs={"patch": str(patch)},
    )
    with pytest.raises(PublishError, match="protected/default branch"):
        publish_pull_request(
            run,
            token="tok",
            branch="main",
            api=lambda m, p, t, b=None: {"default_branch": "main", "clone_url": "https://github.com/o/r.git", "permissions": {"push": True}},
        )


def test_m9_api_security_intelligence_investigate_and_repair_preview(tmp_path: Path, monkeypatch):
    fastapi = pytest.importorskip("fastapi")
    assert fastapi is not None
    from fastapi.testclient import TestClient
    from codeghost_core.api import app as app_module
    from codeghost_core.api.scan_service import ScanService

    repo = tmp_path / "m9_repo"
    (repo / "fe").mkdir(parents=True)
    (repo / "be").mkdir(parents=True)
    (repo / "fe" / "Client.ts").write_text("export const run = (id: string) => fetch(`/api/u/${id}`);\n", encoding="utf-8")
    (repo / "be" / "srv.py").write_text(
        "from fastapi import FastAPI\nimport sqlite3, requests\napp = FastAPI()\n\n"
        "@app.get('/api/u/{uid}')\n"
        "def get_u(uid: str):\n"
        "    conn = sqlite3.connect('x.db')\n"
        "    requests.get('https://example.com', verify=False)\n"
        "    return conn.execute(f'SELECT * FROM u WHERE id={uid}').fetchall()\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "--quiet"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "--quiet", "-m", "init"], cwd=repo, check=True)

    monkeypatch.setenv("CODEGHOST_ALLOW_LOCAL", "1")
    app_module.service = ScanService(data_dir=tmp_path / "web")
    try:
        client = TestClient(app_module.app)
        scan_id = client.post("/api/scans", json={"repo_url": str(repo)}).json()["id"]
        with client.websocket_connect(f"/api/scans/{scan_id}/ws") as ws:
            while ws.receive_json()["status"] not in ("done", "failed"):
                pass

        si = client.get(f"/api/scans/{scan_id}/security-intelligence")
        assert si.status_code == 200
        si_body = si.json()
        assert si_body["modules_indexed"] >= 2
        assert len(si_body["cross_language_flows"]) >= 1

        inv = client.post(
            f"/api/scans/{scan_id}/investigate",
            json={"file_path": "be/srv.py", "line": 9, "rule_id": "TAINT_SQL_INJECTION", "severity": "error", "message": "sqli"},
        )
        assert inv.status_code == 200
        assert inv.json()["status"] == "CONFIRMED_RISK"
        assert inv.json()["cwe"] == "CWE-89"

        rep = client.post(
            f"/api/scans/{scan_id}/repair-preview",
            json={"file_path": "be/srv.py", "line": 8, "rule_id": "PY_TLS_VERIFY_OFF", "severity": "warning", "message": "verify=False"},
        )
        assert rep.status_code == 200
        rep_body = rep.json()
        assert rep_body["status"] == "SUGGESTION_ONLY" and rep_body["requires_human_approval"] is True
        assert rep_body["original_untouched"] is True
        assert "verify=True" in rep_body["patch_diff"]
    finally:
        app_module.service = None
