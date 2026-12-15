import os
import time

import pytest

from codeghost_core.api import app as app_module
from codeghost_core.api import scan_service as ss


def test_test_execution_is_off_on_public_binds(monkeypatch):
    monkeypatch.delenv("CODEGHOST_ALLOW_TEST_EXECUTION", raising=False)
    monkeypatch.setenv("HOST", "127.0.0.1")
    assert ss.test_execution_allowed()
    monkeypatch.setenv("HOST", "0.0.0.0")
    assert not ss.test_execution_allowed()
    monkeypatch.setenv("CODEGHOST_ALLOW_TEST_EXECUTION", "1")      # explicit opt-in inside a sandbox
    assert ss.test_execution_allowed()


def test_rate_limit_blocks_after_budget(monkeypatch):
    from fastapi import HTTPException
    monkeypatch.setattr(app_module, "RATE_SCANS_PER_HOUR", 3)
    app_module._hits.clear()

    class Req:
        headers = {}
        client = type("C", (), {"host": "9.9.9.9"})()

    for _ in range(3):
        app_module.rate_limit(Req())
    with pytest.raises(HTTPException) as err:
        app_module.rate_limit(Req())
    assert err.value.status_code == 429
    Req.client = type("C", (), {"host": "8.8.8.8"})()               # another client is unaffected
    app_module.rate_limit(Req())


def test_forwarded_for_only_trusted_behind_a_proxy(monkeypatch):
    class Req:
        headers = {"x-forwarded-for": "1.2.3.4, 10.0.0.1"}
        client = type("C", (), {"host": "10.0.0.1"})()

    monkeypatch.setattr(app_module, "TRUST_PROXY", False)
    assert app_module.client_ip(Req()) == "10.0.0.1"                # spoofable header ignored by default
    monkeypatch.setattr(app_module, "TRUST_PROXY", True)
    assert app_module.client_ip(Req()) == "1.2.3.4"


def test_retention_cleanup_removes_old_scans(tmp_path, monkeypatch):
    monkeypatch.setattr(ss, "RETENTION_HOURS", 1)
    svc = ss.ScanService(data_dir=tmp_path)
    old = ss.Scan(id="old000000001", repo_url="https://github.com/a/b.git", name="a/b", status="done", finished_at=time.time() - 7200)
    new = ss.Scan(id="new000000001", repo_url="https://github.com/a/c.git", name="a/c", status="done", finished_at=time.time())
    for s in (old, new):
        svc.scans[s.id] = s
        svc._save(s)
        (tmp_path / "clones" / s.id).mkdir()
    assert svc.cleanup() == 1
    assert "old000000001" not in svc.scans and not (tmp_path / "clones" / "old000000001").exists()
    assert (tmp_path / "clones" / "new000000001").exists() and (tmp_path / "scans" / "new000000001.json").exists()


def test_private_or_missing_repo_fails_fast_with_a_clear_message(tmp_path, monkeypatch):
    svc = ss.ScanService(data_dir=tmp_path)
    scan = ss.Scan(id="abc000000001", repo_url="https://github.com/codeghost-no-such-owner/no-such-repo-xyz.git", name="x/y")
    svc.scans[scan.id] = scan
    t = time.time()
    svc._run(scan)
    assert scan.status == "failed" and time.time() - t < 60        # no hanging on a credentials prompt
    assert "not found" in scan.message.lower() or "private" in scan.message.lower() or "clone failed" in scan.message.lower()
