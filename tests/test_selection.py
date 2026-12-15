import json
import subprocess
import time
from pathlib import Path

import pytest

from codeghost_core.api.selection import apply_diff, select_fixes

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402


def test_apply_diff_moves_with_the_code_and_refuses_when_it_does_not_fit():
    old = "a\nb\nc\nd\ne\nf\ng\n"
    diff = "--- a/x\n+++ b/x\n@@ -3,3 +3,3 @@\n c\n-d\n+D\n e\n"
    assert apply_diff(old, diff) == "a\nb\nc\nD\ne\nf\ng\n"
    assert apply_diff("new\nnew\n" + old, diff) == "new\nnew\na\nb\nc\nD\ne\nf\ng\n"          # offset by two inserted lines
    assert apply_diff("a\nb\nc\nX\ne\n", diff) is None                                      # the line changed: conflict


def test_apply_diff_handles_crlf_and_missing_final_newline():
    diff = "--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n a\r\n-b\r\n+B\r\n"
    assert apply_diff("a\r\nb\r\n", diff) == "a\r\nB\r\n"
    assert apply_diff("a\nb", "--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n a\n-b\n+B\n") == "a\nB"


def test_select_fixes_in_order_with_conflicts_reported():
    base = {"f.py": "1\n2\n3\n"}
    fixes = [{"id": 1, "file_path": "f.py", "diff": "@@ -1,2 +1,2 @@\n-1\n+one\n 2\n"},
             {"id": 2, "file_path": "f.py", "diff": "@@ -1,3 +1,3 @@\n one\n-2\n+two\n 3\n"},      # depends on fix 1
             {"id": 3, "file_path": "f.py", "diff": "@@ -3 +3 @@\n-3\n+three\n"}]
    changed, skipped = select_fixes(base, fixes, {1, 2, 3})
    assert changed == {"f.py": "one\ntwo\nthree\n"} and skipped == []
    changed, skipped = select_fixes(base, fixes, {2, 3})
    assert changed == {"f.py": "1\n2\nthree\n"} and skipped == [2]
    assert select_fixes(base, fixes, set()) == ({}, [])


# ----------------------------------------------------------------------------------- end to end through the real fixer
SAMPLE = '''import pickle


def a(b):
    return pickle.loads(b)


def table():
    return {
        "a": 1,
        "b": 2,
        "a": 3,
    }


def d(v):
    try:
        return v[0]
    except:
        return 0


def c(x):
    try:
        return int(x)
    except:
        return None
'''


def git(repo, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=repo, check=True, capture_output=True)


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEGHOST_ALLOW_LOCAL", "1")
    monkeypatch.setenv("CODEGHOST_MAX_HEALS", "1")
    from codeghost_core.api import app as app_module
    from codeghost_core.api.scan_service import ScanService
    app_module.service = ScanService(data_dir=tmp_path / "web")
    yield TestClient(app_module.app)
    app_module.service = None


def wait(client, scan_id, key, done, timeout=120):
    end = time.time() + timeout
    while time.time() < end:
        data = client.get(f"/api/scans/{scan_id}" + ("/heal" if key == "heal" else "")).json()
        if data["status"] in done:
            return data
        time.sleep(0.3)
    raise AssertionError("timeout")


def test_accepting_and_rejecting_fixes_one_by_one(client, tmp_path, monkeypatch):
    monkeypatch.setattr("codeghost_core.healing.local_model.load_shared_model", lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError("no model")))
    repo = tmp_path / "r"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    (repo / "app.py").write_text(SAMPLE)
    git(repo, "add", "-A"); git(repo, "commit", "-qm", "init")
    scan_id = client.post("/api/scans", json={"repo_url": str(repo)}).json()["id"]
    wait(client, scan_id, "scan", ("done", "failed"))
    assert client.get(f"/api/scans/{scan_id}/heal/fixes").json() == {"fixes": []}
    client.post(f"/api/scans/{scan_id}/heal")
    heal = wait(client, scan_id, "heal", ("healed", "partially_healed", "not_healed", "already_passing", "error"))
    assert heal["status"] in ("healed", "partially_healed"), heal
    fixes = client.get(f"/api/scans/{scan_id}/heal/fixes").json()["fixes"]
    by_rule = {}
    for f in fixes:
        by_rule.setdefault(f["rule_id"], []).append(f)
    assert len(by_rule["BARE_EXCEPT"]) == 2 and all(0 < f["confidence"] <= 1 and f["explanation"] for f in fixes)

    everything = client.get(f"/api/scans/{scan_id}/heal/patch").text
    ids_all = ",".join(str(f["id"]) for f in fixes)
    assert client.get(f"/api/scans/{scan_id}/heal/patch?ids={ids_all}").text == everything          # selecting all equals the full fix

    keep = [f["id"] for f in fixes if f["rule_id"] == "DUPLICATE_DICT_KEY"]
    assert keep
    preview = client.post(f"/api/scans/{scan_id}/heal/preview", json={"ids": keep}).json()
    assert preview["skipped"] == [] and "except Exception" not in preview["diff"]
    patch = client.get(f"/api/scans/{scan_id}/heal/patch?ids={','.join(map(str, keep))}").text
    assert patch.startswith("diff --git") and "except Exception" not in patch and '-        "a": 1,' in patch
    work = tmp_path / "w"
    subprocess.run(["git", "clone", "-q", str(repo), str(work)], check=True)
    (work / "p.diff").write_text(patch)
    subprocess.run(["git", "apply", "p.diff"], cwd=work, check=True)                              # the partial patch applies cleanly
    result = (work / "app.py").read_text()
    assert result.count("except:") == 2 and "pickle.loads" in result and '"a": 1,' not in result                                  # rejected fixes stay as they were

    none = client.get(f"/api/scans/{scan_id}/heal/patch?ids=").text
    assert none == ""
    assert client.get(f"/api/scans/{scan_id}/heal/patch?ids=x").status_code == 400
    assert client.get(f"/api/scans/{scan_id}/heal/download?ids={ids_all}").status_code == 200
    assert client.get("/api/scans/nope/heal/fixes").status_code == 404


def test_history_groups_scans_and_counts_new_and_resolved(client, tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    (repo / "a.py").write_text("def f(x):\n    try:\n        return x\n    except:\n        pass\n")
    git(repo, "add", "-A"); git(repo, "commit", "-qm", "one")
    first = client.post("/api/scans", json={"repo_url": str(repo)}).json()["id"]
    wait(client, first, "scan", ("done", "failed"))
    (repo / "a.py").write_text("def f(x):\n    return x\n\ndef g(y):\n    try:\n        return y\n    except:\n        pass\n")
    git(repo, "commit", "-qam", "two")
    second = client.post("/api/scans", json={"repo_url": str(repo)}).json()["id"]
    wait(client, second, "scan", ("done", "failed"))
    groups = client.get("/api/history").json()
    assert len(groups) == 1
    rows = groups[0]["scans"]
    assert [r["id"] for r in rows] == [first, second]
    assert rows[0]["new"] is None and rows[0]["warnings"] >= 1
    assert rows[1]["new"] >= 0 and rows[1]["resolved"] >= 0
