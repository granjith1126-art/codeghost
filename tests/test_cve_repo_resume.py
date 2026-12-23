"""cve_repo: a snapshot whose second side is interrupted resumes without rescanning the first side."""
import json

import pytest

from evaluation import cve_repo


def test_side_resume(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEGHOST_FINDINGS_DIR", str(tmp_path / "f"))
    monkeypatch.setattr(cve_repo, "_repo_git", lambda *a: tmp_path)
    monkeypatch.setattr(cve_repo, "_git", lambda *a: "")
    monkeypatch.setattr(cve_repo, "_c_tree", lambda g, c: [("a.c", 10)])
    calls = []

    def scan(g, commit, paths):
        calls.append(commit)
        if commit == "fix" and len(calls) == 2:
            raise KeyboardInterrupt            # the container restarts during the second side
        return [{"file_path": "a.c", "line": 1, "rule_id": "R", "message": commit}], 1.0

    monkeypatch.setattr(cve_repo, "_scan_snapshot", scan)
    with pytest.raises(KeyboardInterrupt):
        cve_repo.snapshot_findings(tmp_path, "o", "r", "fix", "par")
    res = cve_repo.snapshot_findings(tmp_path, "o", "r", "fix", "par")
    assert calls == ["par", "fix", "fix"]
    assert res["sides"]["vulnerable"]["findings"][0]["message"] == "par"
    assert res["sides"]["fixed"]["findings"][0]["message"] == "fix"
    assert sorted(p.name for p in (tmp_path / "f").iterdir()) == ["o__r__fix.json"]
    assert json.loads((tmp_path / "f" / "o__r__fix.json").read_text())["status"] == "ok"
