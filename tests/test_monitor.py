import json
import subprocess
import sys
from pathlib import Path

import pytest

from codeghost_core import monitor as mon


def finding(file="a.py", rule="R1", sev="warning", line=1, snippet="x = eval(y)", msg="bad"):
    return {"file_path": file, "line": line, "rule_id": rule, "severity": sev, "snippet": snippet, "message": msg}


def scan(*rows, commit="c" * 40):
    return {"commit": commit, "name": "proj", "findings": list(rows)}


def test_first_run_records_everything_and_flags_nothing_as_resolved():
    res = mon.compare({"history": [], "open": {}}, scan(finding(), finding(rule="R2", sev="error")), now="2026-01-01T00:00:00+00:00")
    assert res["first_run"] and res["snapshot"]["total"] == 2 and res["snapshot"]["by_severity"] == {"error": 1, "warning": 1, "info": 0}
    assert len(res["new"]) == 2 and res["resolved"] == []


def test_new_resolved_persisting_and_first_seen_survives_a_line_move():
    s1 = mon.record({"history": [], "open": {}}, mon.compare({"history": [], "open": {}}, scan(finding(), finding(rule="R2", snippet="gone()")), now="2026-01-01T00:00:00+00:00"))
    res = mon.compare(s1, scan(finding(line=40), finding(rule="R3", sev="error", snippet="new()")), now="2026-01-11T00:00:00+00:00")
    assert not res["first_run"]
    assert [f["rule_id"] for f in res["new"]] == ["R3"] and [f["rule_id"] for f in res["resolved"]] == ["R2"]
    assert len(res["persisting"]) == 1 and res["persisting"][0]["first_seen"] == "2026-01-01T00:00:00+00:00"   # moved from line 1 to 40, same finding
    assert res["persisting"][0]["line"] == 40
    md = mon.to_markdown("proj", res, mon.record(s1, res)["history"])
    assert "1 new" in md and "10 days" in md


def test_history_is_capped_and_state_file_round_trip(tmp_path):
    state = {"history": [], "open": {}}
    for i in range(mon.MAX_HISTORY + 5):
        state = mon.record(state, mon.compare(state, scan(finding(snippet=f"s{i}")), now="2026-01-01T00:00:00+00:00"))
    assert len(state["history"]) == mon.MAX_HISTORY
    p = tmp_path / "s.json"
    mon.save_state(p, state)
    assert mon.load_state(p)["history"] == state["history"]
    assert not list(tmp_path.glob("*.tmp"))


def test_bad_state_file_is_refused_not_overwritten(tmp_path):
    p = tmp_path / "s.json"
    p.write_text("not json")
    with pytest.raises(ValueError):
        mon.load_state(p)
    p.write_text('{"something": "else"}')
    with pytest.raises(ValueError):
        mon.load_state(p)
    assert p.read_text() == '{"something": "else"}'


def test_html_escapes_everything_from_the_repository():
    evil = finding(file="<img src=x onerror=alert(1)>.py", msg="<script>alert(1)</script>", rule="R<1>")
    res = mon.compare({"history": [], "open": {}}, scan(evil), now="2026-01-01T00:00:00+00:00")
    page = mon.to_html("<b>name</b>", res, mon.record({"history": [], "open": {}}, res)["history"])
    assert "<script" not in page and "<img" not in page and "<b>name" not in page
    assert "&lt;script&gt;" in page


def test_run_monitor_end_to_end_and_cli_exit_code(tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "a.py").write_text("import pickle\npickle.loads(x)\n")
    state, out = tmp_path / "state.json", tmp_path / "out"
    cli = str(Path(__file__).resolve().parent.parent / "codeghost.py")
    base = [sys.executable, cli, "monitor", str(proj), "--state", str(state), "--out", str(out), "--quiet", "--json", "--fail-on-new", "any"]
    r1 = subprocess.run(base, capture_output=True, text=True, timeout=300)
    assert r1.returncode == 0, r1.stderr                         # first run only records
    assert json.loads(r1.stdout)["first_run"] is True
    (proj / "b.py").write_text("import pickle\npickle.loads(y)\n")
    r2 = subprocess.run(base, capture_output=True, text=True, timeout=300)
    assert r2.returncode == 10, r2.stderr                        # a new finding appeared
    d = json.loads(r2.stdout)
    assert d["new"] == 1 and d["persisting"] == 1 and d["resolved"] == 0
    assert (out / "monitor.html").is_file() and (out / "monitor.md").is_file()
    assert len(json.loads(state.read_text())["history"]) == 2
    r3 = subprocess.run(base + ["--no-record"], capture_output=True, text=True, timeout=300)
    assert r3.returncode == 0 and len(json.loads(state.read_text())["history"]) == 2   # nothing new, history untouched
    assert not (proj / "codeghost-monitor.json").exists()          # the scanned folder is never written to
