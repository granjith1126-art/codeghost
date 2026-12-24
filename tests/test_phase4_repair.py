"""Tests for Phase 4 autonomous repair pipeline: AST repairs, quality scoring, rollback, and verification."""

from __future__ import annotations

from pathlib import Path

from codeghost_core.analysis.universal_scanner import detect_file_errors
from codeghost_core.healing.repair_pipeline import AutonomousRepairPipeline


def test_phase4_ast_repairs_mutable_default_div_eval_yaml_subprocess(tmp_path: Path):
    repo = tmp_path / "phase4_repo"
    repo.mkdir()

    py_src = (
        "import subprocess\n"
        "import yaml\n\n"
        "def append_tag(tag, tags=[]):\n"
        "    tags.append(tag)\n"
        "    return tags\n\n"
        "def safe_ratio(total, count):\n"
        "    return total / count\n\n"
        "def parse_lit(raw):\n"
        "    return eval(raw)\n\n"
        "def parse_cfg(txt):\n"
        "    return yaml.load(txt, Loader=yaml.Loader)\n\n"
        "def list_dir(path):\n"
        "    return subprocess.run(f'ls {path}', shell=True, check=False)\n"
    )
    (repo / "mod.py").write_text(py_src, encoding="utf-8")
    _, _, errs = detect_file_errors("mod.py", py_src.encode("utf-8"))

    pipe = AutonomousRepairPipeline(use_local_model=False)
    expected = {"MUTABLE_DEFAULT_ARG", "UNGUARDED_DIVISION", "DANGEROUS_EVAL_EXEC", "UNSAFE_DESERIALIZATION", "SUBPROCESS_SHELL_TRUE"}
    seen_rules = set()
    for e in errs:
        if e.rule_id in expected and e.rule_id not in seen_rules:
            rep = pipe.repair_finding(repo, e)
            assert rep.status == "SUGGESTION_ONLY", f"{e.rule_id} failed: {rep.notes}"      # no test ran
            assert rep.requires_human_approval and "no test confirmed" in rep.notes
            assert rep.winning_candidate is not None
            assert rep.winning_candidate.quality_score > 0.7
            assert rep.original_untouched is True
            seen_rules.add(e.rule_id)

    assert seen_rules == expected
    assert (repo / "mod.py").read_text(encoding="utf-8") == py_src


def test_phase4_sandboxed_test_rollback_rejects_behavior_breaking_patch(tmp_path: Path):
    repo = tmp_path / "rollback_repo"
    repo.mkdir()
    src = (
        "import pickle\n\n"
        "def decode_blob(data: bytes):\n"
        "    return pickle.loads(data)\n"
    )
    (repo / "blob.py").write_text(src, encoding="utf-8")
    (repo / "test_blob.py").write_text(
        "import pickle\nfrom blob import decode_blob\n\n"
        "def test_roundtrip():\n"
        "    payload = pickle.dumps({'k': 1})\n"
        "    assert decode_blob(payload) == {'k': 1}\n",
        encoding="utf-8",
    )
    _, _, errs = detect_file_errors("blob.py", src.encode("utf-8"))
    err = next(e for e in errs if e.rule_id == "UNSAFE_DESERIALIZATION")

    pipe = AutonomousRepairPipeline(use_local_model=False)
    # Converting pickle.loads -> json.loads passes syntax/rescan, MUST BE REJECTED when tests run!
    rep = pipe.repair_finding(repo, err, run_tests=True)
    assert rep.status == "REJECTED"
    assert rep.rejected_candidates
    assert rep.rejected_candidates[0].verification.verdict == "REJECTED_TEST_FAILURE"
    assert (repo / "blob.py").read_text(encoding="utf-8") == src


def test_phase4_percent_sql_cookie_and_js_eval_non_nosql(tmp_path: Path):
    pipe = AutonomousRepairPipeline(use_local_model=False)

    # 1. %s SQLi repair must produce valid parameterized query & pass functional tests
    sql_repo = tmp_path / "sql_repo"
    sql_repo.mkdir()
    sql_src = (
        "def find_user(conn, email):\n"
        "    return conn.execute(\"SELECT id FROM users WHERE email = '%s'\" % email).fetchall()\n"
    )
    (sql_repo / "db.py").write_text(sql_src, encoding="utf-8")
    (sql_repo / "test_db.py").write_text(
        "import sqlite3\nfrom db import find_user\n"
        "def test_ok():\n"
        "    c = sqlite3.connect(':memory:')\n"
        "    c.execute('CREATE TABLE users (id INT, email TEXT)')\n"
        "    c.execute(\"INSERT INTO users VALUES (1, 'a@b.com')\")\n"
        "    assert find_user(c, 'a@b.com') == [(1,)]\n"
        "    assert find_user(c, \"' OR '1'='1\") == []\n",
        encoding="utf-8",
    )
    rep_sql = pipe.repair_finding(
        sql_repo,
        {"file_path": "db.py", "line": 2, "rule_id": "PY_SQL_FORMAT", "severity": "error", "message": "sql"},
        run_tests=True,
    )
    assert rep_sql.status == "VERIFIED_FIX", rep_sql.notes
    assert "execute('?'," not in (rep_sql.proposed_text or "")

    # 2. Express cookie repair flips BOTH httpOnly: false and secure: false
    js_repo = tmp_path / "js_repo"
    js_repo.mkdir()
    (js_repo / "cookie.js").write_text('res.cookie("sid", tok, { httpOnly: false, secure: false });\n', encoding="utf-8")
    rep_ck = pipe.repair_finding(
        js_repo,
        {"file_path": "cookie.js", "line": 1, "rule_id": "EXPRESS_INSECURE_COOKIE", "severity": "warning", "message": "cookie"},
    )
    assert rep_ck.status == "SUGGESTION_ONLY", rep_ck.notes
    assert "httpOnly: true" in (rep_ck.proposed_text or "") and "secure: true" in (rep_ck.proposed_text or "")

    # 3. eval(req.query.expr) -> JSON.parse(...) must not trigger NOSQL_INJECTION in non-NoSQL module
    (js_repo / "calc.js").write_text("function f(req) {\n  return eval(req.query.expr);\n}\n", encoding="utf-8")
    rep_ev = pipe.repair_finding(
        js_repo,
        {"file_path": "calc.js", "line": 2, "rule_id": "JS_DANGEROUS_EVAL", "severity": "error", "message": "eval"},
    )
    assert rep_ev.status == "SUGGESTION_ONLY", rep_ev.notes
