"""Driver-aware SQL parameterization and the verifier's binding check (runtime SQL errors)."""
import ast
import sqlite3
import tempfile
from pathlib import Path

from codeghost_core.healing.repair_pipeline import AutonomousRepairPipeline
from codeghost_core.healing.sql_params import detect_paramstyle, parameterize_call, sql_binding_problems
from codeghost_core.verification import VerificationEngine


def _patch(src: str):
    call = next(n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Call) and ast.unparse(n.func).endswith("execute"))
    return parameterize_call(src, call)


def _driver_format(sql: str, params: tuple) -> str:
    """What psycopg2/pymysql do with a 'format' paramstyle query: Python %-formatting (raises on a mismatch)."""
    return sql % tuple(repr(p) for p in params)


def test_paramstyle_follows_the_imported_driver():
    assert detect_paramstyle("import sqlite3\n") == "qmark"
    for mod in ("psycopg2", "pymysql", "MySQLdb", "mysql.connector", "pg8000"):
        assert detect_paramstyle(f"import {mod}\n") == "format", mod
    assert detect_paramstyle("x = 1\n") is None
    assert detect_paramstyle("import sqlite3, psycopg2\n") is None


def test_sqlite_like_keeps_wildcards_in_the_value_and_runs():
    src = "import sqlite3\ndef f(cur, n):\n    return cur.execute(f\"SELECT name FROM u WHERE name LIKE '%{n}%'\").fetchall()\n"
    new = _patch(src)
    assert new == "cur.execute('SELECT name FROM u WHERE name LIKE ?', ('%' + str(n) + '%',))"
    patched = src.replace(src.splitlines()[2].strip().removeprefix("return ").removesuffix(".fetchall()"), new)
    ns = {}
    exec(patched, ns)
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE u (name TEXT)")
    db.executemany("INSERT INTO u VALUES (?)", [("bob",), ("alice",)])
    assert ns["f"](db, "li") == [("alice",)]
    assert ns["f"](db, "' OR '1'='1") == []


def test_format_drivers_get_percent_s_and_escaped_literal_percents():
    for mod in ("psycopg2", "pymysql"):
        new = _patch(f"import {mod}\ndef f(cur, n):\n    cur.execute(\"SELECT * FROM u WHERE id = \" + n)\n")
        assert new == "cur.execute('SELECT * FROM u WHERE id = %s', (n,))"
    new = _patch("import pymysql\ndef f(cur, n):\n    cur.execute(\"SELECT * FROM u WHERE name = '%s' AND x LIKE 'a%%'\" % n)\n")
    assert new == "cur.execute(\"SELECT * FROM u WHERE name = %s AND x LIKE 'a%%'\", (str(n),))"
    assert _driver_format("SELECT * FROM u WHERE name = %s AND x LIKE 'a%%'", ("bob",)) == "SELECT * FROM u WHERE name = 'bob' AND x LIKE 'a%'"
    new = _patch("import psycopg2\ndef f(cur, n):\n    cur.execute(f\"SELECT * FROM u WHERE name LIKE '{n}%' AND t = 'a%b'\")\n")
    assert new == "cur.execute(\"SELECT * FROM u WHERE name LIKE %s AND t = 'a%%b'\", (str(n) + '%',))"


def test_no_repair_where_a_parameter_cannot_go_or_the_driver_is_unknown():
    assert _patch("import sqlite3\ndef f(cur, t):\n    cur.execute(f\"SELECT * FROM {t}\")\n") is None
    assert _patch("import sqlite3\ndef f(cur, ids):\n    cur.execute(f\"SELECT * FROM u WHERE id IN ({ids})\")\n") is None
    assert _patch("import sqlite3\ndef f(cur, q):\n    cur.execute(q)\n") is None
    assert _patch("def f(cur, n):\n    cur.execute(f\"SELECT * FROM u WHERE id = {n}\")\n") is None


def test_binding_check_finds_queries_that_fail_at_run_time():
    assert sql_binding_problems("import sqlite3\ncur.execute(\"SELECT * FROM u WHERE name LIKE '%?%'\", (n,))\n")
    assert sql_binding_problems("import psycopg2\ncur.execute('SELECT * FROM u WHERE id = ?', (n,))\n")
    assert sql_binding_problems("import sqlite3\ncur.execute('SELECT * FROM u WHERE id = ? AND x = ?', (n,))\n")
    assert sql_binding_problems("import pymysql\ncur.execute('SELECT * FROM u WHERE id = %s', (n,))\n") == []
    assert sql_binding_problems("import sqlite3\ncur.execute('SELECT * FROM u WHERE id = ?', (n,))\n") == []


def test_verifier_rejects_a_patch_that_would_raise_at_run_time():
    before = "import sqlite3\ndef f(cur, n):\n    return cur.execute(f\"SELECT * FROM u WHERE name LIKE '%{n}%'\").fetchall()\n"
    after = "import sqlite3\ndef f(cur, n):\n    return cur.execute(\"SELECT * FROM u WHERE name LIKE '%?%'\", (n,)).fetchall()\n"
    with sqlite3.connect(":memory:") as db:                  # it really does fail
        db.execute("CREATE TABLE u (name TEXT)")
        try:
            db.execute("SELECT * FROM u WHERE name LIKE '%?%'", ("x",))
            raise AssertionError("expected a binding error")
        except sqlite3.ProgrammingError:
            pass
    v = VerificationEngine().verify_patch(file_path="db.py", before_text=before, after_text=after,
                                          target_rule_id="PY_SQL_FORMAT", target_line=3)
    assert not v.approved and v.verdict == "REJECTED_RUNTIME_SQL"


def test_pipeline_uses_the_repository_driver_when_the_file_imports_none():
    root = Path(tempfile.mkdtemp())
    (root / "db.py").write_text("def find(cur, n):\n    return cur.execute(f\"SELECT id FROM u WHERE id = '{n}'\").fetchall()\n")
    (root / "conn.py").write_text("import psycopg2\n")
    rep = AutonomousRepairPipeline(use_local_model=False).repair_finding(
        root, {"rule_id": "PY_SQL_FORMAT", "file_path": "db.py", "line": 2, "severity": "error", "message": ""})
    assert rep.status == "SUGGESTION_ONLY", rep.notes          # no test ran
    assert "WHERE id = %s\", (n,)" in rep.proposed_text or "WHERE id = %s', (str(n),)" in rep.proposed_text


def test_pipeline_and_cli_rule_use_qmark_in_a_sqlite_repository():
    root = Path(tempfile.mkdtemp())
    (root / "db.py").write_text("def find(cur, n):\n    return cur.execute(f\"SELECT id FROM u WHERE id = '{n}'\").fetchall()\n")
    (root / "conn.py").write_text("import sqlite3\n")
    rep = AutonomousRepairPipeline(use_local_model=False).repair_finding(
        root, {"rule_id": "PY_SQL_FORMAT", "file_path": "db.py", "line": 2, "severity": "error", "message": ""})
    assert rep.status == "SUGGESTION_ONLY", rep.notes          # no test ran
    assert "%s" not in rep.proposed_text and "WHERE id = ?" in rep.proposed_text
    ns = {}
    exec(rep.proposed_text, ns)
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE u (id TEXT)")
    db.execute("INSERT INTO u VALUES ('7')")
    assert ns["find"](db, "7") == [("7",)] and ns["find"](db, "' OR '1'='1") == []


def test_files_using_asyncpg_sqlalchemy_or_an_orm_are_not_given_a_db_api_rewrite():
    """asyncpg wants $1 and *args, SQLAlchemy 2 wants text(): a repository-wide '%s' or '?' would break them."""
    for lib in ("import asyncpg", "from sqlalchemy import create_engine", "import databases"):
        src = f"{lib}\nasync def f(c, x):\n    await c.execute(f\"SELECT * FROM t WHERE a = '{{x}}'\")\n"
        call = next(n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Call) and ast.unparse(n.func).endswith("execute"))
        for hint in ("format", "qmark", None):
            assert parameterize_call(src, call, hint) is None, (lib, hint)
        assert sql_binding_problems(src.replace("'{x}'\")", "$1\", x)"), "format") == []
    from codeghost_core.healing.langfix import _fix_py_sql
    lines = ["import asyncpg", "async def f(c, x):", "    await c.execute(f\"SELECT * FROM t WHERE a = {x}\")"]
    assert _fix_py_sql(lines, 2, {"_sql_paramstyle": "format"}, "py") is None


def test_aiosqlite_uses_qmark():
    assert detect_paramstyle("import aiosqlite\n") == "qmark"
