"""Tests for Milestone 3 interprocedural and cross-language taint analysis."""

from __future__ import annotations

from pathlib import Path

from codeghost_core.engine import (
    analyze_project_interprocedural,
    normalize_api_path,
    trace_cross_language_flows,
)


def test_python_cross_module_taint_and_sanitizing_helper(tmp_path: Path):
    repo = tmp_path / "py_multi"
    (repo / "services").mkdir(parents=True)
    (repo / "api").mkdir(parents=True)

    (repo / "services" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "services" / "db.py").write_text(
        "import sqlite3\n\n"
        "def lookup_user(username):\n"
        "    conn = sqlite3.connect('app.db')\n"
        "    return conn.execute(f\"SELECT * FROM users WHERE name = '{username}'\").fetchall()\n\n"
        "def lookup_by_clean_id(clean_id):\n"
        "    conn = sqlite3.connect('app.db')\n"
        "    return conn.execute(f\"SELECT * FROM users WHERE id = {clean_id}\").fetchall()\n",
        encoding="utf-8",
    )
    (repo / "services" / "validators.py").write_text(
        "def parse_int_id(raw):\n"
        "    return int(raw)\n\n"
        "def read_query_arg(req):\n"
        "    return req.args.get('q')\n",
        encoding="utf-8",
    )
    (repo / "api" / "views.py").write_text(
        "from flask import request\n"
        "from services.db import lookup_user, lookup_by_clean_id\n"
        "from services.validators import parse_int_id\n\n"
        "def search_user():\n"
        "    name = request.args.get('name')\n"
        "    return lookup_user(name)\n\n"
        "def safe_user():\n"
        "    uid = parse_int_id(request.args.get('id'))\n"
        "    return lookup_by_clean_id(uid)\n",
        encoding="utf-8",
    )

    idx, summaries, findings = analyze_project_interprocedural(repo)
    assert "services/db.py::lookup_user" in summaries
    assert 0 in summaries["services/db.py::lookup_user"].param_to_sinks

    # Only search_user -> lookup_user should trigger SQLi; safe_user sanitized via parse_int_id() is safe!
    sqli = [f for f in findings if f.category == "sqli"]
    assert len(sqli) == 1
    assert sqli[0].file_path == "services/db.py"
    assert "search_user -> lookup_user" in sqli[0].function_name
    assert len(sqli[0].path_steps) >= 2


def test_js_callback_route_and_helper_flow(tmp_path: Path):
    repo = tmp_path / "js_multi"
    repo.mkdir()
    (repo / "runner.js").write_text(
        "const { exec } = require('child_process');\n"
        "function runTool(userCmd) {\n"
        "    return child_process.exec(userCmd);\n"
        "}\n"
        "module.exports = { runTool };\n",
        encoding="utf-8",
    )
    (repo / "routes.js").write_text(
        "const express = require('express');\n"
        "const runner = require('./runner');\n"
        "const app = express();\n"
        "function execHandler(req, res) {\n"
        "    const c = req.body.cmd;\n"
        "    return runner.runTool(c);\n"
        "}\n"
        "app.post('/api/exec', execHandler);\n",
        encoding="utf-8",
    )

    _, _, findings = analyze_project_interprocedural(repo)
    assert any(f.cwe == "CWE-78" and f.file_path == "runner.js" for f in findings)


def test_cross_language_frontend_to_backend_flow(tmp_path: Path):
    repo = tmp_path / "fullstack"
    (repo / "frontend").mkdir(parents=True)
    (repo / "backend").mkdir(parents=True)

    (repo / "frontend" / "UsersPage.tsx").write_text(
        "import axios from 'axios';\n"
        "export async function loadUser(userId: string) {\n"
        "  const q = window.location.search;\n"
        "  const res = await fetch(`/api/users/${userId}` + q);\n"
        "  return res.json();\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "backend" / "server.py").write_text(
        "from fastapi import FastAPI\n"
        "import sqlite3\n\n"
        "app = FastAPI()\n\n"
        "@app.get('/api/users/{uid}')\n"
        "def get_user(uid: str):\n"
        "    conn = sqlite3.connect('db.sqlite')\n"
        "    return conn.execute(f\"SELECT * FROM users WHERE id = '{uid}'\").fetchall()\n",
        encoding="utf-8",
    )

    assert normalize_api_path("/api/users/${userId}?x=1") == "/api/users/{param}"
    _, fe_calls, be_entries, flows, _ = trace_cross_language_flows(repo)
    assert len(fe_calls) == 1
    assert len(be_entries) == 1
    assert len(flows) == 1
    assert flows[0].endpoint == "/api/users/{param}"
    assert flows[0].frontend_file == "frontend/UsersPage.tsx"
    assert flows[0].backend_file == "backend/server.py"
    assert flows[0].cwe == "CWE-89"
