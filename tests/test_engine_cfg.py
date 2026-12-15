"""Tests for Milestone 2 unified AST, CFG, predicate guards, and semantic taint engine."""

from __future__ import annotations

from codeghost_core.engine import analyze_module, parse_module_ir


def test_python_unreachable_code_excluded_from_findings():
    code = """
from flask import request
import sqlite3

def handler():
    uid = request.args.get("id")
    if True:
        return "early"
    conn = sqlite3.connect("x.db")
    conn.execute(f"SELECT * FROM users WHERE id = {uid}")
"""
    # Force explicit unconditional return before sink to verify CFG reachability
    code2 = """
from flask import request
import sqlite3

def dead_sink():
    uid = request.args.get("id")
    return "done"
    conn = sqlite3.connect("x.db")
    conn.execute(f"SELECT * FROM users WHERE id = {uid}")
"""
    mod = parse_module_ir("app.py", code2, "python")
    fn = mod.functions[0]
    assert len(fn.unreachable_lines) >= 2
    findings = analyze_module(mod)
    assert findings == []


def test_python_try_except_finally_and_loop_cfg():
    code = """
import subprocess

def worker(items, req):
    for item in items:
        try:
            cmd = req.args.get("c")
        except Exception:
            cmd = "echo safe"
        finally:
            pass
    return subprocess.run(cmd, shell=True)
"""
    mod = parse_module_ir("worker.py", code, "python")
    fn = mod.functions[0]
    kinds = {b.kind for b in fn.blocks}
    assert {"entry", "loop", "try", "except", "exit"}.issubset(kinds)
    edge_kinds = {e.kind for e in fn.edges}
    assert {"loop_back", "exception"}.issubset(edge_kinds)
    findings = analyze_module(mod)
    assert len(findings) == 1
    assert findings[0].cwe == "CWE-78"


def test_python_early_exit_isdigit_and_allowlist_guards():
    code = """
from flask import request
import sqlite3

ALLOWED = {"name", "created_at"}

def guarded_sqli():
    uid = request.args.get("id")
    if not uid.isdigit():
        return "bad", 400
    conn = sqlite3.connect("x.db")
    return conn.execute(f"SELECT * FROM users WHERE id = {uid}").fetchall()

def allowlist_guarded():
    col = request.args.get("sort")
    conn = sqlite3.connect("x.db")
    if col in ALLOWED:
        return conn.execute(f"SELECT * FROM users ORDER BY {col}").fetchall()
    return []
"""
    mod = parse_module_ir("routes.py", code, "python")
    assert len(mod.functions) == 2
    findings = analyze_module(mod)
    assert findings == []


def test_cwe_scoped_sanitizer_does_not_over_neutralize():
    code = """
import html
import shlex
import subprocess
import sqlite3
from flask import request, render_template_string

def handler():
    raw = request.args.get("q")
    escaped_html = html.escape(raw)
    # html.escape neutralizes XSS, but MUST NOT neutralize SQLi!
    out = render_template_string(escaped_html)
    conn = sqlite3.connect("app.db")
    conn.execute(f"SELECT * FROM items WHERE name = '{escaped_html}'")
    # shlex.quote neutralizes shell cmdi
    quoted = shlex.quote(raw)
    subprocess.run(f"grep {quoted} file.txt", shell=True)
    return out
"""
    mod = parse_module_ir("mixed.py", code, "python")
    findings = analyze_module(mod)
    cats = [f.category for f in findings]
    assert "xss" not in cats
    assert "cmdi" not in cats
    assert "sqli" in cats


def test_parameterized_sql_is_safe():
    code = """
import sqlite3
from flask import request

def safe_query():
    name = request.args.get("name")
    conn = sqlite3.connect("app.db")
    return conn.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchall()
"""
    mod = parse_module_ir("safe_sql.py", code, "python")
    assert analyze_module(mod) == []


def test_tree_sitter_cfg_and_taint_js_java_go():
    js = """
function handle(req, res) {
    const id = req.query.id;
    if (!Number.isInteger(id)) {
        return res.status(400);
    }
    return db.query("SELECT * FROM users WHERE id = " + id);
}
function handleUnsafe(req, res) {
    const q = req.query.q;
    return db.query("SELECT * FROM users WHERE name = '" + q + "'");
}
"""
    js_mod = parse_module_ir("server.js", js, "javascript")
    assert js_mod.parse_backend == "tree_sitter"
    assert len(js_mod.functions) == 2
    js_findings = analyze_module(js_mod)
    assert [f.function_name for f in js_findings] == ["handleUnsafe"]
    assert js_findings[0].cwe == "CWE-89"

    go = """
package main
import (
    "net/http"
    "os"
    "strings"
)
func readSafe(w http.ResponseWriter, r *http.Request) {
    p := r.URL.Query().Get("file")
    if !strings.HasPrefix(p, "/srv/public/") {
        return
    }
    os.Open(p)
}
func readUnsafe(w http.ResponseWriter, r *http.Request) {
    p := r.URL.Query().Get("file")
    return
    os.Open(p)
}
"""
    go_mod = parse_module_ir("main.go", go, "go")
    assert go_mod.parse_backend == "tree_sitter"
    assert len(go_mod.functions) == 2
    # readSafe guarded by HasPrefix; readUnsafe has unreachable os.Open after return
    assert analyze_module(go_mod) == []

    java = """
public class Ctrl {
    public String search(javax.servlet.http.HttpServletRequest request) throws Exception {
        String u = request.getParameter("u");
        Statement stmt = conn.createStatement();
        return stmt.executeQuery("SELECT * FROM users WHERE u='" + u + "'");
    }
}
"""
    java_mod = parse_module_ir("Ctrl.java", java, "java")
    assert java_mod.parse_backend == "tree_sitter"
    java_findings = analyze_module(java_mod)
    assert any(f.cwe == "CWE-89" and "executeQuery" in f.sink_expr for f in java_findings)
