"""Milestone 11 tests: XXE, SSRF, Path Traversal canonicalization, Go & Java interprocedural taint, and Python FP reduction."""

from __future__ import annotations

from pathlib import Path

from codeghost_core.analysis.universal_scanner import detect_file_errors, scan_repository_all_files
from codeghost_core.engine.interprocedural import analyze_project_interprocedural


def _errs(rel: str, src: str):
    return detect_file_errors(rel, src.encode("utf-8"))[2]


def _rules(rel: str, src: str):
    return {e.rule_id for e in _errs(rel, src)}


# ---------------------------------------------------------------------------
# Priority 1: XXE detection across Java, Python, JS/TS, PHP, Go
# ---------------------------------------------------------------------------

def test_xxe_java_per_method_and_multiple_factories():
    # One safe factory in method A must NOT suppress an unprotected factory in method B of the same file.
    java_mixed = """
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.TransformerFactory;

public class MixedXml {
    void safeMethod() throws Exception {
        DocumentBuilderFactory safeDbf = DocumentBuilderFactory.newInstance();
        safeDbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        safeDbf.newDocumentBuilder();
    }

    void unsafeMethod() throws Exception {
        TransformerFactory tf = TransformerFactory.newInstance();
        tf.newTransformer();
    }
}
"""
    errs = _errs("MixedXml.java", java_mixed)
    xxe_lines = [e.line for e in errs if e.rule_id in ("XXE_UNPROTECTED_PARSER", "JAVA_XXE_INJECTION")]
    assert any(ln >= 12 for ln in xxe_lines)
    assert not any(ln <= 9 for ln in xxe_lines)


def test_xxe_python_lxml_sax_js_php_go():
    # Python zero-arg XMLParser() + aliased lxml.etree + xml.sax.make_parser()
    py_lxml = """
from lxml.etree import XMLParser, fromstring

def parse_body(request):
    parser = XMLParser()
    return fromstring(request.data, parser=parser)
"""
    assert "XXE_UNPROTECTED_PARSER" in _rules("xml_lxml.py", py_lxml)

    py_sax = """
from xml.sax import make_parser, parseString

def handle_xml(request):
    p = make_parser()
    return parseString(request.data, p)
"""
    assert "XXE_UNPROTECTED_PARSER" in _rules("xml_sax.py", py_sax)

    py_safe_static = """
import xml.etree.ElementTree as ET

def boot():
    cfg = "<config><ok>1</ok></config>"
    return ET.fromstring(cfg)
"""
    assert "XXE_UNPROTECTED_PARSER" not in _rules("xml_static.py", py_safe_static)

    js_aliased = """
const xml = require('libxmljs2');
function parseUpload(req) {
    return xml.parseXml(req.body);
}
"""
    assert "XXE_UNPROTECTED_PARSER" in _rules("parse.js", js_aliased)

    php_noent = """<?php
$doc = simplexml_load_string($_POST['xml'], 'SimpleXMLElement', LIBXML_NOENT);
"""
    assert "XXE_UNPROTECTED_PARSER" in _rules("xml.php", php_noent)

    go_xxe = """
package main
import "github.com/lestrrat-go/libxml2/parser"
func readXml(s string) {
    p := parser.New(parser.XMLParseNoEnt)
    _, _ = p.ParseString(s)
}
"""
    assert "XXE_UNPROTECTED_PARSER" in _rules("xml.go", go_xxe)


# ---------------------------------------------------------------------------
# Priority 2: SSRF source-to-sink tracking (multi-arg, kwargs, variable chain)
# ---------------------------------------------------------------------------

def test_ssrf_multi_arg_kwargs_and_allowlist_guards():
    py_bad = """
import requests
from flask import Flask, request

app = Flask(__name__)

@app.get("/proxy")
def proxy():
    target = request.args.get("target")
    return requests.request("GET", target).text
"""
    assert "TAINT_SSRF" in _rules("proxy.py", py_bad)

    go_bad = """
package main
import "net/http"

func proxy(w http.ResponseWriter, r *http.Request) {
    target := r.URL.Query().Get("target")
    req, _ := http.NewRequest("GET", target, nil)
    http.DefaultClient.Do(req)
}
"""
    assert "TAINT_SSRF" in _rules("proxy.go", go_bad)

    js_bad = """
async function proxy(req, res) {
    const endpoint = req.query.url;
    const out = await fetch(endpoint);
    return out;
}
"""
    assert "TAINT_SSRF" in _rules("proxy.js", js_bad)

    py_safe = """
from urllib.parse import urlparse
import requests
from flask import Flask, request

ALLOWED_HOSTS = {"api.example.com"}
app = Flask(__name__)

@app.get("/safe")
def safe_proxy():
    target = request.args.get("target")
    if urlparse(target).netloc not in ALLOWED_HOSTS:
        return "blocked", 403
    return requests.get(target).text
"""
    assert "TAINT_SSRF" not in _rules("safe_proxy.py", py_safe)


# ---------------------------------------------------------------------------
# Priority 3: Path Traversal canonicalization vs bypassable checks
# ---------------------------------------------------------------------------

def test_path_traversal_canonical_vs_bypassable():
    java_bypass = """
import java.io.File;
import javax.servlet.http.HttpServletRequest;

public class FileCtrl {
    public File openDoc(HttpServletRequest req) {
        String name = req.getParameter("name");
        File f = new File("/srv/docs", name);
        if (!f.getAbsolutePath().startsWith("/srv/docs")) {
            throw new SecurityException("bad");
        }
        return new File("/srv/docs/" + name);
    }
}
"""
    assert "JAVA_PATH_TRAVERSAL" in _rules("FileCtrl.java", java_bypass) or "TAINT_PATH_TRAVERSAL" in _rules("FileCtrl.java", java_bypass)

    java_canon_safe = """
import java.io.File;
import javax.servlet.http.HttpServletRequest;

public class SafeFileCtrl {
    public File openDoc(HttpServletRequest req) throws Exception {
        String name = req.getParameter("name");
        File base = new File("/srv/docs");
        File f = new File(base, name);
        if (!f.getCanonicalPath().startsWith(base.getCanonicalPath() + File.separator)) {
            throw new SecurityException("bad");
        }
        return f;
    }
}
"""
    assert "JAVA_PATH_TRAVERSAL" not in _rules("SafeFileCtrl.java", java_canon_safe)
    assert "TAINT_PATH_TRAVERSAL" not in _rules("SafeFileCtrl.java", java_canon_safe)

    py_pathlib_bad = """
from pathlib import Path
from flask import Flask, request

app = Flask(__name__)

@app.get("/read")
def read_doc():
    name = request.args.get("f")
    p = Path("/srv/docs") / name
    return p.read_text()
"""
    assert "TAINT_PATH_TRAVERSAL" in _rules("doc_view.py", py_pathlib_bad)

    py_canon_safe = """
from pathlib import Path
from flask import Flask, request

app = Flask(__name__)
BASE = Path("/srv/docs").resolve()

@app.get("/read-safe")
def read_safe():
    name = request.args.get("f")
    p = (BASE / name).resolve()
    if not p.is_relative_to(BASE):
        return "forbidden", 403
    return p.read_text()
"""
    assert "TAINT_PATH_TRAVERSAL" not in _rules("doc_safe.py", py_canon_safe)


# ---------------------------------------------------------------------------
# Priority 4: Go cross-file & cross-package interprocedural taint
# ---------------------------------------------------------------------------

def test_go_interprocedural_cross_package_and_safe(tmp_path: Path):
    (tmp_path / "go.mod").write_text("module github.com/acme/demo\n\ngo 1.22\n", encoding="utf-8")
    (tmp_path / "internal" / "store").mkdir(parents=True)
    (tmp_path / "cmd").mkdir(parents=True)

    (tmp_path / "internal" / "store" / "user.go").write_text(
        """package store
import (
    "database/sql"
    "fmt"
    "strconv"
)

func QueryUser(db *sql.DB, rawID string) {
    q := fmt.Sprintf("SELECT * FROM users WHERE id = '%s'", rawID)
    db.Query(q)
}

func SafeQueryUser(db *sql.DB, rawID string) {
    num, err := strconv.Atoi(rawID)
    if err != nil {
        return
    }
    db.Query("SELECT * FROM users WHERE id = $1", num)
}
""",
        encoding="utf-8",
    )

    (tmp_path / "cmd" / "handler.go").write_text(
        """package main
import (
    "database/sql"
    "net/http"
    "github.com/acme/demo/internal/store"
)

func extractID(r *http.Request) (string, error) {
    return r.URL.Query().Get("id"), nil
}

func HandleUser(w http.ResponseWriter, r *http.Request) {
    var db *sql.DB
    uid, err := extractID(r)
    _ = err
    store.QueryUser(db, uid)
    store.SafeQueryUser(db, uid)
}
""",
        encoding="utf-8",
    )

    _, _, findings = analyze_project_interprocedural(tmp_path)
    sqli = [f for f in findings if f.category == "sqli"]
    assert any(f.file_path == "internal/store/user.go" and "QueryUser" in f.function_name for f in sqli)
    assert not any("SafeQueryUser" in f.function_name for f in sqli)

    report = scan_repository_all_files(tmp_path)
    assert any(e.rule_id in ("TAINT_SQL_INJECTION", "GO_SQL_INJECTION") and e.file_path == "internal/store/user.go" for e in report.errors)


# ---------------------------------------------------------------------------
# Priority 5: Java Spring/DI cross-file interprocedural taint
# ---------------------------------------------------------------------------

def test_java_interprocedural_spring_field_di_ssrf_and_sqli(tmp_path: Path):
    svc_dir = tmp_path / "src" / "main" / "java" / "com" / "acme"
    svc_dir.mkdir(parents=True)

    (svc_dir / "RemoteFetcher.java").write_text(
        """package com.acme;
import java.net.URL;

public class RemoteFetcher {
    public Object fetchUrl(String target) throws Exception {
        return new URL(target).openConnection();
    }
}
""",
        encoding="utf-8",
    )

    (svc_dir / "WebController.java").write_text(
        """package com.acme;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

public class WebController {
    private final RemoteFetcher remoteFetcher = new RemoteFetcher();

    @GetMapping("/proxy")
    public Object proxy(@RequestParam("url") String userUrl) throws Exception {
        return remoteFetcher.fetchUrl(userUrl);
    }
}
""",
        encoding="utf-8",
    )

    _, _, findings = analyze_project_interprocedural(tmp_path)
    assert any(
        f.category == "ssrf" and f.file_path.endswith("RemoteFetcher.java") and "fetchUrl" in f.function_name
        for f in findings
    )

    report = scan_repository_all_files(tmp_path)
    assert any(
        e.rule_id in ("TAINT_SSRF", "JAVA_SSRF_URL") and e.file_path.endswith("RemoteFetcher.java")
        for e in report.errors
    )


# ---------------------------------------------------------------------------
# Priority 6: Reduce Python false positives
# ---------------------------------------------------------------------------

def test_python_false_positives_escaped_numeric_shlex_and_non_route_params():
    py_clean = """
import html
import shlex
import subprocess
from flask import Flask, request, make_response

app = Flask(__name__)

def _internal_format(r, c):
    with open("static_config.json", "r", encoding="utf-8") as fh:
        return fh.read() + str(r) + str(c)

def build_safe_badge(count_raw: str) -> str:
    n = int(count_raw)
    return f"<span class='badge'>{n}</span>"

@app.get("/greet")
def greet_safe():
    safe_name = html.escape(request.args.get("name", "world"))
    uid = int(request.args.get("uid", "1"))
    return f"<h1>Hello {safe_name} (#{uid})</h1>"

@app.get("/resp")
def resp_safe():
    safe = html.escape(request.args.get("q", ""))
    return make_response(f"<div>{safe}</div>")

def list_folder(user_dir: str):
    quoted = shlex.quote(user_dir)
    cmd = f"ls -la {quoted}"
    return subprocess.run(cmd, shell=True, capture_output=True)

def mixed_scope_vuln():
    # Intentionally NOT called in mixed_scope_safe; variable name 'payload' must not leak across functions.
    payload = request.args.get("p")
    return html.escape(payload)

def mixed_scope_safe():
    payload = "<b>literal constant</b>"
    return make_response(payload)
"""
    errs = _errs("clean_module.py", py_clean)
    sec_errs = [e for e in errs if e.severity in ("error", "warning")]
    assert not any(e.rule_id in ("TAINT_XSS", "SUBPROCESS_SHELL_TRUE", "TAINT_PATH_TRAVERSAL", "TAINT_SSRF") for e in sec_errs), sec_errs


def test_cycle2_specificity_recall_and_import_aliases():
    # 1. Fixed leading-slash relative redirect vs open redirect
    js_redir = """
const express = require('express');
function routes(req, res) {
    res.redirect("/users/" + req.params.id);   // safe relative prefix
    res.redirect(req.query.next);            // unsafe open redirect
}
"""
    redir_errs = [e for e in _errs("redir.js", js_redir) if e.rule_id in ("JS_OPEN_REDIRECT", "TAINT_OPEN_REDIRECT")]
    assert any(e.line == 5 for e in redir_errs)
    assert not any(e.line == 4 for e in redir_errs)

    # 2. JS RegExp .exec() vs child_process exec()
    js_cmd = """
const { exec } = require('child_process');
function check(req, res) {
    const m = /([a-z]+)/.exec(req.query.q);
    const fixed = "git status";
    exec(fixed);
    res.type("text/plain");
    res.send("result: " + m[1]);
    return m;
}
"""
    js_cmd_errs = _errs("cmd_safe.js", js_cmd)
    assert not any(e.rule_id in ("JS_COMMAND_INJECTION", "TAINT_COMMAND_INJECTION", "JS_REFLECTED_XSS") for e in js_cmd_errs), js_cmd_errs

    # 3. Fixed-host SSRF URL vs Go client.Post & Python `from requests import get`
    go_ssrf = """
package main
import (
    "net/http"
)
func handle(w http.ResponseWriter, r *http.Request) {
    client := &http.Client{}
    u := r.URL.Query()["proxy"][0]
    _, _ = client.Post(u, "application/json", nil)
    _, _ = http.Get("https://api.example.com/v1/items/" + r.URL.Query().Get("id"))
}
"""
    go_ssrf_errs = [e for e in _errs("ssrf.go", go_ssrf) if e.rule_id == "TAINT_SSRF"]
    assert any(e.line == 9 for e in go_ssrf_errs), go_ssrf_errs
    assert not any(e.line == 10 for e in go_ssrf_errs), go_ssrf_errs

    py_alias_and_lambda = """
from requests import get
from subprocess import run

def lambda_handler(event, context):
    url = event["url"]
    get(url)
    get("https://api.example.com/users/" + event["uid"])
    run(event["cmd"], shell=True)
"""
    py_alias_errs = _errs("handler.py", py_alias_and_lambda)
    assert any(e.rule_id == "TAINT_SSRF" and e.line == 7 for e in py_alias_errs), py_alias_errs
    assert not any(e.rule_id == "TAINT_SSRF" and e.line == 8 for e in py_alias_errs), py_alias_errs
    assert any(e.rule_id in ("TAINT_COMMAND_INJECTION", "SUBPROCESS_SHELL_TRUE") and e.line == 9 for e in py_alias_errs), py_alias_errs

    # 4. Semantics string masking: column `(name)` inside literal must NOT trigger tainted SQLi
    py_sql = """
import flask
app = flask.Flask(__name__)
@app.route("/p")
def insert_p():
    name = flask.request.args.get("name")
    lastname = "constant_user"
    engine.execute("INSERT INTO person (name) VALUES ('" + lastname + "')")
    engine.execute("INSERT INTO person (name) VALUES ('" + name + "')")
"""
    sql_errs = [e for e in _errs("sql.py", py_sql) if "SQL" in e.rule_id]
    assert any(e.line == 9 for e in sql_errs), sql_errs
    assert not any(e.line == 8 for e in sql_errs), sql_errs

    # 5. Java XXE emits on actual .parse() sink line when unhardened
    java_xxe = """
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.InputStream;
public class XmlSink {
    public void load(InputStream is) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        DocumentBuilder db = dbf.newDocumentBuilder();
        db.parse(is);
    }
}
"""
    xxe_lines = [e.line for e in _errs("XmlSink.java", java_xxe) if e.rule_id in ("XXE_UNPROTECTED_PARSER", "JAVA_XXE_INJECTION")]
    assert 9 in xxe_lines, xxe_lines

    # 6. Host-position Python SSRF in helper vs fixed-host URL, and Node vm + guarded JS redirect
    py_host_ssrf = """
import requests

def ping(host, uid):
    requests.get(f"http://{host}/health")
    requests.get(f"https://api.example.com/v1/{uid}")
"""
    ssrf_lines = [e.line for e in _errs("net.py", py_host_ssrf) if e.rule_id == "TAINT_SSRF"]
    assert 5 in ssrf_lines and 6 not in ssrf_lines, ssrf_lines

    js_vm_redir = """
const vm = require('vm');
function run(req, res) {
    vm.runInNewContext(req.query.code);
    if (ALLOWED_HOSTS.includes(req.query.next)) {
        res.redirect(req.query.next);
    }
}
"""
    js_vm_errs = _errs("vm_safe_redir.js", js_vm_redir)
    assert any(e.rule_id == "JS_DANGEROUS_EVAL" and e.line == 4 for e in js_vm_errs), js_vm_errs
    assert not any(e.rule_id in ("JS_OPEN_REDIRECT", "TAINT_OPEN_REDIRECT") for e in js_vm_errs), js_vm_errs
