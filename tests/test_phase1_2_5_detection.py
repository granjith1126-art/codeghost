"""Tests for Phases 1, 2, and 5: AST/CFG integration, XXE/SSRF/Path, FP reduction, confidence calibration, C/Rust."""

from __future__ import annotations

from codeghost_core.analysis.universal_scanner import detect_file_errors


def _errs(rel: str, src: str):
    return detect_file_errors(rel, src.encode("utf-8"))[2]


def test_xxe_java_python_js_positive_and_safe():
    java_bad = """
import javax.xml.parsers.DocumentBuilderFactory;
public class XmlSvc {
    void parse(String xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.newDocumentBuilder().parse(xml);
    }
}
"""
    assert any(e.rule_id in ("XXE_UNPROTECTED_PARSER", "JAVA_XXE_INJECTION") for e in _errs("XmlSvc.java", java_bad))

    java_safe = """
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
public class XmlSafe {
    void parse(String xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        dbf.newDocumentBuilder().parse(xml);
    }
}
"""
    assert not any(e.rule_id == "XXE_UNPROTECTED_PARSER" for e in _errs("XmlSafe.java", java_safe))

    py_bad = """
import xml.etree.ElementTree as ET
def load(request):
    return ET.fromstring(request.data)
"""
    assert any(e.rule_id == "XXE_UNPROTECTED_PARSER" for e in _errs("xml_view.py", py_bad))

    py_safe = """
from defusedxml import ElementTree as ET
def load(request):
    return ET.fromstring(request.data)
"""
    assert not any(e.rule_id == "XXE_UNPROTECTED_PARSER" for e in _errs("xml_safe.py", py_safe))


def test_ssrf_and_path_traversal_multi_language_and_guards():
    go_bad = """
package main
import (
    "net/http"
    "os"
    "path/filepath"
)
func h(w http.ResponseWriter, r *http.Request) {
    u := r.URL.Query().Get("url")
    http.Get(u)
    p := filepath.Join("/srv/data", r.URL.Query().Get("f"))
    os.ReadFile(p)
}
"""
    r_bad = {e.rule_id for e in _errs("handler.go", go_bad)}
    assert "TAINT_SSRF" in r_bad
    assert "TAINT_PATH_TRAVERSAL" in r_bad

    go_safe = """
package main
import (
    "net/http"
    "os"
    "path/filepath"
    "strings"
)
var ALLOWED_HOSTS = map[string]bool{"api.example.com": true}
func hSafe(w http.ResponseWriter, r *http.Request) {
    clean := filepath.Clean(r.URL.Query().Get("f"))
    if !strings.HasPrefix(clean, "/srv/data/") {
        return
    }
    os.ReadFile(clean)
}
"""
    r_safe = {e.rule_id for e in _errs("safe_handler.go", go_safe)}
    assert "TAINT_PATH_TRAVERSAL" not in r_safe


def test_python_specificity_cache_key_csafeloader_and_cfg_unreachable():
    safe_py = """
import hashlib
import yaml
import sqlite3
from flask import request

def cache_digest(cache_key: str) -> str:
    return hashlib.md5(cache_key.encode()).hexdigest()

def load_cfg(raw: str):
    return yaml.load(raw, Loader=yaml.CSafeLoader)

def dead_sql():
    uid = request.args.get("id")
    return "ok"
    conn = sqlite3.connect("x.db")
    conn.execute(f"SELECT * FROM u WHERE id = {uid}")
"""
    errs = _errs("svc.py", safe_py)
    # cache_key MD5 must be info (not warning/error), CSafeLoader must be clean, dead_sql unreachable must be pruned!
    md5_errs = [e for e in errs if e.rule_id == "PY_WEAK_HASH"]
    assert all(e.severity == "info" for e in md5_errs)
    assert not any(e.rule_id == "UNSAFE_DESERIALIZATION" for e in errs)
    assert not any(e.rule_id == "TAINT_SQL_INJECTION" for e in errs)


def test_confidence_calibration_preserves_low_confidence_findings():
    # Low-confidence heuristic IDOR should be preserved with low calibrated confidence, NOT dropped!
    py_idor = """
from fastapi import FastAPI
app = FastAPI()

@app.get("/users/{user_id}")
def get_item(user_id: str, db):
    return db.execute("SELECT * FROM items WHERE owner = ?", (user_id,)).fetchone()
"""
    errs = _errs("idor.py", py_idor)
    h = next((e for e in errs if e.rule_id == "HEURISTIC_IDOR_MISSING_AUTHZ"), None)
    assert h is not None
    assert 0.2 <= h.confidence <= 0.55
    assert h.explanation


def test_c_and_rust_phase5_rules():
    c_bad = """
#include <stdio.h>
#include <string.h>
void vuln(char *user) {
    char buf[64];
    strcpy(buf, user);
    printf(user);
}
"""
    r_c = {e.rule_id for e in _errs("vuln.c", c_bad)}
    assert "CPP_UNSAFE_FUNCTION" in r_c
    assert "C_FORMAT_STRING" in r_c

    c_safe = """
#include <stdio.h>
#include <string.h>
void safe(const char *user) {
    char buf[64];
    strncpy(buf, user, sizeof(buf) - 1);
    printf("%s", user);
}
"""
    r_c_safe = {e.rule_id for e in _errs("safe.c", c_safe)}
    assert "CPP_UNSAFE_FUNCTION" not in r_c_safe
    assert "C_FORMAT_STRING" not in r_c_safe

    rs_bad = """
use std::fs;
fn read_user(p: &str) -> String {
    fs::read_to_string(format!("/srv/{}", p)).unwrap()
}
"""
    assert "RUST_PATH_TRAVERSAL" in {e.rule_id for e in _errs("lib.rs", rs_bad)}
