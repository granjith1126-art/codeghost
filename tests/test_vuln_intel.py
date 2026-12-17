"""Positive, negative, and safe-look-alike tests for Milestone 4 vulnerability intelligence."""

from __future__ import annotations

from codeghost_core.analysis.universal_scanner import detect_file_errors


def _rules(rel: str, src: str):
    _, _, errs = detect_file_errors(rel, src.encode("utf-8"))
    return [e.rule_id for e in errs]


def test_python_precision_safe_lookalikes():
    safe_cmd_and_guards = """
import html
import shlex
import subprocess
import sqlite3
from flask import Markup, request

def safe_const_cmd():
    cmd = "ls -la"
    return subprocess.run(cmd, shell=True, check=False)

def safe_quoted_cmd(name: str):
    return subprocess.run(f"echo {shlex.quote(name)}", shell=True, check=False)

def safe_guarded_sql():
    uid = request.args.get("id")
    if not uid.isdigit():
        return "bad"
    conn = sqlite3.connect("x.db")
    return conn.execute(f"SELECT * FROM users WHERE id = {uid}").fetchall()

def safe_markup(text: str):
    cleaned = html.escape(text)
    return Markup(cleaned)
"""
    r = _rules("app.py", safe_cmd_and_guards)
    assert "SUBPROCESS_SHELL_TRUE" not in r
    assert "TAINT_SQL_INJECTION" not in r
    assert "DJANGO_MARK_SAFE" not in r


def test_nosql_ldap_xpath_ssti_positive_and_lookalike():
    vuln_js = """
const express = require('express');
function badNoSql(req, db) {
    return db.users.find(req.body);
}
function badSsti(req, pug) {
    return pug.render(req.query.tpl);
}
"""
    r_bad = _rules("ctrl.js", vuln_js)
    assert "NOSQL_INJECTION" in r_bad
    assert "SSTI_EL_INJECTION" in r_bad

    safe_js = """
function safeNoSql(req, db) {
    const clean = sanitizeFilter({ name: String(req.body.name) });
    return db.users.find(clean);
}
function safeSsti(pug) {
    return pug.render("p Hello");
}
"""
    r_safe = _rules("ctrl_safe.js", safe_js)
    assert "NOSQL_INJECTION" not in r_safe
    assert "SSTI_EL_INJECTION" not in r_safe

    vuln_py = """
import ldap
from lxml import etree

def search(uid: str, path_expr: str):
    ldap.search_s("dc=ex,dc=com", 2, "(uid=" + uid + ")")
    etree.XPath(f"//user[@name='{path_expr}']")
"""
    r_py = _rules("dir_query.py", vuln_py)
    assert "LDAP_INJECTION" in r_py
    assert "XPATH_INJECTION" in r_py

    safe_py = """
import ldap
from ldap.filter import escape_filter_chars

def search_safe(uid: str):
    safe_uid = escape_filter_chars(uid)
    ldap.search_s("dc=ex,dc=com", 2, f"(uid={safe_uid})")
"""
    assert "LDAP_INJECTION" not in _rules("dir_safe.py", safe_py)


def test_csrf_cors_redirect_smuggling_and_lookalikes():
    bad_js = """
const http = require('http');
function corsHandler(req, res) {
    res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
    res.redirect(req.query.next);
}
const srv = http.createServer({ insecureHTTPParser: true }, corsHandler);
"""
    r_bad = _rules("gateway.js", bad_js)
    assert "CORS_ORIGIN_REFLECTION" in r_bad
    assert "TAINT_OPEN_REDIRECT" in r_bad or "JS_OPEN_REDIRECT" in r_bad
    assert "HTTP_REQUEST_SMUGGLING" in r_bad

    safe_js = """
const ALLOWED_ORIGINS = ["https://app.example.com"];
function safeHandler(req, res) {
    if (ALLOWED_ORIGINS.includes(req.headers.origin)) {
        res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
    }
    if (is_safe_url(req.query.next)) {
        res.redirect(req.query.next);
    }
}
"""
    r_safe = _rules("gateway_safe.js", safe_js)
    assert "CORS_ORIGIN_REFLECTION" not in r_safe
    assert "TAINT_OPEN_REDIRECT" not in r_safe

    spring_csrf = """
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
public class SecurityConfig {
    void configure(HttpSecurity http) throws Exception {
        http.csrf().disable();
    }
}
"""
    assert "CSRF_PROTECTION_DISABLED" in _rules("SecurityConfig.java", spring_csrf)


def test_jwt_password_crypto_cookie_tls_and_xxe():
    js_bad = """
const jwt = require('jsonwebtoken');
const https = require('https');
function login(req, res) {
    const claims = jwt.decode(req.headers.authorization);
    res.cookie('session_id', claims.sub, { httpOnly: false, secure: false });
    https.get({ hostname: 'internal', rejectUnauthorized: false });
}
"""
    r_js = _rules("auth.js", js_bad)
    assert "JWT_UNVERIFIED_DECODE" in r_js
    assert "INSECURE_COOKIE_FLAGS" in r_js
    assert "TLS_VERIFICATION_DISABLED" in r_js

    js_safe = """
const jwt = require('jsonwebtoken');
function loginSafe(req, res) {
    const claims = jwt.verify(req.headers.authorization, process.env.JWT_KEY);
    res.cookie('session_id', claims.sub, { httpOnly: true, secure: true });
}
"""
    r_js_safe = _rules("auth_safe.js", js_safe)
    assert "JWT_UNVERIFIED_DECODE" not in r_js_safe
    assert "INSECURE_COOKIE_FLAGS" not in r_js_safe

    java_bad = """
import javax.xml.parsers.DocumentBuilderFactory;
import javax.crypto.Cipher;
import io.jsonwebtoken.Jwts;
public class XmlAndCrypto {
    void parse(String tok) throws Exception {
        Jwts.parser().parseClaimsJwt(tok);
        Cipher.getInstance("AES/ECB/PKCS5Padding");
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
    }
}
"""
    r_java = _rules("XmlAndCrypto.java", java_bad)
    assert "JWT_UNVERIFIED_DECODE" in r_java
    assert "WEAK_CRYPTO_CIPHER" in r_java
    assert "XXE_UNPROTECTED_PARSER" in r_java or "JAVA_XXE_INJECTION" in r_java


def test_redos_toctou_log_injection_and_idor():
    py_misc = """
import hashlib
import logging
import os
import re
import tempfile
from fastapi import FastAPI, request

app = FastAPI()
PATTERN = re.compile(r"(a+)+$")

def bad_pw(password: str):
    return hashlib.sha256(password.encode()).hexdigest()

def bad_tmp(fname: str):
    p = tempfile.mktemp()
    if os.path.exists(fname):
        return open(fname, "w")

@app.get("/users/{user_id}")
def view_user(user_id: str, db):
    logging.info("viewing " + request.args.get("user"))
    return db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
"""
    r = _rules("misc.py", py_misc)
    assert "REDOS_CATASTROPHIC_BACKTRACKING" in r
    assert "INSECURE_PASSWORD_HASH" in r
    assert "TOCTOU_RACE_CONDITION" in r
    assert "LOG_INJECTION" in r
    assert "HEURISTIC_IDOR_MISSING_AUTHZ" in r
