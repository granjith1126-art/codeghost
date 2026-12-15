import json
from pathlib import Path

import pytest

from codeghost_core import cli
from codeghost_core.analysis.universal_scanner import detect_file_errors


def rules(name, text):
    return sorted(e.rule_id for e in detect_file_errors(name, text.encode())[2] if e.severity in ("error", "warning"))


def fix(tmp_path, name, text):
    """Run the whole tool on a one-file repository; return the corrected text (or the original when nothing changed)."""
    repo = tmp_path / "repo"
    (repo / Path(name).parent).mkdir(parents=True, exist_ok=True)
    (repo / name).write_text(text)
    out = tmp_path / "out"
    cli.main(["fix", str(repo), "--out", str(out), "--no-model", "--quiet"])
    corrected = out / "corrected-repo" / name
    return corrected.read_text() if corrected.exists() else text


# ------------------------------------------------------------------------------------------------------------ JavaScript
JS_CASES = [
    ("JS_INSECURE_TLS", "const https = require('https');\nconst agent = new https.Agent({ rejectUnauthorized: false });\n",
     "const https = require('https');\nconst agent = new https.Agent({ rejectUnauthorized: true });\n"),
    ("JS_WEAK_CRYPTO", "const crypto = require('crypto');\nconst h = crypto.createHash('md5').update(x).digest('hex');\n",
     "const crypto = require('crypto');\nconst h = crypto.createHash('sha256').update(x).digest('hex');\n"),
    ("JS_JWT_NONE_ALG", "const jwt = require('jsonwebtoken');\njwt.verify(t, k, { algorithms: ['none'] });\n",
     "const jwt = require('jsonwebtoken');\njwt.verify(t, k, { algorithms: ['HS256'] });\n"),
    ("EXPRESS_INSECURE_COOKIE", "const express = require('express');\nres.cookie('sid', id, { httpOnly: false, secure: true });\n",
     "const express = require('express');\nres.cookie('sid', id, { httpOnly: true, secure: true });\n"),
    ("EXPRESS_CORS_WILDCARD", "const express = require('express');\napp.use(cors());\n",
     "const express = require('express');\napp.use(cors({ origin: process.env.CORS_ORIGIN || false }));\n"),
    ("JS_OPEN_REDIRECT", "const express = require('express');\napp.get('/go', (req, res) => res.redirect(req.query.next));\n",
     "const express = require('express');\napp.get('/go', (req, res) => res.redirect(/^\\/(?![\\/\\\\])/.test(req.query.next) ? req.query.next : \"/\"));\n"),
    ("JS_PATH_TRAVERSAL", "const fs = require('fs');\nconst path = require('path');\napp.get('/f', (req, res) => res.send(fs.readFileSync('/data/' + req.query.name)));\n",
     "const fs = require('fs');\nconst path = require('path');\napp.get('/f', (req, res) => res.send(fs.readFileSync('/data/' + path.basename(req.query.name))));\n"),
    ("JS_INSECURE_RANDOM", "const express = require('express');\nconst sessionToken = Math.random().toString(36).substring(2);\n",
     "const express = require('express');\nconst crypto = require(\"crypto\");\nconst sessionToken = crypto.randomBytes(16).toString(\"hex\");\n"),
    ("JS_SQL_INJECTION", "const mysql = require('mysql');\ndb.query(`SELECT * FROM users WHERE id = ${req.params.id} AND name = '${name}'`, (err, rows) => {});\n",
     "const mysql = require('mysql');\ndb.query(`SELECT * FROM users WHERE id = ? AND name = ?`, [req.params.id, name], (err, rows) => {});\n"),
    ("JS_SQL_INJECTION", "const { Pool } = require('pg');\npool.query(`DELETE FROM t WHERE id = ${id}`);\n",
     "const { Pool } = require('pg');\npool.query(`DELETE FROM t WHERE id = $1`, [id]);\n"),
]


@pytest.mark.parametrize("rule,before,after", JS_CASES, ids=[c[0] + str(n) for n, c in enumerate(JS_CASES)])
def test_js_rule_is_found_and_fixed(tmp_path, rule, before, after):
    assert rule in rules("app.js", before)
    assert fix(tmp_path, "app.js", before) == after
    assert rule not in rules("app.js", after)


def test_js_esm_gets_an_import_not_a_require(tmp_path):
    out = fix(tmp_path, "a.mjs.js", "import express from 'express';\nconst otpToken = Math.random().toString(36).slice(2);\n")
    assert out.splitlines()[1] == 'import crypto from "crypto";'


def test_js_safe_code_is_left_alone():
    safe = """
const crypto = require('crypto');
const id = crypto.randomBytes(8).toString('hex');
db.query('SELECT * FROM t WHERE id = ?', [req.params.id]);
const h = crypto.createHash('sha256');
res.redirect('/home');
fs.readFileSync(path.join(DIR, path.basename(req.query.f)));
const n = Math.random() * 10;   // dice roll for a game
const style = { color: 'red', secure: true };
res.download(req.params.file, { root: FILES_DIR });
const etag = 'W/"8-O2uVAFaQ1rZvlKLT14RnuvjPI"';
const seed = { password: "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy" };
"""
    assert rules("a.js", safe) == []


def test_js_table_names_in_templates_are_not_parameterised(tmp_path):
    src = "const mysql = require('mysql');\ndb.query(`SELECT * FROM ${table} WHERE id = 1`);\n"
    assert "JS_SQL_INJECTION" in rules("a.js", src)
    assert fix(tmp_path, "a.js", src) == src                       # needs a human: a name cannot be a parameter


# ---------------------------------------------------------------------------------------------------------------------- Go
def test_go_tls_crypto_and_sql(tmp_path):
    src = '''package main

import (
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"fmt"
)

func f(db *sql.DB, id string) {
	_ = &tls.Config{InsecureSkipVerify: true}
	h := md5.Sum([]byte(id))
	fmt.Println(h)
	db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = '%s' AND n = %d", id, 3))
}
'''
    assert set(rules("main.go", src)) == {"GO_INSECURE_TLS", "GO_WEAK_CRYPTO", "GO_SQL_INJECTION"}
    out = fix(tmp_path, "main.go", src)
    assert "InsecureSkipVerify: false" in out
    assert 'sha256.Sum256([]byte(id))' in out and '"crypto/sha256"' in out and "crypto/md5" not in out
    assert 'db.Query("SELECT * FROM users WHERE id = ? AND n = ?", id, 3)' in out
    assert rules("main.go", out) == []


def test_go_postgres_driver_gets_dollar_placeholders(tmp_path):
    src = 'package main\n\nimport _ "github.com/lib/pq"\n\nfunc f() {\n\tdb.Exec(fmt.Sprintf("DELETE FROM t WHERE id = %d", id))\n}\n'
    assert 'db.Exec("DELETE FROM t WHERE id = $1", id)' in fix(tmp_path, "main.go", src)


def test_go_command_injection_and_unescaped_html_are_reported_only(tmp_path):
    src = 'package main\n\nfunc f(x string) {\n\texec.Command("sh", "-c", "ls "+x)\n\t_ = template.HTML(x)\n}\n'
    assert set(rules("main.go", src)) == {"GO_COMMAND_INJECTION", "GO_UNESCAPED_HTML"}


# ---------------------------------------------------------------------------------------------------------------------- C
C_SRC = '''#include <stdio.h>
#include <string.h>

void f(char *input) {
    char buf[64];
    char name[16];
    gets(buf);
    strcpy(name, input);
    sprintf(buf, "%s-%d", name, 3);
    scanf("%s", name);
    printf(buf);
}
'''


def test_c_functions_are_made_bounded(tmp_path):
    assert set(rules("a.c", C_SRC)) == {"CPP_UNSAFE_FUNCTION", "C_FORMAT_STRING", "C_UNBOUNDED_SCANF"}
    out = fix(tmp_path, "a.c", C_SRC)
    assert "fgets(buf, sizeof(buf), stdin);" in out
    assert 'snprintf(name, sizeof(name), "%s", input);' in out
    assert 'snprintf(buf, sizeof(buf), "%s-%d", name, 3);' in out
    assert 'scanf("%15s", name);' in out
    assert 'printf("%s", buf);' in out
    assert rules("a.c", out) == []


def test_c_pointer_buffers_are_not_guessed(tmp_path):
    src = "#include <string.h>\nvoid f(char *dst, char *src) {\n    strcpy(dst, src);\n}\n"
    assert "CPP_UNSAFE_FUNCTION" in rules("a.c", src)
    assert fix(tmp_path, "a.c", src) == src                        # sizeof(dst) would be the pointer size: refuse
    param = "#include <string.h>\nvoid f(char buf[64], char *s) {\n    strcpy(buf, s);\n}\n"
    assert fix(tmp_path, "b.c", param) == param


def test_c_missing_stdio_include_is_added(tmp_path):
    out = fix(tmp_path, "a.c", "#include <string.h>\nvoid f(void) {\n    char b[8];\n    gets(b);\n}\n")
    assert out.startswith("#include <string.h>\n#include <stdio.h>\n")


# --------------------------------------------------------------------------------------------------------------- Django
def test_django_settings(tmp_path):
    src = ("import sys\nSECRET_KEY = os.environ['K']\nINSTALLED_APPS = []\nDEBUG = True\nALLOWED_HOSTS = ['*']\n"
           "SESSION_COOKIE_SECURE = False\nCSRF_COOKIE_SECURE = False\n")
    assert set(rules("proj/settings.py", src)) == {"DJANGO_DEBUG_TRUE", "DJANGO_ALLOWED_HOSTS_WILDCARD", "DJANGO_INSECURE_COOKIE"}
    out = fix(tmp_path, "proj/settings.py", src)
    assert 'DEBUG = os.environ.get("DJANGO_DEBUG", "").lower() in ("1", "true", "yes")' in out
    assert 'ALLOWED_HOSTS = [h for h in os.environ.get("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",") if h]' in out
    assert "SESSION_COOKIE_SECURE = True" in out and "CSRF_COOKIE_SECURE = True" in out
    assert out.count("import os") == 1 and rules("proj/settings.py", out) == []


def test_django_debug_outside_settings_is_not_flagged():
    assert rules("tools/config.py", "DEBUG = True\n") == []


def test_django_mark_safe_and_csrf_exempt(tmp_path):
    src = ("from django.utils.safestring import mark_safe\nfrom django.views.decorators.csrf import csrf_exempt\n\n"
           "@csrf_exempt\ndef v(request, name):\n    return mark_safe(name)\n")
    assert set(rules("views.py", src)) == {"DJANGO_MARK_SAFE", "DJANGO_CSRF_EXEMPT"}
    out = fix(tmp_path, "views.py", src)
    assert "return escape(name)" in out and "from django.utils.html import escape" in out
    assert "@csrf_exempt" in out                                    # a decision for a human, never removed automatically
    assert "mark_safe(" not in out.split("def v")[1]


# ----------------------------------------------------------------------------------------------------- Python SQL strings
def test_python_sql_formatting_becomes_parameters(tmp_path):
    src = '''import sqlite3

def a(cur, uid, name):
    cur.execute(f"SELECT * FROM t WHERE id = {uid} AND name = '{name}'")

def b(cur, uid):
    cur.execute("SELECT * FROM t WHERE id = %s" % uid)

def c(cur, uid, n):
    cur.execute("SELECT * FROM t WHERE id = {} LIMIT {}".format(uid, n))
'''
    assert rules("db.py", src).count("PY_SQL_FORMAT") == 3
    out = fix(tmp_path, "db.py", src)
    assert 'cur.execute("SELECT * FROM t WHERE id = ? AND name = ?", (uid, name))' in out
    assert 'cur.execute("SELECT * FROM t WHERE id = ?", (uid,))' in out
    assert 'cur.execute("SELECT * FROM t WHERE id = ? LIMIT ?", (uid, n))' in out
    assert "PY_SQL_FORMAT" not in rules("db.py", out)


def test_python_sql_non_sqlite_uses_percent_s_and_django_raw_a_list(tmp_path):
    src = 'def a(cur, uid):\n    cur.execute(f"DELETE FROM t WHERE id = {uid}")\n\ndef b(M, uid):\n    return M.objects.raw(f"SELECT * FROM t WHERE id = {uid}")\n'
    out = fix(tmp_path, "db.py", src)
    assert 'cur.execute("DELETE FROM t WHERE id = %s", (uid,))' in out
    assert 'M.objects.raw("SELECT * FROM t WHERE id = %s", [uid])' in out


def test_python_sql_with_a_table_name_is_left_for_a_human(tmp_path):
    src = 'def a(cur, table):\n    cur.execute(f"SELECT * FROM {table}")\n'
    assert "PY_SQL_FORMAT" in rules("db.py", src)
    assert fix(tmp_path, "db.py", src) == src


def test_taint_sql_finding_is_fixed_the_same_way(tmp_path):
    src = ('from flask import request\nimport sqlite3\n\ndef h():\n    uid = request.args["id"]\n    cur = sqlite3.connect("x").cursor()\n'
           '    cur.execute(f"SELECT * FROM t WHERE id = {uid}")\n')
    assert "TAINT_SQL_INJECTION" in rules("app.py", src)
    out = fix(tmp_path, "app.py", src)
    assert 'cur.execute("SELECT * FROM t WHERE id = ?", (uid,))' in out
    assert "TAINT_SQL_INJECTION" not in rules("app.py", out)


# ---------------------------------------------------------------------------------------------------------------- Spring
def test_spring_properties_are_fixed(tmp_path):
    src = "spring.h2.console.enabled=true\nserver.error.include-stacktrace=always\nmanagement.endpoint.health.show-details=always\nserver.port=8080\n"
    assert set(rules("src/main/resources/application.properties", src)) == {"SPRING_H2_CONSOLE", "SPRING_STACKTRACE_EXPOSED", "SPRING_HEALTH_DETAILS"}
    out = fix(tmp_path, "src/main/resources/application.properties", src)
    assert out == "spring.h2.console.enabled=false\nserver.error.include-stacktrace=never\nmanagement.endpoint.health.show-details=when-authorized\nserver.port=8080\n"


def test_spring_security_config_is_reported_for_a_human(tmp_path):
    src = ("class SecurityConfig {\n  void c(HttpSecurity http) throws Exception {\n    http.csrf().disable()\n"
           "      .authorizeRequests().anyRequest().permitAll();\n  }\n}\n")
    assert {"SPRING_CSRF_DISABLED", "SPRING_PERMIT_ALL"} <= set(rules("SecurityConfig.java", src))
    assert fix(tmp_path, "SecurityConfig.java", src) == src


def test_test_files_and_comments_are_not_flagged():
    assert rules("tests/app.test.js", "rejectUnauthorized: false;\n") == []
    assert rules("a.js", "// rejectUnauthorized: false\n") == []
    assert rules("tests/x.go", "InsecureSkipVerify: true\n") == []
