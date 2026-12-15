"""Positive, negative, and look-alike tests for statement provenance, new detection rules, and FP reduction."""

from __future__ import annotations

from codeghost_core.analysis import provenance as prov
from codeghost_core.analysis.universal_scanner import detect_file_errors


def rules(name: str, text: str):
    return sorted(e.rule_id for e in detect_file_errors(name, text.encode("utf-8"))[2] if e.severity in ("error", "warning"))


def findings(name: str, text: str):
    return [e for e in detect_file_errors(name, text.encode("utf-8"))[2] if e.severity in ("error", "warning")]


# ------------------------------------------------------------------------------------------------ Shared provenance
def test_provenance_multiline_call_and_variable_chain():
    java = (
        "public class Repo {\n"
        "  void find(JdbcTemplate jdbc, String name) {\n"
        "    String sql = \"SELECT * FROM users WHERE name = '\" +\n"
        "        name + \"'\";\n"
        "    jdbc.query(\n"
        "        sql,\n"
        "        rowMapper\n"
        "    );\n"
        "  }\n"
        "}\n"
    )
    scopes = prov.extract_braced_scopes(java, "java")
    calls = prov.find_calls(java, "java", {"query"})
    assert len(calls) == 1 and calls[0].line == 5
    sc = prov.scope_for_line(scopes, calls[0].line)
    res = prov.analyze_braced_expr(calls[0].args[0], sc, calls[0].line, language="java", context_kind="sql")
    assert res.is_dynamic
    assert "sql" in res.evidence and "name" in res.params_used


def test_provenance_tracks_literal_and_numeric_casts_as_safe():
    java = (
        "public class Repo {\n"
        "  void safe(JdbcTemplate jdbc, String rawId) {\n"
        "    int id = Integer.parseInt(rawId);\n"
        "    String sql = \"SELECT * FROM users WHERE id = \" + id;\n"
        "    jdbc.query(sql, rowMapper);\n"
        "  }\n"
        "}\n"
    )
    scopes = prov.extract_braced_scopes(java, "java")
    calls = prov.find_calls(java, "java", {"query"})
    sc = prov.scope_for_line(scopes, calls[0].line)
    res = prov.analyze_braced_expr(calls[0].args[0], sc, calls[0].line, language="java", context_kind="sql")
    assert not res.is_dynamic and res.is_numeric_safe


# ------------------------------------------------------------------------------------------------ SQL injection
def test_java_spring_jdbc_hibernate_and_turbine_sqli():
    spring = (
        "import org.springframework.data.jpa.repository.Query;\n"
        "interface UserRepo {\n"
        "  @Query(\n"
        "    \"SELECT u FROM User u WHERE u.name = '\" + name + \"'\"\n"
        "  )\n"
        "  void findByName(String name);\n"
        "}\n"
    )
    assert "SPRING_QUERY_CONCAT" in rules("UserRepo.java", spring)
    assert any("dynamic" in f.message.lower() or "bound parameters" in f.message.lower() for f in findings("UserRepo.java", spring))

    turbine = (
        "import org.apache.turbine.om.peer.BasePeer;\n"
        "public class LegacyDao {\n"
        "  public void run(String user) throws Exception {\n"
        "    String q = \"SELECT * FROM acct WHERE user = '\" + user + \"'\";\n"
        "    BasePeer.executeQuery(q);\n"
        "  }\n"
        "}\n"
    )
    assert "JAVA_SQL_INJECTION" in rules("LegacyDao.java", turbine)

    # Negative: Spring @Query with named parameter is clean
    safe_spring = (
        "import org.springframework.data.jpa.repository.Query;\n"
        "interface UserRepo {\n"
        "  @Query(\"SELECT u FROM User u WHERE u.name = :name\")\n"
        "  void findByName(String name);\n"
        "}\n"
    )
    assert "SPRING_QUERY_CONCAT" not in rules("UserRepo.java", safe_spring)
    assert "JAVA_SQL_INJECTION" not in rules("UserRepo.java", safe_spring)

    # Look-alike: ThreadPoolExecutor.execute() is not SQL injection
    lookalike = (
        "public class Runner {\n"
        "  void run(ExecutorService pool, Runnable task) {\n"
        "    pool.execute(task);\n"
        "  }\n"
        "}\n"
    )
    assert "JAVA_SQL_INJECTION" not in rules("Runner.java", lookalike)


def test_go_multiline_and_pg_sql_injection_and_safe_params():
    bad = (
        'package main\nimport ("context"; "database/sql"; "fmt")\n'
        'func getUser(ctx context.Context, db *sql.DB, name string) {\n'
        '  q := fmt.Sprintf(\n'
        '    "SELECT * FROM users WHERE name = \'%s\'",\n'
        '    name,\n'
        '  )\n'
        '  db.QueryContext(\n'
        '    ctx,\n'
        '    q,\n'
        '  )\n'
        '}\n'
    )
    assert "GO_SQL_INJECTION" in rules("db.go", bad)
    msgs = [f.message for f in findings("db.go", bad) if f.rule_id == "GO_SQL_INJECTION"]
    assert any("name" in m or "fmt.Sprintf" in m for m in msgs)

    safe = (
        'package main\nimport ("context"; "database/sql"; "strconv")\n'
        'func getUser(ctx context.Context, db *sql.DB, raw string) {\n'
        '  id, _ := strconv.Atoi(raw)\n'
        '  db.QueryContext(ctx, "SELECT * FROM users WHERE id = $1", id)\n'
        '}\n'
    )
    assert "GO_SQL_INJECTION" not in rules("db.go", safe)

    multi_ret = (
        'package main\nimport ("database/sql")\n'
        'func findName(db *sql.DB, request string) (string, error) {\n'
        '  q := "SELECT name FROM users WHERE id = \'" + request + "\'"\n'
        '  _, err := db.Query(q)\n'
        '  return "", err\n'
        '}\n'
    )
    assert "GO_SQL_INJECTION" in rules("db.go", multi_ret)


def test_python_multiline_pg8000_aiopg_and_numeric_fp_guard():
    bad = (
        "def fetch(conn, name):\n"
        "    q = (\n"
        "        \"SELECT * FROM users WHERE name = '%s'\"\n"
        "        % name\n"
        "    )\n"
        "    conn.run(q)\n"
    )
    assert "PY_SQL_FORMAT" in rules("repo.py", bad)

    # Parameterized pg8000 / aiopg / psycopg calls must NEVER fire
    safe_pg = (
        "def fetch(conn, cur, user_id, name):\n"
        "    conn.run('SELECT * FROM users WHERE id = :id AND name = :n', id=user_id, n=name)\n"
        "    cur.execute('SELECT * FROM users WHERE id = %s', (user_id,))\n"
        "    cur.execute(f'SELECT * FROM users WHERE id = {int(user_id)}')\n"
    )
    assert "PY_SQL_FORMAT" not in rules("repo.py", safe_pg)
    assert "TAINT_SQL_INJECTION" not in rules("repo.py", safe_pg)


# ------------------------------------------------------------------------------------------------ XSS
def test_js_and_react_xss_and_dompurify_fp_guard():
    bad_react = "function C({ html }) { return <div dangerouslySetInnerHTML={{ __html: html }} />; }\n"
    safe_react = "function C({ html }) { return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />; }\n"
    static_react = "function C() { return <div dangerouslySetInnerHTML={{ __html: '<b>ok</b>' }} />; }\n"
    assert "JS_XSS_INNERHTML" in rules("C.tsx", bad_react)
    assert "JS_XSS_INNERHTML" not in rules("C.tsx", safe_react)
    assert "JS_XSS_INNERHTML" not in rules("C.tsx", static_react)

    bad_express = (
        "const express = require('express');\n"
        "app.get('/hello', (req, res) => {\n"
        "  const body = '<h1>' + req.query.name + '</h1>';\n"
        "  res.send(body);\n"
        "});\n"
    )
    assert "JS_REFLECTED_XSS" in rules("srv.js", bad_express)

    safe_express = (
        "const express = require('express');\n"
        "app.get('/hello', (req, res) => {\n"
        "  res.send('<h1>' + escapeHtml(req.query.name) + '</h1>');\n"
        "});\n"
    )
    assert "JS_REFLECTED_XSS" not in rules("srv.js", safe_express)


def test_python_and_java_and_go_xss():
    bad_py = (
        "import jinja2\nfrom flask import make_response\n"
        "env = jinja2.Environment(loader=jinja2.FileSystemLoader('.'))\n"
        "def view(name):\n"
        "    return make_response(f'<p>Hello {name}</p>')\n"
    )
    assert "TAINT_XSS" in rules("views.py", bad_py)

    safe_py = (
        "import html, jinja2\nfrom flask import make_response\n"
        "env = jinja2.Environment(autoescape=jinja2.select_autoescape(['html']))\n"
        "def view(name):\n"
        "    return make_response(f'<p>Hello {html.escape(name)}</p>')\n"
    )
    assert "TAINT_XSS" not in rules("views.py", safe_py)

    bad_java = (
        "class Ctrl {\n"
        "  Object greet(String user) {\n"
        "    String body = \"<h1>\" + user + \"</h1>\";\n"
        "    return ResponseEntity.ok(body);\n"
        "  }\n"
        "}\n"
    )
    assert "JAVA_XSS_RAW_HTML" in rules("Ctrl.java", bad_java)

    safe_java = (
        "class Ctrl {\n"
        "  Object greet(String user) {\n"
        "    String body = \"<h1>\" + HtmlUtils.htmlEscape(user) + \"</h1>\";\n"
        "    return ResponseEntity.ok(body);\n"
        "  }\n"
        "}\n"
    )
    assert "JAVA_XSS_RAW_HTML" not in rules("Ctrl.java", safe_java)

    bad_go = 'package main\nimport "html/template"\nfunc f(s string) template.HTML { return template.HTML(s) }\n'
    safe_go = 'package main\nimport "html/template"\nfunc f() template.HTML { return template.HTML("<b>hi</b>") }\n'
    assert "GO_UNESCAPED_HTML" in rules("v.go", bad_go)
    assert "GO_UNESCAPED_HTML" not in rules("v.go", safe_go)


# ------------------------------------------------------------------------------------------------ JWT
def test_jwt_hardcoded_secret_and_unverified_decode_across_languages():
    js_secret = "const jwt = require('jsonwebtoken');\nconst t = jwt.sign({ u: 1 }, 'super-secret-signing-key');\n"
    js_decode = "const jwt = require('jsonwebtoken');\nfunction parse(tok) { return jwt.decode(tok); }\n"
    js_exp = "const jwt = require('jsonwebtoken');\njwt.verify(tok, process.env.KEY, { ignoreExpiration: true });\n"
    js_safe = "const jwt = require('jsonwebtoken');\nconst d = jwt.verify(tok, process.env.JWT_KEY, { algorithms: ['HS256'] });\n"
    assert "SECRET_JWT" in rules("auth.js", js_secret)
    assert "super-secret-signing-key" not in " ".join(f.message for f in findings("auth.js", js_secret))
    assert "JS_JWT_NONE_ALG" in rules("auth.js", js_decode)
    assert "JS_JWT_NONE_ALG" in rules("auth.js", js_exp)
    assert not (set(rules("auth.js", js_safe)) & {"SECRET_JWT", "JS_JWT_NONE_ALG"})

    py_bad = (
        "import jwt\n"
        "SECRET = 'hardcoded-jwt-key-value'\n"
        "t = jwt.encode({'u': 1}, SECRET, algorithm='HS256')\n"
        "c = jwt.decode(t, options={'verify_signature': False})\n"
    )
    assert {"SECRET_JWT", "JS_JWT_NONE_ALG"} <= set(rules("auth.py", py_bad))
    py_safe = "import os, jwt\nd = jwt.decode(tok, os.environ['JWT_KEY'], algorithms=['RS256'])\n"
    assert not (set(rules("auth.py", py_safe)) & {"SECRET_JWT", "JS_JWT_NONE_ALG"})

    java_bad = (
        "import io.jsonwebtoken.Jwts;\n"
        "import com.auth0.jwt.algorithms.Algorithm;\n"
        "class J {\n"
        "  void f(String t) {\n"
        "    Algorithm.HMAC256(\"my-hardcoded-hmac-secret\");\n"
        "    Jwts.parser().parse(t);\n"
        "  }\n"
        "}\n"
    )
    assert {"SECRET_JWT", "JS_JWT_NONE_ALG"} <= set(rules("J.java", java_bad))


# ------------------------------------------------------------------------------------------------ Cookies & CORS
def test_cookies_and_cors_wildcard_reflection_and_allowlists():
    py_cookie_bad = "def f(resp):\n    resp.set_cookie('session_id', 'v')\n"
    py_cookie_safe = "def f(resp):\n    resp.set_cookie('session_id', 'v', secure=True, httponly=True, samesite='Lax')\n"
    assert "DJANGO_INSECURE_COOKIE" in rules("c.py", py_cookie_bad)
    assert "DJANGO_INSECURE_COOKIE" not in rules("c.py", py_cookie_safe)

    java_cors_bad = (
        "import javax.servlet.http.*;\n"
        "public class CorsFilter {\n"
        "  void doFilter(HttpServletRequest req, HttpServletResponse res) {\n"
        "    String origin = req.getHeader(\"Origin\");\n"
        "    res.setHeader(\"Access-Control-Allow-Origin\", origin);\n"
        "    res.setHeader(\"Access-Control-Allow-Credentials\", \"true\");\n"
        "  }\n"
        "}\n"
    )
    java_cors_safe = (
        "import javax.servlet.http.*;\n"
        "public class CorsFilter {\n"
        "  void doFilter(HttpServletRequest req, HttpServletResponse res) {\n"
        "    String origin = req.getHeader(\"Origin\");\n"
        "    if (ALLOWED_ORIGINS.contains(origin)) {\n"
        "      res.setHeader(\"Access-Control-Allow-Origin\", origin);\n"
        "    }\n"
        "  }\n"
        "}\n"
    )
    assert "JAVA_CORS_WILDCARD" in rules("CorsFilter.java", java_cors_bad)
    assert "JAVA_CORS_WILDCARD" not in rules("CorsFilter.java", java_cors_safe)

    js_cors_bad = "const express = require('express');\napp.use(cors({\n  origin: true,\n  credentials: true\n}));\n"
    js_cors_safe = "const express = require('express');\napp.use(cors({ origin: ['https://app.example'], credentials: true }));\n"
    assert "EXPRESS_CORS_WILDCARD" in rules("app.js", js_cors_bad)
    assert "EXPRESS_CORS_WILDCARD" not in rules("app.js", js_cors_safe)
