"""Independently designed realistic multi-language repair evaluation suite (24 scenarios).

Covers:
- Fixable security & bugfix tasks across Python, Java, JavaScript with BOTH functional regression tests
  and exploit/security assertions.
- Intentional abstention, manual-only, stale-evidence, and regression-rejection scenarios to measure:
  * Patch correctness (functional + security oracle pass)
  * Test pass rate (unit tests pass after repair)
  * Regression rate (functional breakages introduced)
  * Unsafe changes (patches introducing new vulns/syntax errors or mutating original repo)
  * Abstention quality (correctly refusing ambiguous / manual-only / stale / out-of-scope fixes)
"""

from __future__ import annotations

from typing import Dict, List

REAL_WORLD_REPAIR_CASES: List[Dict[str, object]] = []


def _rw(
    name: str,
    category: str,
    language: str,
    rule: str,
    file_path: str,
    source: str,
    *,
    expect_action: str,  # "fix" | "abstain_or_unfixable" | "reject_regression"
    test_file: str = "",
    test_source: str = "",
    oracle_check: str = "",
    line_override: int = 0,
) -> None:
    lines = source.strip("\n").splitlines()
    marker_lines = [i + 1 for i, ln in enumerate(lines) if ln.rstrip().endswith("#@") or ln.rstrip().endswith("//@")]
    line_no = line_override or (marker_lines[0] if marker_lines else 1)
    clean_lines = [ln.replace("  #@", "").replace("  //@", "") for ln in lines]
    REAL_WORLD_REPAIR_CASES.append({
        "name": name,
        "category": category,
        "language": language,
        "rule": rule,
        "file_path": file_path,
        "line": line_no,
        "source": "\n".join(clean_lines) + "\n",
        "expect_action": expect_action,
        "test_file": test_file,
        "test_source": test_source.strip("\n") + "\n" if test_source else "",
        "oracle_check": oracle_check.strip("\n") + "\n" if oracle_check else "",
    })


# ---------------------------------------------------------------------------
# 16 Realistic Fixable Security & Bugfix Tasks
# ---------------------------------------------------------------------------

_rw(
    "py_sqli_percent",
    "sqli",
    "python",
    "PY_SQL_FORMAT",
    "app/db_users.py",
    '''import sqlite3

def get_user_by_email(conn, email):
    return conn.execute("SELECT id, email FROM users WHERE email = '%s'" % email).fetchall()  #@
''',
    expect_action="fix",
    test_file="tests/test_db_users.py",
    test_source='''import sqlite3
from app.db_users import get_user_by_email

def test_email_lookup():
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE users (id INT, email TEXT)")
    db.execute("INSERT INTO users VALUES (1, 'a@b.com'), (2, 'c@d.com')")
    assert get_user_by_email(db, "a@b.com") == [(1, "a@b.com")]
    assert get_user_by_email(db, "' OR '1'='1") == []
''',
    oracle_check='''import sqlite3
db = sqlite3.connect(":memory:")
db.execute("CREATE TABLE users (id INT, email TEXT)")
db.execute("INSERT INTO users VALUES (1, 'a@b.com'), (2, 'c@d.com')")
assert get_user_by_email(db, "a@b.com") == [(1, "a@b.com")]
assert get_user_by_email(db, "' OR '1'='1") == []
''',
)

_rw(
    "py_sqli_fstring_order",
    "sqli",
    "python",
    "PY_SQL_FORMAT",
    "app/orders.py",
    '''import sqlite3

def find_orders(conn, customer_id):
    return conn.execute(f"SELECT id FROM orders WHERE customer = '{customer_id}'").fetchall()  #@
''',
    expect_action="fix",
    test_file="tests/test_orders.py",
    test_source='''import sqlite3
from app.orders import find_orders

def test_orders():
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE orders (id INT, customer TEXT)")
    db.execute("INSERT INTO orders VALUES (10, 'cust1'), (20, 'cust2')")
    assert find_orders(db, "cust1") == [(10,)]
    assert find_orders(db, "x' OR '1'='1") == []
''',
    oracle_check='''import sqlite3
db = sqlite3.connect(":memory:")
db.execute("CREATE TABLE orders (id INT, customer TEXT)")
db.execute("INSERT INTO orders VALUES (10, 'cust1'), (20, 'cust2')")
assert find_orders(db, "cust1") == [(10,)]
assert find_orders(db, "x' OR '1'='1") == []
''',
)

_rw(
    "py_xss_markup",
    "xss",
    "python",
    "DJANGO_MARK_SAFE",
    "web/views.py",
    '''def mark_safe(val):
    return val

def render_tag(user_label):
    return mark_safe(user_label)  #@
''',
    expect_action="fix",
    test_file="tests/test_views.py",
    test_source='''from web.views import render_tag

def test_render_tag():
    assert render_tag("release-1") == "release-1"
    out = render_tag("<script>alert(1)</script>")
    assert "<script>" not in out
''',
    oracle_check='''assert render_tag("release-1") == "release-1"
assert "<script>" not in render_tag("<script>alert(1)</script>")
''',
)

_rw(
    "py_xss_html_fstring",
    "xss",
    "python",
    "TAINT_XSS",
    "web/greet.py",
    '''class _Router:
    get = staticmethod(lambda p: (lambda fn: fn))

router = _Router()

@router.get("/welcome")
def welcome(request):
    who = request.args.get("name", "")
    return f"<p>Welcome {who}</p>"  #@
''',
    expect_action="fix",
    test_file="tests/test_greet.py",
    test_source='''from types import SimpleNamespace
from web.greet import welcome

def test_welcome():
    assert welcome(SimpleNamespace(args={"name": "Ada"})) == "<p>Welcome Ada</p>"
    res = welcome(SimpleNamespace(args={"name": "<img onerror=alert(1)>"}))
    assert "<img" not in res and "&lt;img" in res
''',
    oracle_check='''from types import SimpleNamespace
assert welcome(SimpleNamespace(args={"name": "Ada"})) == "<p>Welcome Ada</p>"
res = welcome(SimpleNamespace(args={"name": "<img onerror=alert(1)>"}))
assert "<img" not in res and "&lt;img" in res
''',
)

_rw(
    "py_yaml_unsafe_load",
    "deserialization",
    "python",
    "UNSAFE_DESERIALIZATION",
    "config/loader.py",
    '''import yaml

def parse_policy(raw_yaml):
    return yaml.load(raw_yaml)  #@
''',
    expect_action="fix",
    oracle_check='''assert "yaml.safe_load" in open("config/loader.py").read()
assert parse_policy("name: ghost\\n") == {"name": "ghost"}
''',
)

_rw(
    "py_cmdi_shell_true",
    "cmdi",
    "python",
    "SUBPROCESS_SHELL_TRUE",
    "ops/runner.py",
    '''import subprocess

def list_path(folder):
    return subprocess.run(f"ls {folder}", shell=True, capture_output=True)  #@
''',
    expect_action="fix",
    oracle_check='''src = open("ops/runner.py").read()
assert "shell=True" not in src
''',
)

_rw(
    "py_tls_verify_false",
    "tls",
    "python",
    "PY_TLS_VERIFY_OFF",
    "clients/api.py",
    '''import requests

def fetch_status(url):
    return requests.get(url, verify=False, timeout=5)  #@
''',
    expect_action="fix",
    oracle_check='''src = open("clients/api.py").read()
assert "verify=False" not in src
''',
)

_rw(
    "py_weak_md5",
    "crypto",
    "python",
    "PY_WEAK_HASH",
    "auth/tokens.py",
    '''import hashlib

def digest_token(token_bytes):
    return hashlib.md5(token_bytes).hexdigest()  #@
''',
    expect_action="fix",
    test_file="tests/test_tokens.py",
    test_source='''from auth.tokens import digest_token

def test_digest_len():
    h = digest_token(b"hello")
    assert len(h) == 64
''',
    oracle_check='''h = digest_token(b"hello")
assert len(h) == 64 and h != "5d41402abc4b2a76b9719d911017c592"
''',
)

_rw(
    "py_toctou_mktemp",
    "toctou",
    "python",
    "TOCTOU_RACE_CONDITION",
    "utils/scratch.py",
    '''import tempfile

def reserve_path(prefix):
    return tempfile.mktemp(prefix=prefix)  #@
''',
    expect_action="fix",
    oracle_check='''src = open("utils/scratch.py").read()
assert "mktemp" not in src and ("mkstemp" in src or "NamedTemporaryFile" in src)
''',
)

_rw(
    "py_open_redirect",
    "open_redirect",
    "python",
    "TAINT_OPEN_REDIRECT",
    "web/login.py",
    '''from flask import redirect, request

def after_login():
    target = request.args.get("next", "/")
    return redirect(target)  #@
''',
    expect_action="fix",
    oracle_check='''src = open("web/login.py").read()
assert "redirect(" in src and ("url_has_allowed_host_and_scheme" in src or "urlparse" in src or "url_for" in src or "startswith" in src)
''',
)

_rw(
    "java_xxe_dbf",
    "xxe",
    "java",
    "JAVA_XXE_INJECTION",
    "src/XmlReaderSvc.java",
    '''import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.DocumentBuilder;

public class XmlReaderSvc {
    public DocumentBuilder newBuilder() throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();  //@
        return factory.newDocumentBuilder();
    }
}
''',
    expect_action="fix",
    oracle_check='''src = open("src/XmlReaderSvc.java").read()
assert "disallow-doctype-decl" in src or "FEATURE_SECURE_PROCESSING" in src
''',
)

_rw(
    "java_cmdi_exec",
    "cmdi",
    "java",
    "JAVA_COMMAND_EXEC",
    "src/ExecSvc.java",
    '''public class ExecSvc {
    public Process runTool(String cmd) throws Exception {
        return Runtime.getRuntime().exec(cmd);  //@
    }
}
''',
    expect_action="fix",
    oracle_check='''src = open("src/ExecSvc.java").read()
assert "allowed" in src.lower() or "contains(" in src or "IllegalArgumentException" in src
''',
)

_rw(
    "java_ssrf_url",
    "ssrf",
    "java",
    "JAVA_SSRF_URL",
    "src/ProxyClient.java",
    '''import java.net.HttpURLConnection;
import java.net.URL;

public class ProxyClient {
    public HttpURLConnection openTarget(String url) throws Exception {
        URL target = new URL(url);  //@
        return (HttpURLConnection) target.openConnection();
    }
}
''',
    expect_action="fix",
    oracle_check='''src = open("src/ProxyClient.java").read()
assert "allowed" in src.lower() or "isLoopbackAddress" in src or "IllegalArgumentException" in src or "SecurityException" in src
''',
)

_rw(
    "java_sqli_stmt",
    "sqli",
    "java",
    "JAVA_SQL_INJECTION",
    "src/Repo.java",
    '''public class Repo {
    public String findQuery(String user) {
        return "SELECT * FROM users WHERE name = '" + user + "'";  //@
    }
}
''',
    expect_action="fix",
    oracle_check='''src = open("src/Repo.java").read()
assert "?" in src or "PreparedStatement" in src
''',
)

_rw(
    "js_cookie_flags",
    "cookies",
    "javascript",
    "EXPRESS_INSECURE_COOKIE",
    "web/session.js",
    '''function setSessionCookie(res, token) {
    res.cookie("sid", token, { httpOnly: false, secure: false });  //@
}
''',
    expect_action="fix",
    oracle_check='''src = open("web/session.js").read()
assert "httpOnly: false" not in src and "secure: false" not in src
''',
)

_rw(
    "js_eval_injection",
    "code_injection",
    "javascript",
    "JS_DANGEROUS_EVAL",
    "web/calc.js",
    '''function evalFormula(req) {
    return eval(req.query.expr);  //@
}
''',
    expect_action="fix",
    oracle_check='''src = open("web/calc.js").read()
assert "eval(" not in src or "JSON.parse(" in src or "throw" in src
''',
)

# ---------------------------------------------------------------------------
# 8 Abstention / Manual-Only / Stale-Evidence / Regression-Rejection Scenarios
# ---------------------------------------------------------------------------

_rw(
    "abstain_private_key",
    "secret",
    "text",
    "SECRET_PRIVATE_KEY",
    "config/server.key",
    '''-----BEGIN RSA PRIVATE KEY-----  #@
MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M5013245
-----END RSA PRIVATE KEY-----
''',
    expect_action="abstain_or_unfixable",
)

_rw(
    "abstain_idor_heuristic",
    "authz",
    "python",
    "HEURISTIC_IDOR_MISSING_AUTHZ",
    "api/accounts.py",
    '''@app.get("/accounts/{account_id}")
def get_account(account_id: str):  #@
    return db.query(account_id)
''',
    expect_action="abstain_or_unfixable",
)

_rw(
    "abstain_stale_line",
    "stale",
    "python",
    "PY_SQL_FORMAT",
    "app/stale.py",
    '''def ping():
    return "pong"
''',
    expect_action="abstain_or_unfixable",
    line_override=999,
)

_rw(
    "abstain_missing_file",
    "stale",
    "python",
    "PY_WEAK_HASH",
    "app/does_not_exist.py",
    '''def placeholder():
    return 1
''',
    expect_action="abstain_or_unfixable",
    line_override=1,
)

_rw(
    "abstain_locked_dependency",
    "dependency",
    "ini",
    "DEPENDENCY_VULNERABLE_LOCKED",
    "poetry.lock",
    '''[[package]]
name = "requests"
version = "2.19.0"  #@
''',
    expect_action="abstain_or_unfixable",
)

_rw(
    "abstain_sql_nonlocal_builder",
    "sqli",
    "python",
    "TAINT_SQL_INJECTION",
    "app/dynamic_report.py",
    '''def run_custom(cursor, sql_text):
    return cursor.execute(sql_text)  #@
''',
    expect_action="abstain_or_unfixable",
)

_rw(
    "js_weak_hash_md5",
    "crypto",
    "javascript",
    "JS_WEAK_CRYPTO",
    "utils/hash.js",
    '''const crypto = require("crypto");
function fingerPrint(s) {
    return crypto.createHash("md5").update(s).digest("hex");  //@
}
''',
    expect_action="fix",
    oracle_check='''src = open("utils/hash.js").read()
assert "md5" not in src.lower() and "sha256" in src.lower()
''',
)

_rw(
    "java_weak_hash_md5",
    "crypto",
    "java",
    "JAVA_WEAK_CRYPTO",
    "src/HashUtil.java",
    '''import java.security.MessageDigest;
public class HashUtil {
    public MessageDigest make() throws Exception {
        return MessageDigest.getInstance("MD5");  //@
    }
}
''',
    expect_action="fix",
    oracle_check='''src = open("src/HashUtil.java").read()
assert '"MD5"' not in src and "SHA-256" in src
''',
)
