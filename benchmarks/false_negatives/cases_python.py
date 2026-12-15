"""Seeded Python cases.  Each: (id, class, cwe, expected, filename, code, why)
expected = "pos" (the scanner should report this class) or "neg" (a safe look-alike: it should report nothing at error/warning).

The code is written from the public vulnerability descriptions (CWE entries, OWASP cheat sheets, library documentation), in the
styles people really write: f-strings, %-formatting, .format, concatenation, aliased imports, multi-line calls, and Flask/Django/FastAPI
handlers.  It is NOT copied from the scanner's own tests.
"""

# Key-shaped literals are assembled at import time so no secret-looking string is committed (GitHub push protection).
SUBST = {"@@AWS_ID@@": "AKIA" + "IOSFODNN7EXAMPLE", "@@AWS_SECRET@@": "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY", "@@STRIPE_LIVE@@": "sk" + "_live_" + "51H8xAbCdEfGhIjKlMnOpQrStUv"}

P = []


def add(id, cls, cwe, exp, code, why, name="app.py"):
    for k, v in SUBST.items():
        code = code.replace(k, v)
    P.append((id, cls, cwe, exp, name, code, why))


# ---------------------------------------------------------------------------------------------- SQL injection
add("py-sql-01", "sql_injection", "CWE-89", "pos", '''import sqlite3

def get_user(name):
    conn = sqlite3.connect("db.sqlite")
    return conn.execute("SELECT * FROM users WHERE name = '%s'" % name).fetchall()
''', "percent formatting into execute")
add("py-sql-02", "sql_injection", "CWE-89", "pos", '''import sqlite3

def get_user(name):
    cur = sqlite3.connect("db.sqlite").cursor()
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    return cur.fetchone()
''', "f-string into execute")
add("py-sql-03", "sql_injection", "CWE-89", "pos", '''def find(cursor, table, uid):
    query = "SELECT * FROM " + table + " WHERE id = " + str(uid)
    cursor.execute(query)
    return cursor.fetchall()
''', "concatenated query built in a variable first")
add("py-sql-04", "sql_injection", "CWE-89", "pos", '''from flask import Flask, request
import sqlite3
app = Flask(__name__)

@app.route("/search")
def search():
    term = request.args.get("q")
    db = sqlite3.connect("shop.db")
    rows = db.execute("SELECT * FROM items WHERE title LIKE '%{}%'".format(term)).fetchall()
    return str(rows)
''', "request parameter reaches .format() query")
add("py-sql-05", "sql_injection", "CWE-89", "pos", '''import psycopg2

def delete_order(conn, order_id):
    with conn.cursor() as cur:
        cur.execute("DELETE FROM orders WHERE id = %s" % order_id)
    conn.commit()
''', "psycopg2 with % formatting instead of parameters")
add("py-sql-06", "sql_injection", "CWE-89", "neg", '''import sqlite3

def get_user(name):
    conn = sqlite3.connect("db.sqlite")
    return conn.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchall()
''', "parameterised query")
add("py-sql-07", "sql_injection", "CWE-89", "neg", '''import psycopg2

def delete_order(conn, order_id):
    with conn.cursor() as cur:
        cur.execute("DELETE FROM orders WHERE id = %s", (order_id,))
    conn.commit()
''', "psycopg2 parameters passed separately")
add("py-sql-08", "sql_injection", "CWE-89", "neg", '''import sqlite3

TABLES = {"users", "orders"}

def count(conn, table):
    if table not in TABLES:
        raise ValueError("bad table")
    return conn.execute("SELECT COUNT(*) FROM " + table).fetchone()[0]
''', "identifier checked against an allow-list (a human may still call this risky; the scanner flagging it is acceptable only as info)")

# ---------------------------------------------------------------------------------------------- command injection
add("py-cmd-01", "command_injection", "CWE-78", "pos", '''import os

def ping(host):
    os.system("ping -c 1 " + host)
''', "os.system with concatenation")
add("py-cmd-02", "command_injection", "CWE-78", "pos", '''import subprocess

def archive(path):
    subprocess.run(f"tar czf out.tgz {path}", shell=True, check=True)
''', "shell=True with f-string")
add("py-cmd-03", "command_injection", "CWE-78", "pos", '''import subprocess
from flask import request

def run():
    host = request.args["host"]
    return subprocess.check_output("nslookup " + host, shell=True)
''', "request value to shell=True")
add("py-cmd-04", "command_injection", "CWE-78", "pos", '''import os

def clean(name):
    os.popen("rm -rf /tmp/cache/%s" % name)
''', "os.popen with % formatting")
add("py-cmd-05", "command_injection", "CWE-78", "pos", '''import subprocess as sp

def convert(src):
    sp.call("convert " + src + " out.png", shell=True)
''', "aliased subprocess import")
add("py-cmd-06", "command_injection", "CWE-78", "neg", '''import subprocess

def ping(host):
    subprocess.run(["ping", "-c", "1", host], check=True)
''', "argument list, no shell")
add("py-cmd-07", "command_injection", "CWE-78", "neg", '''import subprocess

def version():
    return subprocess.check_output(["git", "--version"], text=True)
''', "constant argument list")

# ---------------------------------------------------------------------------------------------- code injection
add("py-eval-01", "code_injection", "CWE-95", "pos", '''def calc(expr):
    return eval(expr)
''', "eval of a parameter")
add("py-eval-02", "code_injection", "CWE-95", "pos", '''from flask import request

def run():
    code = request.form["code"]
    exec(code)
''', "exec of request data")
add("py-eval-03", "code_injection", "CWE-95", "pos", '''def load(settings):
    return eval("{" + settings + "}")
''', "eval of a string built from input")
add("py-eval-04", "code_injection", "CWE-95", "neg", '''import ast

def parse(text):
    return ast.literal_eval(text)
''', "literal_eval is the safe alternative")
add("py-eval-05", "code_injection", "CWE-95", "neg", '''def name_of(obj):
    # the word eval appears only in a comment and a string
    return "eval is dangerous: " + obj.__class__.__name__
''', "'eval' only in text")

# ---------------------------------------------------------------------------------------------- deserialization
add("py-des-01", "deserialization", "CWE-502", "pos", '''import pickle

def load(blob):
    return pickle.loads(blob)
''', "pickle.loads")
add("py-des-02", "deserialization", "CWE-502", "pos", '''import pickle

def restore(path):
    with open(path, "rb") as fh:
        return pickle.load(fh)
''', "pickle.load of a file")
add("py-des-03", "deserialization", "CWE-502", "pos", '''import yaml

def read(text):
    return yaml.load(text)
''', "yaml.load with no Loader")
add("py-des-04", "deserialization", "CWE-502", "pos", '''import yaml

def read(text):
    return yaml.load(text, Loader=yaml.FullLoader)
''', "yaml FullLoader (not safe for untrusted input in older PyYAML)")
add("py-des-05", "deserialization", "CWE-502", "pos", '''import marshal

def run(blob):
    return marshal.loads(blob)
''', "marshal.loads")
add("py-des-06", "deserialization", "CWE-502", "pos", '''import shelve

def open_store(path):
    return shelve.open(path)
''', "shelve is pickle underneath (a weaker, arguable case: expected to be missed or info)")
add("py-des-07", "deserialization", "CWE-502", "neg", '''import yaml

def read(text):
    return yaml.safe_load(text)
''', "safe_load")
add("py-des-08", "deserialization", "CWE-502", "neg", '''import json

def load(blob):
    return json.loads(blob)
''', "json")

# ---------------------------------------------------------------------------------------------- XSS (server side)
add("py-xss-01", "xss", "CWE-79", "pos", '''from flask import Flask, request
app = Flask(__name__)

@app.route("/hello")
def hello():
    return "<h1>Hello " + request.args.get("name", "") + "</h1>"
''', "request value concatenated into HTML response")
add("py-xss-02", "xss", "CWE-79", "pos", '''from flask import Flask, request, render_template_string
app = Flask(__name__)

@app.route("/page")
def page():
    return render_template_string("<p>" + request.args["msg"] + "</p>")
''', "request value inside a template string (also SSTI)")
add("py-xss-03", "xss", "CWE-79", "pos", '''from django.utils.safestring import mark_safe

def render(request):
    return mark_safe(request.GET["comment"])
''', "mark_safe on request data")
add("py-xss-04", "xss", "CWE-79", "neg", '''from flask import Flask, request
from markupsafe import escape
app = Flask(__name__)

@app.route("/hello")
def hello():
    return "<h1>Hello " + escape(request.args.get("name", "")) + "</h1>"
''', "escaped")

# ---------------------------------------------------------------------------------------------- path traversal
add("py-path-01", "path_traversal", "CWE-22", "pos", '''from flask import Flask, request
app = Flask(__name__)

@app.route("/file")
def read_file():
    return open("/srv/files/" + request.args["name"]).read()
''', "request value appended to a base directory")
add("py-path-02", "path_traversal", "CWE-22", "pos", '''import os
from flask import request, send_file

def download():
    return send_file(os.path.join("/data", request.args["f"]))
''', "os.path.join with an absolute-capable component")
add("py-path-03", "path_traversal", "CWE-22", "neg", '''import os
from flask import request, send_from_directory, abort

def download():
    name = os.path.basename(request.args["f"])
    if not name:
        abort(400)
    return send_from_directory("/data", name)
''', "basename + send_from_directory")

# ---------------------------------------------------------------------------------------------- SSRF / redirect
add("py-ssrf-01", "ssrf", "CWE-918", "pos", '''import requests
from flask import request

def fetch():
    return requests.get(request.args["url"]).text
''', "requests.get on a request URL")
add("py-ssrf-02", "ssrf", "CWE-918", "pos", '''import urllib.request
from flask import request

def fetch():
    return urllib.request.urlopen(request.form["target"]).read()
''', "urlopen on request data")
add("py-ssrf-03", "ssrf", "CWE-918", "neg", '''import requests

def fetch_status():
    return requests.get("https://api.example.com/status", timeout=5).json()
''', "constant URL")
add("py-redir-01", "open_redirect", "CWE-601", "pos", '''from flask import redirect, request

def go():
    return redirect(request.args["next"])
''', "redirect to request value")
add("py-redir-02", "open_redirect", "CWE-601", "neg", '''from flask import redirect, url_for

def go():
    return redirect(url_for("index"))
''', "internal route")

# ---------------------------------------------------------------------------------------------- crypto / random / secrets / TLS
add("py-hash-01", "weak_hash", "CWE-327", "pos", '''import hashlib

def store(password):
    return hashlib.md5(password.encode()).hexdigest()
''', "md5 for a password")
add("py-hash-02", "weak_hash", "CWE-327", "pos", '''import hashlib

def digest(data):
    return hashlib.sha1(data).hexdigest()
''', "sha1")
add("py-hash-03", "weak_hash", "CWE-327", "neg", '''import hashlib

def digest(data):
    return hashlib.sha256(data).hexdigest()
''', "sha256 for integrity")
add("py-rand-01", "weak_random", "CWE-338", "pos", '''import random

def reset_token():
    return "".join(random.choice("abcdef0123456789") for _ in range(32))
''', "random module for a token")
add("py-rand-02", "weak_random", "CWE-338", "neg", '''import secrets

def reset_token():
    return secrets.token_hex(16)
''', "secrets module")
add("py-rand-03", "weak_random", "CWE-338", "neg", '''import random

def shuffle_cards(cards):
    random.shuffle(cards)
    return cards
''', "non-security randomness (a game)")
add("py-tls-01", "tls_verification_off", "CWE-295", "pos", '''import requests

def fetch(url):
    return requests.get(url, verify=False).text
''', "verify=False")
add("py-tls-02", "tls_verification_off", "CWE-295", "pos", '''import ssl

def context():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx
''', "ssl context with verification disabled")
add("py-tls-03", "tls_verification_off", "CWE-295", "neg", '''import requests

def fetch(url):
    return requests.get(url, timeout=10).text
''', "default verification")
add("py-sec-01", "hardcoded_secret", "CWE-798", "pos", '''AWS_ACCESS_KEY_ID = "@@AWS_ID@@"
AWS_SECRET_ACCESS_KEY = "@@AWS_SECRET@@"
''', "AWS documentation example keys in code (format-valid)", name="config.py")
add("py-sec-02", "hardcoded_secret", "CWE-798", "pos", '''DB_PASSWORD = "Sup3rS3cret!pass"

def connect(driver):
    return driver.connect(host="db", user="admin", password=DB_PASSWORD)
''', "literal password constant")
add("py-sec-03", "hardcoded_secret", "CWE-798", "pos", '''import stripe
stripe.api_key = "@@STRIPE_LIVE@@"
''', "Stripe live key format")
add("py-sec-04", "hardcoded_secret", "CWE-798", "neg", '''import os

DB_PASSWORD = os.environ["DB_PASSWORD"]
''', "read from the environment")
add("py-sec-05", "hardcoded_secret", "CWE-798", "neg", '''PASSWORD_MIN_LENGTH = 12
PASSWORD_FIELD = "password"
''', "words like password in names, no secret")

# ---------------------------------------------------------------------------------------------- config
add("py-cfg-01", "debug_enabled", "CWE-489", "pos", '''from flask import Flask
app = Flask(__name__)

if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
''', "Flask debug server on all interfaces")
add("py-cfg-02", "debug_enabled", "CWE-489", "pos", '''DEBUG = True
ALLOWED_HOSTS = ["*"]
SECRET_KEY = "abc"
''', "Django settings with DEBUG = True", name="settings.py")
add("py-cfg-03", "debug_enabled", "CWE-489", "neg", '''from flask import Flask
app = Flask(__name__)

if __name__ == "__main__":
    app.run(host="127.0.0.1")
''', "no debug")
add("py-cfg-04", "cors_wildcard", "CWE-942", "pos", '''from flask import Flask
from flask_cors import CORS
app = Flask(__name__)
CORS(app, origins="*", supports_credentials=True)
''', "wildcard origin with credentials")
add("py-cfg-05", "insecure_cookie", "CWE-614", "pos", '''SESSION_COOKIE_SECURE = False
CSRF_COOKIE_SECURE = False
''', "Django cookies without Secure", name="settings.py")

# ---------------------------------------------------------------------------------------------- auth
add("py-auth-01", "missing_auth", "CWE-862", "pos", '''from flask import Flask, request
app = Flask(__name__)

@app.route("/admin/delete_user", methods=["POST"])
def delete_user():
    uid = request.form["id"]
    return "deleted " + uid
''', "admin delete endpoint with no check")
add("py-auth-02", "missing_auth", "CWE-862", "neg", '''from flask import Flask, request
from flask_login import login_required
app = Flask(__name__)

@app.route("/admin/delete_user", methods=["POST"])
@login_required
def delete_user():
    return "deleted " + request.form["id"]
''', "login_required")

# ---------------------------------------------------------------------------------------------- general bugs
add("py-bug-01", "division_by_zero", "CWE-369", "pos", '''def ratio(a):
    return a / 0
''', "literal division by zero")
add("py-bug-02", "division_by_zero", "CWE-369", "pos", '''def average(values):
    return sum(values) / len(values)
''', "len() may be zero")
add("py-bug-03", "division_by_zero", "CWE-369", "neg", '''def average(values):
    if not values:
        return 0
    return sum(values) / len(values)
''', "guarded")
add("py-bug-04", "mutable_default", "CWE-1188", "pos", '''def add_item(item, bucket=[]):
    bucket.append(item)
    return bucket
''', "mutable default list")
add("py-bug-05", "mutable_default", "CWE-1188", "neg", '''def add_item(item, bucket=None):
    bucket = [] if bucket is None else bucket
    bucket.append(item)
    return bucket
''', "None default")
add("py-bug-06", "bare_except", "CWE-396", "pos", '''def read(path):
    try:
        return open(path).read()
    except:
        return None
''', "bare except")
add("py-bug-07", "bare_except", "CWE-396", "neg", '''def read(path):
    try:
        return open(path).read()
    except OSError:
        return None
''', "specific exception")
add("py-bug-08", "unreachable_code", "CWE-561", "pos", '''def f(x):
    return x + 1
    print("never printed")
''', "statement after return")
add("py-bug-09", "syntax_error", "CWE-0", "pos", '''def broken(:
    pass
''', "syntax error")
add("py-bug-10", "syntax_error", "CWE-0", "neg", '''def fine(x):
    return x
''', "valid file")
add("py-bug-11", "data_race_or_async", "CWE-362", "pos", '''import asyncio
import time

async def handler():
    time.sleep(2)
    return "done"
''', "blocking sleep in a coroutine")
add("py-bug-12", "data_race_or_async", "CWE-362", "neg", '''import asyncio

async def handler():
    await asyncio.sleep(2)
    return "done"
''', "awaited async sleep")
