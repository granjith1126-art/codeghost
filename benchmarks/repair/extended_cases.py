"""Extended behavioral Repair Oracle suite (15 additional security & reliability cases beyond baseline 23)."""

from __future__ import annotations

EXTENDED_CASES = []


def _ecase(name, rule, source, check):
    EXTENDED_CASES.append({
        "name": name,
        "rule": rule,
        "source": source.strip("\n") + "\n",
        "check": check.strip("\n") + "\n",
    })


# ---- SQL Injection (parameterization preserves queries + stops `' OR 1=1--`)
_ecase(
    "sqli_fstring",
    "PY_SQL_FORMAT",
    """import sqlite3
def find_user(conn, username):
    return conn.execute(f"SELECT id FROM users WHERE name = '{username}'").fetchall()  #@
""",
    """import sqlite3
db = sqlite3.connect(':memory:')
db.execute('CREATE TABLE users (id INT, name TEXT)')
db.execute("INSERT INTO users VALUES (1, 'alice'), (2, 'bob')")
assert find_user(db, 'alice') == [(1,)]
assert find_user(db, "' OR '1'='1") == []
""",
)

_ecase(
    "sqli_concat",
    "PY_SQL_FORMAT",
    """import sqlite3
def get_role(conn, uid):
    return conn.execute("SELECT role FROM users WHERE id = '" + uid + "'").fetchall()  #@
""",
    """import sqlite3
db = sqlite3.connect(':memory:')
db.execute('CREATE TABLE users (id TEXT, role TEXT)')
db.execute("INSERT INTO users VALUES ('7', 'user'), ('8', 'admin')")
assert get_role(db, '7') == [('user',)]
assert get_role(db, "' OR '1'='1") == []
""",
)

# ---- XSS (html.escape prevents `<script>`)
_ecase(
    "xss_response",
    "TAINT_XSS",
    """class _R:
    get = staticmethod(lambda p: (lambda f: f))
router = _R()

@router.get('/hello')
def render_greeting(request):
    name = request.args.get('name', '')
    return f"<h1>Hello {name}</h1>"  #@
""",
    """from types import SimpleNamespace
assert render_greeting(SimpleNamespace(args={'name': 'Alice'})) == '<h1>Hello Alice</h1>'
out = render_greeting(SimpleNamespace(args={'name': '<script>alert(1)</script>'}))
assert '<script>' not in out and '&lt;script&gt;' in out
""",
)

_ecase(
    "xss_mark_safe",
    "DJANGO_MARK_SAFE",
    """def mark_safe(s):
    return s

def badge(label):
    return mark_safe(label)  #@
""",
    """assert badge('ok') == 'ok'
assert '<img' not in badge('<img src=x>')
""",
)

# ---- Weak Hash & Weak Random & TLS & Debug
_ecase(
    "weak_hash_pwd",
    "PY_WEAK_HASH",
    """import hashlib
def hash_token(secret_val):
    return hashlib.md5(secret_val.encode()).hexdigest()  #@
""",
    """h = hash_token('abc')
assert len(h) == 64 and h != '900150983cd24fb0d6963f7d28e17f72'
""",
)

_ecase(
    "tls_verify_on",
    "PY_TLS_VERIFY_OFF",
    """def fetch(url, requester):
    return requester(url, verify=False)  #@
""",
    """seen = {}
def fake_req(u, **kw):
    seen.update(kw)
    return 'ok'
assert fetch('https://example.com', fake_req) == 'ok'
assert seen.get('verify') is True
""",
)

_ecase(
    "weak_random_token",
    "PY_WEAK_RANDOM",
    """import random
def reset_token():
    return ''.join(random.choice('abcdef0123456789') for _ in range(16))  #@
""",
    """import random
random.seed(0)
t1 = reset_token()
random.seed(0)
t2 = reset_token()
assert len(t1) == 16 and t1 != t2
""",
)

_ecase(
    "debug_false",
    "CONFIG_DEBUG_MODE",
    """class App:
    def run(self, host='127.0.0.1', debug=False):
        return {'host': host, 'debug': debug}

def start():
    app = App()
    return app.run(host='0.0.0.0', debug=True)  #@
""",
    """cfg = start()
assert cfg['debug'] is False
""",
)

# ---- TOCTOU mktemp -> mkstemp/NamedTemporaryFile & Path Traversal
_ecase(
    "toctou_mktemp",
    "TOCTOU_RACE_CONDITION",
    """import tempfile
def new_tmp_path():
    return tempfile.mktemp(prefix='cg_')  #@
""",
    """import os
res = new_tmp_path()
path = res[1] if isinstance(res, tuple) else res
if isinstance(res, tuple):
    os.close(res[0])
assert os.path.exists(path)
os.remove(path)
""",
)

_ecase(
    "path_traversal_basename",
    "TAINT_PATH_TRAVERSAL",
    """import os
def read_asset(request, base_dir):
    filename = request.args.get('file', '')
    with open(os.path.join(base_dir, filename), 'r', encoding='utf-8') as fh:  #@
        return fh.read()
""",
    """import tempfile, os
from types import SimpleNamespace
root = tempfile.mkdtemp()
sub = os.path.join(root, 'sub')
os.makedirs(sub)
open(os.path.join(root, 'secret.txt'), 'w').write('SECRET')
open(os.path.join(sub, 'hello.txt'), 'w').write('HELLO')
open(os.path.join(sub, 'secret.txt'), 'w').write('SAFE_LOCAL')
assert read_asset(SimpleNamespace(args={'file': 'hello.txt'}), sub) == 'HELLO'
assert read_asset(SimpleNamespace(args={'file': '../secret.txt'}), sub) != 'SECRET'
""",
)

# ---- Portable Command Injection (runs python -c on both Windows and Linux!)
_ecase(
    "cmdi_portable_py",
    "SUBPROCESS_SHELL_TRUE",
    """import subprocess, sys
def run_echo(msg):
    cmd = f"{sys.executable} -c 'print(123)' {msg}"
    return subprocess.run(f"{sys.executable} -c 'import sys;print(sys.argv[1])' {msg}", shell=True, capture_output=True, text=True).stdout.strip()  #@
""",
    """import tempfile, os, sys
assert run_echo('hello') == 'hello'
mark = tempfile.mktemp()
if os.path.exists(mark):
    os.remove(mark)
# '&' separates commands in both POSIX sh and Windows cmd.exe, so the injected second command runs on either shell.
# (The earlier payload used ';' followed by Python code, which is a shell syntax error on Linux, so the unfixed code
# "passed" there and the oracle was invalid.)
run_echo('x & "' + sys.executable + '" -c "open(r\\'' + mark + '\\', \\'w\\').write(\\'pwn\\')"')
assert not os.path.exists(mark)
""",
)

_ecase(
    "eval_dict_expr",
    "DANGEROUS_EVAL_EXEC",
    """def decode_cfg(raw):
    return eval(raw)  #@
""",
    """assert decode_cfg('{"k": [1, 2]}') == {'k': [1, 2]}
try:
    decode_cfg("__import__('os').getcwd()")
    raise AssertionError('executed arbitrary call')
except AssertionError:
    raise
except Exception:
    pass
""",
)

_ecase(
    "div_floordiv_safe",
    "UNGUARDED_DIVISION",
    """def buckets(total, count):
    return total // count  #@
""",
    """assert buckets(10, 3) == 3
assert buckets(10, 0) == 0
""",
)

_ecase(
    "mut_kwonly",
    "MUTABLE_DEFAULT_ARG",
    """def collect(val, *, out=[]):  #@
    out.append(val)
    return out
""",
    """assert collect(1) == [1] and collect(2) == [2]
""",
)

_ecase(
    "bare_except_nested",
    "BARE_EXCEPT",
    """def safe_int(val):
    try:
        return int(val.strip())
    except:  #@
        return -1
""",
    """assert safe_int(' 42 ') == 42 and safe_int('nope') == -1
import builtins
real = builtins.int
def boom(x):
    raise KeyboardInterrupt
builtins.int = boom
try:
    safe_int('1')
    raise AssertionError('swallowed KeyboardInterrupt')
except KeyboardInterrupt:
    pass
finally:
    builtins.int = real
""",
)
