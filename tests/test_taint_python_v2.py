"""Python taint v2: sink-specific sanitizers, guards, new sources and sinks, value flow and cross-file summaries.

These are synthetic regression tests (written for this change). They are not benchmark results.
"""
import ast
import textwrap

from codeghost_core.analysis.taint import find_project_taint_flows, find_taint_flows, find_taint_flows_with_safety


def flows(code):
    return [(f.line, f.rule_id) for f in find_taint_flows(ast.parse(textwrap.dedent(code)))]


def rules(code):
    return {r for _, r in flows(code)}


FLASK = "import os, subprocess, sqlite3, shlex, html, requests\nfrom flask import Flask, request, redirect, send_file\napp = Flask(__name__)\n"


# ---------------------------------------------------------------- SQL injection
def test_sql_built_with_format_concat_and_percent_is_flagged_but_parameters_are_not():
    code = FLASK + '''
@app.route("/u")
def users():
    db = sqlite3.connect("a.db")
    name = request.args.get("name")
    db.execute("SELECT * FROM u WHERE name = '%s'" % name)
    db.execute("SELECT * FROM u WHERE name = '" + name + "'")
    db.execute("SELECT * FROM u WHERE name = '{}'".format(name))
    db.execute("SELECT * FROM u WHERE name = ?", (name,))
    db.execute("SELECT * FROM u WHERE name = %(n)s", {"n": name})
'''
    assert flows(code) == [(9, "TAINT_SQL_INJECTION"), (10, "TAINT_SQL_INJECTION"), (11, "TAINT_SQL_INJECTION")]


def test_sqlalchemy_text_django_raw_and_pandas_are_sql_sinks():
    code = '''
from sqlalchemy import text
import pandas as pd
from flask import request
def view(engine, Model):
    q = request.args["q"]
    engine.execute(text("select * from t where a = " + q))
    Model.objects.raw("select * from t where a = %s" % q)
    pd.read_sql("select * from t where a = " + q, engine)
'''
    assert rules(code) == {"TAINT_SQL_INJECTION"} and len(flows(code)) == 3


def test_shell_quoting_does_not_make_a_value_safe_for_sql():
    code = FLASK + '''
@app.route("/u")
def users():
    db = sqlite3.connect("a.db")
    q = shlex.quote(request.args["q"])
    db.execute("SELECT * FROM t WHERE a = " + q)
    os.system("grep " + q)
'''
    assert flows(code) == [(9, "TAINT_SQL_INJECTION")]


# ---------------------------------------------------------------- command injection
def test_command_injection_through_shell_and_through_the_program_name():
    code = FLASK + '''
@app.route("/c")
def run():
    host = request.form["host"]
    subprocess.run(f"ping -c 1 {host}", shell=True)
    subprocess.run(["ping", "-c", "1", host])
    subprocess.run([host, "--version"])
    subprocess.run(shlex.split(host))
    subprocess.run(["sh", "-c", "echo " + host])
'''
    assert flows(code) == [(8, "TAINT_COMMAND_INJECTION"), (10, "TAINT_COMMAND_INJECTION"),
                           (11, "TAINT_COMMAND_INJECTION"), (12, "TAINT_COMMAND_INJECTION")]


def test_argument_list_built_with_appends_keeps_track_of_each_element():
    code = FLASK + '''
@app.route("/c")
def run():
    name = request.args["n"]
    args = []
    args.append("echo")
    args.append(name)
    subprocess.run(args)
    sh = []
    sh.append("sh")
    sh.append("-c")
    sh.append("echo " + name)
    subprocess.run(sh)
'''
    assert flows(code) == [(16, "TAINT_COMMAND_INJECTION")]


# ---------------------------------------------------------------- path traversal
def test_path_traversal_sinks_and_the_containment_check_that_stops_them():
    code = FLASK + '''
import codecs, pathlib
BASE = pathlib.Path("/srv/files")
@app.route("/f")
def read():
    name = request.args["f"]
    codecs.open(os.path.join("/srv/files", name), "r", "utf-8")
    (BASE / name).read_text()
    p = (BASE / name).resolve()
    if not str(p).startswith(str(BASE)):
        return "no", 403
    return p.read_text()
'''
    assert flows(code) == [(10, "TAINT_PATH_TRAVERSAL"), (11, "TAINT_PATH_TRAVERSAL")]


def test_realpath_commonpath_check_and_dotdot_rejection_are_guards():
    code = FLASK + '''
@app.route("/a")
def a():
    name = request.args["f"]
    full = os.path.realpath(os.path.join("/srv", name))
    if os.path.commonpath(["/srv", full]) != "/srv":
        raise ValueError("outside")
    return open(full).read()

@app.route("/b")
def b():
    name = request.args["f"]
    if ".." in name:
        abort(400)
    return open("/srv/" + name).read()

@app.route("/c")
def c():
    name = request.args["f"]
    return send_file(os.path.basename(name))
'''
    assert flows(code) == []


def test_basename_makes_a_value_safe_for_paths_only():
    code = FLASK + '''
@app.route("/a")
def a():
    name = os.path.basename(request.args["f"])
    open(name)
    os.system("cat " + name)
'''
    assert flows(code) == [(9, "TAINT_COMMAND_INJECTION")]


# ---------------------------------------------------------------- SSRF
def test_ssrf_through_module_functions_and_session_objects():
    code = FLASK + '''
import httpx, socket
@app.route("/p")
def proxy():
    url = request.args["url"]
    requests.get(url)
    s = requests.Session()
    s.post(url, data={})
    with httpx.Client() as c:
        c.get(url)
    sock = socket.socket()
    sock.connect((url, 80))
    requests.get("https://api.example.com/v1/" + url)
'''
    assert flows(code) == [(9, "TAINT_SSRF"), (11, "TAINT_SSRF"), (13, "TAINT_SSRF"), (15, "TAINT_SSRF")]


def test_host_allowlist_on_the_parsed_url_guards_ssrf():
    code = FLASK + '''
from urllib.parse import urlparse
ALLOWED = {"api.example.com"}
@app.route("/p")
def proxy():
    url = request.args["url"]
    u = urlparse(url)
    if u.hostname not in ALLOWED or u.scheme != "https":
        abort(400)
    return requests.get(url).text
'''
    assert flows(code) == []


# ---------------------------------------------------------------- sources
def test_django_view_url_parameters_tornado_and_twisted_requests_are_sources():
    code = '''
import os
from django.http import HttpResponse
def detail(request, slug):
    os.system("ls " + slug)

class H(tornado.web.RequestHandler):
    def get(self):
        os.system("ls " + self.get_argument("d"))

def render_GET(req):
    os.system("ls " + req.args[b"d"][0].decode())

def helper(slug):
    os.system("ls " + slug)
'''
    assert flows(code) == [(5, "TAINT_COMMAND_INJECTION"), (9, "TAINT_COMMAND_INJECTION"), (12, "TAINT_COMMAND_INJECTION")]
    # without Django in the module, (request, base_dir) is an ordinary helper: base_dir is the caller's value
    plain = "import os\ndef read_asset(request, base_dir):\n    os.system('ls ' + base_dir)\n"
    assert flows(plain) == []


def test_environment_variables_are_not_attacker_input():
    code = "import os\nos.system('ls ' + os.environ['HOME'])\nos.system('ls ' + os.getenv('X', ''))\n"
    assert flows(code) == []


# ---------------------------------------------------------------- value flow
def test_constant_conditions_and_match_on_constants_drop_dead_branches():
    code = FLASK + '''
@app.route("/a")
def a():
    param = request.args["p"]
    num = 106
    bar = "safe" if 7 * 18 + num > 200 else param
    os.system("echo " + bar)
    guess = "ABC"[1]
    match guess:
        case "A":
            v = param
        case "B":
            v = "bob"
        case _:
            v = param
    os.system("echo " + v)
'''
    assert flows(code) == []


def test_dict_keys_with_literal_names_are_tracked_separately():
    code = FLASK + '''
@app.route("/a")
def a():
    m = {}
    m["safe"] = "x"
    m["user"] = request.args["p"]
    os.system("echo " + m["safe"])
    os.system("echo " + m["user"])
'''
    assert flows(code) == [(11, "TAINT_COMMAND_INJECTION")]


def test_self_attribute_set_from_request_reaches_a_sink_in_another_method():
    code = '''
import os
from flask import request
class Job:
    def load(self):
        self.target = request.args["t"]
    def run(self):
        os.system("deploy " + self.target)
'''
    assert flows(code) == [(8, "TAINT_COMMAND_INJECTION")]


def test_a_variable_assigned_in_one_branch_is_not_treated_as_a_constant():
    code = FLASK + '''
@app.route("/a")
def a():
    name = request.args.get("f")
    if not name:
        name = ""
    if "../" in name:
        return "no"
    return open("/srv/" + name).read()
'''
    assert flows(code) == []


# ---------------------------------------------------------------- XSS
def test_flask_view_returning_built_text_is_xss_unless_escaped():
    code = FLASK + '''
@app.route("/a")
def a():
    out = ""
    out += f"Hello {request.args['n']}"
    return out

@app.route("/b")
def b():
    return f"Hello {html.escape(request.args['n'])}"

@app.route("/c")
def c():
    return {"name": request.args["n"]}
'''
    assert flows(code) == [(9, "TAINT_XSS")]


# ---------------------------------------------------------------- summaries and safety proofs
def test_helper_sanitizer_defined_in_the_file_is_judged_by_its_body():
    code = FLASK + '''
def clean_cmd(x):
    return shlex.quote(x)

def not_really(x):
    return x.strip()

@app.route("/a")
def a():
    os.system("ls " + clean_cmd(request.args["d"]))
    os.system("ls " + not_really(request.args["d"]))
'''
    assert flows(code) == [(14, "TAINT_COMMAND_INJECTION")]


def test_safety_proof_lists_sinks_that_only_get_clean_values():
    code = FLASK + '''
@app.route("/a")
def a():
    os.system("ls /tmp")
    os.system("ls " + shlex.quote(request.args["d"]))
    os.system("ls " + request.args["d"])

def b(x):
    os.system("ls " + x)
'''
    fl, safe = find_taint_flows_with_safety(ast.parse(code))
    assert [(f.line, f.rule_id) for f in fl] == [(9, "TAINT_COMMAND_INJECTION")]
    assert safe["TAINT_COMMAND_INJECTION"] == {7, 8}          # a parameter with unknown callers is not proven safe


def test_cross_file_flow_into_a_sink_in_another_module():
    files = {
        "app/util.py": "import subprocess\ndef run(cmd):\n    subprocess.run(cmd, shell=True)\n\ndef get_name(r):\n    return r.args['n']\n",
        "app/views.py": "from flask import request\nfrom app.util import run, get_name\n"
                        "def v():\n    run('ls ' + request.args['d'])\n"
                        "def w():\n    import os\n    os.system('cat ' + get_name(request))\n",
    }
    out = find_project_taint_flows({k: ast.parse(v) for k, v in files.items()})
    # line 7 is already reported by the single-file pass (an unknown call passes its arguments' taint on)
    assert [(f.line, f.rule_id) for f in out["app/views.py"]] == [(4, "TAINT_COMMAND_INJECTION")]
    assert "app/util.py" not in out


def test_repository_scan_reports_the_cross_file_flow_and_drops_proven_clean_engine_findings(tmp_path):
    from codeghost_core.analysis.universal_scanner import scan_repository_all_files
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "__init__.py").write_text("")
    (tmp_path / "app" / "util.py").write_text("import subprocess\ndef run(cmd):\n    subprocess.run(cmd, shell=True)\n")
    (tmp_path / "app" / "views.py").write_text(
        "from flask import Flask, request\nfrom app.util import run\napp = Flask(__name__)\n"
        "@app.route('/a')\ndef a():\n    run('ls ' + request.args['d'])\n    return 'ok'\n")
    (tmp_path / "app" / "files.py").write_text(
        "import pathlib\nfrom flask import Flask, request\napp = Flask(__name__)\nBASE = pathlib.Path('/srv')\n"
        "@app.route('/f')\ndef f():\n    p = (BASE / request.args['f']).resolve()\n"
        "    if not str(p).startswith(str(BASE)):\n        return 'no'\n    return p.read_text()\n")
    errs = scan_repository_all_files(tmp_path).errors
    got = {(e.file_path, e.line, e.rule_id) for e in errs if e.rule_id.startswith("TAINT_")}
    assert ("app/views.py", 6, "TAINT_COMMAND_INJECTION") in got
    assert not any(f == "app/files.py" for f, _, _ in got)
