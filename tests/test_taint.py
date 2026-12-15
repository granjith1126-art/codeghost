import ast

from codeghost_core.analysis.taint import find_taint_flows, is_constant_expr
from codeghost_core.analysis.universal_scanner import detect_file_errors


def flows(code):
    return [(f.line, f.rule_id) for f in find_taint_flows(ast.parse(code))]


def scan(code, rel="app.py"):
    return [(e.line, e.rule_id, e.severity) for e in detect_file_errors(rel, code.encode())[2]]


HEAD = "import os, subprocess, sqlite3, pickle\nfrom flask import request, redirect, send_file\n"


def test_direct_flows_to_each_kind_of_sink():
    code = HEAD + '''
def view():
    host = request.args.get("host")
    os.system("ping " + host)
    eval(request.form["expr"])
    open(request.args["f"])
    redirect(request.args.get("next"))
    pickle.loads(request.data)
'''
    assert flows(code) == [(6, "TAINT_COMMAND_INJECTION"), (7, "TAINT_CODE_INJECTION"), (8, "TAINT_PATH_TRAVERSAL"),
                           (9, "TAINT_OPEN_REDIRECT"), (10, "TAINT_DESERIALIZATION")]


def test_taint_follows_string_building_and_containers():
    code = HEAD + '''
def view():
    name = request.args["n"]
    a = f"echo {name}"
    b = "echo %s" % a
    c = ["x", b]
    d = "".join(c)
    os.system(d)
'''
    assert flows(code) == [(10, "TAINT_COMMAND_INJECTION")]


def test_sanitizers_and_parameterised_queries_are_not_flagged():
    code = HEAD + '''
import shlex
def view():
    n = int(request.args["n"])
    os.system("sleep %d" % n)
    q = shlex.quote(request.args["q"])
    os.system("grep " + q)
    cur = sqlite3.connect("a").cursor()
    cur.execute("select * from t where id = ?", (request.args["id"],))
    open(os.path.basename(request.args["f"]))
'''
    assert flows(code) == []


def test_flow_through_helpers_in_the_same_file():
    code = HEAD + '''
def run(cmd):
    subprocess.run(cmd, shell=True)

def clean(x):
    return x.strip()

def view():
    v = clean(request.form["v"])
    run("ls " + v)
'''
    assert flows(code) == [(12, "TAINT_COMMAND_INJECTION")]
    safe = code.replace("run(\"ls \" + v)", "run(\"ls /tmp\")")
    assert flows(safe) == []


def test_route_handler_parameters_are_sources_but_plain_function_parameters_are_not():
    code = HEAD + '''
@app.route("/f/<name>")
def f(name):
    os.system("cat " + name)

def internal(name):
    os.system("cat " + name)
'''
    assert flows(code) == [(6, "TAINT_COMMAND_INJECTION")]


def test_sql_string_formatting_is_flagged_and_message_names_the_source_line():
    code = HEAD + '''
def v():
    cur = sqlite3.connect("a").cursor()
    cur.execute(f"select * from t where id = {request.args['id']}")
'''
    f = find_taint_flows(ast.parse(code))[0]
    assert f.rule_id == "TAINT_SQL_INJECTION" and "line 6" in f.message


def test_html_returned_with_user_input_is_xss():
    code = HEAD + '''
def v():
    return f"<h1>Hello {request.args['n']}</h1>"
'''
    assert flows(code) == [(5, "TAINT_XSS")]


def test_scanner_upgrades_the_pattern_finding_instead_of_duplicating_it():
    code = HEAD + 'def v():\n    eval(request.args["e"])\n'
    hits = [h for h in scan(code) if h[0] == 4]
    assert hits == [(4, "DANGEROUS_EVAL_EXEC", "error")]
    msg = next(e.message for e in detect_file_errors("app.py", code.encode())[2] if e.rule_id == "DANGEROUS_EVAL_EXEC")
    assert "data-flow" in msg


def test_constant_arguments_no_longer_trigger_the_pattern_rules():
    code = HEAD + 'eval("1 + 1")\nsubprocess.run("ls -la", shell=True)\npickle.loads(b"abc")\n'
    assert [h for h in scan(code) if h[1] in ("DANGEROUS_EVAL_EXEC", "SUBPROCESS_SHELL_TRUE", "UNSAFE_DESERIALIZATION")] == []
    dynamic = HEAD + 'def f(x):\n    eval(x)\n'
    assert any(h[1] == "DANGEROUS_EVAL_EXEC" for h in scan(dynamic))        # unknown input still flagged by the pattern rule


def test_tests_are_not_analysed_and_helper_is_constant_expr():
    code = HEAD + 'def v():\n    os.system(request.args["x"])\n'
    assert not any(h[1].startswith("TAINT_") for h in scan(code, rel="tests/test_app.py"))
    assert is_constant_expr(ast.parse('"a" + "b"', mode="eval").body)
    assert not is_constant_expr(ast.parse('"a" + x', mode="eval").body)
