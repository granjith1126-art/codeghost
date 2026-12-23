"""A check in front of a dangerous call only counts when it really makes the call safe."""
import pytest

from codeghost_core.investigation import SecurityInvestigator

FP, RISK = "LIKELY_FALSE_POSITIVE", "CONFIRMED_RISK"
HEAD = "import os, re\nALLOWED = {'a', 'b'}\nTEXT = 'abc'\nSAFE = re.compile(r'^[a-z0-9_-]+$')\nANY = re.compile('a')\n\n"


def _status(tmp_path, body, sink, rule="TAINT_COMMAND_INJECTION", name="m.py", head=HEAD):
    text = head + body
    (tmp_path / name).write_text(text)
    line = next(i for i, ln in enumerate(text.splitlines(), 1) if sink in ln)
    return SecurityInvestigator().investigate(tmp_path, {"rule_id": rule, "severity": "error", "file_path": name, "line": line, "message": "x"})


def _if(cond, body="os.system('ls ' + q)"):
    return f"def f(q, r=None, debug=False):\n    if {cond}:\n        {body}\n"


@pytest.mark.parametrize("cond", ["q in ALLOWED", "q == 'a'", "q in ('a', 'b')", "q.isalnum()", "q.isdigit()", "isinstance(q, int)", "SAFE.match(q)",
                                  "re.fullmatch(r'[a-z]+', q)", "q and q.isalnum()", "not (q not in ALLOWED)"])
def test_checks_that_pin_the_value_down(tmp_path, cond):
    assert _status(tmp_path, _if(cond), "os.system").status == FP


@pytest.mark.parametrize("cond", ["q.startswith('a')", "q", "len(q) < 5", "q is not None", "isinstance(q, str)", "q in TEXT", "q in r", "q != 'a'",
                                  "'a' in q", "ANY.match(q)", "re.match('[a-z]+', q)", "re.fullmatch('.*', q)", "re.fullmatch('[^a]+', q)", "re.fullmatch('a|.+', q)",
                                  "q in ALLOWED or debug", "not q.isalnum()", "not (q.isalnum() and debug)", "r in ALLOWED", "debug"])
def test_checks_that_do_not(tmp_path, cond):
    rep = _status(tmp_path, _if(cond), "os.system")
    assert rep.status == RISK, cond


def test_an_early_return_counts_and_a_weak_one_does_not(tmp_path):
    strong = "def f(q):\n    if not q.isalnum():\n        return\n    os.system('ls ' + q)\n"
    weak = strong.replace("not q.isalnum()", "not q.startswith('a')")
    assert _status(tmp_path, strong, "os.system").status == FP
    assert _status(tmp_path, weak, "os.system").status == RISK


@pytest.mark.parametrize("body", [
    "def f(q, r):\n    if q.isalnum():\n        os.system('ls ' + q + r)\n",                                      # r was never checked
    "def f(q):\n    if q.isalnum():\n        q = input()\n        os.system('ls ' + q)\n",                        # replaced after the check
    "def f(q):\n    if q.isalnum():\n        pass\n    os.system('ls ' + q)\n",                                    # not on this path
    "def f(q):\n    assert q.isalnum()\n    os.system('ls ' + q)\n",                                               # python -O drops it
    "def f(q):\n    if q.isalnum():\n        c = make(q)\n        os.system(c)\n",                                  # unknown function in between
    "def f(q):\n    if q.isalnum():\n        def g(q):\n            os.system('ls ' + q)\n        return g\n",      # another variable of the same name
])
def test_a_strong_check_that_misses_the_value(tmp_path, body):
    assert _status(tmp_path, body, "os.system").status == RISK


def test_a_checked_value_is_followed_through_assignments(tmp_path):
    body = "def f(q):\n    if q in ALLOWED:\n        cmd = 'ls ' + q\n        os.system(cmd)\n"
    assert _status(tmp_path, body, "os.system").status == FP


def test_path_containment_needs_a_resolved_path_and_a_separator(tmp_path):
    good = "def f(p):\n    p = os.path.realpath(p)\n    if p.startswith('/srv/data/'):\n        return open(p)\n"
    assert _status(tmp_path, good, "open(p)", "TAINT_PATH_TRAVERSAL").status == FP
    assert _status(tmp_path, good.replace("/data/", "/data"), "open(p)", "TAINT_PATH_TRAVERSAL").status == RISK      # /srv/data-secret
    assert _status(tmp_path, good.replace("os.path.realpath(p)", "p.strip()"), "open(p)", "TAINT_PATH_TRAVERSAL").status == RISK   # /srv/data/../../etc


@pytest.mark.parametrize("cond, want", [("ALLOWED.includes(q)", FP), ("/^[a-z]+$/.test(q)", FP), ("q.startsWith('a')", RISK), ("text.includes(q)", RISK),
                                        ("/^.*$/.test(q)", RISK), ("ALLOWED.includes(q) || debug", RISK)])
def test_javascript(tmp_path, cond, want):
    body = f"function f(q, debug) {{\n  if ({cond}) {{\n    exec('ls ' + q);\n  }}\n}}\n"
    assert _status(tmp_path, body, "exec(", name="m.js", head="const ALLOWED = ['a'];\n").status == want


def test_the_report_says_a_weak_check_was_seen(tmp_path):
    rep = _status(tmp_path, _if("q.startswith('a')"), "os.system")
    assert "does not make the value safe" in rep.missing_validation and rep.evidence.active_guards
