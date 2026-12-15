"""Python security rules added after the false-negative benchmark. Each rule has a vulnerable and a safe form."""
from codeghost_core.analysis.universal_scanner import detect_file_errors


def rules(code, name="app.py"):
    return {(e.rule_id, e.severity) for e in detect_file_errors(name, code.encode())[2]}


def ids(code, name="app.py"):
    return {r for r, _ in rules(code, name)}


def test_os_system_with_a_built_command_and_aliased_subprocess():
    assert "SUBPROCESS_SHELL_TRUE" in ids("import os\ndef f(h):\n    os.system('ping ' + h)\n")
    assert "SUBPROCESS_SHELL_TRUE" in ids("import os\ndef f(n):\n    os.popen('rm %s' % n)\n")
    assert "SUBPROCESS_SHELL_TRUE" in ids("import subprocess as sp\ndef f(s):\n    sp.call('convert ' + s, shell=True)\n")
    assert "SUBPROCESS_SHELL_TRUE" not in ids("import os\nos.system('clear')\n")                     # constant
    assert "SUBPROCESS_SHELL_TRUE" not in ids("import subprocess as sp\nsp.run(['ls', '-l'])\n")


def test_weak_hash_is_a_warning_only_in_a_secret_context():
    assert ("PY_WEAK_HASH", "warning") in rules("import hashlib\ndef store(password):\n    return hashlib.md5(password.encode()).hexdigest()\n")
    assert ("PY_WEAK_HASH", "info") in rules("import hashlib\ndef etag(data):\n    return hashlib.md5(data).hexdigest()\n")
    assert "PY_WEAK_HASH" not in ids("import hashlib\ndef etag(data):\n    return hashlib.md5(data, usedforsecurity=False).hexdigest()\n")
    assert "PY_WEAK_HASH" not in ids("import hashlib\nhashlib.sha256(b'x')\n")
    assert "PY_WEAK_HASH" in ids("from hashlib import md5\nimport hashlib\nhashlib.sha1(b'x')\n")


def test_tls_verification_switched_off():
    assert "PY_TLS_VERIFY_OFF" in ids("import requests\nrequests.get('https://x', verify=False)\n")
    assert "PY_TLS_VERIFY_OFF" in ids("import ssl\nc = ssl.create_default_context()\nc.check_hostname = False\nc.verify_mode = ssl.CERT_NONE\n")
    assert "PY_TLS_VERIFY_OFF" not in ids("import requests\nrequests.get('https://x', timeout=3)\n")
    assert "PY_TLS_VERIFY_OFF" not in ids("import requests\nrequests.get('https://x', verify='/ca.pem')\n")


def test_random_module_for_secrets_but_not_for_games():
    assert "PY_WEAK_RANDOM" in ids("import random\ndef reset_token():\n    return ''.join(random.choice('abc') for _ in range(8))\n")
    assert "PY_WEAK_RANDOM" in ids("import random\napi_key = random.getrandbits(64)\n")
    assert "PY_WEAK_RANDOM" not in ids("import random\ndef deal(cards):\n    random.shuffle(cards)\n    return random.choice(cards)\n")
    assert "PY_WEAK_RANDOM" not in ids("import secrets\ndef reset_token():\n    return secrets.token_hex(8)\n")


def test_flask_debug_and_cors_wildcard():
    assert "CONFIG_DEBUG_MODE" in ids("from flask import Flask\napp = Flask(__name__)\napp.run(host='0.0.0.0', debug=True)\n")
    assert "CONFIG_DEBUG_MODE" not in ids("from flask import Flask\napp = Flask(__name__)\napp.run(host='127.0.0.1')\n")
    assert ("CONFIG_PERMISSIVE_CORS", "error") in rules("from flask_cors import CORS\nCORS(app, origins='*', supports_credentials=True)\n")
    assert "CONFIG_PERMISSIVE_CORS" not in ids("from flask_cors import CORS\nCORS(app, origins=['https://a.example'])\n")


def test_marshal_and_sql_with_quotes_inside_and_sql_built_in_a_variable():
    assert "UNSAFE_DESERIALIZATION" in ids("import marshal\nmarshal.loads(b'')\n")
    assert "PY_SQL_FORMAT" in ids("def f(cur, n):\n    cur.execute(f\"SELECT * FROM u WHERE name = '{n}'\")\n")
    assert "PY_SQL_FORMAT" in ids("def f(cur, t, i):\n    q = \"SELECT * FROM \" + t + \" WHERE id = \" + str(i)\n    cur.execute(q)\n")
    assert "PY_SQL_FORMAT" not in ids("def f(cur, n):\n    cur.execute(\"SELECT * FROM u WHERE name = ?\", (n,))\n")


def test_the_new_rules_are_quiet_in_tests_and_manual_for_the_fixer():
    assert not ids("import requests\nrequests.get('https://x', verify=False)\n", "tests/test_a.py") & {"PY_TLS_VERIFY_OFF"}
    from codeghost_core.healing.findings_fix import MANUAL_RULES
    assert {"PY_WEAK_HASH", "PY_WEAK_RANDOM", "PY_TLS_VERIFY_OFF"} <= MANUAL_RULES


def test_java_processbuilder_with_separate_arguments_is_not_shell_injection():
    ok = "public class R { void p(String h) throws Exception { new ProcessBuilder(\"ping\", \"-c\", \"1\", h).start(); } }\n"
    bad = "public class R { void p(String h) throws Exception { new ProcessBuilder(\"sh\", \"-c\", \"ping \" + h).start(); } }\n"
    assert "JAVA_COMMAND_EXEC" not in ids(ok, "R.java")
    assert "JAVA_COMMAND_EXEC" in ids(bad, "R.java")


def test_debug_true_fix_in_a_python_run_call(tmp_path):
    from codeghost_core.healing import findings_fix
    (tmp_path / "a.py").write_text("from flask import Flask\napp = Flask(__name__)\napp.run(host='0.0.0.0', debug=True)\n", encoding="utf-8")
    res = findings_fix.FindingsFixer(None, compile_check=False).fix(
        tmp_path, [{"file_path": "a.py", "line": 3, "rule_id": "CONFIG_DEBUG_MODE", "message": "m", "severity": "warning"}])
    assert "debug=False" in res.changed_files["a.py"]
