"""False-positive fixes found by reading dev-partition false positives of the Semgrep benchmark (scripts/list_external_fps.py).
Each case has the safe look-alike (no finding) and the dangerous variant (still a finding)."""
from codeghost_core.analysis.universal_scanner import detect_file_errors


def rules(name, src):
    return {e.rule_id for e in detect_file_errors(name, src.encode())[2]}


def test_spawn_e_variants_do_not_treat_the_environment_as_argv():
    assert "SUBPROCESS_SHELL_TRUE" not in rules("a.py", 'import os\nos.spawnve(os.P_WAIT, "/bin/ls", ["-a"], os.environ)\n')
    assert "SUBPROCESS_SHELL_TRUE" in rules("a.py", 'import os\ndef f(x):\n    os.spawnve(os.P_WAIT, "/bin/ls", ["-a", x], os.environ)\n')
    assert "SUBPROCESS_SHELL_TRUE" in rules("a.py", 'import os\ndef f(x):\n    os.spawnlp(os.P_WAIT, x, x)\n')


def test_groovy_with_a_hard_coded_script_constant():
    safe = 'class A { void f() { GroovyShell shell = new GroovyShell(); String hardcodedScript = "1 + 1"; shell.parse(hardcodedScript); } }\n'
    bad = 'class A { void f(String s) { GroovyShell shell = new GroovyShell(); String script = "x" + s; shell.parse(script); } }\n'
    assert "DANGEROUS_EVAL_EXEC" not in rules("A.java", safe)
    assert "DANGEROUS_EVAL_EXEC" in rules("A.java", bad)


def test_go_crypto_rand_is_not_math_rand_when_math_rand_is_aliased():
    src = 'package main\nimport (\n\t"crypto/rand"\n\tmrand "math/rand"\n)\nfunc f() {\n\ttoken, _ := rand.Read(nil)\n\t_ = token\n}\nfunc g() {\n\tsecret := mrand.Int()\n\t_ = secret\n}\n'
    errs = [e for e in detect_file_errors("a.go", src.encode())[2] if e.rule_id == "GO_WEAK_RANDOM"]
    assert [e.line for e in errs] == [11]
    plain = 'package main\nimport "math/rand"\nfunc f() {\n\ttoken := rand.Int()\n\t_ = token\n}\n'
    assert "GO_WEAK_RANDOM" in rules("b.go", plain)


def test_laravel_raw_sql_with_bindings_array():
    assert "PHP_SQL_INJECTION" not in rules("a.php", "<?php\n$o = DB::table('orders')->selectRaw('price * ? as price_with_tax', [$tainted]);\n")
    assert "PHP_SQL_INJECTION" in rules("a.php", "<?php\n$o = DB::table('orders')->selectRaw('price * ' . $tainted . ' as p');\n")
    assert "PHP_SQL_INJECTION" in rules("a.php", "<?php\n$o = DB::table('orders')->selectRaw(\"price * $tainted as p\", []);\n")
