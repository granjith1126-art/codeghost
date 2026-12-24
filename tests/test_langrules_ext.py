"""Rules from codeghost_core/analysis/langrules_ext.py: each has a case that must be found and a look-alike that must stay quiet."""
from pathlib import Path

import pytest

from codeghost_core import cli
from codeghost_core.analysis.universal_scanner import detect_file_errors


def found(name, text):
    return sorted({e.rule_id for e in detect_file_errors(name, text.encode())[2]})


def fixed(tmp_path, name, text):
    repo = tmp_path / "repo"
    (repo / Path(name).parent).mkdir(parents=True, exist_ok=True)
    (repo / name).write_text(text)
    out = tmp_path / "out"
    cli.main(["fix", str(repo), "--out", str(out), "--no-model", "--quiet"])
    p = out / "corrected-repo" / name
    return p.read_text() if p.exists() else text


# (rule, file, bad code, safe look-alike)
CASES = [
    ("PHP_SQL_INJECTION", "a.php", "<?php\n$r = mysqli_query($c, \"SELECT * FROM u WHERE id=\" . $_GET['id']);\n",
     "<?php\n$s = $pdo->prepare('SELECT * FROM u WHERE id = ?');\n$s->execute([$id]);\n"),
    ("PHP_XSS", "a.php", "<?php\necho $_GET['name'];\n", "<?php\necho htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');\n"),
    ("PHP_COMMAND_INJECTION", "a.php", "<?php\nsystem('ping ' . $_GET['h']);\n", "<?php\nsystem('ping ' . escapeshellarg($_GET['h']));\n"),
    ("PHP_FILE_INCLUSION", "a.php", "<?php\ninclude($_GET['page']);\n", "<?php\ninclude 'header.php';\n"),
    ("PHP_EVAL", "a.php", "<?php\neval($code);\n", "<?php\n$evaluate = 1;\n"),
    ("PHP_UNSERIALIZE", "a.php", "<?php\n$x = unserialize($_COOKIE['d']);\n", "<?php\n$x = unserialize($s, ['allowed_classes' => false]);\n"),
    ("PHP_WEAK_PASSWORD_HASH", "a.php", "<?php\n$h = md5($password);\n", "<?php\n$h = md5_file($path);\n"),
    ("PHP_WEAK_RANDOM", "a.php", "<?php\n$token = mt_rand(1000, 9999);\n", "<?php\n$dice = mt_rand(1, 6);\n"),
    ("PHP_DISPLAY_ERRORS", "a.php", "<?php\nini_set('display_errors', 1);\n", "<?php\nini_set('display_errors', 0);\n"),
    ("PHP_EXTRACT_REQUEST", "a.php", "<?php\nextract($_POST);\n", "<?php\nextract($row);\n"),
    ("PHP_LOOSE_HASH_COMPARE", "a.php", "<?php\nif (md5($p) == $stored) { ok(); }\n", "<?php\nif (md5($p) === $stored) { ok(); }\n"),
    ("PHP_UNSAFE_UPLOAD", "a.php", "<?php\nmove_uploaded_file($_FILES['f']['tmp_name'], 'up/' . $_FILES['f']['name']);\n",
     "<?php\n$n = basename($_FILES['f']['name']);\nmove_uploaded_file($_FILES['f']['tmp_name'], 'up/' . uniqid() . $n);\n"),
    ("GO_LOOP_VAR_CAPTURE", "a.go", "package main\nfunc f() {\n\tfor _, v := range xs {\n\t\tgo func() {\n\t\t\tuse(v)\n\t\t}()\n\t}\n}\n",
     "package main\nfunc f() {\n\tfor _, v := range xs {\n\t\tgo func(v int) {\n\t\t\tuse(v)\n\t\t}(v)\n\t}\n}\n"),
    ("GO_SERVER_NO_TIMEOUT", "a.go", "package main\nfunc main() {\n\thttp.ListenAndServe(\":80\", nil)\n}\n",
     "package main\nfunc main() {\n\tsrv := &http.Server{Addr: \":80\", ReadHeaderTimeout: time.Second}\n\tsrv.ListenAndServe()\n}\n"),
    ("GO_IGNORED_ERROR", "a.go", "package main\nfunc f() {\n\tresp, _ := http.Get(u)\n\tuse(resp)\n}\n", "package main\nfunc f() {\n\tresp, err := http.Get(u)\n\tuse(resp, err)\n}\n"),
    ("C_ALLOC_OVERFLOW", "a.c", "#include <stdlib.h>\nint *f(int n) {\n    int *p = malloc(n * sizeof(int));\n    if (!p) return 0;\n    return p;\n}\n",
     "#include <stdlib.h>\nint *f(int n) {\n    int *p = calloc(n, sizeof(int));\n    if (!p) return 0;\n    return p;\n}\n"),
    ("C_UNCHECKED_ALLOC", "a.c", "#include <stdlib.h>\nvoid f(void) {\n    char *p = malloc(10);\n    p[0] = 1;\n}\n",
     "#include <stdlib.h>\nvoid f(void) {\n    char *p = malloc(10);\n    if (p == NULL) return;\n    p[0] = 1;\n}\n"),
    ("C_USE_AFTER_FREE", "a.c", "#include <stdlib.h>\nvoid f(char *p) {\n    free(p);\n    p[0] = 1;\n}\n", "#include <stdlib.h>\nvoid f(char *p) {\n    free(p);\n    p = NULL;\n}\n"),
    ("C_DOUBLE_FREE", "a.c", "#include <stdlib.h>\nvoid f(char *p) {\n    free(p);\n    free(p);\n}\n", "#include <stdlib.h>\nvoid f(char *p) {\n    free(p);\n    p = NULL;\n    free(p);\n}\n"),
    ("C_SIZEOF_POINTER", "a.c", "#include <string.h>\nvoid f(char *dst, const char *src) {\n    memcpy(dst, src, sizeof(dst));\n}\n",
     "#include <string.h>\nvoid f(const char *src) {\n    char dst[16];\n    memcpy(dst, src, sizeof(dst));\n}\n"),
    ("C_COMMAND_INJECTION", "a.c", "#include <stdlib.h>\nvoid f(char *cmd) {\n    system(cmd);\n}\n", "#include <stdlib.h>\nvoid f(void) {\n    system(\"ls\");\n}\n"),
    ("RUST_STATIC_MUT", "a.rs", "static mut COUNT: u32 = 0;\n", "static COUNT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);\n"),
    ("RUST_TRANSMUTE", "a.rs", "fn f() -> u32 { unsafe { std::mem::transmute(1.0f32) } }\n", "fn f() -> u32 { 1.0f32.to_bits() }\n"),
    ("RUST_INSECURE_TLS", "a.rs", "fn f() { let c = Client::builder().danger_accept_invalid_certs(true).build(); }\n",
     "fn f() { let c = Client::builder().danger_accept_invalid_certs(false).build(); }\n"),
    ("RUST_SQL_FORMAT", "a.rs", "fn f(db: &Db, n: &str) { db.query(&format!(\"SELECT * FROM t WHERE n = '{}'\", n)); }\n", "fn f(db: &Db, n: &str) { db.query(\"SELECT * FROM t WHERE n = $1\", &[&n]); }\n"),
    ("TS_TYPE_CHECK_OFF", "a.ts", "// @ts-ignore\nfoo(1);\n", "// @ts-expect-error legacy API\nfoo(1);\n"),
    ("TS_UNVALIDATED_JSON", "a.ts", "const a = JSON.parse(s) as Config;\n", "const a: unknown = JSON.parse(s);\n"),
    ("TS_NON_NULL_ASSERTION", "a.ts", "const v = document.getElementById('a')!.value;\n", "const v = document.getElementById('a')?.value;\nconst ok = a !== b;\n"),
    ("PY_BLOCKING_IN_ASYNC", "a.py", "import time\nasync def f():\n    time.sleep(1)\n", "import time\ndef f():\n    time.sleep(1)\n"),
    ("PY_MISSING_AWAIT", "a.py", "import asyncio\nasync def f():\n    asyncio.sleep(1)\n", "import asyncio\nasync def f():\n    await asyncio.sleep(1)\n"),
    ("PY_TASK_NOT_KEPT", "a.py", "import asyncio\nasync def g(): pass\nasync def f():\n    asyncio.create_task(g())\n",
     "import asyncio\nasync def g(): pass\nasync def f():\n    t = asyncio.create_task(g())\n    await t\n"),
    ("SPRING_QUERY_CONCAT", "A.java", "import org.springframework.stereotype.Repository;\nclass A { void f(String n) { em.createQuery(\"SELECT u FROM User u WHERE u.name = '\" + n + \"'\"); } }\n",
     "import org.springframework.stereotype.Repository;\nclass A { void f(String n) { em.createQuery(\"SELECT u FROM User u WHERE u.name = :n\"); } }\n"),
]


@pytest.mark.parametrize("rule,name,bad,good", CASES, ids=[c[0] for c in CASES])
def test_rule_found_and_look_alike_quiet(rule, name, bad, good):
    assert rule in found(name, bad)
    assert rule not in found(name, good)


FIXES = [
    ("PHP_XSS", "a.php", "<?php\necho $_GET['name'];\n", "echo htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');"),
    ("PHP_UNSERIALIZE", "a.php", "<?php\n$x = unserialize($_COOKIE['d']);\n", "unserialize($_COOKIE['d'], ['allowed_classes' => false])"),
    ("PHP_WEAK_RANDOM", "a.php", "<?php\n$token = mt_rand(1000, 9999);\n", "random_int(1000, 9999)"),
    ("PHP_DISPLAY_ERRORS", "a.php", "<?php\nini_set('display_errors', 1);\n", "ini_set('display_errors', 0)"),
    ("PHP_LOOSE_HASH_COMPARE", "a.php", "<?php\nif (md5($p) == $stored) { ok(); }\n", "md5($p) === $stored"),
    ("PHP_COMMAND_INJECTION", "a.php", "<?php\nsystem('ping ' . $_GET['h']);\n", "escapeshellarg($_GET['h'])"),
    ("GO_LOOP_VAR_CAPTURE", "a.go", "package main\nfunc f() {\n\tfor _, v := range xs {\n\t\tgo func() {\n\t\t\tuse(v)\n\t\t}()\n\t}\n}\n", "\t\tv := v\n\t\tgo func() {"),
    ("C_ALLOC_OVERFLOW", "a.c", "#include <stdlib.h>\nint *f(int n) {\n    int *p = malloc(n * sizeof(int));\n    if (!p) return 0;\n    return p;\n}\n", "calloc(n, sizeof(int))"),
    ("RUST_INSECURE_TLS", "a.rs", "fn f() { let c = Client::builder().danger_accept_invalid_certs(true).build(); }\n", "danger_accept_invalid_certs(false)"),
    ("PY_BLOCKING_IN_ASYNC", "a.py", "import time\nasync def f():\n    time.sleep(1)\n", "await asyncio.sleep(1)"),
    ("PY_MISSING_AWAIT", "a.py", "import asyncio\nasync def f():\n    asyncio.sleep(1)\n", "    await asyncio.sleep(1)"),
]


@pytest.mark.parametrize("rule,name,bad,expect", FIXES, ids=[c[0] for c in FIXES])
def test_fix_is_applied_and_verified(tmp_path, rule, name, bad, expect):
    out = fixed(tmp_path, name, bad)
    assert expect in out
    assert rule not in found(name, out)


def test_async_fix_adds_import(tmp_path):
    out = fixed(tmp_path, "a.py", "import time\nasync def f():\n    time.sleep(1)\n")
    assert "import asyncio" in out and compile(out, "a.py", "exec")


def test_sync_function_with_sleep_is_not_flagged():
    assert "PY_BLOCKING_IN_ASYNC" not in found("a.py", "import time\ndef f():\n    time.sleep(1)\n")
    nested = "import time\nasync def f():\n    def g():\n        time.sleep(1)\n    return g\n"
    assert "PY_BLOCKING_IN_ASYNC" not in found("a.py", nested)


def test_manual_rules_are_never_rewritten_automatically(tmp_path):
    text = "<?php\n$r = mysqli_query($c, \"SELECT * FROM u WHERE id=\" . $_GET['id']);\n"
    assert fixed(tmp_path, "a.php", text) == text


def test_eval_of_code_literal_is_not_rewritten_to_json_parse(tmp_path):
    code = "var crypto = eval(\"require('crypto')\");\n"
    assert fixed(tmp_path, "a.js", code) == code
    data = "var x = eval('[1, 2, 3]');\n"
    assert "JSON.parse('[1, 2, 3]')" in fixed(tmp_path / "d", "a.js", data)


# ---- unsafe YAML loading (found missing while measuring rules on real projects) ----
def _yaml_fix(tmp_path, code):
    from codeghost_core.healing.findings_fix import FindingsFixer
    (tmp_path / "a.py").write_text(code)
    res = FindingsFixer(None).fix(tmp_path)
    return res.changed_files.get("a.py")


@pytest.mark.parametrize("code,fixed", [
    ("import yaml\ndef f(s):\n    return yaml.load(s)\n", "yaml.safe_load(s)"),
    ("import yaml\nx = yaml.load(open('a'), Loader=yaml.Loader)\n", "yaml.safe_load(open('a'))"),
    ("import yaml\nx = yaml.unsafe_load(s)\n", "yaml.safe_load(s)"),
    ("import yaml\nx = list(yaml.load_all(s, Loader=yaml.FullLoader))\n", "yaml.safe_load_all(s)"),
])
def test_unsafe_yaml_load_is_found_and_fixed(tmp_path, code, fixed):
    assert [e.rule_id for e in detect_file_errors("a.py", code.encode())[2]] == ["UNSAFE_DESERIALIZATION"]
    assert fixed in _yaml_fix(tmp_path, code)


@pytest.mark.parametrize("other,left_alone", [
    ("import yaml\ndef save(c):\n    return yaml.dump(c)\n", True),                       # Keras: tuples are written as !!python/tuple
    ("import yaml\nyaml.add_constructor('!env', lambda l, n: None)\n", True),
    ("import yaml\nTEXT = '!!python/tuple [1, 2]'\n", True),
    ("import yaml\ndef save(c):\n    return yaml.dump(c, Dumper=yaml.SafeDumper)\n", False),
    ("import yaml\ndef save(c):\n    return yaml.safe_dump(c)\n", False),
    ("import json\ndef save(c):\n    return json.dumps(c)\n", False),
])
def test_yaml_load_is_left_to_a_person_when_the_repository_writes_python_yaml(tmp_path, other, left_alone):
    from codeghost_core.healing.findings_fix import FindingsFixer
    from codeghost_core.healing.repair_pipeline import AutonomousRepairPipeline
    (tmp_path / "a.py").write_text("import yaml\ndef f(s):\n    return yaml.load(s)\n")
    (tmp_path / "b.py").write_text(other)
    res = FindingsFixer(None).fix(tmp_path)
    assert ("a.py" not in res.changed_files) is left_alone
    assert [a.outcome for a in res.attempts if a.file_path == "a.py"] == ["manual_review" if left_alone else "accepted"]
    rep = AutonomousRepairPipeline(use_local_model=False).repair_finding(
        tmp_path, {"file_path": "a.py", "line": 3, "rule_id": "UNSAFE_DESERIALIZATION", "severity": "warning", "message": "yaml.load"})
    assert (rep.proposed_text is None) is left_alone and ("b.py: " in rep.notes) is left_alone, rep.status


@pytest.mark.parametrize("code", [
    "import yaml\nx = yaml.safe_load(s)\n",
    "import yaml\nx = yaml.load(s, Loader=yaml.SafeLoader)\n",
    "import yaml\nx = yaml.load(s, yaml.CSafeLoader)\n",
])
def test_safe_yaml_is_left_alone(code):
    assert detect_file_errors("a.py", code.encode())[2] == []


# ---- false positives found by hand-labelling findings on 17 real repositories (reports/validation/false-positives.md) ----
def _rules(path, code):
    return [e.rule_id for e in detect_file_errors(path, code.encode())[2]]


def test_route_with_dependencies_inside_the_decorator_is_guarded():
    code = ('from fastapi import APIRouter, Depends\nrouter = APIRouter()\n'
            '@router.post(\n    "/",\n    dependencies=[Depends(get_current_active_superuser)],\n)\n'
            'def create(item: dict):\n    return item\n')
    assert "PY_ROUTE_NO_AUTH" not in _rules("app/routes.py", code)


def test_route_on_a_guarded_router_or_with_current_user_param_is_guarded():
    r = 'from fastapi import APIRouter, Depends\nrouter = APIRouter(prefix="/x", tags=["a"], dependencies=[Depends(get_current_user)])\n@router.delete("/{i}")\ndef d(i: int):\n    return i\n'
    p = 'from fastapi import FastAPI\napp = FastAPI()\n@app.post("/items")\ndef c(item: dict, user: CurrentUser):\n    return item\n'
    assert "PY_ROUTE_NO_AUTH" not in _rules("app/a.py", r)
    assert "PY_ROUTE_NO_AUTH" not in _rules("app/b.py", p)


def test_unguarded_route_is_still_reported_and_downgraded_in_examples():
    code = 'from fastapi import FastAPI\napp = FastAPI()\n@app.post("/items/")\nasync def c(item: dict):\n    return item\n'
    sev = lambda path: [e.severity for e in detect_file_errors(path, code.encode())[2] if e.rule_id == "PY_ROUTE_NO_AUTH"]
    assert sev("app/api.py") == ["warning"]
    assert sev("docs_src/tutorial001.py") == ["info"]


def test_spring_class_level_request_mapping_is_not_flagged_but_method_level_is():
    cls = 'import org.springframework.stereotype.Controller;\n@Controller\n@RequestMapping("/owners/{id}")\nclass C {\n}\n'
    meth = 'import org.springframework.stereotype.Controller;\n@Controller\nclass C {\n  @RequestMapping("/x")\n  public String h() { return ""; }\n}\n'
    assert "SPRING_ANY_HTTP_METHOD" not in _rules("C.java", cls)
    assert "SPRING_ANY_HTTP_METHOD" in _rules("C.java", meth)


def test_php_require_of_a_constant_path_is_not_file_inclusion():
    ok = "<?php\nif (file_exists($m = __DIR__.'/../x.php')) {\n    require $m;\n}\n"
    bad = "<?php\n$m = $_GET['p'];\nrequire $m;\n"
    assert "PHP_FILE_INCLUSION" not in _rules("index.php", ok)
    assert "PHP_FILE_INCLUSION" in _rules("a.php", bad) or "PHP_FILE_INCLUSION" in _rules("a.php", "<?php\ninclude $_GET['p'];\n")


def test_c_free_on_an_exiting_path_is_not_use_after_free():
    ok = ("#include <stdlib.h>\nint f(char *p, int bad) {\n  char *o = strdup(p);\n  if (bad) {\n    free(o);\n    cleanup();\n    return 1;\n  }\n"
          "  use(dirname(o));\n  free(o);\n  return 0;\n}\n")
    real = "#include <stdlib.h>\nint f(char *p) {\n  char *o = strdup(p);\n  free(o);\n  use(dirname(o));\n  return 0;\n}\n"
    assert {"C_USE_AFTER_FREE", "C_DOUBLE_FREE"}.isdisjoint(_rules("a.c", ok))
    assert "C_USE_AFTER_FREE" in _rules("a.c", real)


def test_generated_typescript_and_nosec_go_are_skipped():
    gen = "// This file is auto-generated by openapi-ts\nconst a = (x as any)\n// @ts-nocheck\n"
    mine = "const a = (x as any)\n"
    assert not {"TS_ANY_CAST", "TS_TYPE_CHECK_OFF"} & set(_rules("src/a.gen.ts", gen))
    assert "TS_ANY_CAST" in _rules("src/a.ts", mine)
    go_ok = "package main\nfunc f() {\n\ts := &http.Server{ // #nosec G112\n\t\tHandler: h,\n\t}\n\t_ = s\n}\n"
    go_bad = go_ok.replace(" // #nosec G112", "")
    assert "GO_SERVER_NO_TIMEOUT" not in _rules("m.go", go_ok)
    assert "GO_SERVER_NO_TIMEOUT" in _rules("m.go", go_bad)


def test_copying_npmrc_is_a_note_not_a_secret_leak():
    df = "FROM node:20\nCOPY .npmrc .\nCOPY .env .\n"
    recs = {e.rule_id: e.severity for e in detect_file_errors("Dockerfile", df.encode())[2]}
    assert recs.get("DOCKER_COPY_NPMRC") == "info"
    assert recs.get("DOCKER_COPY_SECRETS") == "error"          # .env is still a leak


def test_struct_allocator_field_is_not_libc_malloc():
    # pandas' ujson calls an allocator through a struct field; rewriting it to ->calloc(...) broke the build (BugsInPy pandas/1)
    code = ("#include <stdlib.h>\nvoid *f(Dec *ds, size_t n) {\n    void *p = ds->dec->malloc(n * sizeof(int));\n"
            "    void *q = alloc.malloc(n * sizeof(int));\n    return p ? p : q;\n}\n")
    assert "C_ALLOC_OVERFLOW" not in found("a.c", code)
    from codeghost_core.healing.langfix_ext import _fix_c_calloc
    assert _fix_c_calloc(code.splitlines(keepends=True), 2, {}, "c") is None
