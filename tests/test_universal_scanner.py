"""Regression tests for universal all-file-type scanning & error detection."""

from __future__ import annotations
import os

import subprocess
from pathlib import Path

from backend.analysis.universal_scanner import classify_file_type, detect_file_errors, scan_repository_all_files


def _rule_ids(errors):
    return {e.rule_id for e in errors}


def test_classify_all_file_types():
    assert classify_file_type("app.py") == "python"
    assert classify_file_type("index.tsx") == "tsx"
    assert classify_file_type("Main.java") == "java"
    assert classify_file_type("server.go") == "go"
    assert classify_file_type("lib.rs") == "rust"
    assert classify_file_type("engine.cpp") == "cpp"
    assert classify_file_type("package.json") == "json"
    assert classify_file_type(".github/workflows/ci.yml") == "yaml"
    assert classify_file_type("pyproject.toml") == "toml"
    assert classify_file_type("pom.xml") == "xml"
    assert classify_file_type("index.html") == "html"
    assert classify_file_type("styles.css") == "css"
    assert classify_file_type("schema.sql") == "sql"
    assert classify_file_type("deploy.sh") == "shell"
    assert classify_file_type("Dockerfile") == "dockerfile"
    assert classify_file_type("logo.png") == "binary"
    assert classify_file_type("notes.md") == "markdown"


def test_python_syntax_semantic_and_safeguards():
    broken_py = b"def broken(x):\n    return (\n"
    ft, _, errs = detect_file_errors("bad.py", broken_py)
    assert ft == "python"
    assert "PYTHON_SYNTAX_ERROR" in _rule_ids(errs)

    risky_py = (
        "def risky(x, items=[]):\n"
        "    try:\n"
        "        return eval(x) / 0\n"
        "    except:\n"
        "        return 1\n"
        "        x = 2\n"
    ).encode()
    _, _, risky_errs = detect_file_errors("src/risky.py", risky_py)
    rules = _rule_ids(risky_errs)
    assert {"MUTABLE_DEFAULT_ARG", "DANGEROUS_EVAL_EXEC", "BARE_EXCEPT", "UNREACHABLE_CODE"} <= rules

    safe_div = (
        "def divide(a, b):\n"
        "    try:\n"
        "        return a / b\n"
        "    except ZeroDivisionError:\n"
        "        raise ValueError('zero')\n"
    ).encode()
    _, _, safe_errs = detect_file_errors("src/calculator.py", safe_div)
    assert "UNGUARDED_DIVISION" not in _rule_ids(safe_errs)
    assert "LITERAL_ZERO_DIVISION" not in _rule_ids(safe_errs)


def test_polyglot_languages_syntax_and_static_errors():
    _, _, js_errs = detect_file_errors(
        "src/app.js",
        b"function f() { debugger; eval('1+1'); try { a(); } catch (e) {} return 1; }\nconst bad = (;\n",
    )
    assert {"JAVASCRIPT_SYNTAX_ERROR", "DEBUGGER_STATEMENT", "JS_DANGEROUS_EVAL", "EMPTY_CATCH_BLOCK"} <= _rule_ids(js_errs)

    _, _, java_errs = detect_file_errors(
        "src/Main.java",
        b'class Main { void f(String s) { if (s == "ok") {} int x = 5 / 0; }\n',
    )
    assert {"JAVA_SYNTAX_ERROR", "JAVA_STRING_IDENTITY_COMPARE", "LITERAL_ZERO_DIVISION"} <= _rule_ids(java_errs)

    _, _, go_errs = detect_file_errors("cmd/main.go", b"package main\nfunc f() { err := do(); if err != nil {} _ = 1 / 0 }\n")
    assert {"GO_SWALLOWED_ERROR", "LITERAL_ZERO_DIVISION"} <= _rule_ids(go_errs)

    _, _, rs_errs = detect_file_errors("src/lib.rs", b"pub fn f(x: Option<i32>) -> i32 { x.unwrap() }\n")
    assert "RUST_UNCHECKED_UNWRAP" in _rule_ids(rs_errs)

    _, _, cpp_errs = detect_file_errors("src/buf.cpp", b"void f(char *d, const char *s) { strcpy(d, s); }\n")
    assert "CPP_UNSAFE_FUNCTION" in _rule_ids(cpp_errs)


def test_config_web_infra_and_universal_errors(tmp_path: Path):
    (tmp_path / "bad.json").write_text('{"a": 1, "b": }', encoding="utf-8")
    (tmp_path / "dup.json").write_text('{"a": 1, "a": 2}', encoding="utf-8")
    (tmp_path / "bad.yaml").write_text("key:\n  - a\n\t- bad_tab\n", encoding="utf-8")
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "ci.yml").write_text("on: push\njobs:\n  b:\n    steps:\n      - run: echo ${{ github.event.issue.title }}\n", encoding="utf-8")
    (tmp_path / "bad.toml").write_text("[pkg\nname = 'x'\n", encoding="utf-8")
    (tmp_path / "bad.xml").write_text("<root><unclosed></root>", encoding="utf-8")
    (tmp_path / "bad.html").write_text("<div><span>hello</div>", encoding="utf-8")
    (tmp_path / "bad.css").write_text("body { color: red;\n", encoding="utf-8")
    (tmp_path / "bad.sql").write_text("DELETE FROM users;\nSELECT 'unterminated;", encoding="utf-8")
    (tmp_path / "deploy.sh").write_text("curl -s https://example.com/install.sh | bash\n", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM node:latest\nRUN chmod 777 /app\n", encoding="utf-8")
    (tmp_path / "conflict.txt").write_text("<<<<<<< HEAD\nours\n=======\ntheirs\n>>>>>>> main\n", encoding="utf-8")
    (tmp_path / "leak.env").write_text("AWS_KEY=" + os.environ.get("AWS_ACCESS_KEY_ID", "") + "\n", encoding="utf-8")
    (tmp_path / "bad_utf8.md").write_bytes(b"# title\n\xff\xfe\n")
    (tmp_path / "image.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00")
    (tmp_path / "widget.ts").write_text("export function add(a: number, b: number): number {\n  return a + b;\n}\n", encoding="utf-8")

    subprocess.run(["git", "-C", str(tmp_path), "init", "-q"], check=True)
    report = scan_repository_all_files(tmp_path)

    assert report.files_scanned == 16
    assert "json" in report.file_types and "typescript" in report.file_types and "yaml" in report.file_types
    rules = _rule_ids(report.errors)
    expected = {
        "JSON_SYNTAX_ERROR",
        "JSON_DUPLICATE_KEY",
        "YAML_SYNTAX_ERROR",
        "WORKFLOW_SCRIPT_INJECTION",
        "TOML_SYNTAX_ERROR",
        "XML_SYNTAX_ERROR",
        "HTML_STRUCTURE_ERROR",
        "CSS_UNCLOSED_BRACE",
        "SQL_UNBOUNDED_MUTATION",
        "SQL_UNCLOSED_STRING",
        "SHELL_PIPE_TO_SHELL",
        "DOCKER_UNPINNED_LATEST",
        "DOCKER_WORLD_WRITABLE",
        "GIT_CONFLICT_MARKER",
        "SECRET_AWS_KEY",
        "UTF8_DECODE_ERROR",
    }
    assert expected <= rules
    # Ensure secret literal was redacted from snippet
    secret_errs = [e for e in report.errors if e.rule_id == "SECRET_AWS_KEY"]
    assert secret_errs and os.environ.get("AWS_ACCESS_KEY_ID", "") not in secret_errs[0].snippet
    assert "[REDACTED]" in secret_errs[0].snippet
    # Ensure TypeScript function was extracted
    assert any(fn["function"] == "add" and fn["language"] == "typescript" for fn in report.polyglot_functions)


def test_java_security_vulnerabilities_and_properties_config_errors():
    java_src = (
        "class Ctrl {\n"
        '  String login(String u) { return "SELECT * FROM users WHERE name = \'" + u; }\n'
        '  void exec(String c) throws Exception { Runtime.getRuntime().exec(c); }\n'
        '  void file(String f) { Paths.get("/tmp/" + f); }\n'
        '  String xss(String q) { return "<h1>" + q; }\n'
        '  void redir(String u, HttpServletResponse r) throws Exception { r.sendRedirect(u); }\n'
        '  void xml() throws Exception { DocumentBuilderFactory.newInstance().newDocumentBuilder(); }\n'
        '  void md5() throws Exception { MessageDigest.getInstance("MD5"); }\n'
        '  void deser(ObjectInputStream ois) throws Exception { ois.readObject(); }\n'
        "}\n"
    ).encode()
    _, _, java_errs = detect_file_errors("src/Ctrl.java", java_src)
    assert {
        "JAVA_SQL_INJECTION",
        "JAVA_COMMAND_EXEC",
        "JAVA_PATH_TRAVERSAL",
        "JAVA_XSS_RAW_HTML",
        "JAVA_OPEN_REDIRECT",
        "JAVA_XXE_INJECTION",
        "JAVA_WEAK_CRYPTO",
        "JAVA_INSECURE_DESERIALIZATION",
    } <= _rule_ids(java_errs)

    props = (
        "debug=true\n"
        "management.endpoints.web.exposure.include=*\n"
        "spring.web.cors.allowed-origins=*\n"
        "spring.web.cors.allow-credentials=true\n"
        "spring.datasource.password=password123\n"
        "spring.data.mongodb.uri=mongodb://" + os.environ.get("DB_USER", "") + ":" + os.environ.get("DB_PASSWORD", "") + "@localhost:27017/db\n"
    ).encode()
    _, _, prop_errs = detect_file_errors("src/main/resources/application.properties", props)
    assert {
        "CONFIG_DEBUG_MODE",
        "CONFIG_EXPOSED_ACTUATOR",
        "CONFIG_PERMISSIVE_CORS",
        "SECRET_HARDCODED_CONFIG",
        "SECRET_DB_URI_CREDENTIALS",
    } <= _rule_ids(prop_errs)
