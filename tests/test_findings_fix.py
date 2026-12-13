"""Fixing statically detected errors (no failing test needed)."""

import shutil
import subprocess
from pathlib import Path

import pytest

from backend.healing.findings_fix import FindingsFixer, env_name
from backend.healing.local_model import ScriptedModel

JAVA = '''package demo;

import java.security.MessageDigest;
import java.util.Random;

public class Svc {
    public static final String API_KEY = "AKIA_FAKE_JAVA_KEY_FOR_TESTING_ONLY";

    public boolean isAdmin(String role) {
        return role == "admin";
    }

    public byte[] hash(String p) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return md.digest(p.getBytes());
    }

    public int token() {
        Random r = new Random();
        return r.nextInt();
    }

    public void load() {
        try { Integer.parseInt("x"); } catch (Exception e) { }
    }

    public void fail() throws Exception {
        throw new Exception("Database connection failed: jdbc:mysql://admin:password@localhost:3306/mydb");
    }
}
'''

PROPS = "app.name=demo\napp.jwt.secret=super_secret_jwt_key_12345\naws.accessKeyId=AKIA_FAKE_JAVA_KEY_FOR_TESTING_ONLY\n"

PY = 'import json\n\nTOKEN = "ghp_' + "a" * 36 + '"\n\n\ndef go():\n    return TOKEN\n'


def _repo(tmp_path: Path) -> Path:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Svc.java").write_text(JAVA)
    (tmp_path / "src" / "application.properties").write_text(PROPS)
    (tmp_path / "tool.py").write_text(PY)
    return tmp_path


def test_env_name():
    assert env_name("dbPassword") == "DB_PASSWORD"
    assert env_name("spring.datasource.password") == "SPRING_DATASOURCE_PASSWORD"


def test_rules_fix_java_config_and_python_without_a_model(tmp_path):
    repo = _repo(tmp_path)
    res = FindingsFixer(model=None).fix(repo)
    assert res.total > 0 and res.fixed == res.total, [(a.rule_id, a.outcome) for a in res.attempts]
    java = res.changed_files["src/Svc.java"]
    assert 'System.getenv("API_KEY")' in java
    assert '"admin".equals(role)' in java
    assert 'getInstance("SHA-256")' in java
    assert "new java.security.SecureRandom()" in java
    assert "admin:password@" not in java
    assert "AKIA_FAKE" not in res.changed_files["src/application.properties"]
    assert "${APP_JWT_SECRET}" in res.changed_files["src/application.properties"]
    py = res.changed_files["tool.py"]
    assert py.startswith("import os\n") or "\nimport os\n" in py
    assert 'os.environ.get("' in py and "ghp_" not in py
    assert "---" in res.diff and "+++" in res.diff


def test_original_repo_is_never_modified(tmp_path):
    repo = _repo(tmp_path)
    FindingsFixer(model=None).fix(repo)
    assert (repo / "src" / "Svc.java").read_text() == JAVA


def test_clean_repo_is_a_noop(tmp_path):
    (tmp_path / "ok.py").write_text("def f(x):\n    return x + 1\n")
    res = FindingsFixer(model=None).fix(tmp_path)
    assert (res.total, res.fixed, res.changed_files) == (0, 0, {})


SQLI = (
    'public class A {\n'
    '    String run(String u) {\n'
    '        String q = "SELECT * FROM users WHERE name = \'" + u + "\'";\n'
    '        return q;\n'
    '    }\n'
    '}\n'
)
needs_javac = pytest.mark.skipif(shutil.which("javac") is None, reason="javac not installed")


def _window_answer(q_line, *extra):
    """A model reply that rewrites the five-line window the fixer sends (class header .. closing brace of run)."""
    body = ["public class A {", "    String run(String u) {", q_line, *extra, "        return q;", "    }"]
    return "```java\n" + "\n".join(body) + "\n```"


SAFE_Q = '        String q = "SELECT * FROM users WHERE name = ?";'
UNSAFE_Q = '        String q = "SELECT * FROM users WHERE name = \'" + u + "\'";'


def test_model_fallback_accepts_a_verified_fix(tmp_path):
    (tmp_path / "A.java").write_text(SQLI)
    res = FindingsFixer(ScriptedModel([_window_answer(SAFE_Q)])).fix(tmp_path)
    assert res.fixed == 1 and res.attempts[0].source.startswith("model:")
    assert "+ u +" not in res.changed_files["A.java"]


def test_model_patch_that_adds_a_new_problem_is_rejected(tmp_path):
    (tmp_path / "A.java").write_text(SQLI)
    bad = _window_answer(UNSAFE_Q, "        int x = 1 / 0;")
    res = FindingsFixer(ScriptedModel([bad, bad])).fix(tmp_path)
    assert res.fixed == 0 and res.changed_files == {}
    assert res.attempts[0].outcome in ("still_failing", "regression")


def test_invalid_model_answer_is_not_applied(tmp_path):
    (tmp_path / "A.java").write_text(SQLI)
    res = FindingsFixer(ScriptedModel(["no code block here", "still none"])).fix(tmp_path)
    assert res.fixed == 0 and res.attempts[0].outcome == "invalid_answer"


@needs_javac
def test_compile_gate_rejects_a_patch_that_uses_an_undefined_variable(tmp_path):
    (tmp_path / "A.java").write_text(SQLI)
    broken = _window_answer(SAFE_Q, "        connection.prepareStatement(q);")      # `connection` does not exist
    res = FindingsFixer(ScriptedModel([broken, broken])).fix(tmp_path)
    assert res.fixed == 0 and res.changed_files == {}
    assert res.attempts[0].outcome == "compile_error" and res.compile_checked


def test_compile_gate_can_be_switched_off(tmp_path):
    (tmp_path / "A.java").write_text(SQLI)
    broken = _window_answer(SAFE_Q, "        connection.prepareStatement(q);")
    res = FindingsFixer(ScriptedModel([broken]), compile_check=False).fix(tmp_path)
    assert res.fixed == 1 and not res.compile_checked


SECURITY_JAVA = """package demo;

import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import org.yaml.snakeyaml.Yaml;

public class Web {
    public String run(String cmd) throws Exception {
        Process p = Runtime.getRuntime().exec(cmd);
        return p.toString();
    }

    public String search(String query) {
        return "<h1>Results for: " + query + "</h1>";
    }

    public void fetch(String url) throws Exception {
        URL target = new URL(url);
        HttpURLConnection c = (HttpURLConnection) target.openConnection();
        c.getResponseCode();
    }

    public Object read(byte[] data) throws Exception {
        ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(data));
        return in.readObject();
    }

    public void xml(String x) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        DocumentBuilder b = factory.newDocumentBuilder();
        b.parse(new ByteArrayInputStream(x.getBytes()));
    }

    public Object yaml(String y) {
        Yaml yaml = new Yaml();
        return yaml.load(y);
    }

    public void go(String url, javax.servlet.http.HttpServletResponse response) throws IOException {
        response.sendRedirect(url);
    }
}
"""


def _scan(tmp_path, name, text):
    from backend.analysis.universal_scanner import detect_file_errors
    return [e.rule_id for e in detect_file_errors(name, text.encode())[2] if e.severity in ("error", "warning")]


def test_security_templates_fix_what_the_scanner_flags(tmp_path):
    (tmp_path / "Web.java").write_text(SECURITY_JAVA)
    before = _scan(tmp_path, "Web.java", SECURITY_JAVA)
    assert {"JAVA_COMMAND_EXEC", "JAVA_XSS_RAW_HTML", "JAVA_SSRF_URL", "JAVA_INSECURE_DESERIALIZATION",
            "JAVA_XXE_INJECTION", "JAVA_UNSAFE_YAML", "JAVA_OPEN_REDIRECT"} <= set(before)
    res = FindingsFixer(model=None, compile_check=False).fix(tmp_path)
    fixed = res.changed_files["Web.java"]
    assert _scan(tmp_path, "Web.java", fixed) == []
    assert res.fixed == res.total == len(before)
    assert "import org.yaml.snakeyaml.constructor.SafeConstructor;" in fixed
    assert "new Yaml(new SafeConstructor())" in fixed and "setObjectInputFilter" in fixed
    assert "disallow-doctype-decl" in fixed and "allowedCommands" in fixed


def test_guarded_code_is_not_flagged_but_unguarded_is():
    guarded = ('class G {\n  String s(String q) {\n    return "<p>" + q.replace("<", "&lt;") + "</p>";\n  }\n'
               '  void r(String u, javax.servlet.http.HttpServletResponse res) throws Exception {\n'
               '    if (!u.startsWith("/")) { throw new IllegalArgumentException(); }\n    res.sendRedirect(u);\n  }\n}\n')
    unguarded = ('class G {\n  String s(String q) {\n    return "<p>" + q + "</p>";\n  }\n'
                 '  void r(String u, javax.servlet.http.HttpServletResponse res) throws Exception {\n    res.sendRedirect(u);\n  }\n}\n')
    assert _scan(None, "G.java", guarded) == []
    assert sorted(_scan(None, "G.java", unguarded)) == ["JAVA_OPEN_REDIRECT", "JAVA_XSS_RAW_HTML"]
    literal = 'class L {\n  void a() throws Exception {\n    Runtime.getRuntime().exec("ls");\n  }\n}\n'
    assert _scan(None, "L.java", literal) == []


@needs_javac
def test_fixed_security_code_still_compiles(tmp_path):
    (tmp_path / "Web.java").write_text(SECURITY_JAVA.replace("import org.yaml.snakeyaml.Yaml;\n", "")
                                       .replace("Yaml yaml = new Yaml();\n        return yaml.load(y);", "return y;")
                                       .replace("javax.servlet.http.HttpServletResponse", "Object")
                                       .replace("response.sendRedirect(url);", "String r = url;"))
    res = FindingsFixer(model=None).fix(tmp_path)
    assert res.compile_checked and res.fixed == res.total
    out = tmp_path / "out"
    out.mkdir()
    (out / "Web.java").write_text(res.changed_files["Web.java"])
    proc = subprocess.run(["javac", "-d", str(out), str(out / "Web.java")], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


def test_windows_line_endings_are_preserved_and_the_diff_stays_small(tmp_path):
    crlf = SECURITY_JAVA.replace("\n", "\r\n")
    (tmp_path / "Web.java").write_bytes(crlf.encode())
    res = FindingsFixer(model=None, compile_check=False).fix(tmp_path)
    out = res.changed_files["Web.java"]
    assert "\n" not in out.replace("\r\n", "")          # no bare LF: no mixed endings
    changed = [ln for ln in res.diff.splitlines() if ln[:1] in "+-" and not ln.startswith(("+++", "---"))]
    assert 0 < len(changed) < 60                          # not every line of the file


def test_properties_rules(tmp_path):
    (tmp_path / "application.properties").write_text(
        "debug=true\nmanagement.endpoints.web.exposure.include=*\n"
        "spring.web.cors.allowed-origins=*\nspring.web.cors.allow-credentials=true\n")
    res = FindingsFixer(model=None).fix(tmp_path)
    out = res.changed_files["application.properties"]
    assert "debug=false" in out and "include=health,info" in out
    assert "allowed-origins=${CORS_ALLOWED_ORIGINS:http://localhost:3000}" in out
    assert res.fixed == res.total == 3
