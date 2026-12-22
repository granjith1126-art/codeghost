"""Fixing statically detected errors (no failing test needed)."""

import shutil
import subprocess
from pathlib import Path

import pytest

from codeghost_core.healing.findings_fix import FindingsFixer, env_name
from codeghost_core.healing.local_model import ScriptedModel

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
    # bytes, so that Windows does not turn "\n" into "\r\n" while the test files are written (the fixer keeps a file's own line endings)
    (tmp_path / "src" / "Svc.java").write_bytes(JAVA.encode("utf-8"))
    (tmp_path / "src" / "application.properties").write_bytes(PROPS.encode("utf-8"))
    (tmp_path / "tool.py").write_bytes(PY.encode("utf-8"))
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
    assert (repo / "src" / "Svc.java").read_bytes() == JAVA.encode("utf-8")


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
    from codeghost_core.analysis.universal_scanner import detect_file_errors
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


EXTRA_JAVA = '''package demo;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.Map;

public class Api {
    public static final String JWT_SECRET = "super_secret_jwt_key_12345";
    public static final String MODE = "production-mode";

    public static void main(String[] args) {
        System.setProperty("logging.level.root", "DEBUG");
    }

    public String cors() {
        return builder().allowedOrigins("*").toString();
    }

    String builder() { return ""; }

    public String login(String username) {
        String token = "fake_jwt_token_" + username + "_" + System.currentTimeMillis();
        return token;
    }

    public String read(String filename) throws IOException {
        String filePath = System.getProperty("user.dir") + "/uploads/" + filename;
        return new String(Files.readAllBytes(Paths.get(filePath)));
    }

    public Map<String, Object> debug() {
        Map<String, Object> response = new HashMap<>();
        response.put("password", "hashed_password");
        response.put("jwt_secret", Api.JWT_SECRET);
        return response;
    }
}
'''


def test_new_java_rules_detect_and_fix(tmp_path):
    (tmp_path / "Api.java").write_text(EXTRA_JAVA)
    before = _scan(tmp_path, "Api.java", EXTRA_JAVA)
    assert {"JAVA_HARDCODED_SECRET_CONSTANT", "JAVA_PREDICTABLE_TOKEN", "JAVA_DEBUG_LOGGING",
            "JAVA_PATH_TRAVERSAL", "JAVA_INFO_DISCLOSURE"} <= set(before)
    assert before.count("JAVA_HARDCODED_SECRET_CONSTANT") == 1      # MODE is not a secret name
    assert before.count("JAVA_INFO_DISCLOSURE") == 1                 # the seed value "hashed_password" is a literal, not a leak
    res = FindingsFixer(model=None, compile_check=False).fix(tmp_path)
    fixed = res.changed_files["Api.java"]
    assert 'JWT_SECRET = System.getenv("JWT_SECRET");' in fixed
    assert "java.util.UUID.randomUUID().toString()" in fixed and '"INFO"' in fixed
    assert fixed.count("Invalid path") == 1 and "normalize()" in fixed
    assert 'response.put("jwt_secret"' not in fixed and 'response.put("password", "hashed_password")' in fixed
    assert _scan(tmp_path, "Api.java", fixed) == []


def test_cors_wildcard_in_code_and_missing_admin_auth():
    cors = 'class C {\n  void a(Object r) {\n    r.allowedOrigins("*");\n  }\n}\n'
    assert _scan(None, "C.java", cors) == ["JAVA_CORS_WILDCARD"]
    admin = ('class A {\n  @DeleteMapping("/admin/users/{id}")\n  public void del(int id) {\n    users.remove(id);\n  }\n}\n')
    secured = admin.replace("  @Delete", "  @PreAuthorize(\"hasRole('ADMIN')\")\n  @Delete")
    assert _scan(None, "A.java", admin) == ["JAVA_MISSING_AUTH"]
    assert _scan(None, "A.java", secured) == []


def test_missing_auth_is_reported_but_never_patched_by_the_model(tmp_path):
    src = 'class A {\n  @DeleteMapping("/admin/users/{id}")\n  public void del(int id) {\n    users.remove(id);\n  }\n}\n'
    (tmp_path / "A.java").write_text(src)
    model = ScriptedModel(["```\nanything\n```"])
    res = FindingsFixer(model=model, compile_check=False).fix(tmp_path)
    assert res.fixed == 0 and not res.changed_files
    assert [a.outcome for a in res.attempts] == ["manual_review"]
    assert not model.calls if hasattr(model, "calls") else True


POM = '''<project>
  <dependencies>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>2.9.9</version>
    </dependency>
    <dependency>
      <groupId>log4j</groupId>
      <artifactId>log4j</artifactId>
      <version>1.2.17</version>
    </dependency>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
      <version>${commons.text.version}</version>
    </dependency>
    <dependency>
      <groupId>commons-io</groupId>
      <artifactId>commons-io</artifactId>
      <version>2.11.0</version>
    </dependency>
  </dependencies>
</project>
'''


def test_vulnerable_dependencies_are_found_and_safe_bumps_applied(tmp_path):
    (tmp_path / "pom.xml").write_text(POM)
    before = _scan(tmp_path, "pom.xml", POM)
    assert before == ["DEPENDENCY_VULNERABLE", "DEPENDENCY_VULNERABLE"]      # property versions and fixed versions are skipped
    res = FindingsFixer(model=None).fix(tmp_path)
    fixed = res.changed_files["pom.xml"]
    assert "<version>2.9.10.8</version>" in fixed and "<version>1.2.17</version>" in fixed
    assert res.fixed == 1 and sorted(a.outcome for a in res.attempts) == ["accepted", "manual_review"]
    assert _scan(tmp_path, "pom.xml", fixed) == ["DEPENDENCY_VULNERABLE"]


def test_version_comparison():
    from codeghost_core.analysis.dependency_vulns import TABLE, is_affected, version_tuple
    assert version_tuple("4.1.36.Final") == (4, 1, 36) and version_tuple("2.9.10.8") == (2, 9, 10, 8)
    jd = TABLE[("com.fasterxml.jackson.core", "jackson-databind")]
    assert is_affected(jd, "2.9.9") and is_affected(jd, "2.9.10") and not is_affected(jd, "2.9.10.8") and not is_affected(jd, "2.13.0")
    assert not is_affected(jd, "garbage")


REQS = """# web app
Django==2.2.10
requests==2.25.0
PyYAML==5.3.1  # config
Pillow==9.0.0
flask>=1.0
urllib3==2.0.4
-r other.txt
"""

PKG = '''{
  "name": "demo",
  "dependencies": {
    "lodash": "^4.17.15",
    "express": "4.17.1",
    "jquery": "~1.12.4",
    "react": "^18.2.0"
  },
  "devDependencies": {
    "minimist": "1.2.0"
  }
}
'''


def test_python_and_npm_dependencies(tmp_path):
    (tmp_path / "requirements.txt").write_text(REQS)
    (tmp_path / "package.json").write_text(PKG)
    assert _scan(tmp_path, "requirements.txt", REQS) == ["DEPENDENCY_VULNERABLE"] * 4      # not >= ranges, not fixed pins
    assert _scan(tmp_path, "package.json", PKG) == ["DEPENDENCY_VULNERABLE"] * 4
    res = FindingsFixer(model=None).fix(tmp_path)
    req, pkg = res.changed_files["requirements.txt"], res.changed_files["package.json"]
    assert "requests==2.31.0" in req and "PyYAML==5.4.1  # config" in req
    assert "Django==2.2.10" in req and "Pillow==9.0.0" in req            # major change / no drop-in: left for a human
    assert '"lodash": "^4.17.21"' in pkg and '"express": "4.19.2"' in pkg and '"minimist": "1.2.6"' in pkg
    assert '"jquery": "~1.12.4"' in pkg                                    # 1.x -> 3.x is a major change
    assert sorted({a.outcome for a in res.attempts}) == ["accepted", "manual_review"]
    assert res.fixed == 5
    import json
    json.loads(pkg)


class _Exploding:
    name = "exploding"

    def generate(self, prompt, max_tokens=768, temperature=0.2):
        raise ValueError("Requested tokens exceed context window")


def test_oversized_lines_and_model_errors_do_not_abort_the_run(tmp_path):
    big = 'var a = eval("x");' + " x" * 6000                     # a minified one-liner far above the model's context
    (tmp_path / "bundle.js").write_text(big + "\n")
    (tmp_path / "small.js").write_text('const q = eval(input);\n')
    res = FindingsFixer(model=_Exploding()).fix(tmp_path)           # must return normally, not raise
    assert res.total >= 1
    assert all(a.outcome in ("too_large", "model_error", "no_fix", "accepted", "manual_review", "invalid_answer", "still_failing", "regression") for a in res.attempts)


def test_ci_kubernetes_and_terraform_rules_detect_and_fix(tmp_path):
    files = {
        ".github/workflows/ci.yml": "on:\n  pull_request_target:\npermissions: write-all\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - uses: someone/action@main\n      - run: |\n          echo ${{ github.event.issue.body }}\n",
        "k8s/dep.yaml": "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      hostNetwork: true\n      containers:\n      - name: a\n        image: nginx:1.25\n        securityContext:\n          privileged: true\n",
        "main.tf": 'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\nresource "aws_db_instance" "d" {\n  publicly_accessible = true\n  storage_encrypted = false\n  password = "hunter2hunter2"\n}\n',
    }
    for rel, text in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
    assert sorted(_scan(tmp_path, ".github/workflows/ci.yml", files[".github/workflows/ci.yml"])) == sorted(
        ["GHA_PERMISSIONS_WRITE_ALL", "GHA_PWN_REQUEST", "GHA_UNPINNED_ACTION", "GHA_SCRIPT_INJECTION"])
    res = FindingsFixer(model=None).fix(tmp_path)
    tf = res.changed_files["main.tf"]
    assert 'acl = "private"' in tf and "publicly_accessible = false" in tf and "storage_encrypted = true" in tf and "var.REPLACE_WITH_SECRET" in tf
    k8s = res.changed_files["k8s/dep.yaml"]
    assert "privileged: false" in k8s and "hostNetwork: false" in k8s and "image: nginx:1.25" in k8s
    assert "permissions: read-all" in res.changed_files[".github/workflows/ci.yml"]
    outcomes = {a.rule_id: a.outcome for a in res.attempts}
    assert outcomes["GHA_UNPINNED_ACTION"] in ("no_fix", "manual_review") or outcomes["GHA_UNPINNED_ACTION"] != "accepted"


# ---- SQL injection, GitHub Action pinning, opt-in major upgrades
SQL_JAVA = '''package demo;

import java.sql.*;

public class Dao {
    public String find(Connection conn, String name, int age) throws SQLException {
        Statement stmt = conn.createStatement();
        String q = "SELECT * FROM users WHERE name = '" + name + "' AND age > " + age;
        ResultSet rs = stmt.executeQuery(q);
        return rs.next() ? rs.getString(1) : null;
    }

    public void remove(Connection conn, String id) throws SQLException {
        conn.createStatement().executeUpdate("DELETE FROM t WHERE id = '" + id + "'");
    }

    public ResultSet byTable(Connection conn, String table) throws SQLException {
        return conn.createStatement().executeQuery("SELECT * FROM " + table);
    }
}
'''


def test_sql_injection_becomes_prepared_statements_and_still_compiles(tmp_path):
    src = tmp_path / "src" / "demo"
    src.mkdir(parents=True)
    (src / "Dao.java").write_text(SQL_JAVA, encoding="utf-8")
    res = FindingsFixer(None).fix(tmp_path)
    fixed = res.changed_files["src/demo/Dao.java"]
    assert 'prepareStatement(q)' in fixed and "ps.setObject(1, name);" in fixed and "ps.setObject(2, age);" in fixed
    assert 'prepareStatement("DELETE FROM t WHERE id = ?")' in fixed and "ps.executeUpdate();" in fixed
    assert '"SELECT * FROM " + table' in fixed                    # a table name cannot be a parameter: left for a human
    assert [a.outcome for a in res.attempts if a.rule_id == "JAVA_SQL_INJECTION"].count("accepted") == 2
    if shutil.which("javac"):
        out = tmp_path / "out"
        out.mkdir()
        (out / "Dao.java").write_text(fixed, encoding="utf-8")
        run = subprocess.run(["javac", "-d", str(out), str(out / "Dao.java")], capture_output=True, text=True)
        assert run.returncode == 0, run.stderr


WORKFLOW = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: acme/tool@main\n"


def test_unpinned_action_is_pinned_to_the_latest_release_commit(tmp_path, monkeypatch):
    from codeghost_core.healing import findings_fix
    monkeypatch.setattr(findings_fix, "_latest_release", lambda repo: ("v2.3.1", "a" * 40) if repo == "acme/tool" else None)
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "ci.yml").write_text(WORKFLOW, encoding="utf-8")
    res = FindingsFixer(None).fix(tmp_path)
    assert f"uses: acme/tool@{'a' * 40} # v2.3.1" in res.changed_files[".github/workflows/ci.yml"]


def test_unpinned_action_without_a_resolvable_release_is_left_for_a_human_and_the_model_is_not_asked(tmp_path, monkeypatch):
    from codeghost_core.healing import findings_fix
    monkeypatch.setattr(findings_fix, "_latest_release", lambda repo: None)
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "ci.yml").write_text(WORKFLOW, encoding="utf-8")
    model = ScriptedModel(["```\n      - uses: acme/tool@v9\n```"])
    res = FindingsFixer(model).fix(tmp_path)
    assert not res.changed_files and [a.outcome for a in res.attempts] == ["manual_review"]


def test_major_dependency_upgrade_needs_opt_in(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("flask==0.12.2\n", encoding="utf-8")
    monkeypatch.delenv("CODEGHOST_ALLOW_MAJOR_UPGRADES", raising=False)
    res = FindingsFixer(None).fix(tmp_path)
    assert not res.changed_files and res.attempts[0].outcome == "manual_review"
    monkeypatch.setenv("CODEGHOST_ALLOW_MAJOR_UPGRADES", "1")
    res = FindingsFixer(None).fix(tmp_path)
    new = res.changed_files["requirements.txt"]
    assert new.startswith("flask==") and "0.12.2" not in new


# ---- found by reading the verified patches two real models produced on aiohttp (reports/validation/model-comparison.md) ----
def test_model_patch_may_not_delete_neighbouring_statements():
    from codeghost_core.healing.findings_fix import stays_local
    old = ["def test():", "    def ctx():", "        raise RuntimeError('x')", "        print('dead')", "", "    app = make()", "    app.run()"]
    # the finding is the dead print (line 4): deleting it is fine ...
    assert stays_local(old, old[:3] + old[4:], 4, "UNREACHABLE_CODE")
    # ... deleting the raise before it (what a 1.5B model did) or the unrelated `app = make()` outside the block (what a 3B model did) is not
    assert not stays_local(old, old[:2] + old[3:], 4, "UNREACHABLE_CODE")
    assert not stays_local(old, old[:4] + old[5:5] + old[6:], 4, "UNREACHABLE_CODE")


def test_model_patch_rewriting_only_the_finding_statement_or_adding_an_import_is_allowed():
    from codeghost_core.healing.findings_fix import stays_local
    old = ["def avg(xs):", "    return sum(xs) / len(xs)", "", "x = 1"]
    assert stays_local(old, ["def avg(xs):", "    return sum(xs) / len(xs) if xs else 0", "", "x = 1"], 2, "UNGUARDED_DIVISION")
    assert stays_local(old, ["import math", "def avg(xs):", "    return sum(xs) / len(xs)", "", "x = 1"], 2, "UNGUARDED_DIVISION")
    assert not stays_local(old, ["def avg(xs):", "    return sum(xs) / len(xs)", "", "x = 2"], 2, "UNGUARDED_DIVISION")


def test_yield_after_raise_is_not_unreachable_and_tests_may_divide_by_zero_and_dockerignore_is_not_a_dockerfile():
    from codeghost_core.analysis.universal_scanner import classify_file_type, detect_file_errors
    gen = b"async def f():\n    raise RuntimeError('x')\n    yield\n"
    assert not [e for e in detect_file_errors("tests/a.py", gen)[2] if e.rule_id == "UNREACHABLE_CODE"]
    assert [e for e in detect_file_errors("a.py", b"def f():\n    return 1\n    print(2)\n")[2] if e.rule_id == "UNREACHABLE_CODE"]
    assert not [e for e in detect_file_errors("tests/test_a.py", b"def test():\n    1 / 0\n")[2] if e.rule_id == "LITERAL_ZERO_DIVISION"]
    assert [e for e in detect_file_errors("a.py", b"def f():\n    return 1 / 0\n")[2] if e.rule_id == "LITERAL_ZERO_DIVISION"]
    assert classify_file_type("tools/testing/Dockerfile.dockerignore") != "dockerfile" and classify_file_type("Dockerfile.dev") == "dockerfile"


def test_secret_fix_puts_import_os_after_shebang_docstring_and_future_import(tmp_path):
    from codeghost_core.healing.findings_fix import _add_python_import
    out = _add_python_import(['#!/usr/bin/env python3', '"""Doc', 'more"""', 'from __future__ import annotations', 'import sys', 'x = 1'])
    assert out[:5] == ['#!/usr/bin/env python3', '"""Doc', 'more"""', 'from __future__ import annotations', 'import os']
    assert _add_python_import(['#!/usr/bin/env python3', 'x = 1'])[:2] == ['#!/usr/bin/env python3', 'import os']
    assert _add_python_import(['import os', 'x = 1']) == ['import os', 'x = 1']


URL_ONLY_RESOLVED = """import java.net.MalformedURLException;
import java.net.URL;

public class Node {
    public String absUrl(String relUrl) throws MalformedURLException {
        URL abs = new URL(relUrl);
        return abs.toExternalForm();
    }
}
"""


def test_ssrf_guard_only_where_the_url_is_opened(tmp_path):
    # jsoup's Node.absUrl only resolves a URL string; the old guard added a DNS lookup and broke 4 tests (Defects4J Jsoup-1)
    (tmp_path / "Node.java").write_text(URL_ONLY_RESOLVED)
    res = FindingsFixer(model=None, compile_check=False).fix(tmp_path)
    assert "Node.java" not in res.changed_files


DELIMITER_TOKENS = """public class GitContributionsProvider {
    public String split(String log) {
        String commitToken = "@@commit@@";
        String infoToken = "@@info@@";
        return log.replace(commitToken, "").replace(infoToken, "");
    }
}
"""

CONSOLE_ONLY = """class Step {
    private final String description;
    Step(String d) { this.description = d; }
    public void rollback() {
        System.out.println("No rollback found for step '" + description + "'");
    }
}
"""


def test_format_tokens_are_not_moved_to_the_environment(tmp_path):
    # Defects4J Mockito-1: "@@commit@@" became System.getenv("COMMIT_TOKEN") -> null -> NullPointerException
    (tmp_path / "GitContributionsProvider.java").write_text(DELIMITER_TOKENS)
    res = FindingsFixer(model=None, compile_check=False).fix(tmp_path)
    assert "System.getenv" not in res.changed_files.get("GitContributionsProvider.java", "")


def test_console_output_is_not_html():
    assert "JAVA_XSS_RAW_HTML" not in _scan(None, "Step.java", CONSOLE_ONLY)
