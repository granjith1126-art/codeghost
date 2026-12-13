"""Fixing statically detected errors (no failing test needed)."""

from pathlib import Path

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


def test_model_fallback_accepts_a_verified_fix(tmp_path):
    src = 'public class A {\n    void run(String u) {\n        Runtime.getRuntime().exec(u);\n    }\n}\n'
    (tmp_path / "A.java").write_text(src)
    good = "```java\n    void run(String u) {\n        System.out.println(u);\n    }\n```"
    res = FindingsFixer(ScriptedModel([good])).fix(tmp_path)
    assert res.fixed == 1 and res.attempts[0].source.startswith("model:")
    assert "Runtime.getRuntime().exec" not in res.changed_files["A.java"]


def test_model_patch_that_adds_a_new_problem_is_rejected(tmp_path):
    src = 'public class A {\n    void run(String u) {\n        Runtime.getRuntime().exec(u);\n    }\n}\n'
    (tmp_path / "A.java").write_text(src)
    bad = "```java\n    void run(String u) {\n        Runtime.getRuntime().exec(u); int x = 1 / 0;\n    }\n```"
    res = FindingsFixer(ScriptedModel([bad, bad])).fix(tmp_path)
    assert res.fixed == 0 and res.changed_files == {}
    assert res.attempts[0].outcome in ("still_failing", "regression")


def test_invalid_model_answer_is_not_applied(tmp_path):
    src = 'public class A {\n    void run(String u) {\n        Runtime.getRuntime().exec(u);\n    }\n}\n'
    (tmp_path / "A.java").write_text(src)
    res = FindingsFixer(ScriptedModel(["no code block here", "still none"])).fix(tmp_path)
    assert res.fixed == 0 and res.attempts[0].outcome == "invalid_answer"
