"""Tests for Milestones 5 (SecurityInvestigator), 6 (RepairPipeline), and 7 (VerificationEngine)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from codeghost_core.analysis.universal_scanner import detect_file_errors
from codeghost_core.healing.repair_pipeline import AutonomousRepairPipeline
from codeghost_core.investigation import SecurityInvestigator
from codeghost_core.verification import VerificationEngine


@dataclass
class _DummyMatch:
    score: float
    commit_message: str
    file_path: str
    commit_sha: str
    language: str
    code: str


class _DummyRetriever:
    def retrieve(self, query, top_k=5):
        return [
            _DummyMatch(0.88, "unrelated footer padding tweak", "styles.css", "aaaa1111", "python", "margin: 0"),
            _DummyMatch(0.84, "parameterize sqlite execute query in user lookup", "app.py", "bbbb2222", "python", "cursor.execute('SELECT * FROM users WHERE id=?', (uid,))"),
        ]


def test_m5_investigator_evidence_precedents_fp_and_abstention(tmp_path: Path):
    repo = tmp_path / "inv_repo"
    repo.mkdir()
    app_py = repo / "app.py"
    app_py.write_text(
        "from fastapi import FastAPI\n"
        "import requests, sqlite3\n\n"
        "app = FastAPI()\n\n"
        "@app.get('/user')\n"
        "def get_user(uid: str):\n"
        "    conn = sqlite3.connect('db.sqlite')\n"
        "    return conn.execute(f\"SELECT * FROM users WHERE id='{uid}'\").fetchall()\n\n"
        "def dead_branch(url: str):\n"
        "    return 'ok'\n"
        "    requests.get(url, verify=False)\n",
        encoding="utf-8",
    )

    inv = SecurityInvestigator()
    # 1. Real finding with filtered RAG precedent (rejects unrelated CSS tweak, keeps sqlite fix)
    rep = inv.investigate(
        repo,
        {"rule_id": "TAINT_SQL_INJECTION", "severity": "error", "file_path": "app.py", "line": 9, "message": "SQL injection"},
        retriever=_DummyRetriever(),
    )
    assert rep.status == "CONFIRMED_RISK"
    assert rep.cwe == "CWE-89"
    assert rep.evidence.cfg_reachable is True
    assert any("/user" in ep for ep in rep.evidence.entry_points_in_file)
    assert [p.commit_sha for p in rep.evidence.historical_precedents] == ["bbbb2222"]

    # 2. CFG unreachable line -> LIKELY_FALSE_POSITIVE
    fp_rep = inv.investigate(
        repo,
        {"rule_id": "PY_TLS_VERIFY_OFF", "severity": "warning", "file_path": "app.py", "line": 13, "message": "verify=False"},
    )
    assert fp_rep.status == "LIKELY_FALSE_POSITIVE"
    assert fp_rep.evidence.cfg_reachable is False

    # 3. Missing file / path escape -> ABSTAINED_INSUFFICIENT_EVIDENCE
    ab = inv.investigate(repo, {"rule_id": "SQLI", "file_path": "../../etc/passwd", "line": 1, "message": ""})
    assert ab.status == "ABSTAINED_INSUFFICIENT_EVIDENCE"


def test_m7_independent_verification_engine(tmp_path: Path):
    repo = tmp_path / "ver_repo"
    repo.mkdir()
    src = "import requests\n\ndef fetch(url):\n    return requests.get(url, verify=False)\n"
    (repo / "client.py").write_text(src, encoding="utf-8")
    # The test used to sit in client.py, where pytest does not look: "no tests collected" was counted as "tests passed".
    (repo / "test_client.py").write_text("def test_ok():\n    assert 'verify=' in open('client.py').read()\n", encoding="utf-8")

    ve = VerificationEngine()

    # Valid fix passes syntax, boundary, target elimination, non-regression, and isolated pytest!
    v_ok = ve.verify_patch(
        file_path="client.py",
        before_text=src,
        after_text=src.replace("verify=False", "verify=True"),
        target_rule_id="PY_TLS_VERIFY_OFF",
        target_line=4,
        repo_root=repo,
        run_tests=True,
    )
    assert v_ok.approved is True
    assert v_ok.verdict == "VERIFIED"
    assert v_ok.tests_ok is True
    assert (repo / "client.py").read_text(encoding="utf-8") == src

    # Rejects suppression comments
    v_sup = ve.verify_patch(
        file_path="client.py",
        before_text=src,
        after_text=src.replace("verify=False", "verify=False  # nosec"),
        target_rule_id="PY_TLS_VERIFY_OFF",
        target_line=4,
    )
    assert v_sup.approved is False
    assert v_sup.verdict == "REJECTED_BOUNDARY"

    # Rejects new syntax error
    v_syn = ve.verify_patch(
        file_path="client.py",
        before_text=src,
        after_text="import requests\ndef fetch(:\n",
        target_rule_id="PY_TLS_VERIFY_OFF",
        target_line=4,
    )
    assert v_syn.approved is False
    assert v_syn.verdict == "REJECTED_SYNTAX"

    # Rejects regression when patch introduces eval()
    v_reg = ve.verify_patch(
        file_path="client.py",
        before_text=src,
        after_text=src.replace("verify=False", "verify=eval('True')"),
        target_rule_id="PY_TLS_VERIFY_OFF",
        target_line=4,
    )
    assert v_reg.approved is False

    # Rejects isolated test failure without touching original repo
    (repo / "test_app.py").write_text("from client import fetch\n\ndef test_contract():\n    assert callable(fetch)\n", encoding="utf-8")
    v_tfail = ve.verify_patch(
        file_path="client.py",
        before_text=src,
        after_text="import requests\n\ndef other(url):\n    return url\n",
        target_rule_id="PY_TLS_VERIFY_OFF",
        target_line=4,
        repo_root=repo,
        run_tests=True,
    )
    assert v_tfail.approved is False
    assert v_tfail.verdict == "REJECTED_TEST_FAILURE"


def test_m6_autonomous_repair_pipeline_safe_and_suggestion_only(tmp_path: Path, monkeypatch):
    repo = tmp_path / "rep_repo"
    repo.mkdir()
    js_before = (
        "const jwt = require('jsonwebtoken');\n"
        "function auth(req, res) {\n"
        "    const c = jwt.decode(req.headers.authorization);\n"
        "    res.cookie('session', c.id, { httpOnly: false, secure: false });\n"
        "}\n"
    )
    (repo / "auth.js").write_text(js_before, encoding="utf-8")
    _, _, errs = detect_file_errors("auth.js", js_before.encode("utf-8"))
    jwt_err = next(e for e in errs if e.rule_id == "JWT_UNVERIFIED_DECODE")
    cookie_err = next(e for e in errs if e.rule_id == "INSECURE_COOKIE_FLAGS")

    pipe = AutonomousRepairPipeline(use_local_model=False)
    rep_jwt = pipe.repair_finding(repo, jwt_err)
    # No test ran, and jwt.verify() with an assumed secret changes behaviour: a suggestion, never "verified"
    assert rep_jwt.status == "SUGGESTION_ONLY" and rep_jwt.requires_human_approval and rep_jwt.verification_state == "partially_verified"
    assert rep_jwt.original_untouched is True
    assert "jwt.verify(" in (rep_jwt.proposed_text or "")
    # Original file remains untouched on disk!
    assert (repo / "auth.js").read_text(encoding="utf-8") == js_before

    rep_cookie = pipe.repair_finding(repo, cookie_err)
    assert rep_cookie.status == "SUGGESTION_ONLY"
    assert "httpOnly: true" in (rep_cookie.proposed_text or "")

    # AI-generated candidate stays suggestion-only!
    py_before = "import hashlib\n\ndef pw_hash(password):\n    return hashlib.sha256(password.encode()).hexdigest()\n"
    (repo / "pw.py").write_text(py_before, encoding="utf-8")
    from codeghost_core.healing.local_model import ScriptedModel

    mock_model = ScriptedModel([
        "```python\nimport bcrypt\n\ndef pw_hash(password):\n    return bcrypt.hashpw(password.encode(), bcrypt.gensalt())\n```\n"
    ])
    ai_pipe = AutonomousRepairPipeline(use_local_model=True, model=mock_model, allow_auto_apply_ai=False)
    rep_ai = ai_pipe.repair_finding(
        repo,
        {"rule_id": "INSECURE_PASSWORD_HASH", "severity": "error", "file_path": "pw.py", "line": 4, "message": "weak pw hash"},
    )
    assert rep_ai.status == "SUGGESTION_ONLY"
    assert rep_ai.requires_human_approval is True
    assert rep_ai.original_untouched is True
