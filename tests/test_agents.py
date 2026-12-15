import json
import subprocess
from pathlib import Path

from codeghost_core import cli
from codeghost_core.agents.investigator import Investigator
from codeghost_core.agents.reviewer import review
from codeghost_core.agents.verifier import syntax_check, verify_patch
from codeghost_core.analysis.codegraph import build_graph
from codeghost_core.healing.findings_fix import FindingsFixer


def _f(line=2, rule="X"):
    return {"line": line, "rule_id": rule}


# ------------------------------------------------------------------------------------------------------------- reviewer
def test_reviewer_approves_a_small_local_fix():
    r = review("a.py", "python", "def f():\n    try:\n        g()\n    except:\n        h()\n", "def f():\n    try:\n        g()\n    except Exception:\n        h()\n", _f(4))
    assert r.verdict == "approve"


def test_reviewer_rejects_silencing_comment_and_new_danger():
    before = "x = requests.get(u, verify=True)\n"
    assert review("a.py", "python", "x = f()\n", "x = f()  # noqa\n", _f(1)).verdict == "reject"
    assert review("a.py", "python", before, "x = requests.get(u, verify=False)\n", _f(1)).verdict == "reject"
    assert review("a.py", "python", "def f():\n    g()\n", "def f():\n    try:\n        g()\n    except Exception:\n        pass\n", _f(2)).verdict == "reject"
    assert review("a.js", "javascript", "a();\n", "eval(a);\n", _f(1)).verdict == "reject"


def test_reviewer_flags_removed_check_signature_change_and_far_edit():
    assert review("a.py", "python", "def f(x):\n    assert x > 0\n    return x\n", "def f(x):\n    return x\n", _f(2)).verdict == "needs_human"
    assert review("a.py", "python", "def f(x):\n    return x\n", "def f(x, y):\n    return x\n", _f(2)).verdict == "needs_human"
    assert review("a.py", "python", "def f(x):\n    return x\n", "", _f(1)).verdict == "reject"        # removing a function others may call
    far = "\n".join(f"a{i} = {i}" for i in range(100))
    assert review("a.py", "python", far, far.replace("a90 = 90", "a90 = 91"), _f(2)).verdict == "needs_human"


def test_reviewer_large_and_empty_changes():
    big_before = "\n".join(f"v{i} = {i}" for i in range(30))
    big_after = "\n".join(f"v{i} = {i + 1}" for i in range(30))
    assert review("a.py", "python", big_before, big_after, _f(1)).verdict == "needs_human"
    assert review("a.py", "python", "x = 1\n", "x = 1\n", _f(1)).verdict == "reject"


def test_import_added_at_top_is_not_a_far_edit():
    before = "\n" * 40 + "x = random.random()\n"
    after = "import secrets\n" + "\n" * 40 + "x = secrets.randbits(32)\n"
    assert review("a.py", "python", before, after, _f(41)).verdict == "approve"


# --------------------------------------------------------------------------------------------- the fixer obeys the veto
def test_fixer_does_not_apply_a_vetoed_patch(tmp_path):
    (tmp_path / "a.py").write_text("def f():\n    try:\n        g()\n    except:\n        h()\n")

    class No:
        verdict, reasons = "reject", ["test veto"]

    fx = FindingsFixer(model=None, reviewer=lambda *a: No()).fix(tmp_path)
    assert fx.fixed == 0 and "a.py" not in fx.changed_files
    assert [a.outcome for a in fx.attempts] == ["rejected"]


def test_fixer_without_reviewer_is_unchanged(tmp_path):
    (tmp_path / "a.py").write_text("def f():\n    try:\n        g()\n    except:\n        h()\n")
    fx = FindingsFixer(model=None).fix(tmp_path)
    assert fx.fixed == 1 and "except Exception:" in fx.changed_files["a.py"]


# ------------------------------------------------------------------------------------------------------- investigator
def _repo(tmp_path):
    files = {
        "app/db.py": "def find_user(name):\n    return name\n\ndef unused_helper(x):\n    return x\n",
        "app/web.py": "from app.db import find_user\nfrom flask import Flask\napp = Flask(__name__)\n\n@app.route('/u')\ndef users():\n    return find_user('x')\n",
        "tests/test_db.py": "from app.db import find_user\n\ndef test_a():\n    assert find_user('a') == 'a'\n",
        "page.php": "<?php\necho $_GET['x'];\n",
    }
    for n, t in files.items():
        p = tmp_path / n
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(t)
    g = build_graph(tmp_path)
    src = {p: (tmp_path / p).read_text().split("\n") for p in g.files}
    return Investigator(tmp_path, g, src)


def test_investigator_reachability_and_tests(tmp_path):
    inv = _repo(tmp_path)
    handler = inv.investigate({"file_path": "app/web.py", "line": 7, "severity": "error"}, with_history=False)
    assert handler.entry_point and handler.exposure == "high"
    reached = inv.investigate({"file_path": "app/db.py", "line": 2, "severity": "error"}, with_history=False)
    assert reached.function == "find_user" and reached.reachable.startswith("reachable from an entry point through direct")
    assert reached.exposure == "high" and reached.has_tests and reached.direct_callers >= 1
    dead = inv.investigate({"file_path": "app/db.py", "line": 5, "severity": "error"}, with_history=False)
    assert dead.function == "unused_helper" and dead.reachable.startswith("no call path") and dead.exposure == "low"
    page = inv.investigate({"file_path": "page.php", "line": 2, "severity": "error"}, with_history=False)
    assert page.entry_point and "PHP page" in page.reachable


# ---------------------------------------------------------------------------------------------------------- verifier
def test_syntax_check_and_verify_patch(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    (repo / "a.py").write_text("def f():\n    try:\n        g()\n    except:\n        h()\n")
    (repo / "bad.json").write_text("{")
    assert syntax_check(repo, "a.py")[0] == "ok"
    assert syntax_check(repo, "bad.json")[0].startswith("failed")
    patch = tmp_path / "p.patch"
    patch.write_text("--- a/a.py\n+++ b/a.py\n@@ -1,5 +1,5 @@\n def f():\n     try:\n         g()\n-    except:\n+    except Exception:\n         h()\n")
    res = verify_patch(repo, patch)
    assert res["applied"] and res["files"][0]["syntax"] == "ok" and res["findings_after"] < res["findings_before"] and res["new_findings"] == []
    patch.write_text("--- a/a.py\n+++ b/a.py\n@@ -1,1 +1,1 @@\n-nothing like it\n+x\n")
    assert not verify_patch(repo, patch)["applied"]


# --------------------------------------------------------------------------------------------------------- end to end
def test_investigate_command_end_to_end(tmp_path, capsys):
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "web.py").write_text("from flask import Flask\napp = Flask(__name__)\n\n@app.route('/')\ndef home():\n    try:\n        return 'x'\n    except:\n        return 'y'\n")
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "-c", "user.name=a", "-c", "user.email=a@b", "commit", "-qm", "i"], cwd=repo, check=True)
    out = tmp_path / "out"
    assert cli.main(["investigate", str(repo), "--out", str(out), "--no-model", "--json", "--quiet"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["by_status"]["fixed"] == 1 and data["verification"]["applied"]
    case = data["cases"][0]
    assert case["rule"] == "BARE_EXCEPT" and case["evidence"]["entry_point"] and case["review"]["verdict"] == "approve"
    assert (out / "agent-approved.patch").is_file() and "except Exception:" in (out / "agent-approved.patch").read_text()
    assert "nothing has been applied" in (out / "agent-report.md").read_text()
    assert "except:" in (repo / "app" / "web.py").read_text()          # the original is untouched
