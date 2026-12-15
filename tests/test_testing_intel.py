import json
import subprocess
import sys
from pathlib import Path

from backend.analysis.codegraph import build_graph
from backend.testing import flaky as fl
from backend.testing import select as sl


def write(root: Path, files: dict):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def project(tmp_path):
    write(tmp_path, {
        "app/__init__.py": "",
        "app/db.py": "def get():\n    return 1\n",
        "app/api.py": "from app import db\n\ndef handler():\n    return db.get()\n",
        "app/pricing.py": "def price():\n    return 2\n",
        "app/lonely.py": "def alone():\n    return 3\n",
        "tests/test_api.py": "from app.api import handler\n\ndef test_h():\n    assert handler() == 1\n",
        "tests/test_pricing.py": "def test_x():\n    assert True\n",
    })
    return tmp_path


def test_is_test_file_recognises_common_layouts():
    for good in ("tests/test_a.py", "a_test.py", "src/a.test.ts", "web/a.spec.js", "pkg/a_test.go", "src/test/java/FooTest.java"):
        assert sl.is_test_file(good), good
    for bad in ("app/db.py", "src/a.ts", "pkg/a.go", "README.md"):
        assert not sl.is_test_file(bad), bad


def test_selection_by_import_through_another_file(tmp_path):
    root = project(tmp_path)
    sel = sl.select_tests(root, ["app/db.py"])
    assert sel.paths() == ["tests/test_api.py"]          # api imports db, the test imports api
    assert sel.tests[0]["why"] == ["import"]


def test_selection_by_name_when_there_is_no_import(tmp_path):
    root = project(tmp_path)
    sel = sl.select_tests(root, ["app/pricing.py"])
    assert sel.paths() == ["tests/test_pricing.py"]
    assert sel.tests[0]["why"] == ["name"]


def test_untested_changed_file_and_commands(tmp_path):
    root = project(tmp_path)
    sel = sl.select_tests(root, ["app/lonely.py", "app/db.py", "tests/test_pricing.py", "README.md"])
    assert [u["path"] for u in sel.untested] == ["app/lonely.py"]
    assert "tests/test_pricing.py" in sel.changed_tests and "tests/test_pricing.py" in sel.paths()
    assert "README.md" in sel.ignored
    assert sel.commands()["python"] == "python -m pytest tests/test_pricing.py tests/test_api.py"   # changed tests first


def test_untested_files_ranked_by_dependents(tmp_path):
    root = project(tmp_path)
    write(root, {"app/core.py": "def c():\n    return 1\n", "app/u1.py": "from app import core\n", "app/u2.py": "from app import core\n"})
    names = [u["path"] for u in sl.untested_files(root)]
    assert "app/lonely.py" in names and "app/api.py" not in names and "app/db.py" not in names
    assert names[0] == "app/core.py"                       # two files depend on it, nothing tests it


def test_changed_files_from_git(tmp_path):
    root = project(tmp_path)
    g = lambda *a: subprocess.run(["git", "-c", "user.email=a@b", "-c", "user.name=a", *a], cwd=root, check=True, capture_output=True)
    g("init", "-q"); g("add", "-A"); g("commit", "-qm", "base")
    (root / "app/db.py").write_text("def get():\n    return 5\n")
    write(root, {"app/new.py": "x = 1\n"})
    assert sl.changed_files(root, "HEAD") == ["app/db.py", "app/new.py"]


def test_flaky_patterns_and_lookalikes(tmp_path):
    write(tmp_path, {
        "tests/test_a.py": "import time, random\n# time.sleep(5) in a comment\ndef test_a():\n    time.sleep(2)\n    x = random.random()\n    open('/tmp/out.txt')\n",
        "tests/test_seeded.py": "import random\nrandom.seed(1)\ndef test_b():\n    random.random()\n",
        "app/prod.py": "import time\ntime.sleep(2)\n",
        "web/a.test.js": "it.only('x', () => { fetch('https://example.com/api'); });\nfetch('http://localhost:3000/x');\n",
    })
    rules = {(f.path, f.rule_id) for f in fl.scan_flaky_patterns(tmp_path)}
    assert ("tests/test_a.py", "FLAKY_SLEEP") in rules and ("tests/test_a.py", "FLAKY_RANDOM") in rules
    assert ("tests/test_a.py", "FLAKY_FIXED_TMP") in rules
    assert not any(p == "tests/test_seeded.py" for p, _ in rules)       # seeded: not reported
    assert not any(p == "app/prod.py" for p, _ in rules)                # only test files
    assert ("web/a.test.js", "FLAKY_FOCUSED") in rules and ("web/a.test.js", "FLAKY_NETWORK") in rules
    lines = [f.line for f in fl.scan_flaky_patterns(tmp_path) if f.path == "tests/test_a.py" and f.rule_id == "FLAKY_SLEEP"]
    assert lines == [4]                                                  # the comment line is skipped


def test_rerun_finds_a_test_that_changes_result(tmp_path):
    write(tmp_path, {"tests/test_f.py": (
        "import os\n"
        "def test_alternates():\n"
        "    n = int(open('count.txt').read()) if os.path.exists('count.txt') else 0\n"
        "    open('count.txt', 'w').write(str(n + 1))\n"
        "    assert n % 2 == 0\n"
        "def test_ok():\n    assert True\n"
        "def test_bad():\n    assert False\n")})
    res = fl.rerun(tmp_path, ["tests/test_f.py"], runs=4)
    assert res.ran and res.runs == 4
    assert [f["test"].split("::")[-1] for f in res.flaky] == ["test_alternates"]
    assert res.flaky[0]["passed_runs"] == 2 and res.flaky[0]["failed_runs"] == 2
    assert [t.split("::")[-1] for t in res.always_failing] == ["test_bad"] and res.stable_passing == 1
    assert not (tmp_path / "count.txt").exists()                        # ran on a copy


def test_rerun_needs_two_runs_and_a_supported_runner(tmp_path):
    write(tmp_path, {"a_test.rs": "fn t() {}\n"})
    assert "2 runs" in fl.rerun(tmp_path, ["a_test.rs"], runs=1).note
    assert "No supported runner" in fl.rerun(tmp_path, ["a_test.rs"], runs=2).note


def test_cli_tests_command(tmp_path):
    root = project(tmp_path)
    root_s = str(Path(__file__).resolve().parent.parent / "codeghost.py")
    r = subprocess.run([sys.executable, root_s, "tests", str(root), "--files", "app/db.py", "--untested", "--json", "--quiet"],
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["selection"]["tests"][0]["path"] == "tests/test_api.py"
    assert any(u["path"] == "app/lonely.py" for u in out["untested"])
    bad = subprocess.run([sys.executable, root_s, "tests", str(root), "--quiet"], capture_output=True, text=True, timeout=60)
    assert bad.returncode == 2
