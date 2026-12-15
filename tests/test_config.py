import json
import subprocess
from pathlib import Path

import pytest

from codeghost_core import cli
from codeghost_core.config import ConfigError, apply_filters, fingerprint, load_config

BAD = "import pickle\n\ndef load(b):\n    return pickle.loads(b)\n"


def _run(tmp_path, *extra):
    out = tmp_path / "out"
    code = cli.main(["scan", str(tmp_path / "repo"), "--out", str(out), "--quiet", "--json", *extra])
    return code, json.loads((out / "summary.json").read_text())


def _repo(tmp_path, files):
    repo = tmp_path / "repo"
    for name, text in files.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text, encoding="utf-8")
    return repo


def test_config_file_ignores_paths_and_rules(tmp_path):
    _repo(tmp_path, {"a.py": BAD, "gen/b.py": BAD, ".codeghost.yml": "ignore_paths: ['gen/**']\n"})
    _, s = _run(tmp_path)
    assert s["findings_before"] == 1 and s["suppressed"] == {"ignored_path": 1}
    (tmp_path / "repo" / ".codeghost.yml").write_text("ignore_rules: [UNSAFE_DESERIALIZATION]\n")
    _, s = _run(tmp_path)
    assert s["findings_before"] == 0


def test_min_severity(tmp_path):
    _repo(tmp_path, {"a.py": BAD})
    _, s = _run(tmp_path, "--min-severity", "error")
    assert s["findings_before"] == 0 and s["suppressed"] == {"below_min_severity": 1}


def test_inline_suppression_same_line_previous_line_and_file(tmp_path):
    repo = _repo(tmp_path, {
        "same.py": "import pickle\n\ndef f(b):\n    return pickle.loads(b)  # codeghost:ignore UNSAFE_DESERIALIZATION\n",
        "above.py": "import pickle\n\ndef f(b):\n    # codeghost:ignore\n    return pickle.loads(b)\n",
        "wrong_rule.py": "import pickle\n\ndef f(b):\n    return pickle.loads(b)  # codeghost:ignore SOME_OTHER_RULE\n",
        "file.py": "# codeghost:ignore-file\n" + BAD,
        "plain.py": BAD,
    })
    findings = [{"file_path": n, "line": 4 if n != "above.py" else 5, "rule_id": "UNSAFE_DESERIALIZATION", "severity": "warning"}
                for n in ("same.py", "above.py", "wrong_rule.py", "file.py", "plain.py")]
    findings[3]["line"] = 5
    kept, dropped, _ = apply_filters(repo, findings, load_config(repo))
    assert sorted(f["file_path"] for f in kept) == ["plain.py", "wrong_rule.py"]
    assert dropped == {"inline": 3}


def test_baseline_hides_known_findings_even_when_lines_move(tmp_path):
    repo = _repo(tmp_path, {"a.py": BAD})
    code, s = _run(tmp_path, "--update-baseline")
    assert (repo / ".codeghost-baseline.json").is_file() and s["baseline_written"]
    _, s = _run(tmp_path)
    assert s["findings_before"] == 0 and s["suppressed"] == {"baseline": 1}
    (repo / "a.py").write_text("# a new comment shifts every line\n\n" + BAD)       # same finding, new line number
    _, s = _run(tmp_path)
    assert s["findings_before"] == 0
    (repo / "b.py").write_text(BAD)                                                   # a genuinely new finding
    _, s = _run(tmp_path)
    assert s["findings_before"] == 1


def test_fingerprint_ignores_whitespace_and_line_number():
    assert fingerprint("a.py", "R", "  x = 1 ") == fingerprint("a.py", "R", "x   =   1")
    assert fingerprint("a.py", "R", "x = 1") != fingerprint("b.py", "R", "x = 1")


def test_broken_config_is_a_clear_error(tmp_path):
    _repo(tmp_path, {"a.py": BAD, ".codeghost.yml": "min_severity: loud\n"})
    with pytest.raises(ConfigError):
        load_config(tmp_path / "repo")
    assert cli.main(["scan", str(tmp_path / "repo"), "--out", str(tmp_path / "o"), "--quiet"]) == 1
