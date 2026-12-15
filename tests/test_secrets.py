import subprocess
from pathlib import Path

from codeghost_core import cli
from codeghost_core.analysis import secrets
from codeghost_core.analysis.universal_scanner import detect_file_errors


def scan(name, text):
    return [(e.line, e.rule_id, e.severity) for e in detect_file_errors(name, text.encode())[2] if e.rule_id.startswith("SECRET")]


# fake credentials are assembled at run time so that no real-looking token is ever committed to the repository
RAND = "Zx9" + "!kQ2" + "mPw7" + "vL"
B64 = "Qm9y" + "dGgv" + "Z2hM" + "dXlU" + "cFg4" + "cjJL" + "c1pQ" + "d0Yz"


def test_credential_names_with_random_values_are_found():
    out = scan("app.py", f'password = "{RAND}"\napi_key = "a8F3kD92jS7dLq0PzX5nB1mV"\ncfg = {{"auth_token": "k3J9sLw02mXzQ8vR5tYb"}}\n')
    assert [(l, r) for l, r, _ in out] == [(1, "SECRET_HARDCODED_CREDENTIAL"), (2, "SECRET_HARDCODED_CREDENTIAL"), (3, "SECRET_HARDCODED_CREDENTIAL")]


def test_words_placeholders_lookups_and_non_secret_names_are_not_flagged():
    text = "\n".join([
        'password = "password"', 'secret = "changeme"', 'token_type = "bearer-token-xyz"', 'PASSWORD_FIELD = "password_field"',
        'api_key = os.environ["API_KEY"]', 'password = "<your password>"', 'token = "${TOKEN}"', 'secret_url = "https://x.example/secret/path"',
        'password_hint = "Zx9!kQ2mPw7vL"', 'name = "Qm9ydGgvZ2hMdXlU"', 'tooltip = "Enter your password here"',
        'sha = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"', 'id = "123e4567-e89b-12d3-a456-426614174000"',
        'label = "getUserByIdAndNameFromRepository"'
    ])
    assert scan("app.py", text) == []


def test_a_secret_in_a_comment_is_still_a_leak():
    assert scan("app.py", f"# password = '{RAND}'\n") == [(1, "SECRET_HARDCODED_CREDENTIAL", "error")]


def test_generic_high_entropy_literal_is_a_warning_and_hashes_are_not():
    assert scan("app.py", f'blob = "{B64}"\n') == [(1, "SECRET_HIGH_ENTROPY", "warning")]
    assert scan("app.py", f'integrity_sha = "{B64}"\n') == []
    assert scan("app.py", 'x = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"\n') == []


def test_markdown_lockfiles_and_tests_are_quiet_or_downgraded():
    assert scan("README.md", f'password = "{RAND}"\n') == []
    assert scan("package-lock.json", f'"integrity": "{B64}"\n') == []
    assert scan("tests/test_x.py", f'password = "{RAND}"\n') == [(1, "SECRET_HARDCODED_CREDENTIAL", "info")]


def test_provider_formats():
    tokens = {
        "SECRET_SLACK_TOKEN": "xox" + "b-1234567890-abcdefghij",
        "SECRET_NPM_TOKEN": "npm" + "_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
        "SECRET_GITLAB_TOKEN": "glpat" + "-" + "abcdefghij0123456789",
        "SECRET_HUGGINGFACE_TOKEN": "hf" + "_" + "abcdefghijklmnopqrstuvwxyzABCDEFGH",
        "SECRET_JWT": "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + "." + "abcdefghijklmnop",
        "SECRET_SLACK_WEBHOOK": "https://hooks." + "slack.com/services/T0ABC123/B0DEF456/abcdefghij0123456789",
    }
    for rule, tok in tokens.items():
        assert [r for _, r, _ in scan("a.py", f'x = "{tok}"\n')][:1] == [rule], rule


def test_credential_is_moved_to_the_environment(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    (repo / "app.py").write_text(f'password = "{RAND}"\nprint(len(password))\n')
    (repo / "app.js").write_text(f'const apiKey = "a8F3kD92jS7dLq0PzX5nB1mV";\n')
    out = tmp_path / "o"
    assert cli.main(["fix", str(repo), "--out", str(out), "--no-model", "--quiet"]) == 0
    assert (out / "corrected-repo" / "app.py").read_text() == 'import os\npassword = os.environ.get("PASSWORD", "")\nprint(len(password))\n'
    assert (out / "corrected-repo" / "app.js").read_text() == "const apiKey = process.env.API_KEY;\n"


def test_high_entropy_is_left_for_a_human(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    (repo / "app.py").write_text(f'blob = "{B64}"\n')
    out = tmp_path / "o"
    cli.main(["fix", str(repo), "--out", str(out), "--no-model", "--quiet"])
    assert not (out / "corrected-repo").exists() or (out / "corrected-repo" / "app.py").read_text() == f'blob = "{B64}"\n'


def git(repo, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=repo, check=True, capture_output=True)


def make_history(tmp_path):
    repo = tmp_path / "h"
    repo.mkdir()
    git(repo, "init", "-q")
    aws = "AKIA" + "ABCDEFGHIJKLMNOP"
    (repo / "config.py").write_text(f'AWS_KEY = "{aws}"\nNAME = "x"\n')
    git(repo, "add", "-A"); git(repo, "commit", "-qm", "add config")
    (repo / "config.py").write_text('AWS_KEY = ""\nNAME = "x"\n')
    (repo / "keep.py").write_text(f'password = "{RAND}"\n')
    git(repo, "add", "-A"); git(repo, "commit", "-qm", "remove key, add another")
    return repo, aws


def test_history_scan_finds_removed_secrets_and_marks_present_ones(tmp_path):
    repo, aws = make_history(tmp_path)
    hits = {h.rule_id: h for h in secrets.scan_history(repo)}
    assert hits["SECRET_AWS_KEY"].path == "config.py" and hits["SECRET_AWS_KEY"].line == 1 and not hits["SECRET_AWS_KEY"].still_present
    assert hits["SECRET_HARDCODED_CREDENTIAL"].still_present
    assert aws not in hits["SECRET_AWS_KEY"].redacted


def test_history_flag_reports_only_what_the_current_files_do_not_show(tmp_path, capsys):
    repo, aws = make_history(tmp_path)
    out = tmp_path / "o"
    cli.main(["scan", str(repo), "--out", str(out), "--quiet", "--history"])
    import json
    rows = json.loads((out / "findings.json").read_text())
    past = [r for r in rows if r["rule_id"] == "SECRET_IN_HISTORY"]
    assert len(past) == 1 and past[0]["file_path"] == "config.py" and aws not in json.dumps(rows)
    assert "git filter-repo" in past[0]["message"]
    out2 = tmp_path / "o2"
    cli.main(["scan", str(repo), "--out", str(out2), "--quiet"])
    assert not any(r["rule_id"] == "SECRET_IN_HISTORY" for r in json.loads((out2 / "findings.json").read_text()))
