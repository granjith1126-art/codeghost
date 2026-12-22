"""CodeGhost scanning a hostile repository: it must stay inside the repository, stay bounded, and not leak.

Each test builds a small malicious repository in a temporary folder and scans it in-process.
"""

from __future__ import annotations

import io
import os
import sys
import time
import zipfile
from pathlib import Path

import pytest

from codeghost_core.analysis.universal_scanner import scan_repository_all_files

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="needs POSIX symlinks and file names")


def _scan(repo: Path):
    t0 = time.time()
    rep = scan_repository_all_files(repo)
    return rep, time.time() - t0


def _text(rep) -> str:
    return "\n".join(f"{e.file_path}|{e.message}|{e.snippet}" for e in rep.errors)


@posix_only
def test_symlink_to_a_file_outside_the_repository_is_not_read(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text('AWS_SECRET_ACCESS_KEY = "AKIAABCDEFGHIJKLMNOP"\npassword = "hunter2-outside"\n')
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "ok.py").write_text("x = 1\n")
    os.symlink(outside / "secret.py", repo / "link.py")
    os.symlink(outside, repo / "linkdir")
    rep, _ = _scan(repo)
    assert "hunter2-outside" not in _text(rep)
    assert not any(e.file_path.startswith(("link.py", "linkdir")) for e in rep.errors)


@posix_only
def test_symlink_loop_terminates(tmp_path):
    repo = tmp_path / "repo"
    (repo / "a").mkdir(parents=True)
    os.symlink(repo / "a", repo / "a" / "loop")
    os.symlink(repo / "b_missing", repo / "dangling.py")
    rep, dt = _scan(repo)
    assert dt < 60


@posix_only
def test_hostile_file_names_do_not_break_the_scan(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    names = ["-rf.py", "--output=x.py", "new\nline.py", "semi;rm -rf ~.py", "$(touch pwned).py", "üñí.py", "a" * 200 + ".py"]
    for n in names:
        (repo / n).write_text("import os\nos.system(input())\n")
    rep, _ = _scan(repo)
    assert rep.files_scanned >= len(names)
    assert not (tmp_path / "pwned").exists() and not Path("pwned").exists()


def test_archive_with_path_traversal_entries_is_not_extracted(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("../../escaped.txt", "AWS_SECRET_ACCESS_KEY=AKIAABCDEFGHIJKLMNOP\n")
        z.writestr("/abs/escaped2.txt", "x")
    (repo / "evil.zip").write_bytes(buf.getvalue())
    _scan(repo)
    assert not (tmp_path / "escaped.txt").exists()
    assert not Path("/abs/escaped2.txt").exists()


def test_zip_bomb_is_bounded(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("big.txt", b"0" * (200 * 1024 * 1024))  # 200 MB of zeros, ~200 KB compressed
    (repo / "bomb.zip").write_bytes(buf.getvalue())
    _, dt = _scan(repo)
    assert dt < 60


def test_oversized_and_binary_and_malformed_files(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "huge.py").write_bytes(b"x = 1\n" * 400_000)          # ~2.4 MB, over the size limit
    (repo / "fake.c").write_bytes(os.urandom(4096))                # binary disguised as C
    (repo / "bad.py").write_bytes(b"\xff\xfe\x00def f(:\n\x00\x00")  # invalid UTF-8 and NUL bytes
    (repo / "deep.py").write_text("x = " + "(" * 5000 + "1" + ")" * 5000 + "\n")  # parser recursion
    (repo / "deep.c").write_text("int f(){return " + "(" * 20000 + "1" + ")" * 20000 + ";}\n")
    (repo / "deep.json").write_text("[" * 100000 + "]" * 100000)
    rep, dt = _scan(repo)
    assert dt < 120
    assert rep.files_scanned >= 5
    # a file the checkers could not finish is reported as not analysed, never silently clean
    assert any(e.rule_id == "ANALYSIS_LIMITATION" and e.file_path == "deep.json" for e in rep.errors)


def test_config_file_cannot_construct_python_objects(tmp_path):
    from codeghost_core.config import load_config

    repo = tmp_path / "repo"
    repo.mkdir()
    marker = tmp_path / "yaml-pwned"
    (repo / ".codeghost.yml").write_text(
        f"rules: !!python/object/apply:os.system ['touch {marker}']\n")
    try:
        load_config(repo)
    except Exception:
        pass
    assert not marker.exists()


def test_environment_secrets_do_not_appear_in_findings(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEGHOST_SELFTEST_TOKEN", "ghp_selftestselftestselftestselftest1234")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("import os\ntoken = os.environ['CODEGHOST_SELFTEST_TOKEN']\n")
    rep, _ = _scan(repo)
    assert "ghp_selftestselftest" not in _text(rep)
