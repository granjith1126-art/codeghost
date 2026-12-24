"""The corrected repository is the whole repository: nothing lost, nothing altered except the fixed files."""
import json
import os
import subprocess
import zipfile
from pathlib import Path

import pytest

from codeghost_core import cli
from codeghost_core.api.export import check_delivery, extract_fixed_zip, write_fixed_zip
from codeghost_core.pipeline import run_fix

BUGGY = "def total(xs):\n    try:\n        return sum(xs)\n    except:\n        return 0\n"
posix = pytest.mark.skipif(os.name == "nt", reason="links and executable bits need a POSIX system")


def _git(cwd, *args):
    return subprocess.run(["git", "-c", "user.email=a@b.c", "-c", "user.name=t", "-c", "protocol.file.allow=always", *args], cwd=cwd, check=True,
                          capture_output=True, text=True).stdout


def _awkward_repo(root: Path) -> Path:
    """Everything the old copy lost: links, an executable, folders called build/dist/target, export-ignore, an empty folder."""
    repo = root / "proj"
    for d in ("src/build", "build", "dist", "target", "docs", "empty/inner", "node_modules/dep"):
        (repo / d).mkdir(parents=True)
    (repo / "app.py").write_text(BUGGY)
    (repo / "run.sh").write_text("#!/bin/sh\necho hi\n")
    (repo / "run.sh").chmod(0o755)
    for f in ("src/build/gen.py", "build/make.py", "dist/lib.js", "target/keep.txt"):
        (repo / f).write_text("x = 1\n")
    (repo / "docs" / "internal.md").write_text("# hidden from git archive\n")
    (repo / ".gitattributes").write_text("docs export-ignore\n")
    (repo / ".gitignore").write_text("node_modules\n.env\n")
    (repo / ".env").write_text("TOKEN=not-for-sharing\n")
    (repo / "data.bin").write_bytes(bytes(range(256)))
    (repo / "naïve name.txt").write_text("unicode\n", encoding="utf-8")
    (repo / "win.txt").write_bytes(b"a\r\nb\r\n")
    (repo / "node_modules" / "dep" / "i.js").write_text("1\n")
    (repo / "link.py").symlink_to("app.py")
    (repo / "linkdir").symlink_to("docs")
    (repo / "dangling").symlink_to("nowhere")
    return repo


def _snapshot(root: Path) -> dict:
    out = {}
    for here, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != ".git"]
        for n in dirs + files:
            p = Path(here) / n
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                out[rel] = ("link", os.readlink(p))
            elif p.is_file():
                out[rel] = ("exe" if p.stat().st_mode & 0o100 else "file", p.read_bytes())
            else:
                out[rel] = ("dir", b"")
    return out


@posix
@pytest.mark.parametrize("with_git", [True, False])
def test_a_folder_is_delivered_whole(tmp_path, with_git):
    repo = _awkward_repo(tmp_path)
    if with_git:
        _git(repo, "init", "-q")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-qm", "init")
    before = _snapshot(repo)
    run = run_fix(str(repo), str(tmp_path / "out"), use_model=False)
    got = _snapshot(tmp_path / "out" / "corrected-repo")
    assert _snapshot(repo) == before                                        # the original is untouched
    left_out = {r["path"]: r["reason"] for r in run.delivery["left_out"]}
    assert set(left_out) == {"node_modules", ".env"} and "secret" in left_out[".env"]
    expected = {k: v for k, v in before.items() if k != ".env" and not k.startswith("node_modules")}
    assert {k for k in expected if got.get(k) != expected[k]} == {"app.py"}
    assert set(got) == set(expected) and b"except Exception:" in got["app.py"][1]
    assert run.delivery["complete"] and run.delivery["changed"] == ["app.py"] and not run.delivery["problems"]
    assert json.loads((tmp_path / "out" / "summary.json").read_text())["delivery"]["complete"] is True


@posix
def test_a_link_to_a_repository_is_delivered_whole(tmp_path):
    repo = _awkward_repo(tmp_path)
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "init")
    _git(tmp_path, "clone", "-q", str(repo), "plain")
    run = run_fix(repo.as_uri(), str(tmp_path / "out"), use_model=False)
    want, got = _snapshot(tmp_path / "plain"), _snapshot(tmp_path / "out" / "corrected-repo")
    assert {k for k in want.keys() | got.keys() if want.get(k) != got.get(k)} == {"app.py"}
    assert run.delivery["complete"]


@posix
def test_system_unzip_restores_links_and_the_executable_bit(tmp_path):
    repo = _awkward_repo(tmp_path)
    write_fixed_zip(repo, {}, tmp_path / "o.zip", "p", from_disk=True)
    modes = {i.filename: i.external_attr >> 16 for i in zipfile.ZipFile(tmp_path / "o.zip").infolist()}
    assert modes["p/run.sh"] & 0o111 and not modes["p/app.py"] & 0o111
    assert modes["p/link.py"] & 0o170000 == 0o120000 and "p/empty/inner/" in modes


@posix
def test_the_check_notices_a_lost_or_altered_file(tmp_path):
    repo = _awkward_repo(tmp_path)
    z = tmp_path / "o.zip"
    write_fixed_zip(repo, {}, z, "p", from_disk=True)
    extract_fixed_zip(z, tmp_path / "copy", "p")
    assert check_delivery(repo, {}, z, "p", tmp_path / "copy", from_disk=True).complete
    (tmp_path / "copy" / "data.bin").write_bytes(b"")
    (tmp_path / "copy" / "link.py").unlink()
    (tmp_path / "copy" / "run.sh").chmod(0o644)
    bad = check_delivery(repo, {}, z, "p", tmp_path / "copy", from_disk=True)
    assert not bad.complete and len(bad.problems) == 3


@posix
def test_unpacking_never_writes_outside_or_through_a_link(tmp_path):
    from codeghost_core.api.export import FILE, LINK, _zip_info
    z = tmp_path / "evil.zip"
    outside = tmp_path / "outside"
    outside.mkdir()
    with zipfile.ZipFile(z, "w") as f:
        f.writestr(_zip_info("p/esc", LINK), str(outside).encode())
        f.writestr(_zip_info("p/esc/pwned", FILE), b"x")
        f.writestr(_zip_info("p/../../pwned", FILE), b"x")
    extract_fixed_zip(z, tmp_path / "copy", "p")
    assert not list(outside.iterdir()) and not (tmp_path / "pwned").exists() and not (tmp_path.parent / "pwned").exists()


@posix
def test_line_endings_on_disk_survive_git_attributes(tmp_path):
    repo = tmp_path / "eol"
    repo.mkdir()
    (repo / ".gitattributes").write_text("* text=auto\n")
    (repo / "w.txt").write_bytes(b"a\r\nb\r\n")
    (repo / "app.py").write_bytes(BUGGY.replace("\n", "\r\n").encode())
    run_fix(str(repo), str(tmp_path / "out"), use_model=False)
    copy = tmp_path / "out" / "corrected-repo"
    assert (copy / "w.txt").read_bytes() == b"a\r\nb\r\n"
    fixed = (copy / "app.py").read_bytes()
    assert b"except Exception:\r\n" in fixed and fixed.count(b"\n") == fixed.count(b"\r\n")


@posix
def test_submodule_contents_are_kept(tmp_path):
    lib = tmp_path / "lib"
    lib.mkdir()
    (lib / "l.py").write_text("y = 2\n")
    _git(lib, "init", "-q")
    _git(lib, "add", "-A")
    _git(lib, "commit", "-qm", "lib")
    repo = tmp_path / "main"
    repo.mkdir()
    (repo / "app.py").write_text(BUGGY)
    _git(repo, "init", "-q")
    _git(repo, "submodule", "add", "-q", str(lib), "vendor/lib")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "init")
    run = run_fix(str(repo), str(tmp_path / "out"), use_model=False)
    assert (tmp_path / "out" / "corrected-repo" / "vendor" / "lib" / "l.py").read_text() == "y = 2\n"
    assert run.delivery["complete"]


def test_a_linked_worktree_is_never_committed_to(tmp_path):
    """Its .git is a file pointing at the user's real git data: the internal snapshot used to land on their branch."""
    repo = tmp_path / "main"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n")
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "init")
    _git(repo, "worktree", "add", "-q", "-b", "feature", str(tmp_path / "wt"))
    (tmp_path / "wt" / "app.py").write_text(BUGGY)                          # an uncommitted edit
    head, status = _git(tmp_path / "wt", "rev-parse", "HEAD"), _git(tmp_path / "wt", "status", "--porcelain")
    run = run_fix(str(tmp_path / "wt"), str(tmp_path / "out"), use_model=False)
    assert run.files_changed == 1
    assert _git(tmp_path / "wt", "rev-parse", "HEAD") == head and _git(tmp_path / "wt", "status", "--porcelain") == status


@posix
def test_the_users_commit_hooks_do_not_run(tmp_path):
    repo = tmp_path / "h"
    repo.mkdir()
    (repo / "app.py").write_text(BUGGY)
    _git(repo, "init", "-q")
    hook = repo / ".git" / "hooks" / "pre-commit"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text(f"#!/bin/sh\ntouch {tmp_path}/hook-ran\nexit 1\n")
    hook.chmod(0o755)
    assert run_fix(str(repo), str(tmp_path / "out"), use_model=False).files_changed == 1
    assert not (tmp_path / "hook-ran").exists()


def test_output_inside_the_repository_is_not_fed_back_in(tmp_path, monkeypatch):
    repo = tmp_path / "r"
    repo.mkdir()
    (repo / "app.py").write_text(BUGGY)
    monkeypatch.chdir(repo)
    first = second = None
    for _ in range(2):
        first, second = second, run_fix(".", None, use_model=False)
    assert first.files_scanned == second.files_scanned and second.delivery["complete"]
    assert second.delivery["left_out"] == [{"path": "codeghost-out", "reason": "CodeGhost's own output"}]
    names = {p.name for p in (repo / "codeghost-out" / "r" / "corrected-repo").iterdir()}
    assert names == {"app.py"}


@posix
def test_summary_for_people_says_what_was_checked(tmp_path, capsys):
    assert cli.main(["fix", str(_awkward_repo(tmp_path)), "--out", str(tmp_path / "o"), "--no-model", "--quiet"]) == 0
    text = capsys.readouterr().out
    assert "checked file by file" in text and "Not copied" in text
