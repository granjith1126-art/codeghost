import subprocess
import zipfile

from codeghost_core.api.export import build_patch, load_fix, save_fix, write_fixed_zip


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.email=a@b.c", "-c", "user.name=t", *args], cwd=cwd, check=True, capture_output=True)


def _repo(tmp_path):
    repo = tmp_path / "proj"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.py").write_bytes(b'import os\nKEY = "abc"\nprint(KEY)')            # no trailing newline (bytes: Windows must not add CRs)
    (repo / "crlf.txt").write_bytes(b"one\r\ntwo\r\nthree\r\n")
    (repo / "keep.md").write_bytes(b"# keep\n")
    _git(repo, "-c", "core.autocrlf=false", "init", "-q")
    _git(repo, "config", "core.autocrlf", "false")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "init")
    return repo


CHANGED = {"src/a.py": 'import os\nKEY = os.environ["KEY"]\nprint(KEY)', "crlf.txt": "one\r\nTWO\r\nthree\r\n"}


def test_patch_applies_cleanly_with_git(tmp_path):
    repo = _repo(tmp_path)
    patch = build_patch(repo, CHANGED)
    assert "No newline at end of file" in patch
    (tmp_path / "x.patch").write_bytes(patch.encode("utf-8"))
    out = tmp_path / "checkout"
    subprocess.run(["git", "-c", "core.autocrlf=false", "clone", "-q", str(repo), str(out)], check=True)
    subprocess.run(["git", "apply", "--whitespace=nowarn", str(tmp_path / "x.patch")], cwd=out, check=True)
    assert (out / "src" / "a.py").read_text() == CHANGED["src/a.py"]
    assert (out / "crlf.txt").read_bytes() == CHANGED["crlf.txt"].encode()


def test_zip_has_whole_repo_with_fixes_and_no_git_dir(tmp_path):
    repo = _repo(tmp_path)
    (repo / "junk.tmp").write_text("untracked build output")                     # never part of the corrected repo
    save_fix(tmp_path / "fixed", repo, CHANGED)
    assert load_fix(tmp_path / "fixed") == CHANGED
    assert (tmp_path / "fixed" / "codeghost-fixes.patch").read_text().startswith("diff --git a/crlf.txt")
    dest = tmp_path / "out.zip"
    write_fixed_zip(repo, load_fix(tmp_path / "fixed"), dest, "proj")
    z = zipfile.ZipFile(dest)
    names = set(z.namelist())
    assert names == {"proj/src/a.py", "proj/crlf.txt", "proj/keep.md"}
    assert z.read("proj/src/a.py").decode() == CHANGED["src/a.py"] and z.read("proj/keep.md") == b"# keep\n"


def test_sarif_and_markdown_reports():
    from codeghost_core.api.report import to_markdown, to_sarif
    scan = {"name": "o/r", "repo_url": "https://github.com/o/r.git", "head_sha": "a" * 40, "summary": {"total_files_scanned": 3},
            "file_errors": [
                {"file_path": "a/b.py", "file_type": "python", "line": 4, "column": 2, "severity": "error", "category": "security",
                 "rule_id": "SECRET_AWS_KEY", "message": "Hardcoded key", "snippet": "k = 'AKIA...'"},
                {"file_path": "pom.xml", "file_type": "xml", "line": 0, "column": 0, "severity": "warning", "category": "security",
                 "rule_id": "DEPENDENCY_VULNERABLE", "message": "old lib", "snippet": ""}],
            "heal": {"summary": "partially_healed: fixed 1/2"}}
    sarif = to_sarif(scan)
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0" and len(run["results"]) == 2 and {r["id"] for r in run["tool"]["driver"]["rules"]} == {"SECRET_AWS_KEY", "DEPENDENCY_VULNERABLE"}
    assert run["results"][1]["locations"][0]["physicalLocation"]["region"]["startLine"] == 1       # SARIF lines start at 1
    assert run["versionControlProvenance"][0]["revisionId"] == "a" * 40
    md = to_markdown(scan)
    assert "| Errors | 1 |" in md and "`a/b.py`" in md and "partially_healed" in md


def test_windows_checkout_with_crlf_still_yields_a_patch_for_the_committed_lf_files(tmp_path):
    """Windows git converts the working tree to CRLF; the patch must still apply to the LF files on GitHub."""
    repo = tmp_path / "w"
    repo.mkdir()
    (repo / "a.py").write_bytes(b"x = 1\ny = 'secret'\n")
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "init")
    rev = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    (repo / "a.py").write_bytes(b"x = 1\r\ny = 'secret'\r\n")                  # what autocrlf leaves on disk
    fixed = {"a.py": "x = 1\r\ny = os.environ['S']\r\n"}
    save_fix(tmp_path / "f", repo, fixed, rev)
    patch = (tmp_path / "f" / "codeghost-fixes.patch").read_bytes()
    assert b"\r" not in patch
    out = tmp_path / "co"
    subprocess.run(["git", "-c", "core.autocrlf=false", "clone", "-q", str(repo), str(out)], check=True)
    subprocess.run(["git", "-c", "core.autocrlf=false", "apply", str(tmp_path / "f" / "codeghost-fixes.patch")], cwd=out, check=True)
    assert (out / "a.py").read_bytes() == b"x = 1\ny = os.environ['S']\n"
    dest = tmp_path / "o.zip"
    from codeghost_core.api.export import load_fix_meta
    rev2, files = load_fix_meta(tmp_path / "f")
    write_fixed_zip(repo, files, dest, "w", rev2)
    assert zipfile.ZipFile(dest).read("w/a.py") == b"x = 1\ny = os.environ['S']\n"
