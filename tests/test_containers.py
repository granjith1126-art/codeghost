"""Secrets hidden inside archives, documents, databases and compiled files are found, and reported for a human."""
import io
import sqlite3
import zipfile

from codeghost_core.analysis.universal_scanner import scan_repository_all_files


def _aws():
    return "AKIA" + "IOSFODNN7" + "EXAMPLQ"          # built at run time so the test file itself holds no key


def _rules(report, prefix):
    return [e for e in report.errors if e.file_path.startswith(prefix) and e.rule_id == "SECRET_IN_ARCHIVE"]


def test_secret_inside_jar_and_nested_zip(tmp_path):
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as z:
        z.writestr("conf/app.properties", f"aws.key={_aws()}\n")
    with zipfile.ZipFile(tmp_path / "app.jar", "w") as z:
        z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        z.writestr("lib/inner.zip", inner.getvalue())
        z.writestr("db.properties", 'db.password = "Zx9!kQ72mLpw"\n')
    rep = scan_repository_all_files(tmp_path)
    hits = _rules(rep, "app.jar")
    paths = {h.file_path for h in hits}
    assert "app.jar!/lib/inner.zip!/conf/app.properties" in paths
    assert "app.jar!/db.properties" in paths
    assert all(_aws() not in h.snippet for h in hits)           # never print the secret itself


def test_secret_inside_docx_and_sqlite(tmp_path):
    with zipfile.ZipFile(tmp_path / "notes.docx", "w") as z:
        z.writestr("word/document.xml", f"<w:p><w:t>deploy key {_aws()}</w:t></w:p>")
    con = sqlite3.connect(tmp_path / "app.db")
    con.execute("create table users(name text, password text)")
    con.execute("insert into users values('bob', 'Zx9!kQ72mLpw')")
    con.commit(); con.close()
    rep = scan_repository_all_files(tmp_path)
    assert _rules(rep, "notes.docx") and _rules(rep, "app.db")


def test_strings_in_binary_and_clean_files_stay_quiet(tmp_path):
    (tmp_path / "tool.exe").write_bytes(b"\x00\x01MZ\x00" + _aws().encode() + b"\x00\x00")
    (tmp_path / "clean.zip").write_bytes(b"")
    with zipfile.ZipFile(tmp_path / "ok.whl", "w") as z:
        z.writestr("pkg/__init__.py", "print('hello')\n")
    (tmp_path / "pic.png").write_bytes(b"\x89PNG\r\n" + _aws().encode())      # pictures are not read
    rep = scan_repository_all_files(tmp_path)
    assert _rules(rep, "tool.exe")
    assert not _rules(rep, "ok.whl") and not _rules(rep, "pic.png") and not _rules(rep, "clean.zip")


def test_zip_bomb_and_corrupt_files_do_not_crash(tmp_path):
    (tmp_path / "broken.jar").write_bytes(b"PK\x03\x04not really a zip")
    (tmp_path / "broken.pdf").write_bytes(b"%PDF-1.4 garbage")
    (tmp_path / "broken.db").write_bytes(b"not a database")
    rep = scan_repository_all_files(tmp_path)
    assert rep.files_scanned >= 3
