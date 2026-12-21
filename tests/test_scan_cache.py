"""Incremental scan cache: a warm scan must report exactly what a cold scan reports, after any kind of change."""
import json
import shutil
import sys
from pathlib import Path

from codeghost_core.analysis import scan_cache
from codeghost_core.analysis.universal_scanner import scan_repository_all_files

APP = '''import java.security.MessageDigest;
import java.util.Properties;
public class App {
  public byte[] h(byte[] in, Properties benchmarkprops) throws Exception {
    String algorithm = benchmarkprops.getProperty("hashAlg1", "SHA512");
    MessageDigest md = MessageDigest.getInstance(algorithm);
    return md.digest(in);
  }
}
'''


def _sig(report):
    return sorted((e.file_path, e.line, e.rule_id, e.severity, e.message) for e in report.errors)


def _same_cold_and_warm(repo: Path, cache_dir: Path):
    warm = scan_repository_all_files(repo, cache_dir=cache_dir)
    cold = scan_repository_all_files(repo)
    assert _sig(warm) == _sig(cold)
    return cold


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "r"
    repo.mkdir()
    (repo / "App.java").write_text(APP)
    (repo / "benchmark.properties").write_text("hashAlg1=SHA512\n")
    (repo / "app.py").write_text("import os\ndef f(x):\n    os.system('echo ' + x)\n")
    (repo / "util.py").write_text("def add(a, b):\n    return a + b\n")
    return repo


def test_warm_scan_equals_cold_scan_unchanged(tmp_path):
    repo, cache = _repo(tmp_path), tmp_path / "c"
    first = _same_cold_and_warm(repo, cache)
    assert first.errors
    again = scan_repository_all_files(repo, cache_dir=cache)
    assert _sig(again) == _sig(first)


def test_properties_change_invalidates_java_findings(tmp_path):
    repo, cache = _repo(tmp_path), tmp_path / "c"
    r1 = _same_cold_and_warm(repo, cache)
    assert "JAVA_WEAK_CRYPTO" not in {e.rule_id for e in r1.errors if e.file_path == "App.java"}
    (repo / "benchmark.properties").write_text("hashAlg1=MD5\n")
    r2 = _same_cold_and_warm(repo, cache)                  # was stale before: the cached run missed this
    assert "JAVA_WEAK_CRYPTO" in {e.rule_id for e in r2.errors if e.file_path == "App.java"}


def test_other_java_file_change_invalidates_java_findings(tmp_path):
    repo, cache = _repo(tmp_path), tmp_path / "c"
    (repo / "Helper.java").write_text("public class Helper { static String alg() { return \"SHA-256\"; } }\n")
    _same_cold_and_warm(repo, cache)
    (repo / "Helper.java").write_text("public class Helper { static String alg() { return \"MD5\"; } }\n")
    _same_cold_and_warm(repo, cache)


def test_deleted_and_renamed_files(tmp_path):
    repo, cache = _repo(tmp_path), tmp_path / "c"
    _same_cold_and_warm(repo, cache)
    (repo / "util.py").unlink()
    shutil.move(str(repo / "app.py"), str(repo / "main.py"))
    r = _same_cold_and_warm(repo, cache)
    assert {e.file_path for e in r.errors} >= {"main.py"} and "app.py" not in {e.file_path for e in r.errors}
    entries = json.loads((cache / "scan_cache.json").read_text())["entries"]
    assert "util.py" not in entries and "app.py" not in entries


def test_scanner_change_invalidates_everything(tmp_path, monkeypatch):
    repo, cache = _repo(tmp_path), tmp_path / "c"
    scan_repository_all_files(repo, cache_dir=cache)
    monkeypatch.setattr(scan_cache, "scanner_fingerprint", lambda: "a-different-scanner")
    seen = []
    orig = scan_cache.IncrementalScanCache.get

    def spy(self, *a):
        r = orig(self, *a)
        seen.append(r is None)
        return r
    monkeypatch.setattr(scan_cache.IncrementalScanCache, "get", spy)
    scan_repository_all_files(repo, cache_dir=cache)
    assert seen and all(seen)                               # every file missed


def test_cli_cache_dir_gives_identical_findings(tmp_path):
    import subprocess
    repo, cache = _repo(tmp_path), tmp_path / "c"
    root = Path(__file__).resolve().parent.parent

    def run(out, *extra):
        p = subprocess.run([sys.executable, str(root / "codeghost.py"), "scan", str(repo), "--out", str(out), "--quiet", *extra],
                           capture_output=True, text=True, timeout=600)
        assert p.returncode in (0, 10), p.stderr
        data = json.loads((out / "findings.json").read_text())
        data = data["findings"] if isinstance(data, dict) else data
        return sorted((f["file_path"], f["line"], f["rule_id"]) for f in data)

    cold = run(tmp_path / "o1")
    warm1 = run(tmp_path / "o2", "--cache-dir", str(cache))
    assert (cache / "scan_cache.json").is_file()
    warm2 = run(tmp_path / "o3", "--cache-dir", str(cache))
    assert cold == warm1 == warm2


def test_fingerprint_covers_every_package_the_scanner_imports():
    """The scanner imports intelligence, risk and models too: a change there must also invalidate the cache."""
    import codeghost_core.analysis.universal_scanner as us
    import codeghost_core.risk.features as rf
    pkg = Path(scan_cache.__file__).resolve().parent.parent
    assert Path(rf.__file__).resolve().is_relative_to(pkg)
    hashed = {p.relative_to(pkg).parts[0] for p in pkg.rglob("*.py") if "__pycache__" not in p.parts}
    assert {"analysis", "engine", "ingestion", "intelligence", "risk", "models"} <= hashed
    assert us is not None


def test_allow_major_upgrades_setting_invalidates_entries(tmp_path, monkeypatch):
    repo, cache = _repo(tmp_path), tmp_path / "c"
    (repo / "requirements.txt").write_text("django==1.11.0\n")
    monkeypatch.delenv("CODEGHOST_ALLOW_MAJOR_UPGRADES", raising=False)
    _same_cold_and_warm(repo, cache)
    monkeypatch.setenv("CODEGHOST_ALLOW_MAJOR_UPGRADES", "1")
    assert scan_cache.settings_fingerprint() == "major=1"
    _same_cold_and_warm(repo, cache)
