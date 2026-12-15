import json
import zipfile
from pathlib import Path

import pytest

from codeghost_core import cli
from codeghost_core.analysis import osv
from codeghost_core.analysis.dependency_vulns import find_vulnerability, parse_go_mod, parse_lockfile
from codeghost_core.analysis.universal_scanner import detect_file_errors
from codeghost_core.sbom import build_sbom, purl


def adv(adv_id, eco, name, events, severity="HIGH", summary="bad thing", versions=None, aliases=None, **extra):
    rec = {"id": adv_id, "summary": summary, "aliases": aliases or [], "database_specific": {"severity": severity},
           "affected": [{"package": {"ecosystem": eco, "name": name}, "ranges": [{"type": "ECOSYSTEM", "events": events}],
                         **({"versions": versions} if versions else {})}]}
    rec.update(extra)
    return rec


RECORDS = {
    "PyPI": [adv("PYSEC-1", "PyPI", "BadPkg", [{"introduced": "0"}, {"fixed": "1.7.0"}], aliases=["CVE-2024-0001"]),
             adv("PYSEC-2", "PyPI", "badpkg", [{"introduced": "1.5"}, {"fixed": "1.9.0"}], severity="CRITICAL", summary="worse"),
             adv("PYSEC-W", "PyPI", "withdrawnpkg", [{"introduced": "0"}], withdrawn="2024-01-01T00:00:00Z")],
    "npm": [adv("GHSA-npm", "npm", "evil-lib", [{"introduced": "0"}, {"fixed": "1.2.3"}]),
            adv("MAL-1", "npm", "malware-pkg", [{"introduced": "0"}])],
    "Maven": [adv("GHSA-mvn", "Maven", "org.example:lib", [{"introduced": "0"}, {"fixed": "1.2.3"}])],
    "Go": [adv("GO-1", "Go", "example.com/mod", [{"introduced": "0"}, {"fixed": "1.5.0"}])],
    "crates.io": [adv("RUSTSEC-1", "crates.io", "smallvec", [{"introduced": "0.6.0"}, {"last_affected": "0.6.9"}])],
}


@pytest.fixture()
def db(tmp_path, monkeypatch):
    mirror = tmp_path / "mirror"
    for eco, recs in RECORDS.items():
        (mirror / eco).mkdir(parents=True)
        with zipfile.ZipFile(mirror / eco / "all.zip", "w") as z:
            for r in recs:
                z.writestr(f"{r['id']}.json", json.dumps(r))
    path = tmp_path / "osv.sqlite"
    monkeypatch.setenv("CODEGHOST_OSV_DB", str(path))
    counts = osv.update_db(base_url=mirror.as_uri(), path=path)
    return path, mirror, counts


def test_update_builds_the_database_and_skips_malware_and_withdrawn(db):
    path, _, counts = db
    assert counts == {"PyPI": 2, "npm": 1, "Maven": 1, "Go": 1, "crates.io": 1}
    d = osv.get_db()
    assert d.has("PyPI") and d.status()["npm"]["advisories"] == 1


def test_version_ranges_and_ordering():
    assert osv.compare("PyPI", "2.0.0rc1", "2.0.0") < 0 and osv.compare("PyPI", "1!1.0", "2.0") > 0
    assert osv.compare("Maven", "4.1.42.Final", "4.1.42") == 0 and osv.compare("Maven", "1.0-rc1", "1.0") < 0
    assert osv.compare("npm", "1.10.0", "1.9.0") > 0 and osv.compare("npm", "v1.0.0", "1.0") == 0
    ev = [{"introduced": "1.5"}, {"fixed": "2.0"}, {"introduced": "3.0"}, {"last_affected": "3.2"}]
    assert osv.interval_hit("npm", "1.4", ev)[0] is False
    assert osv.interval_hit("npm", "1.5", ev) == (True, "2.0")
    assert osv.interval_hit("npm", "2.0", ev)[0] is False
    assert osv.interval_hit("npm", "3.2", ev) == (True, None) and osv.interval_hit("npm", "3.3", ev)[0] is False


def test_lookup_combines_advisories_and_picks_the_highest_fix(db):
    e = find_vulnerability("pypi", "BadPkg", "1.6.0")
    assert e.upgrade_to == "1.9.0" and set(e.ids) >= {"PYSEC-1", "PYSEC-2", "CVE-2024-0001"}
    assert e.summary.startswith("CRITICAL") and "more advisories" in e.summary
    assert find_vulnerability("pypi", "badpkg", "1.9.0") is None
    assert find_vulnerability("pypi", "BADPKG", "1.0.0").upgrade_to == "1.9.0"      # 1.7.0 fixes PYSEC-1 but is inside PYSEC-2           # name normalisation
    assert find_vulnerability("npm", "evil-lib", "1.0.0").upgrade_to == "1.2.3"
    assert find_vulnerability("maven", "org.example:lib", "1.0.0").fixed_in == "1.2.3"
    assert find_vulnerability("go", "example.com/mod", "1.4.0").upgrade_to == "1.5.0"
    last = find_vulnerability("cargo", "smallvec", "0.6.5")
    assert last is not None and last.upgrade_to is None                                   # last_affected: no fixed version known
    assert find_vulnerability("npm", "malware-pkg", "1.0.0") is None


def test_without_a_database_the_builtin_table_still_works(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEGHOST_OSV_DB", str(tmp_path / "missing.sqlite"))
    e = find_vulnerability("pypi", "pyyaml", "5.1")
    assert e is not None and e.upgrade_to == "5.4.1"


def test_requirements_finding_and_automatic_bump_use_the_database(db, tmp_path):
    errs = detect_file_errors("requirements.txt", b"badpkg==1.0.0\nflask>=1\n")[2]
    assert [e.rule_id for e in errs] == ["DEPENDENCY_VULNERABLE"] and "Upgrade to 1.9.0." in errs[0].message
    repo = tmp_path / "r"
    repo.mkdir()
    (repo / "requirements.txt").write_text("badpkg==1.0.0\n")
    out = tmp_path / "o"
    assert cli.main(["fix", str(repo), "--out", str(out), "--no-model", "--quiet"]) == 0
    assert (out / "corrected-repo" / "requirements.txt").read_text().strip() == "badpkg==1.9.0"


def test_lockfiles_are_parsed_and_reported_as_manual(db):
    npm_lock = json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/evil-lib": {"version": "1.0.0"},
                                                               "node_modules/a/node_modules/@s/ok": {"version": "9.9.9"}}}, indent=1)
    deps = parse_lockfile("package-lock.json", npm_lock)
    assert [(d.name, d.version) for d in deps] == [("evil-lib", "1.0.0"), ("@s/ok", "9.9.9")]
    errs = [e for e in detect_file_errors("package-lock.json", npm_lock.encode())[2] if e.rule_id.startswith("DEPENDENCY")]
    assert [e.rule_id for e in errs] == ["DEPENDENCY_VULNERABLE_LOCKED"] and "npm update evil-lib" in errs[0].message
    assert errs[0].line == 5 and errs[0].snippet.strip().startswith('"node_modules/evil-lib"')
    poetry = '[[package]]\nname = "badpkg"\nversion = "1.0.0"\n\n[[package]]\nname = "fine"\nversion = "3.0"\n'
    assert [(d.name, d.version, d.line) for d in parse_lockfile("poetry.lock", poetry)] == [("badpkg", "1.0.0", 3), ("fine", "3.0", 7)]
    cargo = '[[package]]\nname = "smallvec"\nversion = "0.6.5"\n'
    assert [e.rule_id for e in detect_file_errors("Cargo.lock", cargo.encode())[2]] == ["DEPENDENCY_VULNERABLE_LOCKED"]
    yarn = 'evil-lib@^1.0.0:\n  version "1.0.1"\n  resolved "x"\n\n"@s/x@^2", "@s/x@^2.1":\n  version "2.1.0"\n'
    assert [(d.name, d.version) for d in parse_lockfile("yarn.lock", yarn)] == [("evil-lib", "1.0.1"), ("@s/x", "2.1.0")]
    pipfile = json.dumps({"default": {"badpkg": {"version": "==1.0.0"}}, "develop": {}})
    assert [(d.name, d.version) for d in parse_lockfile("pipfile.lock", pipfile)] == [("badpkg", "1.0.0")]
    gosum = "example.com/mod v1.4.0 h1:abc=\nexample.com/mod v1.4.0/go.mod h1:def=\n"
    assert [(d.name, d.version) for d in parse_lockfile("go.sum", gosum)] == [("example.com/mod", "1.4.0")]
    pnpm = "packages:\n  /evil-lib@1.0.0:\n    resolution: {}\n  /@s/y@2.0.0(peer@1):\n"
    assert [(d.name, d.version) for d in parse_lockfile("pnpm-lock.yaml", pnpm)] == [("evil-lib", "1.0.0"), ("@s/y", "2.0.0")]


def test_go_mod_is_scanned_and_bumped(db, tmp_path):
    text = "module m\n\ngo 1.21\n\nrequire (\n\texample.com/mod v1.4.0\n\texample.com/fine v1.0.0 // indirect\n)\n"
    assert [(d.name, d.version) for d in parse_go_mod(text)] == [("example.com/mod", "1.4.0"), ("example.com/fine", "1.0.0")]
    repo = tmp_path / "g"
    repo.mkdir()
    (repo / "go.mod").write_text(text)
    out = tmp_path / "o"
    cli.main(["fix", str(repo), "--out", str(out), "--no-model", "--quiet"])
    assert "example.com/mod v1.5.0" in (out / "corrected-repo" / "go.mod").read_text()


def test_sbom_lists_components_and_vulnerabilities(db, tmp_path):
    repo = tmp_path / "s"
    repo.mkdir()
    (repo / "requirements.txt").write_text("badpkg==1.0.0\nclean==2.0\n")
    (repo / "package.json").write_text('{\n  "dependencies": {\n    "evil-lib": "^1.0.0",\n    "@s/ok": "3.1.4"\n  }\n}\n')
    (repo / "pom.xml").write_text("<project><dependencies><dependency><groupId>org.example</groupId><artifactId>lib</artifactId>"
                                  "<version>1.0.0</version></dependency></dependencies></project>")
    bom = build_sbom(repo, "demo", "abcdef123456789")
    refs = {c["purl"] for c in bom["components"]}
    assert {"pkg:pypi/badpkg@1.0.0", "pkg:pypi/clean@2.0", "pkg:npm/evil-lib@1.0.0", "pkg:npm/%40s/ok@3.1.4",
            "pkg:maven/org.example/lib@1.0.0"} <= refs
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.5"
    affected = {v["affects"][0]["ref"] for v in bom["vulnerabilities"]}
    assert affected == {"pkg:pypi/badpkg@1.0.0", "pkg:npm/evil-lib@1.0.0", "pkg:maven/org.example/lib@1.0.0"}
    out = tmp_path / "o"
    cli.main(["scan", str(repo), "--out", str(out), "--quiet", "--sbom"])
    assert json.loads((out / "sbom.cdx.json").read_text())["components"]
    assert purl(type("D", (), {"kind": "go", "name": "example.com/m", "version": "1.2.3"})()) == "pkg:golang/example.com/m@v1.2.3"


def test_update_db_command_with_a_mirror_and_bad_input(db, tmp_path, capsys):
    path, mirror, _ = db
    new = tmp_path / "other.sqlite"
    assert cli.main(["update-db", "--ecosystems", "npm", "--db", str(new), "--mirror", mirror.as_uri()]) == 0
    assert "npm: 1" in capsys.readouterr().out
    assert cli.main(["update-db", "--ecosystems", "Rubygems"]) == 2
