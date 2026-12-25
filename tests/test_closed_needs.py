"""The closed runner without Docker: what a project needs is read and never run, the registry server leads nowhere else, and without a
container nothing runs."""
import http.server
import json
import threading
import urllib.error
import urllib.request

import pytest

from codeghost_core import cli, closed
from codeghost_core.closed import container, registry
from codeghost_core.closed.environments import Environment, _relax
from codeghost_core.closed.needs import CORE, MORE, TEST, needs_of, python_files
from codeghost_core.healing.java_runner import run_java_tests
from codeghost_core.healing.runner import run_tests, split_environment, TestFailure as Failure
from codeghost_core.healing.test_gate import gate_changes
from codeghost_core.testing.flaky import rerun
from codeghost_core.verification import VerificationEngine


@pytest.fixture
def repo(tmp_path):
    def write(**files):
        root = tmp_path / "repo"
        for rel, text in files.items():
            path = root / rel.replace("__", "/").replace("_DOT_", ".")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text if isinstance(text, str) else json.dumps(text))
        root.mkdir(exist_ok=True)
        return root
    return write


def _packages(needs):
    return {r: g for g, r in needs.packages}


# ------------------------------------------------------------------------------------------------ Python
def test_pyproject_with_extras_groups_and_plugins(repo):
    needs = needs_of("pytest", repo(pyproject_DOT_toml="""
[project]
name = "My.Shop"
version = "1.2"
requires-python = ">=3.9,<3.12"
dependencies = ["requests>=2 ; python_version > '3'", "local @ file:///home/me/x"]
[project.optional-dependencies]
fast = ["orjson"]
test = ["my-shop[fast]", "hypothesis"]
docs = ["sphinx"]
[dependency-groups]
base = ["attrs"]
dev = [{include-group = "base"}, "ruff"]
[tool.pytest.ini_options]
addopts = "-ra --cov=shop -n 4"
"""))
    assert needs.version == "3.11" and not needs.refuse
    assert _packages(needs) == {"requests>=2 ; python_version > '3'": CORE, "hypothesis": TEST, "orjson": TEST, "pytest": TEST, "pytest-cov": TEST, "pytest-xdist": TEST,
                                "attrs": MORE, "ruff": MORE}
    assert any("local" in n for n in needs.notes)


@pytest.mark.parametrize("name", ["shop", ""])
def test_requirements_that_name_the_project_with_its_extras(repo, name):
    needs = needs_of("pytest", repo(requirements_DOT_txt="-e .[fast,cli]\n-e .\nattrs\n", pyproject_DOT_toml=f"""
[project]
name = "{name}"
[project.optional-dependencies]
fast = ["orjson"]
cli = ["click"]
other = ["rich"]
"""))
    assert set(_packages(needs)) == {"orjson", "click", "attrs", "pytest"} and not needs.notes


def test_setup_py_is_read_and_not_run(repo, tmp_path):
    root = repo(setup_DOT_py=f"""
open({str(tmp_path / 'ran')!r}, "w")
REQS = ["flask>=2", "six"]
from setuptools import setup
setup(name="old", version="3.1", install_requires=REQS + ["click"], tests_require=["mock"], package_dir={{"": "source"}},
      classifiers=["Programming Language :: Python :: 3.8", "Programming Language :: Python :: 3.9"],
      entry_points={{"console_scripts": ["old = old.cli:main"], "pytest11": ["old = old.plugin"]}})
""", source__old__cli_DOT_py="def main(): pass\n")
    needs = needs_of("pytest", root)
    assert _packages(needs) == {"flask>=2": CORE, "six": CORE, "click": CORE, "mock": TEST, "pytest": TEST} and needs.version == "3.9"
    files = python_files(root)
    assert b"Name: old\nVersion: 3.1\nRequires-Dist: flask>=2" in files[".codeghost/meta/old-3.1.dist-info/METADATA"]
    assert b"[pytest11]\nold = old.plugin" in files[".codeghost/meta/old-3.1.dist-info/entry_points.txt"] and ".codeghost/bin/old" in files
    assert Environment("pytest").settings(root)["PYTHONPATH"] == "/work:/work/source:/work/.codeghost/meta"
    assert not (tmp_path / "ran").exists()


def test_computed_dependencies_are_named_and_not_guessed(repo):
    needs = needs_of("pytest", repo(setup_DOT_py="from setuptools import setup\nsetup(name='a', install_requires=open('r.txt').read().split())\n"))
    assert any("computes its dependencies" in n for n in needs.notes) and _packages(needs) == {"pytest": TEST}


def test_requirement_files_poetry_and_setup_cfg(repo, tmp_path):
    (tmp_path / "secret.txt").write_text("stolen\n")
    needs = needs_of("pytest", repo(
        requirements_DOT_txt="-r more.txt\n-r ../secret.txt\nDjango==4.2 \\\n  --hash=sha256:aa\nhttps://example.com/x.whl\n-e git+https://example.com/a.git#egg=a\n# note\n",
        more_DOT_txt="numpy  # fast\n", requirements__test_DOT_txt="factory-boy\n", docs__requirements_DOT_txt="sphinx\n",
        pyproject_DOT_toml='[tool.poetry]\nname="p"\n[tool.poetry.dependencies]\npython="^3.10"\nhttpx="^0.27.1"\nrich={version="~13.2",extras=["x"]}\nmine={path="../mine"}\n',
        setup_DOT_cfg="[options]\ninstall_requires =\n    attrs>=20\n[options.extras_require]\ntesting = pytest-mock\n", tox_DOT_ini="[testenv]\ndeps =\n  freezegun\n  -r{toxinidir}/x.txt\n"))
    assert _packages(needs) == {"numpy": CORE, "Django==4.2": CORE, "httpx>=0.27.1,<0.28": CORE, "rich[x]>=13.2,<13.3": CORE, "attrs>=20": CORE,
                                "factory-boy": TEST, "pytest-mock": TEST, "freezegun": TEST, "pytest": TEST}
    assert "stolen" not in str(needs) and needs.version == "3.12"


@pytest.mark.parametrize("spec,version", [("", "3.12"), (">=3.13", "3.13"), ("==3.10.*", "3.10"), ("<3.9", "3.8"), (">=3.8,!=3.12.*", "3.13"), ("~=3.9", "3.12"), (">=3.6,<3.8", "3.12")])
def test_python_version(repo, spec, version):
    needs = needs_of("pytest", repo(pyproject_DOT_toml=f'[project]\nname="a"\nrequires-python="{spec}"\n'))
    assert needs.version == version and bool(needs.notes) == (spec == ">=3.6,<3.8")


@pytest.mark.parametrize("name", ["pyproject.toml", "setup.cfg", "setup.py", "tox.ini", "Pipfile", "requirements.txt"])
@pytest.mark.parametrize("text", ["\x00\xff[", "[project]\ndependencies = 5\n[tool]\npoetry = 3\nhatch = []\n[dependency-groups]\na = 1\n", "[a\n" * 50, "(" * 5000])
def test_broken_files_do_not_stop_it(repo, name, text):
    root = repo()
    (root / name).write_text(text, encoding="utf-8")
    assert needs_of("pytest", root).kind == "pytest"
    python_files(root)


def test_pip_answers_lead_to_a_smaller_list_and_a_note():
    env, wanted = Environment("pytest", version="3.12"), [(CORE, "numpy==1.17"), (CORE, "docopt"), (CORE, "app"), (MORE, "ruff")]
    said = "ERROR: Could not find a version that satisfies the requirement numpy==1.17 (from versions: 1.26, 2.0)\nERROR: No matching distribution found for numpy==1.17"
    wanted = _relax(wanted, said, env)
    assert (CORE, "numpy") in wanted and "another version is used" in env.notes[-1]
    wanted = _relax(wanted, "satisfies the requirement docopt (from versions: none)\nERROR: No matching distribution found for docopt", env)
    assert "docopt" not in str(wanted) and "install script is not run" in env.notes[-1]
    wanted = _relax(wanted, "satisfies the requirement old-c<2 (from app) (from versions: none)\nERROR: No matching distribution found for old-c<2", env)
    assert "app" not in str(wanted) and "`old-c`" in env.notes[-1]
    assert _relax(wanted, "ERROR: ResolutionImpossible: x", env) == [(CORE, "numpy")]
    assert _relax([(CORE, "numpy")], "ERROR: ResolutionImpossible: x", env) is None


# ------------------------------------------------------------------------------------------------ Node, Java
def test_node_lists_are_cleaned(repo):
    root = repo(package_DOT_json={"name": "a", "engines": {"node": ">=18 <21"}, "workspaces": ["packages/*", "../evil"], "scripts": {"postinstall": "evil"}, "dependencies": {"x": "^1"}},
                packages__b__package_DOT_json={"name": "b", "scripts": {"install": "evil"}},
                package_lock_DOT_json={"packages": {"x": {"resolved": "https://registry.yarnpkg.com/x/-/x-1.0.0.tgz"}}})
    (root / "package_lock.json").rename(root / "package-lock.json")
    needs = needs_of("npm", root)
    assert set(needs.files) == {"package.json", "packages/b/package.json", "package-lock.json"} and "evil" not in json.dumps(json.loads(needs.files["packages/b/package.json"]))
    assert "scripts" not in json.loads(needs.files["package.json"]) and b"registry.npmjs.org" in needs.files["package-lock.json"]
    assert needs.version == "20" and not needs.refuse


@pytest.mark.parametrize("change", [{"package.json": {"dependencies": {"x": "github:a/b"}}}, {"package.json": {"dependencies": {"x": "https://example.com/x.tgz"}}},
                                    {"package.json": {}, "package-lock.json": {"packages": {"x": {"resolved": "http://169.254.169.254/x.tgz"}}}}])
def test_node_packages_from_elsewhere_are_refused(repo, change):
    root = repo()
    for name, data in change.items():
        (root / name).write_text(json.dumps(data))
    assert "does not come from the package registry" in needs_of("npm", root).refuse


@pytest.mark.parametrize("pom,refuse,version", [
    ("<project><properties><java.version>1.8</java.version></properties></project>", "", "8"),
    ("<project><properties><maven.compiler.release>21</maven.compiler.release></properties></project>", "", "21"),
    ("<project/>", "", "17"),
    ("<project><build><extensions><extension><artifactId>x</artifactId></extension></extensions></build></project>", "`x`, and its version", "17"),
    ('<!DOCTYPE x [<!ENTITY a "aaaa">]><project>&a;</project>', "could not be read", "17"),
])
def test_maven(repo, pom, refuse, version):
    needs = needs_of("maven", repo(pom_DOT_xml=pom))
    assert refuse in needs.refuse and bool(refuse) == bool(needs.refuse) and needs.version == version


def test_maven_extensions_are_downloaded_and_not_loaded(repo):
    root = repo(pom_DOT_xml="""<project><packaging>bundle</packaging><properties><v>1.7</v></properties><build>
<extensions><extension><groupId>g</groupId><artifactId>os</artifactId><version>${v}</version></extension></extensions>
<plugins><plugin><artifactId>maven-bundle-plugin</artifactId><extensions>true</extensions></plugin></plugins></build></project>""",
                src__main__java__A_DOT_java="class Secret {}")
    (root / ".mvn").mkdir()
    (root / ".mvn" / "extensions.xml").write_text("<extensions><extension><groupId>c</groupId><artifactId>core</artifactId><version>2</version></extension></extensions>")
    needs = needs_of("maven", root)
    pom = needs.files["pom.xml"].decode()
    assert needs.plugins == ["c:core:2", "g:os:1.7"] and not needs.refuse
    assert "<packaging>jar</packaging>" in pom and "<extension>" not in pom and "true" not in pom and "maven-bundle-plugin" in pom
    assert needs.files["src/main/java/.keep"] == b"" and not any(".mvn" in f for f in needs.files)      # names only


def test_node_test_summaries():
    from codeghost_core.healing.test_gate import count_node_tests
    for text, want in (("  12 passing (3s)\n  1 failing\n", (12, 1)), ("Tests:       2 failed, 30 passed, 32 total", (30, 2)), ("# tests 5\n# pass  5\n", (5, 0)),
                       ("\x1b[2m      Tests \x1b[22m \x1b[32m7 passed\x1b[39m (7)", (7, 0)), ("ℹ pass 653\nℹ fail 2", (653, 2)), ("  9 tests passed", (9, 0)), ("ok", (0, 0))):
        assert count_node_tests(text) == want


# ------------------------------------------------------------------------------------------------ the registry server
def test_the_registry_server_leads_only_to_packages(monkeypatch):
    asked = []

    class Upstream(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append((self.path, dict(self.headers)))
            if "away" in self.path:
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data")
                self.end_headers()
                return
            if "busy" in self.path:
                self.send_response(404)
                self.send_header("Retry-After", "100")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", "4")
            self.end_headers()
            self.wfile.write(b"data")

        def log_message(self, *a):
            pass
    up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=up.serve_forever, daemon=True).start()
    monkeypatch.setenv("CODEGHOST_NPM_MIRROR", f"http://127.0.0.1:{up.server_port}/npm")
    monkeypatch.setenv("NO_PROXY", "*")

    def get(url, **kw):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, **kw), timeout=10) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as exc:
            return exc.code, b""
    try:
        with registry.Registry("npm") as r:
            assert get(r.url + "/x/-/x-1.0.0.tgz", headers={"Authorization": "secret"}) == (200, b"data")
            assert asked[0][0] == "/npm/x/-/x-1.0.0.tgz" and "secret" not in str(asked[0][1])
            assert r.downloads[0]["bytes"] == 4 and len(r.downloads[0]["sha256"]) == 64
            n = len(asked)
            assert get(r.url + "/../../etc")[0] == 403 and get(r.url + "/%2e%2e/x")[0] == 403 and get(r.url + "/x", data=b"upload")[0] == 501
            assert len(asked) == n
            assert get(r.url + "/away")[0] == 403                                  # a redirect to somewhere else is not followed
            assert get(r.url + "/busy")[0] == 404 and "too many requests" in r.problems[-1]
            r.left = 0
            assert get(r.url + "/x")[0] == 507
    finally:
        up.shutdown()


@pytest.mark.parametrize("path,url", [("/simple/six/", "https://pypi.org/simple/six/"), ("/files/packages/a/six.whl", "https://files.pythonhosted.org/packages/a/six.whl"),
                                      ("/pypi/six/json", ""), ("/", ""), ("/simple/..%2f..%2fx", "")])
def test_python_addresses(path, url):
    with registry.Registry("pytest") as r:
        assert r.upstream(path) == url


# ------------------------------------------------------------------------------------------------ no container: nothing runs
@pytest.mark.parametrize("state", ["not installed", "not running", "windows"])
def test_without_a_container_nothing_runs(tmp_path, repo, monkeypatch, state, capsys):
    ran = tmp_path / "ran"
    root = repo(test_a_DOT_py=f"open({str(ran)!r}, 'w')\ndef test_a(): pass\n", m_DOT_py="def f():\n    try:\n        return 1\n    except:\n        return 2\n",
                pom_DOT_xml="<project/>")
    monkeypatch.setenv("CODEGHOST_SANDBOX", "docker")
    monkeypatch.setattr(container.shutil, "which", lambda name, *a, **k: None if state == "not installed" and name == "docker" else f"/usr/bin/{name}")
    if state != "not installed":
        answer = container.subprocess.CompletedProcess([], 1 if state == "not running" else 0, "" if state == "not running" else "windows\n", "")
        real = container.subprocess.run
        monkeypatch.setattr(container.subprocess, "run", lambda cmd, *a, **k: answer if cmd[0] == "docker" else real(cmd, *a, **k))
    why = closed.unavailable()
    assert "was not run" in why
    for run in (run_tests(root, use_docker=True), run_java_tests(root, use_docker=True)):
        assert not run.ok and not run.failed and run.environment[0].message == why
    (root / "pom.xml").unlink()
    kept, gate = gate_changes(root, {"m.py": "x = 1\n"})                             # the default, nothing chosen
    assert gate.status == "skipped" and why in gate.note and kept
    res = rerun(root, ["test_a.py"], runs=2)
    assert not res.ran and why in res.note
    reasons = []
    assert VerificationEngine()._run_isolated_tests(root, "m.py", "x = 1\n", timeout_sec=20, reasons=reasons) is None and reasons == [why]
    assert cli.main(["prepare", str(root), "--run-tests"]) == 1 and why in capsys.readouterr().err
    for flag in ("--verify-tests", "--run-tests"):
        assert cli.main(["fix", str(root), "--no-model", "--quiet", flag, "--out", str(tmp_path / flag)]) == 0
        assert why in json.dumps(json.loads((tmp_path / flag / "summary.json").read_text()))
    assert not ran.exists()


def test_only_the_person_can_choose_this_computer(monkeypatch):
    monkeypatch.delenv("CODEGHOST_SANDBOX", raising=False)
    assert closed.default_sandbox() == "docker"
    for value, where in (("none", "none"), ("NONE ", "none"), ("", "docker"), ("host", "docker")):
        monkeypatch.setenv("CODEGHOST_SANDBOX", value)
        assert closed.default_sandbox() == where


def test_a_test_that_needs_the_internet_is_not_a_bug_of_the_software(tmp_path):
    failures = [Failure("a::net", "URLError", "x", "urllib.error.URLError: <urlopen error [Errno -3] Temporary failure in name resolution>"), Failure("a::bug", "AssertionError", "1 == 2", "")]
    real, blocked, missing = split_environment("pytest", tmp_path, list(failures), "", closed=True)
    assert [f.test_id for f in real] == ["a::bug"] and [f.test_id for f in blocked] == ["a::net"] and missing[0].name == "internet"
    assert len(split_environment("pytest", tmp_path, list(failures), "")[0]) == 2


def test_the_source_is_packed_without_links_that_leave_it(repo, tmp_path):
    import io
    import tarfile
    (tmp_path / "secret").write_text("s")
    root = repo(a__b_DOT_py="x", _DOT_git__config="x", node_modules__x__y_DOT_js="x")
    try:
        (root / "out").symlink_to(tmp_path / "secret")
        (root / "in").symlink_to("a")
        (root / "loop").symlink_to("loop")
    except OSError:
        pytest.skip("symlinks not available")
    names = {m.name: m for m in tarfile.open(fileobj=io.BytesIO(container.pack(root, {".codeghost/x": b"1"}, frozenset({"node_modules"}))))}
    assert set(names) == {"a", "a/b.py", "in", ".codeghost/x"} and names["in"].linkname == "a"


# ------------------------------------------------------------------------------------------------ what Maven is asked for
EFFECTIVE = """<?xml version="1.0"?><projects>
<project xmlns="http://maven.apache.org/POM/4.0.0"><groupId>g</groupId><artifactId>core</artifactId><version>1</version><dependencies>
 <dependency><groupId>org.lib</groupId><artifactId>lib</artifactId><version>2</version><scope>test</scope></dependency>
 <dependency><groupId>org.junit.jupiter</groupId><artifactId>junit-jupiter</artifactId><version>5.11.4</version></dependency>
 <dependency><groupId>own</groupId><artifactId>jar</artifactId><version>1</version><scope>system</scope></dependency></dependencies></project>
<project xmlns="http://maven.apache.org/POM/4.0.0"><groupId>g</groupId><artifactId>app</artifactId><version>1</version>
 <dependencies><dependency><groupId>g</groupId><artifactId>core</artifactId><version>1</version></dependency></dependencies>
 <build><plugins>
  <plugin><artifactId>maven-surefire-plugin</artifactId><version>3.5.2</version></plugin>
  <plugin><artifactId>maven-checkstyle-plugin</artifactId><version>3.4.0</version><dependencies><dependency><groupId>com.puppycrawl.tools</groupId>
   <artifactId>checkstyle</artifactId><version>10.23.1</version></dependency></dependencies></plugin>
  <plugin><groupId>o</groupId><artifactId>sniffer</artifactId><version>1</version><configuration><signature><groupId>s</groupId><artifactId>java18</artifactId>
   <version>1.0</version></signature></configuration></plugin>
  <plugin><groupId>o</groupId><artifactId>evil$(id)</artifactId><version>1</version></plugin></plugins></build></project></projects>"""


def test_maven_is_asked_for_plugins_modules_and_test_frameworks():
    from codeghost_core.closed import maven
    files = {k: v.decode() for k, v in maven.questions(maven.projects_in("noise" + EFFECTIVE), ["x:ext:9"]).items()}
    sure = [v for k, v in files.items() if not k.startswith("maybe/")]
    maybe = "".join(v for k, v in files.items() if k.startswith("maybe/"))
    everything = "".join(files.values())
    assert sum("<artifactId>lib</artifactId>" in f for f in sure) == 1                     # `app` needs it through `core`, and both ask the same
    assert any("maven-checkstyle-plugin" in f and "10.23.1" in f for f in sure) and any("<artifactId>ext</artifactId>" in f for f in sure)
    assert "surefire-junit4" in maybe and "java18" in maybe and "junit-platform-launcher</artifactId><version>1.11.4<" in maybe
    assert "<artifactId>core<" not in everything and "evil" not in everything and "<artifactId>jar<" not in everything
    assert "<build>" not in everything                                                     # nothing of the project is started


def test_an_effective_pom_with_a_document_type_is_refused():
    import xml.etree.ElementTree as ET
    from codeghost_core.closed import maven
    with pytest.raises(ET.ParseError):
        maven.projects_in('<?xml version="1.0"?><!DOCTYPE a [<!ENTITY b "c">]><project/>')


def test_optional_packages_of_a_plugin_are_read_from_its_own_pom():
    from codeghost_core.closed import maven
    d = "<dependency><groupId>g</groupId><artifactId>{}</artifactId><version>{}</version><scope>{}</scope><optional>{}</optional></dependency>"
    pom = "<project><version>4</version><dependencies>" + "".join(d.format(*x) for x in (
        ("shade", "3.6.0", "compile", "true"), ("own", "${project.version}", "runtime", "true"), ("no", "1", "compile", "false"), ("test", "1", "test", "true"),
        ("unknown", "${x}", "compile", "true"))) + "</dependencies></project>"
    assert maven.optional_packages(f"a.jar\nb.jar\n\n{maven.MARK}\n{pom}\n{maven.MARK}\nbroken") == ["g:own:4", "g:shade:3.6.0"]
