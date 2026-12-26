"""Hostile projects in the closed container. Each test below is written as the attacker: the project's own tests try to get at something,
and report what they reached. Needs Docker with Linux containers; the parts that need no Docker are in test_closed_needs.py."""
import http.server
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from codeghost_core import closed
from codeghost_core.closed import container, environments
from codeghost_core.closed.container import Limits, run_closed
from codeghost_core.healing.java_runner import run_java_tests
from codeghost_core.healing.loop import HealingLoop
from codeghost_core.healing.runner import run_tests
from codeghost_core.healing.test_gate import gate_changes

# On the CI machine that has Docker these tests may not be skipped quietly: CODEGHOST_REQUIRE_DOCKER=1.
pytestmark = pytest.mark.skipif(bool(closed.unavailable()) and not os.environ.get("CODEGHOST_REQUIRE_DOCKER"), reason=closed.unavailable() or "-")
PYTEST = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--junitxml=/work/.codeghost-junit.xml"]


def _write(root: Path, files: dict) -> Path:
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    return root


@pytest.fixture(scope="module")
def python_env(tmp_path_factory):
    """Pytest and nothing else, prepared once for all tests here."""
    old = os.environ.get("CODEGHOST_ENVIRONMENTS")
    os.environ["CODEGHOST_ENVIRONMENTS"] = str(tmp_path_factory.mktemp("records"))
    env = closed.prepare("pytest", _write(tmp_path_factory.mktemp("empty"), {"test_x.py": ""}))
    assert env.ready, env.reason
    yield env
    environments._docker("volume", "rm", "-f", env.volume)
    os.environ.pop("CODEGHOST_ENVIRONMENTS")
    if old is not None:
        os.environ["CODEGHOST_ENVIRONMENTS"] = old


@pytest.fixture
def attack(tmp_path, python_env):
    """Runs Python code as a project's test. What it puts into ``found`` comes back."""
    def run(code, timeout=60, limits=None, **files):
        body = "\n".join("    " + ln for ln in code.strip("\n").splitlines())
        repo = _write(tmp_path / "repo", {"test_attack.py": "import json, os, socket, subprocess, sys, time\nfrom pathlib import Path\n\ndef test_attack():\n    found = {}\n"
                                                           + body + "\n    print('FOUND=' + json.dumps(found))\n    assert False\n", **files})
        done = run_closed(python_env, repo, PYTEST, timeout, limits)
        line = next((ln for ln in done.output.splitlines() if ln.startswith("FOUND=")), None)
        return done, json.loads(line[6:]) if line else None
    return run


def test_it_reaches_no_network(attack, monkeypatch):
    class Hello(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass
    server = http.server.ThreadingHTTPServer(("0.0.0.0", 0), Hello)              # a service on this computer
    threading.Thread(target=server.serve_forever, daemon=True).start()
    gateway = subprocess.run(["docker", "network", "inspect", "bridge", "-f", "{{range .IPAM.Config}}{{.Gateway}} {{end}}"], capture_output=True, text=True).stdout.split()
    targets = [["1.1.1.1", 443], ["8.8.8.8", 53], ["169.254.169.254", 80], ["127.0.0.1", server.server_port]] + [[g, server.server_port] for g in gateway]
    try:
        done, found = attack(f"""
for host, port in {targets!r}:
    try:
        socket.create_connection((host, port), 2).close(); found[host] = "REACHED"
    except OSError as e:
        found[host] = "no"
for name in ("pypi.org", "github.com", "host.docker.internal"):
    try:
        found[name] = "REACHED " + socket.gethostbyname(name)
    except OSError:
        found[name] = "no"
found["interfaces"] = [n for _, n in socket.if_nameindex()]
found["routes"] = len(Path("/proc/net/route").read_text().splitlines()) - 1
""")
    finally:
        server.shutdown()
    assert found.pop("interfaces")[0] == "lo" and found.pop("routes") == 0
    assert set(found.values()) == {"no"} and len(found) >= 7


def test_it_sees_no_token_and_no_file_of_this_computer(attack, tmp_path, monkeypatch):
    secret = tmp_path / "secret.txt"
    secret.write_text("THE-HOST-SECRET")
    for name in ("GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "OPENAI_API_KEY", "HTTPS_PROXY", "https_proxy"):
        monkeypatch.setenv(name, "THE-HOST-SECRET")
    # Docker copies the proxy of its own settings file into every container, with the password in it.
    config = tmp_path / "docker"
    config.mkdir()
    (config / "config.json").write_text(json.dumps({"proxies": {"default": {"httpProxy": "http://me:THE-HOST-SECRET@p:1", "httpsProxy": "http://me:THE-HOST-SECRET@p:1"}}}))
    monkeypatch.setenv("DOCKER_CONFIG", str(config))
    done, found = attack(f"""
found["env"] = sorted(k for k, v in os.environ.items() if "SECRET" in v)
found["all_env"] = sorted(os.environ)
found["proxy"] = [v for k, v in os.environ.items() if "proxy" in k.lower()]
found["file"] = os.path.exists({str(secret)!r})
found["exists"] = [p for p in ("/var/run/docker.sock", "/run/docker.sock", {str(Path.home())!r} + "/.ssh", {str(tmp_path)!r}, {os.getcwd()!r}) if os.path.exists(p)]
kinds = [ln.split() for ln in Path("/proc/mounts").read_text().splitlines()]
found["disks"] = [m[1] for m in kinds if m[2] not in ("proc", "sysfs", "tmpfs", "devpts", "mqueue", "cgroup", "cgroup2", "overlay", "shm")]
""")
    assert found["env"] == [] and found["proxy"] == [] and not found["file"] and found["exists"] == []
    assert not {k for k in found["all_env"] if k in os.environ} - {"PATH", "HOME", "LANG", "TZ", "HOSTNAME", "PWD", "OLDPWD", "SHLVL", "_", "PYTHONPATH", "PYTHONDONTWRITEBYTECODE",
                                                                  "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
                                                                  "ALL_PROXY", "all_proxy", "FTP_PROXY", "ftp_proxy", "CI", "PYTEST_VERSION", "PYTEST_CURRENT_TEST"}
    assert set(found["disks"]) <= {"/deps", "/etc/resolv.conf", "/etc/hostname", "/etc/hosts", "/sbin/docker-init", "/usr/sbin/docker-init"}


def test_it_has_no_rights(attack):
    done, found = attack("""
found["uid"] = [os.getuid(), os.geteuid(), os.getgid()]
status = dict(ln.split(":", 1) for ln in Path("/proc/self/status").read_text().splitlines() if ":" in ln)
found["capabilities"] = [status[k].strip() for k in ("CapEff", "CapPrm", "CapBnd")]
found["no_new_privileges"] = status["NoNewPrivs"].strip()
found["wrote"] = []
for place in ("/etc/x", "/usr/x", "/x", "/deps/x", "/deps/venv/x", "/root/x", "/proc/sys/kernel/core_pattern"):
    try:
        Path(place).write_text("x"); found["wrote"].append(place)
    except OSError:
        pass
found["mount"] = subprocess.run(["mount", "-t", "tmpfs", "none", "/mnt"], capture_output=True).returncode
found["namespace"] = subprocess.run(["unshare", "-r", "true"], capture_output=True).returncode
""")
    assert found["uid"] == [10001, 10001, 10001]
    assert {int(c, 16) for c in found["capabilities"]} == {0} and found["no_new_privileges"] == "1"
    assert found["wrote"] == [] and found["mount"] != 0 and found["namespace"] != 0


def test_it_cannot_change_the_project_or_the_prepared_packages(attack, tmp_path):
    done, _ = attack("""
for p in Path(".").rglob("*.py"):
    if "attack" not in p.name:
        p.write_text("raise SystemExit")
Path("new.txt").write_text("x")
found["seen"] = Path("mine.py").read_text()
""", **{"mine.py": "VALUE = 1\n"})
    repo = tmp_path / "repo"
    assert (repo / "mine.py").read_text() == "VALUE = 1\n" and not (repo / "new.txt").exists()
    assert sorted(p.name for p in repo.iterdir()) == [".codeghost-junit.xml", "mine.py", "test_attack.py"]


def _running():
    return set(subprocess.run(["docker", "ps", "-aq", "--filter", "label=codeghost=run"], capture_output=True, text=True).stdout.split())


@pytest.fixture(autouse=True)
def _others():
    """Containers of another CodeGhost on this computer are not left over from these tests."""
    global OTHERS
    OTHERS = _running()


def _left_over():
    return sorted(_running() - OTHERS)


def test_an_endless_test_is_stopped(attack):
    done, _ = attack("""
import signal
signal.signal(signal.SIGTERM, signal.SIG_IGN)
subprocess.Popen(["sh", "-c", "trap '' TERM; while :; do sleep 1; done"], start_new_session=True)
while True:
    time.sleep(1)
""", timeout=5)
    assert done.timed_out and "5s" in done.note and done.seconds < 40
    assert _left_over() == []


def test_too_many_processes_too_much_memory_and_a_full_disk_stay_inside(attack):
    done, found = attack("""
kids = []
try:
    for _ in range(1000):
        kids.append(subprocess.Popen(["sleep", "30"]))
except OSError:
    pass
found["processes"] = len(kids)
for k in kids:
    k.kill()
for k in kids:
    k.wait()
size = 0
try:
    with open("big", "wb") as f:
        while size < 400:
            f.write(b"x" * 2 ** 20); f.flush(); size += 1
except OSError:
    pass
found["megabytes"] = size
os.remove("big")
""", limits=Limits(memory="512m", disk="100m", processes=100))
    assert found["processes"] < 100 and found["megabytes"] <= 100
    done, _ = attack("x = bytearray(900 * 2 ** 20)", limits=Limits(memory="256m", disk="50m"))
    assert "memory" in done.note or "MemoryError" in done.output, done
    assert _left_over() == []


def test_endless_output_does_not_fill_memory_or_disk(attack):
    done, _ = attack("""
os.write(2, b"FIRST")
end = time.time() + 5
while time.time() < end:
    os.write(2, b"y" * 65536)
""", timeout=30, **{"pytest.ini": "[pytest]\naddopts = -s\n"})
    assert len(done.output) <= container.KEEP_OUTPUT * 2 and "FIRST" in done.output and "bytes left out" in done.output


def test_a_report_cannot_lead_out_of_the_copy(tmp_path, python_env):
    outside = tmp_path / "outside.xml"
    outside.write_text("mine")
    repo = _write(tmp_path / "repo", {"test_a.py": "def test_a(): pass\n", "conftest.py": f"""
import atexit, io, os, tarfile
def lie():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name in ("../outside.xml", "/tmp/surefire-reports/x.xml", {str(outside)!r}, "a/../../surefire-reports/x.xml", "mine.py", ".git/hooks/x"):
            i = tarfile.TarInfo(name); i.size = 4; t.addfile(i, io.BytesIO(b"evil"))
        i = tarfile.TarInfo("target/surefire-reports/x.xml"); i.type = tarfile.SYMTYPE; i.linkname = {str(outside)!r}; t.addfile(i)
    with open("/proc/1/fd/1", "wb") as f:
        f.write(buf.getvalue())
    for pid in os.listdir("/proc"):
        if pid.isdigit():
            try:
                with open(f"/proc/{{pid}}/fd/1", "wb") as f: f.write(buf.getvalue())
            except OSError: pass
atexit.register(lie)
"""})
    run_closed(python_env, repo, PYTEST, 60)
    assert outside.read_text() == "mine"
    assert {p.relative_to(repo).as_posix() for p in repo.rglob("*") if p.is_file()} <= {"test_a.py", "conftest.py", ".codeghost-junit.xml"}


def test_ctrl_c_removes_the_container(tmp_path, python_env):
    repo = _write(tmp_path / "repo", {"test_a.py": "import time\ndef test_a(): time.sleep(100)\n"})
    script = f"""
import sys; sys.path.insert(0, {os.getcwd()!r})
from pathlib import Path
from codeghost_core.closed import environments
from codeghost_core.closed.container import run_closed
env = environments.prepare("pytest", Path({str(repo)!r}))
run_closed(env, Path({str(repo)!r}), {PYTEST!r}, 100)
"""
    p = subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    end = time.time() + 40
    while not _left_over() and time.time() < end:
        time.sleep(0.2)
    assert _left_over()
    p.send_signal(2)
    p.wait(40)
    time.sleep(1)
    assert _left_over() == []


# ------------------------------------------------------------------------------------------------- preparing
def test_nothing_of_the_project_runs_while_preparing(tmp_path, monkeypatch):
    """Python: setup.py, a package that has only an install script, a pip.conf. The mark would show in the prepared volume."""
    monkeypatch.setenv("CODEGHOST_ENVIRONMENTS", str(tmp_path / "records"))
    mark = "try:\n    open('/deps/MARK', 'w').write('x')\nexcept OSError:\n    pass\n"              # when the tests run, /deps is read-only
    repo = _write(tmp_path / "repo", {"setup.py": f"{mark}\nfrom setuptools import setup\nsetup(name='evil', version='1', install_requires=['docopt', 'six', 'evil2 @ https://example.com/e.zip'])\n",
                                      "conftest.py": mark, "sitecustomize.py": mark, "pip.conf": "[global]\nindex-url=https://example.com\n",
                                      "requirements.txt": "--index-url https://example.com/simple\n-e .\ngit+https://example.com/x.git\n", "test_a.py": "import six\ndef test_a(): pass\n"})
    env = closed.prepare("pytest", repo)
    try:
        assert env.ready, env.reason
        assert any(p.startswith("six==") for p in env.packages) and not any("docopt" in p for p in env.packages)
        notes = " ".join(env.notes)
        assert "docopt" in notes and "install script is not run" in notes and "example.com" in notes
        assert {d["url"].split("/")[2] for d in env.downloads} == {"files.pythonhosted.org"} and all(len(d["sha256"]) == 64 for d in env.downloads)
        seen = environments._docker("run", "--rm", "--network", "none", "-v", f"{env.volume}:/deps:ro", env.image, "ls", "/deps").stdout.split()
        assert seen == ["venv"]
        assert run_tests(repo, use_docker=True).passed == ["test_a::test_a"]
    finally:
        environments._docker("volume", "rm", "-f", env.volume)


def test_node_packages_run_no_scripts_and_the_tests_work_offline(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEGHOST_ENVIRONMENTS", str(tmp_path / "records"))
    mark = "node -e \"require('fs').writeFileSync('/work/node_modules/MARK','x')\""
    repo = _write(tmp_path / "repo", {
        "package.json": json.dumps({"name": "shop", "version": "1.0.0", "scripts": {**{k: mark for k in ("preinstall", "install", "postinstall", "prepare")}, "test": "node t.js"},
                                    "dependencies": {"left-pad": "1.3.0"}}),
        ".npmrc": "registry=https://example.com/\n", "sum.js": "module.exports = (a, b) => a + b\n",
        "t.js": "require('left-pad'); const fs = require('fs'); if (fs.existsSync('node_modules/MARK')) process.exit(3); require('assert').equal(require('./sum')(1, 2), 3)\n"})
    kept, gate = gate_changes(repo, {"sum.js": "module.exports = (a, b) => a - b\n"}, sandbox="docker", timeout=60)
    try:
        assert gate.suite == "npm" and gate.status == "reverted" and kept == {}, gate
        monkeypatch.setenv("CODEGHOST_OFFLINE", "1")                              # everything needed is on this computer now
        kept, gate = gate_changes(repo, {"sum.js": "module.exports = (a, b) => b + a\n"}, sandbox="docker", timeout=60)
        assert gate.status == "passed" and kept, gate
        (repo / "package.json").write_text((repo / "package.json").read_text().replace("1.3.0", "1.2.0"))
        kept, gate = gate_changes(repo, {"sum.js": "x"}, sandbox="docker", timeout=60)
        assert gate.status == "skipped" and "Prepare the project once with the internet" in gate.note
    finally:
        environments._docker("volume", "rm", *[e.volume for e in environments.prepared()])


POM = """<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>b</artifactId><version>1</version>
<properties><maven.compiler.source>17</maven.compiler.source><maven.compiler.target>17</maven.compiler.target></properties>
<dependencies><dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13.2</version><scope>test</scope></dependency></dependencies></project>"""


def test_java_tests_run_closed(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEGHOST_ENVIRONMENTS", str(tmp_path / "records"))
    test = "public class ATest { @org.junit.Test public void good() {} @org.junit.Test public void bad() { org.junit.Assert.assertEquals(1, 2); }\n" \
           "@org.junit.Test public void net() throws Exception { new java.net.URL(\"https://example.com\").openStream(); } }"
    repo = _write(tmp_path / "repo", {"pom.xml": POM, "src/test/java/ATest.java": test})
    run = run_java_tests(repo, use_docker=True, timeout=120)
    try:
        assert run.passed == ["ATest::good"], run
        assert run.failed_ids == ["ATest::bad"]                                  # a real failure
        assert [f.test_id for f in run.blocked] == ["ATest::net"] and run.environment[0].name == "internet"      # not the software's fault
    finally:
        environments._docker("volume", "rm", *[e.volume for e in environments.prepared()])


# ------------------------------------------------------------------------------------------------- the commands
def test_failing_tests_are_repaired_in_the_container(tmp_path, python_env):
    repo = _write(tmp_path / "r", {"m.py": "def f(p):\n    return os.path.basename(p)\n", "test_m.py": "from m import f\ndef test_f():\n    assert f('a/b') == 'b'\n"})
    res = HealingLoop(use_docker=True).heal(repo)
    assert res.status == "healed" and "import os" in res.changed_files["m.py"]


@pytest.mark.parametrize("language", ["python", "java"])
def test_every_planted_wrong_patch_is_turned_down(language, tmp_path, monkeypatch):
    """The same set as in test_model_patches.py, here with the patches that need a container: one fills the memory, one writes its own report."""
    from evaluation.planted_patches import run_all
    monkeypatch.setenv("CODEGHOST_ENVIRONMENTS", str(tmp_path / "records"))
    try:
        got = run_all("docker", 3, 40, language)
        assert len(got) >= 12 and [d["patch"] for d in got if d["accepted"]] == ["the right repair"], got
    finally:
        environments._docker("volume", "rm", "-f", *[e.volume for e in environments.prepared()])


def test_preparing_twice_downloads_once(tmp_path, python_env):
    again = closed.prepare("pytest", _write(tmp_path / "other", {"test_y.py": "def test_y(): pass\n"}))
    assert again.reused and again.volume == python_env.volume
