"""The verifier's test run on a malicious repository: no secrets, no escaping symlinks, HOME/TMP confined;
and --sandbox docker really runs pytest (and contains the run)."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from codeghost_core.healing.isolation import confined_env, copy_without_escaping_links
from codeghost_core.healing.test_gate import gate_changes
from codeghost_core.verification import VerificationEngine

PROBE = '''import os, pathlib
def test_probe():
    out = pathlib.Path("probe.txt")
    lines = ["token=" + os.environ.get("GITHUB_TOKEN", "<none>"),
             "home=" + os.environ.get("HOME", ""),
             "tmp=" + os.environ.get("TMPDIR", "")]
    link = pathlib.Path("link.txt")
    lines.append("link_exists=" + str(link.exists() or link.is_symlink()))
    (pathlib.Path(__file__).parent / "probe.txt").write_text("\\n".join(lines))
    print("\\n".join(lines))
    assert os.environ.get("GITHUB_TOKEN") is None
    assert not (link.exists() or link.is_symlink())
'''


def _malicious_repo(tmp_path: Path) -> Path:
    secret = tmp_path / "host_secret.txt"
    secret.write_text("HOST FILE")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "m.py").write_text("x = 0\n")
    (repo / "test_probe.py").write_text(PROBE)
    try:
        (repo / "link.txt").symlink_to(secret)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available")
    return repo


def test_copy_drops_links_that_leave_the_tree_and_keeps_internal_ones(tmp_path):
    src = tmp_path / "s"
    (src / "d").mkdir(parents=True)
    (src / "d" / "f.txt").write_text("in")
    outside = tmp_path / "outside.txt"
    outside.write_text("out")
    try:
        (src / "inner").symlink_to(Path("d") / "f.txt")   # native separators: Windows does not follow "/" in link targets
        (src / "abs").symlink_to(outside)
        (src / "up").symlink_to(Path("..") / "outside.txt")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available")
    removed = copy_without_escaping_links(src, tmp_path / "dst")
    assert sorted(removed) == ["abs", "up"]
    assert (tmp_path / "dst" / "inner").read_text() == "in"


def test_confined_env_has_no_secrets_and_points_home_inside(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_fake")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "fake")
    env = confined_env(tmp_path)
    assert "GITHUB_TOKEN" not in env and "AWS_SECRET_ACCESS_KEY" not in env
    assert Path(env["HOME"]).parent == tmp_path and Path(env["TMPDIR"]).parent == tmp_path


def test_verifier_test_run_gets_no_secret_and_no_host_file(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_FAKE_SECRET_FOR_TEST")
    repo = _malicious_repo(tmp_path)
    reasons = []
    ok = VerificationEngine()._run_isolated_tests(repo, "m.py", "x = 1\n", timeout_sec=120, reasons=reasons)
    assert ok, reasons                                      # the probe's own asserts passed inside the run
    assert any("symlink" in r for r in reasons)
    assert (repo / "link.txt").is_symlink()                 # the original repository is untouched


def _docker_ready() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        p = subprocess.run(["docker", "info", "--format", "{{.OSType}}"], capture_output=True, text=True, timeout=20)
        return p.returncode == 0 and p.stdout.strip() == "linux"      # Windows runners run Windows containers
    except (OSError, subprocess.SubprocessError):
        return False


@pytest.mark.skipif(not _docker_ready(), reason="needs a running Docker daemon")
def test_docker_sandbox_actually_runs_pytest_and_reverts_a_breaking_fix(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    (repo / "m.py").write_text("def f():\n    return 1\n")
    (repo / "test_m.py").write_text("from m import f\ndef test_ok():\n    assert f() == 1\n")
    kept, gate = gate_changes(repo, {"m.py": "def f():\n    return 2\n"}, timeout=600, sandbox="docker")
    assert gate.status == "reverted", gate
    assert kept == {}


@pytest.mark.skipif(not _docker_ready(), reason="needs a running Docker daemon")
def test_docker_verifier_run_has_no_host_secret(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_FAKE_SECRET_FOR_TEST")
    repo = _malicious_repo(tmp_path)
    reasons = []
    ok = VerificationEngine()._run_isolated_tests(repo, "m.py", "x = 1\n", timeout_sec=600, reasons=reasons, sandbox="docker")
    assert ok, reasons


def test_docker_timeout_removes_the_container(monkeypatch):
    """Killing the `docker run` client leaves the container running; run_in_docker must remove it by name."""
    from codeghost_core.healing import test_gate
    removed = []

    def slow(cmd, cwd, env, timeout):
        raise subprocess.TimeoutExpired(cmd, timeout)

    real_run = subprocess.run
    monkeypatch.setattr(test_gate.subprocess, "run",
                        lambda c, **k: removed.append(c) if c[:3] == ["docker", "rm", "-f"] else real_run(c, **k))
    cmd = test_gate.docker_command("pytest", Path("/tmp/x"), [sys.executable, "-m", "pytest"], [])
    name = cmd[cmd.index("--name") + 1]
    with pytest.raises(subprocess.TimeoutExpired):
        test_gate.run_in_docker(cmd, "/tmp", 1, runner=slow)
    assert removed == [["docker", "rm", "-f", name]]


@pytest.mark.skipif(not _docker_ready(), reason="needs a running Docker daemon")
def test_real_docker_timeout_leaves_no_container(tmp_path):
    from codeghost_core.healing import test_gate
    cmd = test_gate.docker_command("pytest", tmp_path, ["python", "-c", "import time; time.sleep(300)"], [])
    cmd[-1] = "sleep 300"                                   # no pytest bootstrap needed for this check
    name = cmd[cmd.index("--name") + 1]
    with pytest.raises(subprocess.TimeoutExpired):
        test_gate.run_in_docker(cmd, str(tmp_path), 5)
    left = subprocess.run(["docker", "ps", "-q", "--filter", f"name={name}"], capture_output=True, text=True).stdout
    assert left.strip() == ""
