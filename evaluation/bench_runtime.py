"""What the repair benchmarks share: a small environment without the user's secrets, commands that die completely on a
timeout, and running a project's tests with no network."""
from __future__ import annotations

import os
import signal
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

CMD_TIMEOUT = 900
# Proxy and certificate settings are needed to download. Nothing here is a token or a key.
KEEP = {"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE", "PIP_CERT", "GIT_SSL_CAINFO", "UV_NATIVE_TLS", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS"}
COMMIT_DATE = "2020-01-01T00:00:00Z"          # local commits of a checkout get the same id every time

_OFFLINE = r"""
import ctypes, fcntl, os, socket, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
if libc.unshare(0x40000000) != 0:                                   # CLONE_NEWNET: a network with only this machine in it
    sys.exit("offline: " + os.strerror(ctypes.get_errno()))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
flags = struct.unpack("16sH14x", fcntl.ioctl(s, 0x8913, struct.pack("16sH14x", b"lo", 0)))[1]
fcntl.ioctl(s, 0x8914, struct.pack("16sH14x", b"lo", flags | 1))    # bring 127.0.0.1 up
s.close()
os.execvp(sys.argv[1], sys.argv[1:])
"""


def clean_env(home: Path, path: List[str], cutoff: str = "") -> Dict[str, str]:
    """Environment for a benchmark project's own code. Tokens and keys of the person running it are left out."""
    home.mkdir(parents=True, exist_ok=True)
    env = {k: v for k, v in os.environ.items() if k in KEEP}
    env.update({"HOME": str(home), "PATH": os.pathsep.join([*path, "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"]),
                "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "America/Los_Angeles",      # Defects4J requires this time zone
                "PYTHONHASHSEED": "0", "MPLBACKEND": "Agg", "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_AUTHOR_DATE": COMMIT_DATE, "GIT_COMMITTER_DATE": COMMIT_DATE,
                "GIT_AUTHOR_NAME": "bench", "GIT_AUTHOR_EMAIL": "bench@localhost",
                "GIT_COMMITTER_NAME": "bench", "GIT_COMMITTER_EMAIL": "bench@localhost",
                "PYTHONDONTWRITEBYTECODE": "1"})      # a cached .pyc of the unpatched file could otherwise be used
    if cutoff:
        env["UV_EXCLUDE_NEWER"] = cutoff
    return env


_LIVE: Set[int] = set()


def stop_all(*_: object) -> None:
    """Stop every command that is still running, then this process (used when the benchmark itself is stopped)."""
    for pid in list(_LIVE):
        try:
            os.killpg(pid, signal.SIGKILL)
        except OSError:
            pass
    os._exit(143)


def run(cmd, cwd: Path, env: Optional[dict] = None, timeout: int = CMD_TIMEOUT, shell: bool = False, offline: bool = False,
        tail: int = 4000) -> Tuple[int, str]:
    """Exit code and the end of the output. On a timeout everything the command started is stopped too."""
    if shell:
        cmd = ["bash", "-c", cmd]
    if offline:
        cmd = [sys.executable, "-I", "-c", _OFFLINE, *map(str, cmd)]
    try:
        p = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             start_new_session=True)
    except OSError as e:
        return 127, str(e)
    _LIVE.add(p.pid)
    try:
        out, _ = p.communicate(timeout=timeout)
        return p.returncode, out.decode("utf-8", errors="replace")[-tail:]
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.communicate()
        return 124, "timeout"
    finally:
        _LIVE.discard(p.pid)


def can_run_offline(cwd: Path) -> bool:
    return run(["true"], cwd, offline=True)[0] == 0
