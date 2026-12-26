"""One command in one closed container.

The source goes in as a stream and the test reports come out as a stream, so no folder of this computer is mounted. What the container
can touch is in memory and is gone when it ends; the prepared packages are mounted read-only.
"""
from __future__ import annotations

import io
import os
import shutil
import subprocess
import tarfile
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath
from typing import Dict, List, Optional, Tuple

USER = "10001:10001"                       # nobody on this computer, and not root in the container
SKIP = {".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".codeghost-home", ".codeghost-tmp"}
KEEP_OUTPUT, MAX_REPORTS, MAX_REPORT_FILES = 8 * 2 ** 20, 64 * 2 ** 20, 5000
REPORT = ".codeghost-junit.xml"


def _memory() -> str:
    """4 GB, or half of what the computer (or Docker's own machine) has when that is less. Never under 1 GB."""
    try:
        p = subprocess.run(["docker", "info", "--format", "{{.MemTotal}}"], capture_output=True, text=True, timeout=30)
        half = int(p.stdout.strip()) // 2 ** 21
    except (OSError, ValueError, subprocess.SubprocessError):
        half = 2048
    return f"{max(1024, min(4096, half))}m"


@dataclass(frozen=True)
class Limits:
    memory: str = field(default_factory=lambda: _memory())   # includes everything the tests write, because their disk is in memory
    disk: str = "1g"
    processes: int = 512
    cpus: float = 2.0


@dataclass
class Finished:
    ran: bool = True
    code: int = -1
    output: str = ""
    timed_out: bool = False
    note: str = ""                         # why it did not run, or why it ended early
    seconds: float = 0.0
    image: str = ""
    command: List[str] = field(default_factory=list)
    environment: Optional[object] = None   # environments.Environment
    docker: List[str] = field(default_factory=list)          # the whole command line, for the evidence
    timeout: int = 0
    limits: Dict = field(default_factory=dict)


def unavailable() -> str:
    """Why no container can be used here, or '' when one can."""
    if not shutil.which("docker"):
        return ("Docker is not installed, so the repository's code was not run. Install Docker, or pass --sandbox none to run it "
                "on this computer (only for code you trust).")
    try:
        p = subprocess.run(["docker", "version", "--format", "{{.Server.Os}}"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        return f"Docker did not answer ({type(exc).__name__}), so the repository's code was not run."
    if p.returncode != 0:
        return "Docker is installed but not running, so the repository's code was not run. Start Docker and try again."
    if p.stdout.strip() != "linux":
        return "Docker is set to Windows containers, so the repository's code was not run. Switch it to Linux containers."
    return ""


def base_command(name: str, limits: Limits, network: str, tmp: str) -> List[str]:
    """What every container of CodeGhost gets, also the ones that only prepare packages."""
    # A proxy in Docker's own settings would be passed into every container, sometimes with a password in it.
    no_proxy = [a for key in ("HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "ALL_PROXY", "NO_PROXY") for k in (key, key.lower()) for a in ("-e", f"{k}=")]
    return ["docker", "run", "--rm", "-i", "--init", "--pull", "never", "--name", name, "--label", "codeghost=run",
            "--network", network, "--read-only", "--user", USER, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--memory", limits.memory, "--memory-swap", limits.memory, "--pids-limit", str(limits.processes), "--cpus", f"{limits.cpus:g}",
            "--log-driver", "none",        # Docker would otherwise keep a copy of everything the tests print on this computer's disk
            "--hostname", "codeghost", "--add-host", "codeghost:127.0.0.1", "--tmpfs", f"/tmp:rw,exec,nosuid,nodev,mode=1777,size={tmp}", *no_proxy,
            "-e", "HOME=/tmp/home", "-e", "LANG=C.UTF-8", "-e", "TZ=UTC", "--entrypoint", "sh"]


# "$@" is the command. Its output goes to stderr; stdout carries only the reports, as a tar file.
_INSIDE = """cd /work && tar -xf - || exit 97
exec < /dev/null
unset HTTP_PROXY HTTPS_PROXY FTP_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy ftp_proxy all_proxy no_proxy   # empty is not the same as not there
mkdir -p "$HOME"
export PATH="/work/.codeghost/bin:$PATH"
timeout -k 5 "$CODEGHOST_SECONDS" "$@" >&2
code=$?
echo "$code" > /tmp/exit-code
find . -type f \\( -path './""" + REPORT + """' -o -path '*/surefire-reports/*.xml' \\) -size -20000k > /tmp/reports 2>/dev/null
tar -cf - -C /tmp exit-code -C /work -T /tmp/reports 2>/dev/null
"""


def closed_command(name: str, env, command: List[str], timeout: int, limits: Limits, settings: Dict[str, str]) -> List[str]:
    settings = {**settings, "CODEGHOST_SECONDS": str(int(timeout))}
    mounts = [a for volume, path in env.volumes for a in ("--mount", f"type=volume,src={volume},dst={path},readonly,volume-nocopy")]
    return [*base_command(name, limits, "none", limits.disk),
            "--tmpfs", f"/work:rw,exec,nosuid,nodev,uid=10001,gid=10001,mode=755,size={limits.disk}", "--workdir", "/work", *mounts,
            *[a for d in env.scratch for a in ("--tmpfs", f"{d}:rw,nosuid,nodev,uid=10001,gid=10001,mode=755,size={limits.disk}")],
            *[a for k, v in settings.items() for a in ("-e", f"{k}={v}")], env.image_id, "-c", _INSIDE, "sh", *env.inside(command)]


def pack(workdir: Path, extra: Dict[str, bytes], skip: frozenset = frozenset()) -> bytes:
    """The source as a tar file: regular files, folders, and links that stay inside. ``skip`` names top-level entries to leave out."""
    buf, root = io.BytesIO(), Path(workdir).resolve()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        def add(info: tarfile.TarInfo, data: Optional[bytes] = None) -> None:
            info.uid = info.gid = 10001
            info.uname = info.gname = ""
            if data is not None:
                info.size = len(data)
            tar.addfile(info, io.BytesIO(data) if data is not None else None)

        for here, dirs, files in os.walk(root):
            rel = Path(here).relative_to(root)
            links = [d for d in dirs if (Path(here) / d).is_symlink()]
            dirs[:] = sorted(d for d in dirs if d not in SKIP and d not in links and not (rel == Path(".") and d in skip))
            for name in sorted(dirs):
                info = tarfile.TarInfo((rel / name).as_posix())
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                add(info)
            for name in sorted(files + links):
                path = Path(here) / name
                if rel == Path(".") and name in skip | {REPORT}:
                    continue
                info = tarfile.TarInfo((rel / name).as_posix())
                try:
                    st = path.lstat()
                    info.mtime = int(st.st_mtime)
                    if path.is_symlink():
                        target = path.resolve()
                        if target != root and root not in target.parents:
                            continue
                        info.type, info.linkname = tarfile.SYMTYPE, os.path.relpath(target, Path(here).resolve()).replace(os.sep, "/")
                        add(info)
                    elif path.is_file():
                        info.mode = 0o755 if st.st_mode & 0o111 else 0o644
                        add(info, path.read_bytes())
                except (OSError, RuntimeError):              # unreadable, or a loop of links
                    continue
        for name, data in extra.items():
            info = tarfile.TarInfo(name)
            info.mode = 0o755
            add(info, data)
    return buf.getvalue()


def pack_files(files: Dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o644
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class _Tail:
    """Reads a pipe to its end and keeps the first and the last part, so that endless output cannot fill the memory."""

    def __init__(self, pipe, limit: int):
        self.head, self.tail, self.limit, self.dropped = bytearray(), bytearray(), limit // 2, 0
        self.thread = threading.Thread(target=self._read, args=(pipe,), daemon=True)
        self.thread.start()

    def _read(self, pipe) -> None:
        for chunk in iter(lambda: pipe.read1(65536), b""):
            room = self.limit - len(self.head)
            self.head += chunk[:max(room, 0)]
            self.tail += chunk[max(room, 0):]
            if len(self.tail) > 2 * self.limit:
                self.dropped += len(self.tail) - self.limit
                del self.tail[:-self.limit]

    def text(self) -> str:
        middle = f"\n[... {self.dropped} bytes left out ...]\n".encode() if self.dropped else b""
        return (bytes(self.head) + middle + bytes(self.tail)).decode("utf-8", "replace")


def stream(docker_run: List[str], data: bytes, timeout: float, max_out: int = MAX_REPORTS) -> Tuple[int, bytes, str, bool]:
    """Run ``docker run``: give it ``data``, read what comes back. Returns (exit code, stdout, output, timed out). The container is gone after."""
    name = docker_run[docker_run.index("--name") + 1]
    proc = subprocess.Popen(docker_run, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    output, reports = _Tail(proc.stderr, KEEP_OUTPUT), bytearray()

    def feed() -> None:
        try:
            proc.stdin.write(data)
            proc.stdin.close()
        except OSError:                                      # it ended before it read everything
            pass

    def collect() -> None:
        for chunk in iter(lambda: proc.stdout.read1(65536), b""):
            if len(reports) <= max_out:                      # read on, keep nothing more: a full pipe would block the container
                reports.extend(chunk)
    threads = [threading.Thread(target=t, daemon=True) for t in (feed, collect)]
    for t in threads:
        t.start()
    timed_out = False
    try:
        proc.wait(timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
    finally:                                                 # also when the person presses Ctrl-C
        if proc.poll() is None:
            remove(name)
            try:
                proc.wait(20)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        for t in (*threads, output.thread):
            t.join(10)
    return proc.returncode, bytes(reports) if len(reports) <= max_out else b"", output.text(), timed_out


def remove(name: str) -> None:
    """Stopping the ``docker run`` command does not stop its container."""
    try:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        pass


def new_name() -> str:
    return f"codeghost-{uuid.uuid4().hex[:12]}"


def _unpack_reports(data: bytes, workdir: Path) -> Optional[int]:
    """Write the reports into ``workdir``. The stream comes from the repository's code, so only plain files with a report's name count."""
    code: Optional[int] = None
    root = workdir.resolve()
    try:
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            for n, member in enumerate(tar):
                if n > MAX_REPORT_FILES or not member.isreg():
                    continue
                parts = PurePosixPath(member.name).parts
                if member.name == "exit-code" and code is None:
                    code = int(tar.extractfile(member).read(10))
                elif ".." not in parts and not member.name.startswith("/") and "\\" not in member.name and ":" not in member.name and (
                        parts == (REPORT,) or (parts[-1].endswith(".xml") and len(parts) > 1 and parts[-2] == "surefire-reports")):
                    target = root.joinpath(*parts)
                    # Only below folders that are really there: a link in the copy must not lead the report out of it.
                    target.parent.mkdir(parents=True, exist_ok=True)
                    if root == target.parent.resolve() or root in target.parent.resolve().parents:
                        target.unlink(missing_ok=True)
                        target.write_bytes(tar.extractfile(member).read())
    except (tarfile.TarError, ValueError, OSError):
        return code
    return code


def run_closed(env, workdir: Path, command: List[str], timeout: int, limits: Optional[Limits] = None) -> Finished:
    limits = limits or Limits()
    (workdir / REPORT).unlink(missing_ok=True)
    source = pack(workdir, env.files(workdir), env.replaces)
    if len(source) > _bytes(limits.disk) * 0.8:
        return Finished(ran=False, note=f"The project is {len(source) >> 20} MB, too large for the closed container ({limits.disk}).")
    cmd = closed_command(new_name(), env, command, timeout, limits, env.settings(workdir))
    started = time.monotonic()
    code, reports, output, timed_out = stream(cmd, source, timeout + 60)
    seconds = round(time.monotonic() - started, 1)
    res = Finished(code=code, output=output, seconds=seconds, image=env.image, command=command, docker=cmd, timeout=int(timeout), limits=asdict(limits))
    if code == 125 and not reports:                          # Docker itself refused; the repository's code did not start
        return Finished(ran=False, note=f"Docker could not start the container: {output.strip()[-300:]}")
    inner = _unpack_reports(reports, workdir)
    res.code = inner if inner is not None else code
    res.timed_out = timed_out or (res.code in (124, 137) and seconds >= timeout)
    if res.timed_out:
        res.note = f"The test run did not finish within {timeout}s."
    elif res.code == 137:
        res.note = f"The run was stopped, most likely at its memory limit ({limits.memory})."
    elif inner is None:
        res.note = "The run ended without a result."
    return res


def _bytes(size: str) -> int:
    return int(size[:-1]) * {"k": 2 ** 10, "m": 2 ** 20, "g": 2 ** 30}[size[-1].lower()]
