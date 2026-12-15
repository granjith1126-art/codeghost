"""Clean-install smoke test (Linux, Windows, macOS).

Usage: python scripts/install_smoke.py <path-to-codeghost-executable>

Run it with the executable of a virtual environment that holds only the installed wheel, from a directory that is not the
source tree. It writes a small vulnerable project, runs the installed command line on it and checks results and exit codes.
Prints one line per check and exits 1 if any check fails.
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

APP = '''import yaml, subprocess
def load(s):
    return yaml.load(s)
def run(cmd):
    return subprocess.run(cmd, shell=True)
'''


def main() -> int:
    exe = sys.argv[1]
    failures = []

    def run(args, **kw):
        return subprocess.run([exe, *args], capture_output=True, text=True, encoding="utf-8", errors="replace", **kw)

    def check(name, ok, detail=""):
        print(("PASS " if ok else "FAIL ") + name + (("  " + detail) if detail and not ok else ""))
        if not ok:
            failures.append(name)

    tmp = Path(tempfile.mkdtemp(prefix="cg-smoke-"))
    target, out = tmp / "target", tmp / "out"
    target.mkdir()
    (target / "app.py").write_text(APP, encoding="utf-8")
    (target / "requirements.txt").write_text("pyyaml==5.3\n", encoding="utf-8")

    r = run(["--version"])
    check("--version", r.returncode == 0 and "1.0" in r.stdout + r.stderr, r.stderr)
    r = run(["doctor"])
    # doctor exits non-zero while the optional local model is missing, so only its output is checked here
    check("doctor runs", "scanner packages" in r.stdout, r.stdout + r.stderr)
    check("doctor: scanner packages ok", "[ok] scanner packages" in r.stdout, r.stdout)

    r = run(["fix", str(target), "--out", str(out), "--no-model", "--json"])
    check("fix exits 0", r.returncode == 0, r.stderr[-1500:])
    try:
        summary = json.loads(r.stdout)
    except Exception as exc:  # noqa: BLE001
        summary = {}
        check("fix prints one JSON object", False, str(exc))
    check("finds the vulnerabilities", summary.get("findings_before", 0) >= 3, str(summary.get("findings_before")))
    check("fixes at least 2", summary.get("findings_fixed", 0) >= 2, str(summary.get("findings_fixed")))
    fixed = (out / "corrected-repo" / "app.py")
    check("corrected-repo written", fixed.exists() and "safe_load" in fixed.read_text(encoding="utf-8"))
    check("patch written", (out / "codeghost-fixes.patch").exists())
    check("zip written", (out / "corrected-repo.zip").exists())
    check("original untouched", "yaml.load(s)" in (target / "app.py").read_text(encoding="utf-8"))
    check("sarif written", (out / "report.sarif").exists())

    check("--strict exits 10 while findings remain", run(["fix", str(target), "--out", str(tmp / "o2"), "--no-model", "--strict"]).returncode == 10)
    check("missing path exits 1", run(["fix", str(tmp / "nope"), "--out", str(tmp / "o3")]).returncode == 1)
    check("bad argument exits 2", run(["fix", str(target), "--no-such-flag"]).returncode == 2)

    print(f"{len(failures)} failed" if failures else "all passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
