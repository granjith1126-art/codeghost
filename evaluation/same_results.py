"""Does a refactoring leave CodeGhost's results alone? Runs one checkout of CodeGhost over a fixed set of repositories and
records what comes out, so that two checkouts can be compared field by field.

    python -m evaluation.same_results fetch   --repos DIR                       # clone the pinned repositories once
    python -m evaluation.same_results capture --repos DIR --code CHECKOUT --out RESULTS
    python -m evaluation.same_results compare RESULTS_A RESULTS_B               # exit 1 when anything differs
    python -m evaluation.same_results surfaces RESULTS                          # command line against website, same checkout

Every repository goes through ``scan``, ``fix``, ``investigate`` and the website's scan and heal, rules only. The public
repositories' own code is never executed. The two small projects written by this script (``FIXTURES``) also cover the
options that run a project's tests, because their code is known.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Dict, List

PINNED = {
    "NodeGoat": ("https://github.com/OWASP/NodeGoat", "c5cb68a7084e4ae7dcc60e6a98768720a81841e8"),
    "dvpwa": ("https://github.com/anxolerd/dvpwa", "4a8f4a43fafcc1b304f1b97d0f0a8dea755a7756"),
    "govwa": ("https://github.com/0c34/govwa", "4058f79f31eeb4a36d8f1e64bba1f0c899646e6f"),
    "vulnerable-java-application": ("https://github.com/DataDog/vulnerable-java-application", "e5c6c7a5b7edaaddf5c2856d491023edffd59877"),
    "railsgoat": ("https://github.com/OWASP/railsgoat", "f5951f13089d85c979de09e7da3c8c0fb982f94a"),
    "DVWA": ("https://github.com/digininja/DVWA", "5c41a21910ff71d9aabfa356193c2fb9af035661"),
    "flask": ("https://github.com/pallets/flask", "49943b5a94413a530761350f04e896f76e8d620e"),
    "zlib": ("https://github.com/madler/zlib", "3a4e51569cbdf19726935cd308e69d395d051935"),
}

FIXTURES: Dict[str, Dict[str, str]] = {
    # a failing test a rule repairs, one no rule repairs, a safe fix, and a fix that breaks a passing test
    "fixture-tests": {
        "shop.py": """
            import yaml


            def total(prices):
                result = 0
                for p in prices:
                    result -= p
                return result


            def boxes(items, size):
                return math.ceil(items / size)


            def settings(text):
                return yaml.load(text)
            """,
        "pinned.py": """
            import yaml


            def load(text):
                return yaml.load(text)
            """,
        "tests/test_shop.py": """
            import sys, pathlib
            ROOT = pathlib.Path(__file__).resolve().parents[1]
            sys.path.insert(0, str(ROOT))
            from shop import boxes, total


            def test_total():
                assert total([1, 2]) == 3


            def test_boxes():
                assert boxes(5, 2) == 3


            def test_pinned_is_not_edited():
                assert "yaml.load(text)" in (ROOT / "pinned.py").read_text()
            """,
    },
    # project settings and a list of known findings
    "fixture-config": {
        "app.py": """
            import hashlib
            import yaml


            def load(text):
                return yaml.load(text)


            def digest(data):
                return hashlib.md5(data).hexdigest()
            """,
        "legacy/old.py": """
            import yaml


            def load(text):
                return yaml.load(text)
            """,
        ".codeghost.yml": """
            ignore_paths:
              - legacy/
            """,
    },
}
TEST_OPTIONS = {"fixture-tests": {"fix-verify-tests": ["--verify-tests"], "fix-run-tests": ["--run-tests"]}}
STAMP = "2026-01-01T00:00:00 +0000"
VOLATILE = {"seconds", "created_at", "finished_at", "started_at", "id"}
# Added next to the existing fields; anything else that appears or disappears is a difference.
ADDED = {"asked", "shown", "reason", "flaky", "state", "state_why", "result_states", "task", "in_place_note", "hidden", "settings_note"}


def _env(**extra: str) -> Dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("CODEGHOST_")}
    env.update(GIT_AUTHOR_DATE=STAMP, GIT_COMMITTER_DATE=STAMP, CODEGHOST_C_TIME_BUDGET_S="0", CODEGHOST_SANDBOX=os.environ.get("CODEGHOST_SANDBOX", "none"), PYTHONHASHSEED="0",
               PYTHONDONTWRITEBYTECODE="1", **extra)
    return env


def fetch(repos: Path) -> None:
    repos.mkdir(parents=True, exist_ok=True)
    for name, (url, sha) in PINNED.items():
        dest = repos / name
        if not (dest / ".git").exists():
            subprocess.run(["git", "init", "-q", str(dest)], check=True)
            subprocess.run(["git", "fetch", "-q", "--depth", "1", url, sha], cwd=dest, check=True)
            subprocess.run(["git", "checkout", "-q", "FETCH_HEAD"], cwd=dest, check=True)
        have = subprocess.run(["git", "rev-parse", "HEAD"], cwd=dest, check=True, capture_output=True, text=True).stdout.strip()
        if have != sha:
            raise SystemExit(f"{name} is at {have}, expected {sha}")
    for name, files in FIXTURES.items():
        dest = repos / name
        if dest.exists():
            continue
        for rel, text in files.items():
            (dest / rel).parent.mkdir(parents=True, exist_ok=True)
            (dest / rel).write_bytes(textwrap.dedent(text).lstrip().encode())
        ident = ["-c", "user.name=fixture", "-c", "user.email=fixture@localhost"]
        for args in (["init", "-q"], ["add", "-A"], [*ident, "commit", "-qm", "fixture"]):
            subprocess.run(["git", *args], cwd=dest, check=True, env=_env())


def _clean(value, hide: List[str]):
    """Drop times and ids, and replace folder names that change from run to run."""
    if isinstance(value, dict):
        return {k: _clean(v, hide) for k, v in value.items() if k not in VOLATILE}
    if isinstance(value, list):
        return [_clean(v, hide) for v in value]
    if isinstance(value, str):
        for h in hide:
            value = value.replace(h, "<dir>")
        value = re.sub(r"/tmp/[A-Za-z0-9_.-]+", "<tmp>", value)
        return re.sub(r"\bin \d+\.\d+ ?s\b|\d+\.\d+s\b", "<time>", value)
    return value


def _tree(folder: Path) -> Dict[str, str]:
    return {p.relative_to(folder).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(folder.rglob("*")) if p.is_file() and not p.is_symlink() and ".git" not in p.relative_to(folder).parts}


def _command(code: Path, repo: Path, args: List[str], out: Path) -> Dict:
    shutil.rmtree(out, ignore_errors=True)
    r = subprocess.run([sys.executable, str(code / "codeghost.py"), args[0], str(repo), *args[1:], "--out", str(out), "--json", "--quiet"],
                       capture_output=True, text=True, env=_env(), cwd=code)
    hide = [str(out), str(repo), str(code)]
    row: Dict = {"exit": r.returncode, "stderr": _clean(r.stderr, hide)[-2000:]}
    try:
        row["stdout"] = _clean(json.loads(r.stdout), hide)
    except ValueError:
        row["stdout"] = _clean(r.stdout, hide)
    for name in ("findings.json", "summary.json", "cases.json"):
        if (out / name).is_file():
            row[name] = _clean(json.loads((out / name).read_text(encoding="utf-8")), hide)
    for name in ("codeghost-fixes.patch", "report.md", "agent-report.md", "agent-approved.patch"):
        if (out / name).is_file():
            row[name] = _clean((out / name).read_bytes().decode("utf-8", "surrogateescape"), hide)
    if (out / "corrected-repo").is_dir():
        row["corrected-repo"] = _tree(out / "corrected-repo")
    shutil.rmtree(out, ignore_errors=True)
    return row


WEBSITE = r"""
import json, sys, time
from fastapi.testclient import TestClient
from codeghost_core.api import app as web
from codeghost_core.api.scan_service import ScanService
web.service = ScanService(data_dir=sys.argv[2])
c = TestClient(web.app)
def wait(url, key, ends):
    while True:
        got = c.get(url).json()
        if got.get(key) in ends:
            return got
        time.sleep(0.2)
sid = c.post("/api/scans", json={"repo_url": sys.argv[1]}).json()["id"]
base = f"/api/scans/{sid}"
out = {"scan": wait(base, "status", ("done", "failed"))}
out["errors"] = c.get(base + "/errors?limit=1000").json()
if out["scan"]["status"] == "done":
    c.post(base + "/heal")
    out["heal"] = wait(base + "/heal", "status", ("healed", "partially_healed", "not_healed", "already_passing", "environment_blocked", "error"))
    out["fixes"] = c.get(base + "/heal/fixes").json()
    p = c.get(base + "/heal/patch")
    out["patch"] = p.text if p.status_code == 200 else f"HTTP {p.status_code}"
print("\n@@" + json.dumps(out))
"""


def _website(code: Path, repo: Path, out: Path, tests: bool) -> Dict:
    shutil.rmtree(out, ignore_errors=True)
    r = subprocess.run([sys.executable, "-c", WEBSITE, str(repo), str(out)], capture_output=True, text=True, cwd=code,
                       env=_env(PYTHONPATH=str(code), CODEGHOST_ALLOW_LOCAL="1", CODEGHOST_ALLOW_TEST_EXECUTION="1" if tests else "0",
                                CODEGHOST_RATE_LIMIT="0"))
    shutil.rmtree(out, ignore_errors=True)
    if "\n@@" not in r.stdout:
        return {"failed": (r.stderr or r.stdout)[-2000:]}
    row = _clean(json.loads(r.stdout.split("\n@@", 1)[1]), [str(out), str(repo), str(code)])
    row["scan"].pop("heal", None)
    return row


def capture(repos: Path, code: Path, out: Path, only: List[str], jobs: int = 4) -> None:
    out.mkdir(parents=True, exist_ok=True)
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=code, capture_output=True, text=True).stdout.strip()

    def one(name: str) -> None:
        repo, started, work = repos / name, time.time(), out.parent / f"{out.name}.work" / name
        rows = {"scan": _command(code, repo, ["scan"], work / "o"),
                "fix": _command(code, repo, ["fix", "--no-model"], work / "o"),
                "investigate": _command(code, repo, ["investigate", "--no-model"], work / "o"),
                "website": _website(code, repo, work / "w", tests=False)}
        for label, extra in TEST_OPTIONS.get(name, {}).items():
            rows[label] = _command(code, repo, ["fix", "--no-model", *extra], work / "o")
        if name in TEST_OPTIONS:
            rows["website-tests"] = _website(code, repo, work / "w", tests=True)
        broken = [k for k, r in rows.items() if "failed" in r or "Traceback" in r.get("stderr", "")]
        if broken:                              # two broken captures would compare as equal
            raise SystemExit(f"{name}: {', '.join(broken)} did not run: {rows[broken[0]]}"[:1500])
        (out / f"{name}.json").write_text(json.dumps({"code": commit, "repository": name, "rows": rows}, indent=1), encoding="utf-8")
        print(f"{name}: {len(rows)} runs, {time.time() - started:.0f} s", flush=True)

    with ThreadPoolExecutor(jobs) as pool:
        list(pool.map(one, [n for n in [*PINNED, *FIXTURES] if not only or n in only]))
    shutil.rmtree(out.parent / f"{out.name}.work", ignore_errors=True)


def differences(a, b, where: str = "") -> List[str]:
    if isinstance(a, dict) and isinstance(b, dict):
        rows: List[str] = []
        for k in sorted({*a, *b}):
            if k not in a:
                rows += [] if k in ADDED else [f"{where}/{k}: only in the second"]
            elif k not in b:
                rows.append(f"{where}/{k}: only in the first")
            else:
                rows += differences(a[k], b[k], f"{where}/{k}")
        return rows
    if isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        return [r for i, (x, y) in enumerate(zip(a, b)) for r in differences(x, y, f"{where}[{i}]")]
    if a == b:
        return []
    size = lambda v: f"{len(v)} rows" if isinstance(v, list) else repr(v)[:120]          # noqa: E731
    return [f"{where}: {size(a)} -> {size(b)}"]


def compare(first: Path, second: Path) -> int:
    total = runs = 0
    for path in sorted(first.glob("*.json")):
        if not (second / path.name).is_file():
            print(f"{path.stem}: not in the second set")
            total += 1
            continue
        a, b = (json.loads((d / path.name).read_text(encoding="utf-8"))["rows"] for d in (first, second))
        for label in a:
            runs += 1
            rows = differences(a[label], b.get(label), f"{path.stem}/{label}")
            total += len(rows)
            print("\n".join(rows[:15] + ([f"  ... {len(rows) - 15} more"] if len(rows) > 15 else [])) if rows else f"{path.stem}/{label}: same")
    print(f"{runs} runs compared, {total} differences")
    return 1 if total else 0


def surfaces(results: Path) -> int:
    bad = 0
    for path in sorted(results.glob("*.json")):
        rows = json.loads(path.read_text(encoding="utf-8"))["rows"]
        for cli, web in (("fix", "website"), ("fix-run-tests", "website-tests")):
            if cli not in rows:
                continue
            a, b = rows[cli].get("codeghost-fixes.patch", ""), rows[web].get("patch", "")
            a, b = a or "no patch", "no patch" if b.startswith("HTTP 404") else b
            same = a == b
            bad += not same
            print(f"{path.stem} ({cli}): {'same patch' if same else 'DIFFERENT patch'} on the command line and the website ({len(a.splitlines())} lines)")
    return 1 if bad else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch")
    f.add_argument("--repos", type=Path, required=True)
    c = sub.add_parser("capture")
    c.add_argument("--repos", type=Path, required=True)
    c.add_argument("--code", type=Path, required=True)
    c.add_argument("--out", type=Path, required=True)
    c.add_argument("--only", nargs="*", default=[])
    c.add_argument("--jobs", type=int, default=4)
    d = sub.add_parser("compare")
    d.add_argument("first", type=Path)
    d.add_argument("second", type=Path)
    s = sub.add_parser("surfaces")
    s.add_argument("results", type=Path)
    a = ap.parse_args()
    if a.cmd == "fetch":
        fetch(a.repos.resolve())
    elif a.cmd == "capture":
        capture(a.repos.resolve(), a.code.resolve(), a.out.resolve(), a.only, a.jobs)
    elif a.cmd == "compare":
        return compare(a.first, a.second)
    else:
        return surfaces(a.results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
