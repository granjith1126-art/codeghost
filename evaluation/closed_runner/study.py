"""How many real projects can be prepared and tested in the closed container?

    python -m evaluation.closed_runner.study --out rows.jsonl [--only owner/repo ...] [--workers 3]

For every repository in repositories.json: prepare it with the internet, run its tests without, run them a second time. One row each, with
the reason when something did not work. RUNS THE REPOSITORIES' TESTS, in the closed container only. Finished rows are kept, so a stopped
study goes on where it was.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _codeghost(*args: str, seconds: int) -> dict:
    try:
        p = subprocess.run([sys.executable, str(HERE.parents[1] / "codeghost.py"), "prepare", *args, "--json", "--quiet"], capture_output=True, text=True,
                           timeout=seconds, env={**os.environ, "CODEGHOST_SANDBOX": "docker"})
        return json.loads(p.stdout)
    except (subprocess.TimeoutExpired, ValueError) as exc:
        return {"status": "error", "reason": f"{type(exc).__name__}: {getattr(exc, 'stderr', '') or ''}"[:300]}


def one(repo: dict, tests_seconds: int) -> dict:
    row, started = {**repo}, time.time()
    with tempfile.TemporaryDirectory(prefix="study-") as tmp:
        for cmd in (["init", "-q", tmp], ["-C", tmp, "fetch", "-q", "--depth", "1", f"https://github.com/{repo['repository']}", repo["commit"]],
                    ["-C", tmp, "checkout", "-q", "FETCH_HEAD"]):
            subprocess.run(["git", *cmd], check=True, capture_output=True, timeout=300)
        first = _codeghost(tmp, "--run-tests", "--timeout", str(tests_seconds), seconds=tests_seconds + 1800)
        env = first.get("environment") or {}
        row.update(status=first["status"], reason=first.get("reason", ""), image=env.get("image", ""), image_id=env.get("image_id", ""), key=env.get("key", ""),
                   prepare_seconds=env.get("seconds"), packages=len(env.get("packages", [])), megabytes=round(sum(d["bytes"] for d in env.get("downloads", [])) / 1e6, 1),
                   notes=env.get("notes", []), tests=first.get("tests"))
        if env.get("ready"):
            again = _codeghost(tmp, "--run-tests", "--offline", "--timeout", str(tests_seconds), seconds=tests_seconds + 300)
            a, b = first.get("tests") or {}, again.get("tests") or {}
            row["second_run"] = {"status": again["status"], "passed": b.get("passed"), "failed": b.get("failed"),
                                 "same": all(a.get(k) == b.get(k) for k in ("passed", "failed", "failed_tests", "all_passed"))}
            subprocess.run(["docker", "volume", "rm", "-f", env["volume"]], capture_output=True)
    row["seconds"] = round(time.time() - started, 1)
    return row


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True)
    ap.add_argument("--only", nargs="+", default=[])
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--timeout", type=int, default=600)
    args = ap.parse_args()
    out = Path(args.out)
    done = {json.loads(ln)["repository"] for ln in out.read_text().splitlines()} if out.exists() else set()
    todo = [r for r in json.loads((HERE / "repositories.json").read_text())["repositories"] if r["repository"] not in done and (not args.only or r["repository"] in args.only)]

    def work(repo: dict) -> None:
        try:
            row = one(repo, args.timeout)
        except (OSError, subprocess.SubprocessError) as exc:
            row = {**repo, "status": "error", "reason": str(exc)[:300]}
        with open(out, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(row) + "\n")
        t = row.get("tests") or {}
        print(f"{row['repository']}: {row['status']} {t.get('passed', '')}/{t.get('failed', '')} {row.get('seconds')} s {row['reason'][:200]}", flush=True)
    with ThreadPoolExecutor(args.workers) as pool:
        list(pool.map(work, todo))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
