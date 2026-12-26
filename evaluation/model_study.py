"""Do test results help the local model to repair? Small public bugs, the same model, asked in several ways.

    python -m evaluation.model_study check   --data humanevalpack.jsonl --out usable.json                     # no model: which bugs can be used
    python -m evaluation.model_study run     --data humanevalpack.jsonl --model FILE.gguf --out rows.json [--shard 1/12] [--ways with,without]
    python -m evaluation.model_study report  rows-*.json --out result.json

The bugs are HumanEvalFix, the Python part of HumanEvalPack (github.com/bigcode-project/octopack, MIT): 164 functions with one bug each, a
description and assertions. Every function becomes a small repository, each assertion one test. Where there are four or more, every second one
is held back: CodeGhost and the model never see it. A repair is "right" when the shown and the held-back assertions pass, and only "plausible"
when just the shown ones do.

The rules of the comparison were written down and pushed before the first run: evaluation/model_study/RULES.md. The tests run in the closed container.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import math
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Dict, List, Tuple

SHA256 = "b1376d72be4bd016a62ad043d9de3846edb8d63edf1222da802a31330c14c3a7"
WAYS = {"without": dict(show_results=False, candidates=1, max_attempts=3),
        "with": dict(show_results=True, candidates=1, max_attempts=3),
        "with-3": dict(show_results=True, candidates=3, max_attempts=9)}
TIMEOUT = 60


def load(path: Path) -> List[dict]:
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != SHA256:
        raise SystemExit(f"{path} is not the pinned file")
    return [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]


def split_tests(row: dict) -> Tuple[str, str]:
    """(shown, held back): test files with one test for each assertion of the original ``check`` function."""
    check = next(n for n in ast.parse(row["test"]).body if isinstance(n, ast.FunctionDef))
    for node in ast.walk(check):                                      # the tests call the function by its own name, as a project's tests would
        if isinstance(node, ast.Name) and node.id == check.args.args[0].arg:
            node.id = row["entry_point"]
    setup, tests = [], []
    for node in check.body:
        if isinstance(node, (ast.Import, ast.ImportFrom, ast.Assign)):
            setup.append(ast.unparse(node))
        elif not (isinstance(node, ast.Assert) and isinstance(node.test, ast.Constant)):              # "assert True" tests nothing
            tests.append(ast.unparse(node))
    top = "\n".join([f"from solution import {row['entry_point']}", *setup])

    def as_file(numbered: List[Tuple[int, str]]) -> str:
        return top + "\n" + "".join(f"\n\ndef test_{n}():\n" + "".join(f"    {line}\n" for line in body.splitlines()) for n, body in numbered)
    all_tests = list(enumerate(tests, 1))
    held_back = all_tests[1::2] if len(tests) >= 4 else []
    return as_file([t for t in all_tests if t not in held_back]), as_file(held_back) if held_back else ""


def write(where: Path, source: str, tests: str) -> Path:
    where.mkdir(parents=True)
    (where / "solution.py").write_text(source, encoding="utf-8")
    (where / "test_solution.py").write_text(tests, encoding="utf-8")
    return where


def passes(source: str, tests: str) -> bool:
    from codeghost_core.healing.runner import run_tests
    with tempfile.TemporaryDirectory(prefix="codeghost_study_") as tmp:
        run = run_tests(write(Path(tmp) / "bug", source, tests), timeout=TIMEOUT, use_docker=True)
        if run.returncode != 0 and not run.passed and not run.failed and not run.timed_out:
            raise SystemExit(f"the tests cannot run here: {run.errors_output[-500:]}")
        return run.ok and bool(run.passed)


def check_one(row: dict) -> dict:
    shown, held_back = split_tests(row)
    good, bad = row["prompt"] + row["canonical_solution"], row["prompt"] + row["buggy_solution"]
    out = {"bug": row["task_id"], "held_back": bool(held_back), "right_passes": passes(good, shown) and (not held_back or passes(good, held_back)), "bug_shows": not passes(bad, shown)}
    out["usable"] = out["right_passes"] and out["bug_shows"]
    return out


def run_one(row: dict, model, way: str) -> dict:
    from codeghost_core.healing.loop import HealingLoop
    shown, held_back = split_tests(row)
    with tempfile.TemporaryDirectory(prefix="codeghost_study_") as tmp:
        repo = write(Path(tmp) / "bug", row["prompt"] + row["buggy_solution"], shown)
        started = time.time()
        res = HealingLoop(model, timeout=TIMEOUT, use_docker=True, **WAYS[way]).heal(repo)
        seconds = round(time.time() - started)
    plausible = res.status == "healed"
    right = plausible and (not held_back or passes(res.changed_files["solution.py"], held_back))
    return {"bug": row["task_id"], "way": way, "status": res.status, "plausible": plausible, "right": right, "held_back": bool(held_back), "seconds": seconds,
            "outcomes": [a.outcome for a in res.attempts], "reasons": [a.reason for a in res.attempts], "asked": [a.asked for a in res.attempts], "diff": res.diff}


def chance(only_a: int, only_b: int) -> float:
    """Exact two-sided sign test (McNemar) on the bugs that only one of two ways repaired."""
    n, k = only_a + only_b, min(only_a, only_b)
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n) if n else 1.0


def report(rows: List[dict]) -> dict:
    by: Dict[str, Dict[str, dict]] = {}
    for r in rows:
        by.setdefault(r["way"], {})[r["bug"]] = r
    common = set.intersection(*(set(v) for v in by.values()))
    out = {"bugs": len(common), "ways": {w: {"right": sum(v[b]["right"] for b in common), "plausible": sum(v[b]["plausible"] for b in common),
                                             "seconds": sum(v[b]["seconds"] for b in common)} for w, v in sorted(by.items())}, "pairs": []}
    ways = sorted(by)
    for i, a in enumerate(ways):
        for b in ways[i + 1:]:
            only_a = sorted(x for x in common if by[a][x]["right"] and not by[b][x]["right"])
            only_b = sorted(x for x in common if by[b][x]["right"] and not by[a][x]["right"])
            out["pairs"].append({"ways": [a, b], f"only {a}": len(only_a), f"only {b}": len(only_b), "chance": round(chance(len(only_a), len(only_b)), 4)})
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["check", "run", "report"])
    ap.add_argument("files", nargs="*", type=Path)
    ap.add_argument("--data", type=Path)
    ap.add_argument("--usable", type=Path, default=Path(__file__).with_name("model_study") / "usable.json")
    ap.add_argument("--model", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--shard", default="1/1")
    ap.add_argument("--ways", default="without,with")
    ap.add_argument("--workers", type=int, default=3)
    a = ap.parse_args()
    if a.action == "report":
        result = report([r for f in a.files for r in json.loads(f.read_text())["rows"]])
        a.out.write_text(json.dumps(result, indent=1) + "\n")
        print(json.dumps(result, indent=1))
        return 0
    data = load(a.data)
    if a.action == "check":
        with ThreadPoolExecutor(a.workers) as pool:
            rows = list(pool.map(check_one, data))
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_text(json.dumps({"data": SHA256, "usable": sum(r["usable"] for r in rows), "of": len(rows), "rows": rows}, indent=1) + "\n")
        print(f"{sum(r['usable'] for r in rows)} of {len(rows)} usable; {sum(r['usable'] and r['held_back'] for r in rows)} of them with held-back assertions")
        return 0
    from codeghost_core.healing.local_model import LlamaCppModel
    usable = {r["bug"] for r in json.loads(a.usable.read_text())["rows"] if r["usable"]}
    part, parts = map(int, a.shard.split("/"))
    model, rows = LlamaCppModel(a.model), []
    with a.model.open("rb") as fh:
        digest = hashlib.file_digest(fh, "sha256").hexdigest() if hasattr(hashlib, "file_digest") else hashlib.sha256(fh.read()).hexdigest()
    head = subprocess.run(["git", "-C", str(Path(__file__).resolve().parent), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    for row in [r for r in data if r["task_id"] in usable][part - 1::parts]:
        for way in a.ways.split(","):
            rows.append(run_one(row, model, way))
            r = rows[-1]
            print(f"{r['bug']:12} {way:8} {'right' if r['right'] else 'plausible' if r['plausible'] else '-':10} {r['outcomes']} {r['seconds']} s", flush=True)
            a.out.write_text(json.dumps({"codeghost": head, "model": model.name, "model_sha256": digest, "data": SHA256, "shard": a.shard, "rows": rows}, indent=1) + "\n")
    return 0


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    raise SystemExit(main())
