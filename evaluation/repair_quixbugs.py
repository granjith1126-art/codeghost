"""Small real failing tests for a local model: the Python programs of QuixBugs (github.com/jkoppel/QuixBugs), one bug each.

    python evaluation/repair_quixbugs.py --quixbugs CHECKOUT --model FILE.gguf --out RESULTS.json [--code CODEGHOST_CHECKOUT]
        [--candidates N] [--attempts N] [--no-results] [--only NAME,NAME]

It answers one question: does the model repair more when it is asked in another way? ``--code`` runs an older checkout of CodeGhost on the
same bugs, ``--no-results`` hides what the test run printed. Every program becomes its own small repository without the corrected version,
which QuixBugs keeps next to the broken one; the model never sees that. A result is "plausible" when all tests pass. That is not yet a
right repair: ``--show`` prints the plausible patches next to the correct program, for a person to compare.

QuixBugs is old and public, so a model may have seen it while it was trained. The numbers compare two ways of asking the same model; they say
nothing about how often CodeGhost repairs an unknown project. The tests run in the closed container.
"""

from __future__ import annotations

import argparse
import inspect
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def program_names(quix: Path) -> list:
    """Programs with a test and no slow mode; each name stands for one bug."""
    names = []
    for test in sorted((quix / "python_testcases").glob("test_*.py")):
        name = test.stem[5:]
        if (quix / "python_programs" / f"{name}.py").is_file() and "run_slow" not in test.read_text():
            names.append(name)
    return names


def small_repository(quix: Path, name: str, dest: Path) -> Path:
    for rel in ("python_programs/__init__.py", f"python_programs/{name}.py", "python_programs/node.py", f"python_testcases/test_{name}.py", "python_testcases/load_testdata.py",
                "python_testcases/node.py", f"json_testcases/{name}.json", "conftest.py"):
        if (quix / rel).is_file():
            (dest / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(quix / rel, dest / rel)
    return dest


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--quixbugs", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--model", type=Path)
    ap.add_argument("--code", type=Path, default=Path(__file__).resolve().parents[1])
    ap.add_argument("--candidates", type=int, default=1)
    ap.add_argument("--attempts", type=int, default=3)
    ap.add_argument("--threads", type=int)
    ap.add_argument("--no-results", action="store_true")
    ap.add_argument("--only", help="comma-separated program names")
    ap.add_argument("--sandbox", choices=["docker", "none"], default="docker")
    ap.add_argument("--show", action="store_true", help="print the plausible patches of an existing --out file with the correct programs")
    a = ap.parse_args()
    if a.show:
        for row in json.loads(a.out.read_text())["rows"]:
            if row["plausible"]:
                print(f"=== {row['program']}\n{row['diff']}--- correct program\n{(a.quixbugs / 'correct_python_programs' / (row['program'] + '.py')).read_text()}")
        return 0
    sys.path.insert(0, str(a.code.resolve()))
    from codeghost_core.healing import loop, runner
    from codeghost_core.healing.local_model import LlamaCppModel
    if a.no_results:
        real = runner.parse_junit

        def quiet(*args):
            passed, failed = real(*args)
            for f in failed:
                f.message = f.traceback = ""                          # the frames stay: they name the function to repair
            return passed, failed
        runner.parse_junit = quiet
    model = LlamaCppModel(a.model, n_threads=a.threads)
    options = {"candidates": a.candidates} if "candidates" in inspect.signature(loop.HealingLoop).parameters else {}
    rows, git = [], ["git", "-C"]
    head = subprocess.run([*git, str(a.code), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    data = subprocess.run([*git, str(a.quixbugs), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    for name in a.only.split(",") if a.only else program_names(a.quixbugs):
        with tempfile.TemporaryDirectory(prefix="codeghost_quix_") as tmp:
            repo = small_repository(a.quixbugs, name, Path(tmp) / "quix")
            started = time.time()
            res = loop.HealingLoop(model, max_attempts=a.attempts, timeout=30, use_docker=a.sandbox == "docker", **options).heal(repo)
        rows.append({"program": name, "status": res.status, "plausible": res.status == "healed", "failing_before": len(res.initial_failures), "failing_after": len(res.remaining_failures),
                     "outcomes": [x.outcome for x in res.attempts], "asked": [getattr(x, "asked", []) for x in res.attempts], "diff": res.diff, "seconds": round(time.time() - started)})
        print(f"{name:32} {res.status:20} {rows[-1]['outcomes']} {rows[-1]['seconds']} s", flush=True)
        a.out.write_text(json.dumps({"codeghost": head, "quixbugs": data, "model": model.name, "candidates": a.candidates, "attempts": a.attempts, "results_shown": not a.no_results,
                                     "plausible": sum(r["plausible"] for r in rows), "of": len(rows), "rows": rows}, indent=1) + "\n")
    print(f"{sum(r['plausible'] for r in rows)} of {len(rows)} plausible")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
