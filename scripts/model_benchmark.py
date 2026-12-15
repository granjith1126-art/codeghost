"""Compare local models on findings that have no built-in rule (the model is the only thing that can fix them).

    python scripts/model_benchmark.py                                   # every model found in the models folder
    python scripts/model_benchmark.py --models a.gguf b.gguf --json out.json

Each case is a small file with one real finding. A fix counts only if CodeGhost's own check accepts it:
the file still parses, the finding is gone and no new finding appears.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from codeghost_core.analysis.universal_scanner import detect_file_errors  # noqa: E402
from codeghost_core.healing.findings_fix import FindingsFixer  # noqa: E402
from codeghost_core.healing.local_model import DEFAULT_MODEL_DIR, MODEL_FILES, LlamaCppModel  # noqa: E402

CASES = {
    "UNGUARDED_DIVISION": ("stats.py", "def average(values):\n    total = sum(values)\n    return total / len(values)\n"),
    "UNGUARDED_DIVISION_2": ("ratio.py", "def ratio(done, count):\n    percent = 100 * done / count\n    return percent\n"),
    "MUTABLE_DEFAULT_ARG": ("cart.py", "def add_item(item, items=[]):\n    items.append(item)\n    return items\n"),
    "MUTABLE_DEFAULT_ARG_2": ("cfg.py", "def merge(extra, base={}):\n    base.update(extra)\n    return base\n"),
    "DUPLICATE_DICT_KEY": ("opts.py", "OPTIONS = {\n    'mode': 'fast',\n    'retries': 3,\n    'mode': 'safe',\n}\n"),
    "SUBPROCESS_SHELL_TRUE": ("run.py", "import subprocess\n\n\ndef list_dir(path):\n    return subprocess.run('ls ' + path, shell=True, capture_output=True)\n"),
    "UNSAFE_DESERIALIZATION": ("load.py", "import pickle\n\n\ndef load(blob):\n    return pickle.loads(blob)\n"),
    "DANGEROUS_EVAL_EXEC": ("calc.py", "def calculate(expression):\n    return eval(expression)\n"),
    "LITERAL_ZERO_DIVISION": ("zero.py", "def broken():\n    value = 10 / 0\n    return value\n"),
}


def run(model_path: Path) -> dict:
    t0 = time.time()
    model = LlamaCppModel(model_path)
    load_s = time.time() - t0
    rows = []
    for name, (fname, code) in CASES.items():
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / fname).write_text(code, encoding="utf-8")
            findings = [e for e in detect_file_errors(fname, code.encode())[2] if e.severity in ("error", "warning")]
            if not findings:
                rows.append({"case": name, "status": "case_has_no_finding"})
                continue
            dicts = [{"file_path": fname, "line": e.line, "rule_id": e.rule_id, "message": e.message, "severity": e.severity} for e in findings]
            t1 = time.time()
            res = FindingsFixer(model, compile_check=False).fix(repo, dicts)
            fixed = sum(1 for a in res.attempts if a.outcome == "accepted")
            rows.append({"case": name, "rule": dicts[0]["rule_id"], "findings": len(dicts), "fixed": fixed,
                         "seconds": round(time.time() - t1, 1), "outcomes": [a.outcome for a in res.attempts],
                         "after": res.changed_files.get(fname, "")})
    valid = [r for r in rows if "fixed" in r]
    return {"model": model_path.name, "load_seconds": round(load_s, 1), "cases": len(valid),
            "fixed": sum(1 for r in valid if r["fixed"] == r["findings"]),
            "seconds": round(sum(r["seconds"] for r in valid), 1), "rows": rows}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", nargs="*", type=Path)
    ap.add_argument("--json", type=Path)
    args = ap.parse_args()
    paths = args.models or [DEFAULT_MODEL_DIR / n for n in reversed(MODEL_FILES) if (DEFAULT_MODEL_DIR / n).exists()]
    results = []
    for p in paths:
        print(f"== {p.name}", flush=True)
        r = run(p)
        for row in r["rows"]:
            print(f"  {row['case']:<24} {'FIXED' if row.get('fixed') == row.get('findings') else 'not fixed':<10} {row.get('seconds', '')}s  {row.get('outcomes', row.get('status'))}", flush=True)
        print(f"  -> {r['fixed']}/{r['cases']} fixed in {r['seconds']}s (load {r['load_seconds']}s)", flush=True)
        results.append(r)
    if args.json:
        args.json.write_text(json.dumps(results, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
