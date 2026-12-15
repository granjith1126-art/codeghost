"""Evaluate a local GGUF model on held-out real bug fixes (offline).

    python training/repair/eval_repair.py --model-path models/base.gguf --n 200
    python training/repair/eval_repair.py --model-path models/codeghost-repair.gguf --n 200

Metrics (per example, on the chronological test split):

* ``exact_fix``   – the answer is semantically identical to the developers'
  real fix (AST equal, docstrings ignored). Strict: other valid fixes count
  as misses, so this is a lower bound.
* ``changed``     – the model changed the function at all (did not echo it).
* ``valid``       – the answer contained a parseable function of the same name.
* ``closer``      – the answer is textually closer to the real fix than the
  buggy input was (diff similarity), a softer signal of the right direction.
"""

from __future__ import annotations

import argparse
import difflib
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from codeghost_core.healing.local_model import LlamaCppModel  # noqa: E402
from codeghost_core.healing.patcher import extract_function  # noqa: E402
from training.repair.build_repair_dataset import _semantic_dump  # noqa: E402


def score_answer(answer: str, buggy: str, fixed: str, func_name: str) -> dict:
    produced = extract_function(answer, func_name)
    if produced is None:
        return {"valid": 0, "changed": 0, "exact_fix": 0, "closer": 0}
    d_prod, d_bug, d_fix = _semantic_dump(produced), _semantic_dump(buggy), _semantic_dump(fixed)
    sim = lambda a, b: difflib.SequenceMatcher(None, a, b).ratio()  # noqa: E731
    return {
        "valid": 1,
        "changed": int(d_prod != d_bug),
        "exact_fix": int(d_prod is not None and d_prod == d_fix),
        "closer": int(sim(produced, fixed) > sim(buggy, fixed)),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model-path", type=Path, required=True)
    ap.add_argument("--data", type=Path, default=ROOT / "training" / "repair" / "data" / "test.jsonl")
    ap.add_argument("--n", type=int, default=200)
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args()

    model = LlamaCppModel(args.model_path)
    rows = [json.loads(line) for line in args.data.read_text().splitlines()[: args.n]]
    totals = {"valid": 0, "changed": 0, "exact_fix": 0, "closer": 0}
    started = time.time()
    for i, row in enumerate(rows, 1):
        user = row["messages"][1]["content"]
        fixed = row["messages"][2]["content"].strip().removeprefix("```python").removesuffix("```").strip("\n")
        buggy = user.split("```python\n", 1)[1].split("\n```", 1)[0]
        func = row["meta"]["function"].split(".")[-1]
        result = score_answer(model.generate(user, temperature=0.0), buggy, fixed, func)
        for k in totals:
            totals[k] += result[k]
        if i % 20 == 0:
            print(f"{i}/{len(rows)} exact_fix={totals['exact_fix'] / i:.3f}", flush=True)
    report = {k: round(v / len(rows), 4) for k, v in totals.items()}
    report.update({"model": model.name, "n": len(rows), "seconds": round(time.time() - started)})
    print(json.dumps(report, indent=2))
    if args.out:
        args.out.write_text(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
