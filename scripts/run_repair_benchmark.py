#!/usr/bin/env python3
"""Oracle-tested repair benchmark: does a model's patch actually behave correctly?

    python scripts/run_repair_benchmark.py --model models/x.gguf --mode strict --out results.json [--budget-seconds 150]
    python scripts/run_repair_benchmark.py --validate-oracles           # no model: every original must FAIL its own check

For each case in benchmarks/repair/cases.py the model gets one finding. Built-in rule fixes are switched off here, so the model's own
work is measured. A patch counts as:
  verified   CodeGhost accepted it (finding gone, nothing new, parses, and in --mode strict also the locality guard and reviewer)
  correct    verified AND the case's behaviour check passes on the patched code (run in a separate process, 10 s limit)
  false accept   verified but the behaviour check fails: a patch the checks should have refused
--mode legacy reproduces the earlier pipeline (window prompt, no reviewer, no abstention) for comparison.
Resumable: model answers are cached next to --out, so a stopped run continues where it stopped.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from benchmarks.repair.cases import CASES                       # noqa: E402


def clean(case) -> str:
    return case["source"].replace("  #@", "")


def flagged_line(case) -> int:
    return [i + 1 for i, ln in enumerate(case["source"].split("\n")) if ln.rstrip().endswith("#@")][0]


def run_oracle(source: str, check: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "m.py").write_text(source, encoding="utf-8")
        script = "import sys\nsys.path.insert(0, '.')\nfrom m import *\n" + check
        try:
            p = subprocess.run([sys.executable, "-I", "-c", script.replace("import sys\nsys.path.insert(0, '.')\n", "import sys\nsys.path.insert(0, %r)\n" % d)],
                               cwd=d, capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            return False, "timeout"
        return p.returncode == 0, (p.stderr.strip().splitlines() or [""])[-1][:160]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model")
    ap.add_argument("--mode", choices=["strict", "legacy"], default="strict")
    ap.add_argument("--out", default="repair-results.json")
    ap.add_argument("--candidates", type=int, default=1)
    ap.add_argument("--budget-seconds", type=float, default=None)
    ap.add_argument("--validate-oracles", action="store_true")
    a = ap.parse_args()

    if a.validate_oracles:
        bad = 0
        for c in CASES:
            ok, why = run_oracle(clean(c), c["check"])
            print(f"{c['name']:<18} original passes its own check: {ok}  {why}")
            bad += ok
        print("invalid oracles:", bad)
        return 1 if bad else 0

    from codeghost_core.healing import findings_fix
    from compare_models import BudgetExceeded, CachingModel
    from codeghost_core.healing.local_model import LlamaCppModel

    findings_fix._rule_edit = lambda *args, **kw: (None, None)        # measure the model, not the rules
    out = Path(a.out)
    deadline = time.time() + a.budget_seconds if a.budget_seconds else None
    inner = LlamaCppModel(Path(a.model), n_ctx=4096)
    inner.name = Path(a.model).stem
    model = CachingModel(inner, out.with_suffix(".calls.jsonl"), deadline)
    results = []
    try:
        for c in CASES:
            with tempfile.TemporaryDirectory() as d:
                (Path(d) / "m.py").write_text(clean(c), encoding="utf-8")
                fixer = findings_fix.FindingsFixer(model, compile_check=False, candidates=a.candidates, strict=(a.mode == "strict"))
                before = model.spent
                res = fixer.fix(Path(d), [{"file_path": "m.py", "line": flagged_line(c), "rule_id": c["rule"], "message": "flagged", "severity": "warning"}])
                att = res.attempts[0] if res.attempts else None
                outcome = att.outcome if att else "not_flagged"
                patched = res.changed_files.get("m.py")
                correct, why = (False, "")
                if patched is not None:
                    correct, why = run_oracle(patched, c["check"])
                results.append({"case": c["name"], "rule": c["rule"], "outcome": outcome, "verified": patched is not None,
                                "correct": bool(patched is not None and correct), "oracle_message": why,
                                "reviewer_reasons": [r for x in fixer.rejections for r in x["reasons"]],
                                "seconds": round(model.spent - before, 1), "diff": att.diff if att else ""})
                print(f"{c['name']:<18} {outcome:<14} correct={results[-1]['correct']}  {why[:60]}", flush=True)
    except BudgetExceeded:
        print("budget used up: run the same command again to continue", file=sys.stderr)
        return 3
    summary = {"model": inner.name, "mode": a.mode, "cases": len(results),
               "verified": sum(r["verified"] for r in results), "correct": sum(r["correct"] for r in results),
               "false_accepts": sum(r["verified"] and not r["correct"] for r in results),
               "abstained": sum(r["outcome"] == "manual_review" for r in results),
               "rejected_by_reviewer": sum(r["outcome"] == "rejected" for r in results),
               "model_seconds": round(sum(r["seconds"] for r in results), 1)}
    out.write_text(json.dumps({"summary": summary, "results": results}, indent=1), encoding="utf-8")
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
