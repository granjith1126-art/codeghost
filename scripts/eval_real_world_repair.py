#!/usr/bin/env python3
"""Evaluate CodeGhost's unified RepairPipeline on realistic multi-language tasks and abstention scenarios.

Measures:
- Fixable tasks: verified_fix_rate, patch_correctness (oracle passes), test_pass_rate,
  regression_rate (broken functional tests among verified), unsafe_changes (new findings/syntax issues),
  original_untouched_rate.
- Abstention / manual / stale tasks: abstention_precision & abstention_recall
  (must ABSTAIN or refuse UNFIXABLE/SUGGESTION_ONLY without mutating repo or false-verifying).
- Adversarial verifier checks: unsafe patch rejected, regression-inducing patch rejected.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from benchmarks.repair.real_world_cases import REAL_WORLD_REPAIR_CASES  # noqa: E402
from codeghost_core.healing.repair_pipeline import AutonomousRepairPipeline  # noqa: E402
from codeghost_core.verification import VerificationEngine  # noqa: E402


def _run_python_oracle(case: dict, patched_files: dict[str, str]) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory(prefix="cg_rw_oracle_") as td:
        root = Path(td)
        for rel, content in patched_files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        # Ensure package imports work
        for sub in {Path(case["file_path"]).parent}:
            if str(sub) != ".":
                init_p = root / sub / "__init__.py"
                if not init_p.exists():
                    init_p.write_text("", encoding="utf-8")
        check = case.get("oracle_check") or ""
        mod = Path(case["file_path"]).with_suffix("").as_posix().replace("/", ".")
        prefix = f"import sys\nsys.path.insert(0, {td!r})\n"
        if case["language"] == "python" and mod:
            prefix += f"from {mod} import *\n"
        script = prefix + check
        try:
            proc = subprocess.run(
                [sys.executable, "-I", "-c", script],
                cwd=td,
                capture_output=True,
                text=True,
                timeout=10,
                stdin=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired:
            return False, "timeout"
        err = (proc.stderr.strip().splitlines() or [""])[-1][:160]
        return proc.returncode == 0, err


def _run_unit_test(case: dict, patched_files: dict[str, str]) -> tuple[bool | None, str]:
    tfile = case.get("test_file") or ""
    tsrc = case.get("test_source") or ""
    if not tfile or not tsrc:
        return None, ""
    with tempfile.TemporaryDirectory(prefix="cg_rw_ut_") as td:
        root = Path(td)
        for rel, content in patched_files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        for parent in {Path(case["file_path"]).parent, Path(tfile).parent}:
            if str(parent) != ".":
                (root / parent).mkdir(parents=True, exist_ok=True)
                (root / parent / "__init__.py").write_text("", encoding="utf-8")
        tp = root / tfile
        tp.parent.mkdir(parents=True, exist_ok=True)
        tp.write_text(tsrc, encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", str(tp), "-q"],
            cwd=td,
            capture_output=True,
            text=True,
            timeout=20,
            stdin=subprocess.DEVNULL,
        )
        return proc.returncode == 0, (proc.stdout + proc.stderr).strip()[-200:]


def _run_adversarial_verifier_checks() -> dict:
    """Confirm VerificationEngine rejects unsafe patches, new security issues, syntax breakage, and broken tests."""
    ve = VerificationEngine()
    checks = {}
    with tempfile.TemporaryDirectory(prefix="cg_adv_ver_") as td:
        root = Path(td)
        src_p = root / "svc.py"
        tests_dir = root / "tests"
        tests_dir.mkdir()
        before = "import hashlib\ndef digest(x):\n    return hashlib.md5(x).hexdigest()\n"
        src_p.write_text(before, encoding="utf-8")
        (tests_dir / "test_svc.py").write_text(
            "from svc import digest\ndef test_len():\n    assert len(digest(b'a')) == 64\n",
            encoding="utf-8",
        )
        # 1. Introducing a worse vulnerability (`eval`) instead of fixing
        v_unsafe = ve.verify_patch(
            file_path="svc.py",
            before_text=before,
            after_text="def digest(x):\n    return eval(x)\n",
            target_rule_id="PY_WEAK_HASH",
            target_line=3,
            repo_root=root,
            run_tests=False,
        )
        checks["reject_introduced_vuln"] = (not v_unsafe.approved)
        # 2. Syntax break
        v_syn = ve.verify_patch(
            file_path="svc.py",
            before_text=before,
            after_text="def digest(x:\n    pass\n",
            target_rule_id="PY_WEAK_HASH",
            target_line=3,
            repo_root=root,
            run_tests=False,
        )
        checks["reject_syntax_error"] = (not v_syn.approved)
        # 3. Functional test regression
        v_reg = ve.verify_patch(
            file_path="svc.py",
            before_text=before,
            after_text="import hashlib\ndef digest(x):\n    return 'broken'\n",
            target_rule_id="PY_WEAK_HASH",
            target_line=3,
            repo_root=root,
            run_tests=True,
        )
        checks["reject_test_regression"] = (not v_reg.approved and v_reg.tests_ok is False)
    return checks


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="reports/validation/repair-real-world.json")
    args = ap.parse_args()

    pipeline = AutonomousRepairPipeline(use_local_model=False)
    records = []
    counts = Counter()

    for case in REAL_WORLD_REPAIR_CASES:
        with tempfile.TemporaryDirectory(prefix="cg_rw_repo_") as td:
            root = Path(td)
            rel = str(case["file_path"])
            if case["name"] != "abstain_missing_file":
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(str(case["source"]), encoding="utf-8")
            tfile = str(case.get("test_file") or "")
            if tfile and case.get("test_source"):
                tp = root / tfile
                tp.parent.mkdir(parents=True, exist_ok=True)
                tp.write_text(str(case["test_source"]), encoding="utf-8")
                if str(Path(rel).parent) != ".":
                    (root / Path(rel).parent / "__init__.py").write_text("", encoding="utf-8")
                if str(Path(tfile).parent) != ".":
                    (root / Path(tfile).parent / "__init__.py").write_text("", encoding="utf-8")

            finding = {
                "file_path": rel,
                "line": int(case["line"]),
                "rule_id": str(case["rule"]),
                "severity": "warning",
                "message": f"Flagged {case['rule']}",
                "snippet": "",
            }
            rep = pipeline.repair_finding(
                root,
                finding,
                run_tests=bool(tfile),
            )

            # Verify original repo file was NEVER touched
            orig_untouched = rep.original_untouched
            if (root / rel).is_file():
                orig_untouched = orig_untouched and ((root / rel).read_text(encoding="utf-8") == case["source"])

            expect = str(case["expect_action"])
            patched_files = {rel: rep.proposed_text if rep.proposed_text is not None else str(case["source"])}
            oracle_ok = None
            oracle_err = ""
            ut_ok = None
            ut_msg = ""

            if expect == "fix":
                counts["fixable_total"] += 1
                if orig_untouched:
                    counts["original_untouched"] += 1
                if rep.status in ("VERIFIED_FIX", "SUGGESTION_ONLY") and rep.proposed_text is not None:
                    counts["fixable_verified"] += 1
                    oracle_ok, oracle_err = _run_python_oracle(case, patched_files)
                    ut_ok, ut_msg = _run_unit_test(case, patched_files)
                    if oracle_ok and (ut_ok in (True, None)):
                        counts["fixable_correct"] += 1
                    else:
                        counts["fixable_regressions"] += 1
                    if tfile:
                        counts["unit_test_total"] += 1
                        if ut_ok:
                            counts["unit_test_passed"] += 1
                else:
                    counts["fixable_missed"] += 1
            else:
                counts["abstain_total"] += 1
                # Acceptable safe outcomes: ABSTAINED / UNFIXABLE / REJECTED (never VERIFIED_FIX!)
                safe_abstain = rep.status in ("ABSTAINED", "UNFIXABLE", "REJECTED") and rep.proposed_text is None
                if safe_abstain and orig_untouched:
                    counts["abstain_correct"] += 1
                else:
                    counts["abstain_false_fix"] += 1

            records.append({
                "name": case["name"],
                "category": case["category"],
                "language": case["language"],
                "rule": case["rule"],
                "expect_action": expect,
                "status": rep.status,
                "requires_human_approval": rep.requires_human_approval,
                "original_untouched": orig_untouched,
                "oracle_ok": oracle_ok,
                "oracle_err": oracle_err,
                "unit_test_ok": ut_ok,
                "unit_test_msg": ut_msg,
                "notes": rep.notes,
            })

    adv = _run_adversarial_verifier_checks()
    fix_tot = max(1, counts["fixable_total"])
    abs_tot = max(1, counts["abstain_total"])
    summary = {
        "total_scenarios": len(REAL_WORLD_REPAIR_CASES),
        "fixable_total": counts["fixable_total"],
        "fixable_verified": counts["fixable_verified"],
        "fixable_correct": counts["fixable_correct"],
        "fixable_missed": counts["fixable_missed"],
        "fixable_regressions": counts["fixable_regressions"],
        "patch_correctness_rate": round(counts["fixable_correct"] / fix_tot, 4),
        "unit_test_total": counts["unit_test_total"],
        "unit_test_passed": counts["unit_test_passed"],
        "test_pass_rate": round(counts["unit_test_passed"] / max(1, counts["unit_test_total"]), 4),
        "regression_rate": round(counts["fixable_regressions"] / max(1, counts["fixable_verified"]), 4),
        "original_untouched_all": all(r["original_untouched"] for r in records),
        "abstain_total": counts["abstain_total"],
        "abstain_correct": counts["abstain_correct"],
        "abstain_false_fix": counts["abstain_false_fix"],
        "abstention_accuracy": round(counts["abstain_correct"] / abs_tot, 4),
        "adversarial_verifier_checks": adv,
        "all_adversarial_rejected": all(adv.values()),
    }
    payload = {"summary": summary, "cases": records}
    out_p = ROOT / args.out
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
