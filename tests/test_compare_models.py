"""The model-comparison harness (scripts/compare_models.py): same snapshot, same findings, honest accounting."""
import argparse
import importlib.util
import json
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "compare_models.py"
spec = importlib.util.spec_from_file_location("compare_models", SCRIPT)
cm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cm)

CODE = "def avg(xs, n):\n    return sum(xs) / n\n\ndef g(d):\n    return d['a'] + 1\n"


def _repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text(CODE)
    return repo


def test_rules_only_baseline_and_outputs(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    assert cm.main([str(repo), "--out", str(out)]) == 0
    data = json.loads((out / "compare.json").read_text())
    base = data["summaries"][0]
    assert base["label"] == "rules-only" and base["model_asked"] == 0 and base["model_fix_rate_pct"] is None
    assert base["findings_before"] == data["meta"]["findings"] >= 1
    assert (out / "compare.md").read_text().count("Project tests were **not** run") == 1
    assert (out / "review-sheet.csv").exists()
    assert (repo / "a.py").read_text() == CODE                          # the original is never touched


def test_a_model_that_answers_garbage_is_counted_as_invalid_not_fixed(tmp_path, monkeypatch):
    snap = tmp_path / "snap"
    snap.mkdir()
    (snap / "a.py").write_text(CODE)

    class Garbage:
        name = "fake-garbage"

        def generate(self, prompt, max_tokens=768, temperature=0.2):
            return "this is not code"

    import codeghost_core.healing.local_model as lm
    monkeypatch.setattr(lm, "load_shared_model", lambda: Garbage())
    from codeghost_core.analysis.universal_scanner import scan_repository_all_files
    findings = [e.__dict__ for e in scan_repository_all_files(snap).errors if e.severity in ("error", "warning")]
    (tmp_path / "f.json").write_text(json.dumps(findings))
    ns = argparse.Namespace(findings=str(tmp_path / "f.json"), model=str(tmp_path / "x.gguf"), snapshot=str(snap), label="fake",
                            out=str(tmp_path / "o.json"), candidates=2, max_findings=50)
    assert cm.worker(ns) == 0
    run = json.loads((tmp_path / "o.json").read_text())
    s = cm.summarize(run, run)
    assert s["model_asked"] >= 1 and s["verified_model_fixes"] == 0
    assert s["model_fix_rate_pct"] == 0.0 and s["invalid_or_incomplete"] >= 1
    assert all(a["seconds"] >= 0 for a in run["attempts"])


def test_missing_model_file_is_refused(tmp_path):
    assert cm.main([str(_repo(tmp_path)), "--models", str(tmp_path / "nope.gguf"), "--out", str(tmp_path / "o")]) == 2


def test_summarize_separates_rule_fixes_from_model_fixes():
    mk = lambda src, outcome, secs=1.0: {"file_path": "a.py", "line": 1, "rule_id": "R", "source": src, "outcome": outcome,
                                           "seconds": secs, "candidates": 1, "verified": 1, "confidence": 0.5, "diff": ""}
    run = {"label": "m", "model": "m", "note": "", "findings_total": 10, "findings_fixed": 6, "load_seconds": 1, "total_seconds": 5, "files_changed": 2,
           "attempts": [mk("rule:x", "accepted", 0.0), mk("rule:x", "accepted", 0.0), mk("model:m", "accepted", 4.0), mk("model:m", "regression", 6.0),
                        mk("model:m", "invalid_answer", 2.0), mk("none", "manual_review", 0.0)]}
    base = dict(run, findings_fixed=4, label="rules-only", model=None)
    s = cm.summarize(run, base)
    assert (s["fix_rate_pct"], s["fixed_by_rules"], s["model_asked"], s["verified_model_fixes"]) == (60.0, 2, 3, 1)
    assert s["model_fix_rate_pct"] == 33.3 and s["regressions_caught"] == 1 and s["invalid_or_incomplete"] == 1
    assert s["avg_model_seconds_per_finding"] == 4.0 and s["extra_fixed_vs_rules_only"] == 2


def test_a_stopped_run_resumes_from_stored_answers_and_reports_generation_time(tmp_path, monkeypatch):
    snap = tmp_path / "snap"
    snap.mkdir()
    (snap / "a.py").write_text(CODE)
    calls = []

    class Slow:
        name = "fake-slow"

        def generate(self, prompt, max_tokens=768, temperature=0.2):
            calls.append(1)
            import time
            time.sleep(0.05)
            return "this is not code"

    import codeghost_core.healing.local_model as lm
    monkeypatch.setattr(lm, "load_shared_model", lambda: Slow())
    from codeghost_core.analysis.universal_scanner import scan_repository_all_files
    findings = [e.__dict__ for e in scan_repository_all_files(snap).errors if e.severity in ("error", "warning")]
    (tmp_path / "f.json").write_text(json.dumps(findings))

    def ns(budget):
        return argparse.Namespace(findings=str(tmp_path / "f.json"), model=str(tmp_path / "x.gguf"), snapshot=str(snap), label="fake",
                                  out=str(tmp_path / "o.json"), candidates=3, max_findings=50, budget_seconds=budget)

    # a budget that is already used up: the first new model call stops the run without recording anything as a failure
    assert cm.worker(ns(-1)) == 75 and not (tmp_path / "o.json").exists()
    assert cm.worker(ns(0)) == 0                                    # no budget: finishes
    first = json.loads((tmp_path / "o.json").read_text())
    n_calls = len(calls)
    (tmp_path / "o.json").unlink()
    assert cm.worker(ns(0)) == 0                                    # again: every answer is replayed from disk
    assert len(calls) == n_calls
    again = json.loads((tmp_path / "o.json").read_text())
    assert [a["outcome"] for a in again["attempts"]] == [a["outcome"] for a in first["attempts"]]
    assert all(a["seconds"] >= 0.04 for a in again["attempts"] if a["source"].startswith("model:"))      # stored generation time, not replay time
