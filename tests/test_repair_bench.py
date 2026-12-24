"""Offline checks of the repair-benchmark harness (no checkout, no tests run)."""
import json
import sys
import time
from pathlib import Path

import pytest

from evaluation import bench, bench_runtime, repair_bugsinpy as rb

PATCH = """diff --git a/pkg/mod.py b/pkg/mod.py
--- a/pkg/mod.py
+++ b/pkg/mod.py
@@ -10,3 +12,4 @@ def f():
     a = 1
-    b = 2
+    b = 3
+    c = 4
"""


def test_patch_lines_old_and_new_side():
    assert rb.patch_files_lines(PATCH) == {"pkg/mod.py": {10, 11, 12}}
    assert rb.patch_files_lines(PATCH, side="new") == {"pkg/mod.py": {12, 13, 14, 15}}


def test_describe_patch_locality():
    other = PATCH.replace("pkg/mod.py", "other.py")
    d = rb.describe_patch(PATCH + other, rb.patch_files_lines(PATCH), PATCH)
    assert d["files_shared_with_reference"] == ["pkg/mod.py"]
    assert d["unintended_files"] == ["other.py"]
    assert d["lines_shared_with_reference"] == 3
    assert not d["identical_to_reference"]
    assert rb.describe_patch(PATCH, rb.patch_files_lines(PATCH), PATCH)["identical_to_reference"]


def test_crlf_patch_bytes_survive(tmp_path: Path):
    crlf = PATCH.replace("\n", "\r\n")
    (tmp_path / "p").write_bytes(crlf.encode())
    assert (tmp_path / "p").read_bytes().decode() == crlf


def test_summary_counts_abstention_and_breakage():
    rows = [{"bug": "a/1", "outcome": "abstained"}, {"bug": "a/2", "outcome": "incorrect_breaks_tests", "reproduced": True,
             "patch": {"files_shared_with_reference": [], "unintended_files": ["x"], "identical_to_reference": False}},
            {"bug": "b/1", "outcome": "env_failed"}]
    s = rb.summarise(rows)
    assert s["abstention_rate"] == round(1 / 3, 4)
    assert s["patches_that_break_tests"] == 1 and s["patches_with_unintended_files"] == 1
    assert s["per_project"]["b"] == {"env_failed": 1}


def test_only_development_bugs_are_listed_and_the_choice_is_fixed():
    lists = json.loads(bench.BUG_LIST.read_text())
    for ds in bench.DATASETS:
        assert len(set(lists[ds])) == lists["sizes"]["baseline"] == 100
        assert not [b for b in lists[ds] if bench.is_held_out(ds, b)]
        assert bench.chosen("repeat")[ds] == lists[ds][:20]


def test_pick_takes_projects_in_turn_and_never_a_held_out_bug():
    ids = [f"big/{n}" for n in range(200)] + [f"small/{n}" for n in range(10)]
    got = bench.pick("bugsinpy", ids, 8)
    assert sum(b.startswith("small/") for b in got) == 4 and got == bench.pick("bugsinpy", ids[::-1], 8)
    assert not [b for b in bench.pick("bugsinpy", ids, 1000) if bench.is_held_out("bugsinpy", b)]


def test_held_out_bugs_cannot_be_run(tmp_path: Path):
    with pytest.raises(SystemExit):
        bench.main(["run", "--root", str(tmp_path), "--bugs", "heldout"])
    assert "heldout" not in json.loads(bench.BUG_LIST.read_text())


def test_benchmark_projects_do_not_see_tokens(tmp_path: Path, monkeypatch):
    for key in ("GITHUB_TOKEN", "GH_TOKEN", "AWS_SECRET_ACCESS_KEY", "SOME_API_KEY"):
        monkeypatch.setenv(key, "secret")
    env = rb.Setup(tmp_path, "2026-01-01").env(tmp_path / "w")
    assert "secret" not in env.values() and env["HOME"] == str(tmp_path / "w" / "home") and env["UV_EXCLUDE_NEWER"] == "2026-01-01"


@pytest.mark.skipif(sys.platform != "linux", reason="the benchmark runs on Linux")
def test_a_timeout_stops_everything_the_command_started(tmp_path: Path):
    assert bench_runtime.run("(sleep 3; touch late) & wait", tmp_path, timeout=1, shell=True) == (124, "timeout")
    time.sleep(2.5)
    assert not (tmp_path / "late").exists()


@pytest.mark.skipif(sys.platform != "linux", reason="the benchmark runs on Linux")
def test_offline_commands_have_no_network_but_reach_this_machine(tmp_path: Path):
    if not bench_runtime.can_run_offline(tmp_path):
        pytest.skip("needs permission to create a network namespace")
    code = ("import socket; a=socket.create_server(('127.0.0.1',0)); socket.create_connection(a.getsockname()); print('local')\n"
            "try: socket.create_connection(('192.0.2.1', 80), 2); print('network')\nexcept OSError as e: print(e.errno)")
    assert bench_runtime.run([sys.executable, "-c", code], tmp_path, offline=True) == (0, "local\n101\n")


def test_setup_scripts_install_in_place_and_respect_the_package_date():
    assert rb.setup_script("pip install numpy\r\npython setup.py install\npip3 install .[dev]\npython -mpip install -ve .\n") == (
        "uv pip install numpy\npython setup.py develop --no-deps\nuv pip install -e .[dev]\nuv pip install -ve .\n")


def test_a_failed_build_is_only_blamed_on_a_patch_that_causes_it():
    """The first repeat run called spacy/8 broken by CodeGhost, although it did not build without the patch either."""
    patch = {"on": True}
    switch = lambda on: patch.update(on=on)                                                  # noqa: E731
    assert rb.builds(lambda: (0, ""), switch) == (True, "ok") == rb.builds(lambda: (True, ""), switch)
    assert rb.builds(lambda: (1 if patch["on"] else 0, "e"), switch) == (False, "failed: e") and patch["on"]
    assert rb.builds(lambda: (False, "e"), switch)[0] and patch["on"]


def test_missing_packages_are_found_by_their_real_name(tmp_path: Path, monkeypatch):
    logs = iter(["No module named 'past'", "error: unrecognized arguments: --cov=x", "fixture 'mocker' not found", "1 failed"])
    installed = []
    monkeypatch.setattr(rb, "run_target", lambda *a, **k: (False, next(logs)))
    monkeypatch.setattr(rb, "_run", lambda cmd, *a, **k: (installed.append(cmd[-1]), (0, ""))[1])
    assert rb.install_missing_imports(tmp_path, {}, []) == installed == ["future", "pytest-cov", "pytest-mock"]


def test_tox_commands_run_pytest_directly(tmp_path: Path):
    (tmp_path / "run_test.sh").write_text("tox tests/test_a.py::test_x\npython -m unittest -q a.B\n")
    assert rb.target_tests(tmp_path) == ["pytest tests/test_a.py::test_x", "python -m unittest -q a.B"]


def test_a_test_that_breaks_only_once_is_not_a_regression():
    assert rb.confirmed({"a", "b"}, lambda: {"b", "c"}) == (["b"], ["a"])
    assert rb.confirmed(set(), lambda: pytest.fail("no second run needed")) == ([], [])


def _run_folder(path: Path, rows, **meta) -> Path:
    path.mkdir()
    (path / "rows.jsonl").write_text("".join(json.dumps({"dataset": "bugsinpy", **r}) + "\n" for r in rows))
    (path / "run.json").write_text(json.dumps({"run": path.name, **meta}))
    return path


def test_compare_reports_what_changed_and_ignores_time(tmp_path: Path):
    row = {"bug": "a/1", "outcome": "abstained", "reproduced": True, "seconds": 1}
    a = _run_folder(tmp_path / "a", [row, {**row, "bug": "a/2"}], codeghost_commit="x")
    same = _run_folder(tmp_path / "same", [{**row, "seconds": 9}, {**row, "bug": "a/2"}], codeghost_commit="x")
    other = _run_folder(tmp_path / "other", [row, {**row, "bug": "a/2", "patch": {"sha256": "p"}}], codeghost_commit="y")
    assert bench.compare(a, same)["identical"] == 2 and bench.main(["compare", str(a), str(same)]) == 0
    got = bench.compare(a, other)
    assert got["differences"] == [{"dataset": "bugsinpy", "bug": "a/2", "changed": {"patch": [None, "p"]}}]
    assert got["same_outcome"] == 2 and got["conditions_that_differ"] == ["codeghost_commit"]
    assert bench.main(["compare", str(a), str(other)]) == 1


def _setup_file(root: Path) -> None:
    (root / "tools" / "lib").mkdir(parents=True)
    (root / "setup.json").write_text(json.dumps({"pins_sha256": bench.sha256((bench.HERE / "pins.json").read_bytes()),
                                                 "tools_state": bench.tools_state(root)}))


def test_a_run_stops_when_a_build_changes_the_shared_tools(tmp_path: Path, monkeypatch):
    root, out = tmp_path / "root", tmp_path / "out"
    _setup_file(root)
    monkeypatch.setattr(bench, "chosen", lambda which: {"bugsinpy": [], "defects4j": ["A-1", "Time-22", "B-1"]})

    def score(setup_, bug, work):
        if bug == "Time-22":                               # its build copies JUnit into Ant's own folder
            (root / "tools" / "lib" / "junit.jar").write_text("x")
        return {"bug": bug, "outcome": "abstained", "reproduced": True}

    monkeypatch.setattr(bench, "SCORERS", {"defects4j": score})
    with pytest.raises(SystemExit, match="Time-22"):
        bench.run_bugs(root, "repeat", out, 1)
    assert [json.loads(ln)["bug"] for ln in (out / "rows.jsonl").read_text().splitlines()] == ["A-1"]
    with pytest.raises(SystemExit, match="changed since setup"):
        bench.run_bugs(root, "repeat", out, 1)


def test_a_run_records_its_conditions_resumes_and_refuses_another_experiment(tmp_path: Path, monkeypatch):
    root, out = tmp_path / "root", tmp_path / "out"
    root.mkdir()
    _setup_file(root)
    monkeypatch.setattr(bench, "chosen", lambda which: {"bugsinpy": ["a/1", "a/2"], "defects4j": ["B-1"]})
    seen = []

    def score(setup_, bug, work):
        seen.append(bug)
        if bug == "a/2":
            raise ValueError("boom")
        return {"bug": bug, "outcome": "abstained", "reproduced": True}

    monkeypatch.setattr(bench, "SCORERS", {"bugsinpy": score, "defects4j": score})
    bench.run_bugs(root, "repeat", out, 1, only=["a/1"])
    summary = bench.run_bugs(root, "repeat", out, 2)
    assert sorted(seen) == ["B-1", "a/1", "a/2"]                                        # a/1 was not run again
    assert summary["bugsinpy"]["outcomes"] == {"abstained": 1, "harness_error": 1}      # a crash is counted, not dropped
    meta = json.loads((out / "results.json").read_text())["meta"]
    assert meta["resumed"] == 1 and meta["model"].startswith("none") and len(meta["codeghost_commit"]) == 40
    monkeypatch.setattr(bench, "chosen", lambda which: {"bugsinpy": ["a/9"], "defects4j": []})
    with pytest.raises(SystemExit, match="bug_list_sha256"):
        bench.run_bugs(root, "repeat", out, 1)


def test_pins_are_complete():
    assert {lk.stem for lk in bench.HERE.glob("*.lock")} == {"gcc9", "java", "py3.6", "py3.7", "py3.8", "py3.12"}
    for lock in bench.HERE.glob("*.lock"):
        urls = [ln for ln in lock.read_text().splitlines() if ln.startswith("http")]
        assert urls and all(len(u.rsplit("#", 1)[-1]) == 32 for u in urls), lock.name      # every package has its checksum
    assert all(len(f["sha256"]) == 64 for f in bench.PINS["defects4j_files"].values())
