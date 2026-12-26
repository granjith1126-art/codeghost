"""The evidence folder of a repair, and replaying it. The parts that run tests need Docker with Linux containers."""
import json
import os
import shutil

import pytest

from codeghost_core import closed, evidence
from codeghost_core.cli import main
from codeghost_core.closed import environments
from codeghost_core.healing import local_model
from codeghost_core.healing.local_model import ScriptedModel
from codeghost_core.healing.test_gate import SuiteResult
from codeghost_core.pipeline import run_fix
from evaluation.planted_patches import write_project

docker = pytest.mark.skipif(bool(closed.unavailable()) and not os.environ.get("CODEGHOST_REQUIRE_DOCKER"), reason=closed.unavailable() or "-")
RIGHT = '''```python
def subtotal(lines):
    """Sum of price times quantity."""
    total = 0
    for price, quantity in lines:
        if quantity < 0:
            raise ValueError("negative quantity")
        total += price * quantity
    return total
```'''


def _repair(tmp_path, monkeypatch, **options):
    monkeypatch.setattr(local_model, "load_shared_model", lambda: ScriptedModel(["no idea", RIGHT]))
    repo = write_project(tmp_path / "cart", "python")
    return repo, run_fix(str(repo), out_dir=tmp_path / "out", run_tests=True, candidates=1, **options)


@pytest.fixture
def repaired(tmp_path, monkeypatch):
    """A repair in the container, with its own list of prepared packages, as on a computer that never saw the project."""
    monkeypatch.setenv("CODEGHOST_ENVIRONMENTS", str(tmp_path / "first-computer"))
    repo, run = _repair(tmp_path, monkeypatch, sandbox="docker")
    yield repo, tmp_path / "out" / "evidence" / "repair-001", run
    for place in ("first-computer", "second-computer"):
        monkeypatch.setenv("CODEGHOST_ENVIRONMENTS", str(tmp_path / place))
        for env in environments.prepared():
            environments._docker("volume", "rm", "-f", env.volume)


@docker
def test_a_repair_leaves_everything_that_is_needed_to_run_it_again(repaired):
    repo, folder, run = repaired
    record = json.loads((folder / "repair.json").read_text())
    assert run.outputs["evidence"] == str(folder.parent)
    assert record["source"]["files"]["shop/cart.py"] == evidence.checksums(repo)["shop/cart.py"] and str(repo) not in json.dumps(record["source"])
    assert [a["outcome"] for a in record["attempts"]] == ["invalid_answer", "accepted"] and record["model"]["name"] == "scripted"
    assert record["target"] in record["tests"]["before"]["failed"] and record["target"] in record["tests"]["after"]["passed"] and not record["tests"]["after"]["failed"]
    box = record["container"]
    assert "@sha256:" in box["image_digest"] and any(p.startswith("pytest==") for p in box["packages"]) and box["command"][:3] == ["python", "-m", "pytest"]
    assert box["docker"][box["docker"].index("--network") + 1] == "none"
    assert "price * quantity" in (folder / "patch.diff").read_text() and "price * quantity" not in (folder / "before/shop/cart.py").read_text()
    assert "350 == 800" in (folder / "output-before.txt").read_text() and (folder / "output-after.txt").read_text()
    assert "subtotal" in (folder / "questions/01-question.txt").read_text() and "no idea" in (folder / "questions/01-answer.txt").read_text()


@docker
def test_replay_gives_the_same_results_and_notices_when_not(repaired, tmp_path, monkeypatch, capsys):
    repo, folder, _ = repaired
    monkeypatch.setenv("CODEGHOST_ENVIRONMENTS", str(tmp_path / "second-computer"))
    assert "not on this computer" in evidence.replay(folder, repo, offline=True)["reason"]                       # nothing prepared there yet
    first = evidence.replay(folder, repo)
    assert first["status"] == "same" and first["conditions"] == [], first
    assert main(["replay", str(folder.parent), "--repo", str(repo), "--offline", "--quiet"]) == 0                  # prepared once, then offline
    assert "SAME" in capsys.readouterr().out
    after = folder / "after/shop/cart.py"
    after.write_text(after.read_text().replace("price * quantity", "price"))
    assert "changed since the repair: after/shop/cart.py" in evidence.replay(folder, repo, offline=True)["reason"]
    record = json.loads((folder / "repair.json").read_text())                                                    # also by someone who corrects the checksum
    (folder / "repair.json").write_text(json.dumps({**record, "sha256": evidence._own_files(folder)}))
    other = evidence.replay(folder, repo, offline=True)
    assert other["status"] == "different" and not other["before"] and "passed then, fails now" in other["after"][0]
    (repo / "conftest.py").write_text("# changed since\n")
    assert "1 source file(s) are not the recorded ones: conftest.py" in evidence.replay(folder, repo, offline=True)["conditions"][0]


@pytest.mark.parametrize("change", [
    lambda f: (f / "after/shop/cart.py").open("a").write("# only a comment\n"),
    lambda f: (f / "output-after.txt").write_text("all green"),
    lambda f: (f / "patch.diff").unlink(),
    lambda f: (f / "questions/99-answer.txt").write_text("new"),
])
def test_a_changed_evidence_folder_is_refused_before_anything_runs(tmp_path, monkeypatch, change):
    repo, _ = _repair(tmp_path, monkeypatch, sandbox="none")
    folder = tmp_path / "out/evidence/repair-001"
    record = json.loads((folder / "repair.json").read_text())
    record["container"] = {"kind": "pytest", "command": ["python", "-m", "pytest"], "timeout": 60, "packages": [], "downloads": []}
    (folder / "repair.json").write_text(json.dumps(record))
    assert evidence._record(folder)
    change(folder)
    monkeypatch.setattr(closed, "prepare", lambda *a, **k: pytest.fail("it went on"))
    assert "changed since the repair" in evidence.replay(folder, repo)["reason"]


def test_a_run_without_a_container_leaves_evidence_that_says_so(tmp_path, monkeypatch):
    repo, _ = _repair(tmp_path, monkeypatch, sandbox="none")
    folder = tmp_path / "out/evidence/repair-001"
    assert json.loads((folder / "repair.json").read_text())["container"] is None
    out = evidence.replay(folder, repo)
    assert out["status"] == "not_replayed" and "without a container" in out["reason"]


def test_a_second_run_does_not_mix_with_old_evidence(tmp_path, monkeypatch):
    _repair(tmp_path, monkeypatch, sandbox="none")
    monkeypatch.setattr(local_model, "load_shared_model", lambda: ScriptedModel([]))
    run = run_fix(str(tmp_path / "cart"), out_dir=tmp_path / "out", run_tests=True, sandbox="none")
    assert "evidence" not in run.outputs and not (tmp_path / "out/evidence").exists()


@pytest.mark.parametrize("change", [
    lambda r: r["files"]["after"].append("../../outside.py"),
    lambda r: r["files"]["before"].append("/etc/passwd"),
    lambda r: r["files"]["after"].append(".git/hooks/post-checkout"),
    lambda r: r["container"].update(command=["sh", "-c", "echo"]),
    lambda r: r["container"].update(kind="other"),
    lambda r: r["container"].update(timeout=10 ** 9),
    lambda r: r.update(format=99),
    lambda r: r.pop("container"),
])
def test_a_record_from_somebody_else_cannot_choose_a_program_or_a_file_outside(tmp_path, monkeypatch, change):
    repo, _ = _repair(tmp_path, monkeypatch, sandbox="none")
    folder = tmp_path / "out/evidence/repair-001"
    record = json.loads((folder / "repair.json").read_text())
    record["container"] = {"kind": "pytest", "command": ["python", "-m", "pytest"], "timeout": 60, "packages": [], "downloads": []}
    change(record)
    (folder / "repair.json").write_text(json.dumps(record))
    monkeypatch.setattr(closed, "prepare", lambda *a, **k: pytest.fail("it went on"))
    out = evidence.replay(folder, repo)
    assert out["status"] == "not_replayed" and "The evidence cannot be used" in out["reason"]


def test_another_image_or_a_strange_package_in_the_record_is_not_taken(tmp_path, monkeypatch):
    seen = {}
    monkeypatch.setattr(environments, "_recorded", lambda key: None)
    monkeypatch.setattr(environments, "_get_image", lambda env, offline, log: seen.update(image=env.image) or False)
    write_project(tmp_path / "r", "python")
    environments.prepare("pytest", tmp_path / "r", same_as={"image_digest": "evil/python@sha256:00", "packages": []})
    assert seen["image"].startswith("python:")
    environments.prepare("pytest", tmp_path / "r", same_as={"image_digest": "python@sha256:00", "packages": []})
    assert seen["image"] == "python@sha256:00"
    assert not environments._PINNED.match("x @ https://evil.example/x.whl") and not environments._PINNED.match("--index-url=https://x") and environments._PINNED.match("a.b-c==1.0+x")


def test_only_recorded_tests_are_compared():
    then = {"passed": ["t::a", "t::b"], "failed": ["t::c", "<build>"], "counted": [0, 0], "exit_code": 1}
    now = SuiteResult(ran=True, per_test=True, passed={"t::a", "t::new"}, failed={"t::c"})
    assert evidence.compare(then, now) == ["t::b: passed then, did not run now"] and evidence.compare(then, now, skip=["t::b"]) == []
    npm = {"passed": [], "failed": [], "counted": [12, 1], "exit_code": 1}
    assert evidence.compare(npm, SuiteResult(ran=True, counted=(12, 1), code=1)) == [] and evidence.compare(npm, SuiteResult(ran=True, counted=(13, 0), code=0))


def test_the_command_says_when_there_is_nothing_to_replay(tmp_path, monkeypatch, capsys):
    assert main(["replay", str(tmp_path)]) == 2
    _repair(tmp_path, monkeypatch, sandbox="none")
    assert main(["replay", str(tmp_path / "out/evidence")]) == 2 and "--repo" in capsys.readouterr().err
    shutil.rmtree(tmp_path / "out")
