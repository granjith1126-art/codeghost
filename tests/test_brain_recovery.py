"""What is left after a crash. A crash can come at any moment, so the disk is photographed at every moment that matters during one
run; each photograph is what a killed process would leave. From every one of them the request has to reach the same result."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
from functools import partial
from pathlib import Path

import pytest

from codeghost_core import brain, files, pipeline, pr_publish
from codeghost_core.brain import task as task_module
from codeghost_core.brain.planner import plan
from codeghost_core.brain.task import PUBLISH, WRITE_FOLDER, Task
from codeghost_core.pipeline import Job, PipelineError, permissions_for, resume_request, start_request
from tests.test_brain import FULL, _outcome, _snapshot, _stop_after, _write, project, temp_root  # noqa: F401 - fixtures


class Camera:
    """Copies the output folder, the temporary folder and the person's folder at the moments a crash is simulated for."""

    def __init__(self, tmp_path, *folders):
        self.album, self.folders, self.shots = tmp_path / "album", folders, []

    def shoot(self, label):
        spot = self.album / str(len(self.shots))
        for f in self.folders:
            if f.exists():
                shutil.copytree(f, spot / f.name, symlinks=True)
        self.shots.append((label, spot))

    def restore(self, spot):
        for f in self.folders:
            brain.remove_tree(f) if f.exists() else None
            if (spot / f.name).exists():
                shutil.copytree(spot / f.name, f, symlinks=True)
            else:
                f.mkdir()

    def watch(self, monkeypatch, steps):
        """Before and after the work of each step, and around every write of the record and of the saved data."""
        for name in steps:
            real = getattr(pipeline, f"step_{name}")

            def step(job, name=name, real=real):
                self.shoot(f"{name}: about to start")
                evidence = real(job)
                self.shoot(f"{name}: work done, nothing recorded")
                return evidence
            monkeypatch.setattr(pipeline, f"step_{name}", step)
        real_save = Job.save

        def save(job):
            real_save(job)
            self.shoot("data saved, record not updated")
        monkeypatch.setattr(Job, "save", save)
        real_task_save = Task.save

        def task_save(task, folder):
            real_task_save(task, folder)
            self.shoot(f"record says {task.status}: {[s.name for s in task.plan if s.status == 'running']}")
        monkeypatch.setattr(Task, "save", task_save)
        real_replace = files.replace_file

        def replace(path, data):
            half = path.with_name(f".{path.name}.codeghost-new")
            half.write_bytes(data[: len(data) // 2])
            self.shoot(f"{path.name}: half written")
            real_replace(path, data)
        monkeypatch.setattr(pipeline, "replace_file", replace)
        monkeypatch.setattr(task_module, "replace_file", replace)


def test_a_crash_at_any_moment_leads_to_the_same_result(project, tmp_path, temp_root):  # noqa: F811
    allowed, out, steps = permissions_for(FULL), tmp_path / "out", plan("fix", FULL)
    camera = Camera(tmp_path, project, out, temp_root)
    with pytest.MonkeyPatch.context() as mp:
        camera.watch(mp, steps)
        start_request("fix", str(project), str(out), options=FULL, permissions=allowed, keep_when_stopped=True)
    want = _outcome(out, project)
    assert len(camera.shots) > 6 * len(steps)
    if not os.environ.get("CODEGHOST_ALL_CRASHES"):              # all of them take minutes; these are the ones that differ from a normal stop
        camera.shots = [s for s in camera.shots if s[0].endswith((".py: half written", "nothing recorded", "record not updated"))]
    originals = {}
    for label, spot in camera.shots:
        camera.restore(spot)
        if not (out / "task.json").is_file() or Task.load(out).status == "done":
            continue                                             # nothing recorded yet, or finished: nothing to continue
        before = _snapshot(project)
        originals = originals or before
        for rel, data in originals.items():                      # the person's files are whole at every moment: the old text or the fixed one
            assert before[rel] in (data, want["folder"][rel]), (label, rel)
        resume_request(str(out), permissions=allowed)
        got = _outcome(out, project)
        assert got == want, label
        assert not list(temp_root.iterdir()), label


def test_a_half_written_file_is_never_seen(tmp_path, monkeypatch):
    path = tmp_path / "f.py"
    path.write_bytes(b"old")
    path.chmod(0o755)
    monkeypatch.setattr(files.os, "replace", lambda a, b: (_ for _ in ()).throw(KeyboardInterrupt))
    with pytest.raises(KeyboardInterrupt):
        files.replace_file(path, b"new")
    assert path.read_bytes() == b"old" and os.listdir(tmp_path) == ["f.py"]
    monkeypatch.undo()
    files.replace_file(path, b"new")
    assert path.read_bytes() == b"new" and os.listdir(tmp_path) == ["f.py"] and (os.name == "nt" or path.stat().st_mode & 0o777 == 0o755)


def test_an_edit_after_the_crash_is_kept_and_reported(project, tmp_path, temp_root, monkeypatch):  # noqa: F811
    """The first file was written, the process died, and the person changed the second one before continuing."""
    out, done = tmp_path / "o", []
    real = pipeline.replace_file

    def crash_after_one(path, data):
        if done:
            raise KeyboardInterrupt
        done.append(path.name)
        real(path, data)
    monkeypatch.setattr(pipeline, "replace_file", crash_after_one)
    options = {"in_place": True, "use_model": False}
    with pytest.raises(KeyboardInterrupt):
        start_request("fix", str(project), str(out), options=options, permissions=[WRITE_FOLDER], keep_when_stopped=True)
    monkeypatch.setattr(pipeline, "replace_file", real)
    other = next(n for n in ("shop.py", "pinned.py") if n != done[0])
    (project / other).write_text("mine = 1\n")
    run = resume_request(str(out), permissions=[WRITE_FOLDER]).run
    assert (project / other).read_text() == "mine = 1\n" and not run.applied_in_place
    assert run.in_place_note.startswith("Only part of the fixes") and done[0] in run.in_place_note and other in run.in_place_note


# ------------------------------------------------------------------------------------------- two runs at the same time
def test_two_runs_never_work_on_one_request(project, tmp_path, temp_root):  # noqa: F811
    out, tried = str(tmp_path / "o"), []

    def meanwhile(name):
        if name == "scan":
            for again in (lambda: resume_request(out), lambda: start_request("scan", str(project), out)):
                with pytest.raises(brain.BrainError, match="still working"):
                    again()
                tried.append(1)
    job = start_request("fix", str(project), out, options={"use_model": False}, keep_when_stopped=True, after_step=meanwhile)
    assert len(tried) == 2 and job.run.findings_fixed == 2 and not list(temp_root.iterdir())
    with pytest.raises(PipelineError, match="no stopped request"):
        resume_request(out)


# ------------------------------------------------------------------------------------------------- processes that die
RUNNER = """
import json, os, sys, tempfile
from functools import partial
from pathlib import Path
from codeghost_core import brain, pipeline, pr_publish
from tests.test_brain_recovery import FakeGitHub
target, out, temp, point, github, options, permissions, resume = json.loads(sys.argv[1])
tempfile.tempdir = temp
def die():
    os.kill(os.getpid(), 9) if os.name != "nt" else os._exit(9)
if github:
    api = FakeGitHub(github, die_at=point, die=die)
    pr_publish.publish_pull_request = partial(pr_publish.publish_pull_request, api=api)
if ":" in point:
    when, name = point.split(":")
    real = getattr(pipeline, "step_" + name)
    def step(job):
        if when == "before":
            die()
        result = real(job)
        die()
    setattr(pipeline, "step_" + name, step)
if point == "between files":
    real_replace = pipeline.replace_file
    def replace(path, data):
        real_replace(path, data)
        die()
    pipeline.replace_file = replace
if resume:
    pipeline.resume_request(out, permissions=permissions, token="t")
else:
    pipeline.start_request("fix", target, out, options=options, permissions=permissions, token="t", keep_when_stopped=True,
                           after_step=lambda name: die() if point == "after " + name else None)
"""


def _run(target, out, temp, point, options, permissions, github="", resume=False, env=None):
    args = json.dumps([str(target), str(out), str(temp), point, str(github), options, permissions, resume])
    root = str(Path(__file__).resolve().parents[1])
    return subprocess.run([sys.executable, "-c", RUNNER, args], cwd=root, env={**os.environ, "PYTHONPATH": root, **(env or {})}, capture_output=True, text=True)


@pytest.mark.parametrize("point", ["before:write_folder", "between files", "after:write_folder", "after:deliver"])
def test_a_killed_process_can_be_continued(project, tmp_path, temp_root, point):  # noqa: F811
    options = {"in_place": True, "use_model": False}
    start_request("fix", str(project), str(tmp_path / "out"), options=options, permissions=[WRITE_FOLDER])
    want = _outcome(tmp_path / "out", project)
    shutil.rmtree(tmp_path / "out")
    _write(project)
    p = _run(project, tmp_path / "out", temp_root, point, options, [WRITE_FOLDER])
    assert p.returncode in (-9, 9), p.stderr
    assert Task.load(tmp_path / "out").status == "running"                          # it had no chance to say that it stopped
    resume_request(str(tmp_path / "out"), permissions=[WRITE_FOLDER])
    assert _outcome(tmp_path / "out", project) == want and not list(temp_root.iterdir())


class FakeGitHub:
    """The part of GitHub that publishing talks to, kept in a file so that it survives the death of the process."""

    def __init__(self, folder, die_at="", die=lambda: None):
        self.folder, self.die_at, self.die = Path(folder), die_at, die

    @property
    def pulls(self):
        return json.loads((self.folder / "pulls.json").read_text())

    def __call__(self, method, path, token, body=None):
        bare = self.folder / "repo.git"
        if method == "POST" and path.endswith("/pulls"):
            if self.die_at == "branch pushed":
                self.die()
            pulls = self.pulls + [{"html_url": f"https://github.com/o/r/pull/{len(self.pulls) + 1}", "head": body["head"]}]
            (self.folder / "pulls.json").write_text(json.dumps(pulls))
            if self.die_at == "pull request open":
                self.die()
            return pulls[-1]
        if "/pulls?" in path:
            return [p for p in self.pulls if path.endswith("o:" + p["head"])]
        if "/branches/" in path:
            out = subprocess.run(["git", "-C", str(bare), "log", "-1", "--format=%s", path.split("/branches/")[1]], capture_output=True, text=True)
            if out.returncode:
                raise pr_publish.PublishError("404")
            return {"commit": {"commit": {"message": out.stdout}}}
        return {"default_branch": "main", "permissions": {"push": True}, "clone_url": str(bare)}

    def branches(self):
        out = subprocess.run(["git", "-C", str(self.folder / "repo.git"), "branch", "--format=%(refname:short)"], capture_output=True, text=True).stdout
        return sorted(out.split())


@pytest.fixture
def github(project, tmp_path, monkeypatch):  # noqa: F811
    folder = tmp_path / "github"
    folder.mkdir()
    subprocess.run(["git", "-C", str(project), "branch", "-M", "main"], check=True)
    subprocess.run(["git", "clone", "-q", "--bare", str(project), str(folder / "repo.git")], check=True)
    (folder / "pulls.json").write_text("[]")
    n = int(os.environ.get("GIT_CONFIG_COUNT") or 0)               # https://github.com/o/r is the folder above
    for key, value in ((f"GIT_CONFIG_KEY_{n}", f"url.{(folder / 'repo.git').as_posix()}.insteadOf"), (f"GIT_CONFIG_VALUE_{n}", "https://github.com/o/r"),
                       ("GIT_CONFIG_COUNT", str(n + 1))):
        monkeypatch.setenv(key, value)
    return FakeGitHub(folder)


PR = {"pr": True, "use_model": False}


@pytest.mark.parametrize("point, pulls_after, continues", [
    ("after report", 0, True), ("before:publish", 0, False), ("branch pushed", 0, False), ("pull request open", 1, False), ("after:publish", 1, False),
    ("after publish", 1, True)])
def test_killed_around_publishing_there_is_one_pull_request(project, tmp_path, temp_root, github, monkeypatch, point, pulls_after, continues):  # noqa: F811
    target, out = "https://github.com/o/r", tmp_path / "out"
    monkeypatch.setattr(pr_publish, "publish_pull_request", partial(pr_publish.publish_pull_request, api=github))
    p = _run(target, out, temp_root, point, PR, [PUBLISH], github=github.folder)
    assert p.returncode in (-9, 9), p.stderr
    assert len(github.pulls) == pulls_after
    files_before = {k: v for k, v in _snapshot(out).items() if k != "task.json"}
    if continues:                                                    # publishing had not begun, or was already recorded as finished
        resume_request(str(out), permissions=[PUBLISH], token="t")
        assert Task.load(out).status == "done"
    else:                                                            # it may have reached GitHub: never sent again by itself, however often asked
        for _ in range(2):
            with pytest.raises(brain.BrainError, match="may have reached GitHub"):
                resume_request(str(out), permissions=[PUBLISH], token="t")
        assert len(github.pulls) == pulls_after and {k: v for k, v in _snapshot(out).items() if k != "task.json"} == files_before
        # The person looked and gives the command again: the open pull request is found, or the missing one is opened.
        start_request("fix", target, str(out), options=PR, permissions=[PUBLISH], token="t")
    assert len(github.pulls) == 1 and github.branches() == ["codeghost/fixes", "main"]
    assert not list(temp_root.iterdir())


def test_data_saved_without_the_record_does_not_publish_again(project, tmp_path, temp_root, github, monkeypatch):  # noqa: F811
    """Killed between saving the step's data and updating the record: the data says that publishing had finished."""
    monkeypatch.setattr(pr_publish, "publish_pull_request", partial(pr_publish.publish_pull_request, api=github))
    out, camera = tmp_path / "out", Camera(tmp_path, tmp_path / "out", temp_root)
    with pytest.MonkeyPatch.context() as mp:
        real = Job.save

        def save(job):
            real(job)
            if "publish" in job.done:
                camera.shoot("published and saved")
        mp.setattr(Job, "save", save)
        start_request("fix", "https://github.com/o/r", str(out), options=PR, permissions=[PUBLISH], token="t", keep_when_stopped=True)
    camera.restore(camera.shots[0][1])
    assert Task.load(out).step("publish").status == "running"
    job = resume_request(str(out), permissions=[PUBLISH], token="t")
    assert len(github.pulls) == 1 and job.pull_request == github.pulls[0]["html_url"]


# ---------------------------------------------------------------------------------------------------------- the website
def test_the_website_continues_after_the_server_died(project, tmp_path, monkeypatch):  # noqa: F811
    pytest.importorskip("fastapi")
    monkeypatch.setenv("CODEGHOST_ALLOW_LOCAL", "1")
    monkeypatch.setenv("CODEGHOST_ALLOW_TEST_EXECUTION", "0")
    monkeypatch.setenv("CODEGHOST_MODEL_PATH", str(tmp_path / "none.gguf"))
    from codeghost_core.api.scan_service import ScanService

    def wait(ready):
        end = time.time() + 120
        while not ready():
            assert time.time() < end
            time.sleep(0.02)
        for thread in threading.enumerate():                      # the page says "done" a moment before the last record is written
            if thread.name.endswith(("(_run)", "(_heal)")):
                thread.join(120)
                assert not thread.is_alive()
    data, album = tmp_path / "web", Camera(tmp_path, tmp_path / "web")
    service = ScanService(data_dir=data)
    scan = service.start(str(project))
    wait(lambda: scan.status in ("done", "failed"))
    before = _snapshot(project)
    with pytest.MonkeyPatch.context() as mp:
        album.watch(mp, ["fix", "check"])
        service.start_heal(scan.id)
        wait(lambda: scan.heal["status"] != "running")
    want = scan.heal
    assert want["result_states"] == {"partially_verified": 2}
    for label, spot in album.shots:
        album.restore(spot)
        service = ScanService(data_dir=data)                                             # a new server reads what the old one left
        again = service.get(scan.id)
        assert again.status == "done", label
        service.start_heal(scan.id)
        wait(lambda: again.heal["status"] != "running")
        assert again.heal["status"] == want["status"] and again.heal["result_states"] == want["result_states"], label
        assert len(service.fix_list(scan.id)["fixes"]) == 2, label
    assert _snapshot(project) == before


def test_the_website_starts_over_after_too_many_crashes(project, tmp_path, monkeypatch):  # noqa: F811
    pytest.importorskip("fastapi")
    monkeypatch.setenv("CODEGHOST_ALLOW_LOCAL", "1")
    monkeypatch.setenv("CODEGHOST_ALLOW_TEST_EXECUTION", "0")
    from codeghost_core.api.scan_service import ScanService
    service = ScanService(data_dir=tmp_path / "web")
    scan = service.start(str(project))
    end = time.time() + 120
    while scan.status not in ("done", "failed") and time.time() < end:
        time.sleep(0.02)
    real = pipeline.step_check
    monkeypatch.setattr(pipeline, "step_check", lambda job: (_ for _ in ()).throw(MemoryError("no")))
    for _ in range(brain.MAX_TRIES):
        with pytest.raises(MemoryError):
            service._heal_steps(scan, 6, lambda m: None)
    monkeypatch.setattr(pipeline, "step_check", real)
    assert service._heal_steps(scan, 6, lambda m: None)["result_states"] == {"partially_verified": 2}


def test_the_temporary_folder_of_another_task_survives(project, tmp_path, temp_root):  # noqa: F811
    outs = [tmp_path / "a", tmp_path / "b"]
    for out in outs:
        with pytest.raises(KeyboardInterrupt):
            start_request("fix", str(project), str(out), options={"use_model": False}, keep_when_stopped=True, after_step=_stop_after("scan"))
    resume_request(str(outs[0]))
    assert [str(p) for p in Path(tempfile.gettempdir()).iterdir()] == [Task.load(outs[1]).workspace]
    assert resume_request(str(outs[1])).run.findings_fixed == 2


def test_runs_at_the_same_moment_can_write_the_same_shared_file(tmp_path):
    """Several runs that prepare the same project store the same record. They once took each other's temporary file away."""
    from concurrent.futures import ThreadPoolExecutor
    from codeghost_core.files import replace_file
    target, texts = tmp_path / "record.json", [bytes([65 + n]) * 5000 for n in range(8)]
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda n: replace_file(target, texts[n % 8], shared=True), range(200)))
    assert target.read_bytes() in texts and [p.name for p in tmp_path.iterdir()] == ["record.json"]


def test_a_shared_file_waits_until_the_others_are_done(tmp_path, monkeypatch):
    """Windows refuses to replace a file while another run does so. Six refusals in a row are normal when several runs meet."""
    from codeghost_core import files
    real, refused = os.replace, []

    def busy(src, dst):
        if len(refused) < 6:
            refused.append(1)
            raise PermissionError(5, "Access is denied")
        real(src, dst)
    monkeypatch.setattr(files.os, "replace", busy)
    monkeypatch.setattr(files.time, "sleep", lambda s: None)
    files.replace_file(tmp_path / "record.json", b"new", shared=True)
    assert (tmp_path / "record.json").read_bytes() == b"new" and [p.name for p in tmp_path.iterdir()] == ["record.json"]
