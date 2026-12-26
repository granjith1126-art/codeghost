"""The evidence for a repair, and running it again.

Every repair that the project's tests decided gets one folder, ``evidence/<name>/`` next to the other results:

* ``repair.json``: the source (commit and a checksum of every file), the model file, the container image, the exact packages and commands,
  every patch that was tried with its outcome, and the result of each test before and after;
* ``patch.diff``, and the changed files as they were ``before/`` and ``after/``;
* ``output-before.txt`` and ``output-after.txt``: what the test runs printed;
* ``questions/``: what the local model was asked and what it answered.

``replay`` needs only this folder and the repository. It prepares the same container again, runs the tests before and after the repair without
network, and compares test by test. No model takes part. The folder holds source code: it stays on this computer unless the person shares it.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from codeghost_core import closed
from codeghost_core.closed.container import SKIP
from codeghost_core.closed.environments import image_digest
from codeghost_core.gitsafe import git_env

FORMAT = 1
TOOL = {"pytest": "python", "npm": "npm", "maven": "mvn", "go": "go"}
MAX_SECONDS = 3600
_model_files: Dict[Tuple[str, int, int], str] = {}


@dataclass
class Run:
    """One test run, whichever part of CodeGhost started it."""
    passed: List[str] = field(default_factory=list)
    failed: List[str] = field(default_factory=list)
    counted: Tuple[int, int] = (0, 0)                   # npm names no tests
    output: str = ""
    done: Optional[closed.Finished] = None              # None: it ran on this computer, without a container

    @classmethod
    def of(cls, result) -> "Run":
        """From the repair loop's ``TestRun`` or the test gate's ``SuiteResult``."""
        failed = [f if isinstance(f, str) else f.test_id for f in result.failed]
        done = getattr(result, "done", None)
        return cls(sorted(result.passed), sorted(failed), tuple(getattr(result, "counted", (0, 0))),
                   done.output if done else getattr(result, "errors_output", ""), done)

    def to_dict(self) -> Dict:
        return {"passed": self.passed, "failed": self.failed, "counted": list(self.counted), "exit_code": self.done.code if self.done else None,
                "seconds": self.done.seconds if self.done else None}


def checksums(repo: Path) -> Dict[str, str]:
    """Every file of the source with its SHA-256. Links are named, not followed."""
    out = {}
    for path in sorted(Path(repo).rglob("*")):
        rel = path.relative_to(repo)
        if set(rel.parts) & SKIP or path.name == closed.container.REPORT:
            continue
        if path.is_symlink():
            out[rel.as_posix()] = "link"
        elif path.is_file():
            out[rel.as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return out


def about_codeghost() -> Dict:
    from importlib.metadata import PackageNotFoundError, version
    here = Path(__file__).resolve().parents[1]
    try:
        number = version("codeghost")
    except PackageNotFoundError:
        found = re.search(r'^version = "([^"]+)"', (here / "pyproject.toml").read_text(encoding="utf-8"), re.M) if (here / "pyproject.toml").is_file() else None
        number = found.group(1) if found else "unknown"
    commit = ""
    if (here / ".git").exists():
        p = subprocess.run(["git", "-C", str(here), "rev-parse", "HEAD"], capture_output=True, text=True, env=git_env(here))
        commit = p.stdout.strip() if p.returncode == 0 else ""
    return {"version": number, "commit": commit}


def about_model(model) -> Optional[Dict]:
    if model is None:
        return None
    path = getattr(model, "path", None)
    out = {"name": model.name, "settings": getattr(model, "settings", {})}
    if path and Path(path).is_file():
        st = Path(path).stat()
        key = (str(path), st.st_size, st.st_mtime_ns)
        if key not in _model_files:                          # a gigabyte: read it once per process
            h = hashlib.sha256()
            with open(path, "rb") as fh:
                for block in iter(lambda: fh.read(2 ** 20), b""):
                    h.update(block)
            _model_files[key] = h.hexdigest()
        out.update(file=Path(path).name, bytes=st.st_size, sha256=_model_files[key])
    return out


def about_container(done: Optional[closed.Finished]) -> Optional[Dict]:
    """What a second computer needs to run the same tests in the same way."""
    if done is None or done.environment is None:
        return None
    env = done.environment
    return {"kind": env.kind, "image": env.image, "image_digest": image_digest(env.image), "version": env.version, "packages": env.packages, "notes": env.notes,
            "downloads": env.downloads, "environment": env.key, "command": [TOOL[env.kind], *done.command[1:]], "timeout": done.timeout, "limits": done.limits, "docker": done.docker}


class Evidence:
    """Collects while a repair runs, and writes one folder when it is accepted."""

    def __init__(self, folder: Path, source: Optional[Dict] = None):
        self.folder, self.source = Path(folder), dict(source or {})
        self.count, self.said = 0, []
        self.written: List[str] = []
        self._sums: Dict[Path, Dict[str, str]] = {}

    def asked(self, question: str, answer: str, temperature: float) -> None:
        self.said.append((question, answer, temperature))

    def keep(self, name: str, repo: Path, before: Dict[str, str], after: Dict[str, str], patch: str, runs: Sequence[Run], model=None, **more) -> Path:
        """``runs``: before, after, and more runs of the repaired code. ``before`` and ``after`` are whole files that differ from ``repo``."""
        folder = self.folder / name
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir(parents=True)
        for part, files in (("before", before), ("after", after)):
            for rel, text in files.items():
                (folder / part / rel).parent.mkdir(parents=True, exist_ok=True)
                (folder / part / rel).write_bytes(text.encode("utf-8"))
        (folder / "patch.diff").write_bytes(patch.encode("utf-8"))
        for part, run in zip(("before", "after"), runs):
            (folder / f"output-{part}.txt").write_bytes(run.output.encode("utf-8"))
        for n, (question, answer, temperature) in enumerate(self.said, 1):
            (folder / "questions").mkdir(exist_ok=True)
            (folder / "questions" / f"{n:02}-question.txt").write_bytes(question.encode("utf-8"))
            (folder / "questions" / f"{n:02}-answer.txt").write_bytes(f"(temperature {temperature})\n{answer}".encode("utf-8"))
        first, last = runs[0], runs[1]
        changing = sorted({t for r in runs[2:] for t in set(r.passed) ^ set(last.passed)} | set(more.get("flaky", [])))
        repo = Path(repo)
        if repo not in self._sums:
            self._sums[repo] = checksums(repo)
        record = {"format": FORMAT, "codeghost": about_codeghost(), "source": {**self.source, "files": self._sums[repo]},
                  "files": {"before": sorted(before), "after": sorted(after)}, "model": about_model(model), "container": about_container(last.done),
                  "tests": {"before": first.to_dict(), "after": last.to_dict(), "not_the_same_twice": changing}, **more,
                  "sha256": _own_files(folder)}
        (folder / "repair.json").write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
        self.count += 1
        self.written.append(name)
        self.said = []
        return folder


def _own_files(folder: Path) -> Dict[str, str]:
    """Checksums of what lies next to repair.json. They show a file that was changed or lost, not a forger who also changes the record."""
    return {p.relative_to(folder).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(folder.rglob("*")) if p.is_file() and not p.is_symlink() and p.relative_to(folder).as_posix() != "repair.json"}


# ------------------------------------------------------------------------------------------------ replay
def _record(folder: Path) -> Dict:
    """The record, checked: the folder may come from somebody else, and nothing in it may lead out of the copy or choose another program."""
    record = json.loads((folder / "repair.json").read_text(encoding="utf-8"))
    if record.get("format") != FORMAT:
        raise ValueError("this evidence folder was written by another version of CodeGhost")
    box = record.get("container")
    if box is None:
        raise ValueError("these tests ran without a container, so there is nothing that could be repeated on another computer")
    for part in ("before", "after"):
        for rel in record["files"][part]:
            pure = PurePosixPath(rel)
            if pure.is_absolute() or ".." in pure.parts or "\\" in rel or ":" in rel or set(pure.parts) & SKIP or (folder / part / rel).is_symlink():
                raise ValueError(f"the record names a file outside the repository: {rel[:100]}")
    if box["kind"] not in TOOL or box["command"][0] != TOOL[box["kind"]] or not all(isinstance(c, str) for c in box["command"]):
        raise ValueError("the record names an unknown test command")
    if not 0 < int(box["timeout"]) <= MAX_SECONDS:
        raise ValueError("the record asks for an unreasonable time limit")
    then, now = record["sha256"], _own_files(folder)
    changed = [rel for rel in sorted({*then, *now}) if then.get(rel) != now.get(rel)]
    if changed:
        raise ValueError(f"changed since the repair: {', '.join(changed[:3])}")
    return record


def _copy(repo: Path, dest: Path, folder: Path, part: str, files: List[str]) -> None:
    from codeghost_core.healing.isolation import copy_without_escaping_links
    copy_without_escaping_links(repo, dest, ignore=shutil.ignore_patterns(".git", "__pycache__"))
    root = dest.resolve()
    for rel in files:
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if root not in target.resolve().parents:
            raise ValueError(f"{rel} leads out of the repository through a link")
        target.unlink(missing_ok=True)
        target.write_bytes((folder / part / rel).read_bytes())


def compare(then: Dict, now, skip: Sequence[str] = ()) -> List[str]:
    """Tests with another result than in the record. ``now`` is a ``SuiteResult``."""
    out = []
    if not now.ran or now.note.startswith("The test run did not finish"):
        return [now.note or "the tests did not run"]
    if not (then["passed"] or then["failed"]):                                    # npm: only totals are known
        if tuple(then["counted"]) != tuple(now.counted) or (then["exit_code"] == 0) != (now.code == 0):
            out.append(f"{then['counted'][0]} passed and {then['counted'][1]} failed then; {now.counted[0]} and {now.counted[1]} now")
        return out
    for test in then["passed"]:
        if test not in now.passed and test not in skip:
            out.append(f"{test}: passed then, {'fails' if test in now.failed else 'did not run'} now")
    for test in then["failed"]:
        if test in skip:
            continue
        if test.startswith("<"):                                                  # "<build>": the project did not even reach its tests
            if now.ok:
                out.append("the project could not be built then, and its tests pass now")
        elif test not in now.failed:
            out.append(f"{test}: failed then, {'passes' if test in now.passed else 'did not run'} now")
    return out


def replay(folder: Path, repo: Path, offline: bool = False, log: Callable[[str], None] = lambda m: None) -> Dict:
    """Run the recorded tests again and compare. EXECUTES the repository's code, in the closed container only.

    ``status``: same (every recorded test has the same result), different, or not_replayed (with the reason)."""
    from codeghost_core.healing.test_gate import Suite, run_suite
    folder, repo = Path(folder), Path(repo).resolve()
    out: Dict = {"evidence": str(folder), "status": "not_replayed", "reason": "", "conditions": [], "before": [], "after": []}
    try:
        record = _record(folder)
    except (OSError, ValueError, KeyError, TypeError, IndexError) as exc:
        out["reason"] = f"The evidence cannot be used: {exc}"
        return out
    why = closed.unavailable()
    if why:
        out["reason"] = why
        return out
    box, then, sums = record["container"], record["source"]["files"], checksums(repo)
    changed = [rel for rel in sorted({*then, *sums}) if then.get(rel) != sums.get(rel)]
    if changed:
        out["conditions"].append(f"{len(changed)} source file(s) are not the recorded ones: {', '.join(changed[:3])}")
    with tempfile.TemporaryDirectory(prefix="codeghost_replay_", ignore_cleanup_errors=True) as tmp:
        env = None
        for part in ("before", "after"):
            work = Path(tmp) / part
            try:
                _copy(repo, work, folder, part, record["files"][part])
            except (OSError, ValueError) as exc:
                out["reason"] = f"The evidence cannot be used: {exc}"
                return out
            if env is None:
                env = closed.prepare(box["kind"], work, log=log, offline=offline or None, same_as=box)
                if not env.ready:
                    out["reason"] = env.reason
                    return out
                out["conditions"] += _other_conditions(box, env)
            log(f"Running the tests {part} the repair in the closed container, without network")
            result = run_suite(work, Suite(box["kind"], box["command"]), int(box["timeout"]), "docker", log=log, environment=env)
            if not result.ran:
                out["reason"] = result.note
                return out
            out[part] = compare(record["tests"][part], result, record["tests"]["not_the_same_twice"])
            out[f"{part}_counts"] = [len(result.passed), len(result.failed)] if result.per_test else list(result.counted)
    out["status"] = "different" if out["before"] or out["after"] else "same"
    return out


def _other_conditions(box: Dict, env) -> List[str]:
    out = []
    digest = image_digest(env.image)
    if not box.get("image_digest") or digest != box["image_digest"]:
        out.append(f"the container image {env.image} is not certainly the recorded one")
    if sorted(env.packages) != sorted(box["packages"]):
        other = sorted(set(env.packages) ^ set(box["packages"]))
        out.append(f"other package versions: {', '.join(other[:4])}")
    known = {d["url"].rsplit("/", 1)[-1]: d["sha256"] for d in box["downloads"]}
    other = [name for d in env.downloads for name in [d["url"].rsplit("/", 1)[-1]] if known.get(name, d["sha256"]) != d["sha256"]]
    if other:
        out.append(f"downloaded packages with another checksum: {', '.join(sorted(other)[:4])}")
    return out


def source_of(folder: Path) -> Tuple[str, str]:
    """(where the repository came from, its commit), as far as the record knows. For showing and fetching; checked again by ``replay``."""
    try:
        source = json.loads((Path(folder) / "repair.json").read_text(encoding="utf-8"))["source"]
        target, commit = str(source.get("target", "")), str(source.get("commit", ""))
    except (OSError, ValueError, KeyError, AttributeError, TypeError):
        return "", ""
    return target, commit if re.fullmatch(r"[0-9a-f]{7,64}", commit) else ""


def attempts_of(attempts) -> List[Dict]:
    return [a if isinstance(a, dict) else asdict(a) for a in attempts]
