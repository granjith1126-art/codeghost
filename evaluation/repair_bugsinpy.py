"""Repair benchmark on BugsInPy: does CodeGhost's deterministic repair fix real Python bugs, abstain, or break things?

For each bug of a split (BugsInPy's own metadata: buggy commit, failing test commands, reference patch, pinned
requirements and Python version):

  1. Environment: the buggy commit is fetched from GitHub; a virtualenv with the bug's Python version and pinned
     requirements is built with uv. Failures here are recorded as `env_failed` (never dropped).
  2. Reproduction: the bug's test commands must FAIL on the buggy code and PASS with the reference (human) patch,
     otherwise the bug is `not_reproducible` and not scored for correctness.
  3. CodeGhost: `codeghost fix --no-model` (deterministic rules only, no AI) on the buggy tree. No patch is an abstention.
  4. A patch is applied and judged by tests, never by the scanner: the bug's failing tests (target) and every test in the
     bug's test files (regression, compared test by test with the buggy run).

Outcomes per bug: abstained | patch_not_applicable | incorrect_breaks_tests (regressions) | incorrect_bug_remains
(target still fails, no regression) | plausible (target passes, no regression). "Plausible" is not "correct": a patch is
called correct only if it is also semantically equivalent to the reference patch, which this harness checks only
as an exact-diff match (the rest needs a human review). Patch locality (files/lines shared with the reference patch) and
unintended changes (files the reference did not touch) are recorded for every patch.

Run it with `python -m evaluation.bench` (setup, run, compare). This RUNS each project's own setup script (with network, to
install packages) and test suite (without network) on this machine, in an environment without your tokens and keys.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import threading
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set, Tuple

from evaluation.bench_runtime import clean_env, run as _run

ROOT = Path(__file__).resolve().parent.parent
# 2: pinned tools and package date, tests run without network and secrets, a regression must fail twice
HARNESS_VERSION = 2


@dataclass
class Setup:
    """Where `python -m evaluation.bench setup` put things."""
    root: Path
    cutoff: str = ""                       # packages newer than this are ignored
    offline: bool = True                   # tests run without network
    ways: List[str] = field(default_factory=list)          # see bench_model.WAYS; empty: `codeghost fix --no-model`
    model: Optional[object] = None
    locks: Dict[str, threading.Lock] = field(default_factory=lambda: defaultdict(threading.Lock))

    def tool(self, name: str) -> Path:
        return self.root / "tools" / name

    def env(self, work: Path, path: List[str] = ()) -> Dict[str, str]:
        """HOME and temp files belong to one bug, so bugs can't affect each other."""
        (work / "tmp").mkdir(parents=True, exist_ok=True)
        env = clean_env(work / "home", [*path, str(self.tool("bin"))], self.cutoff)
        env.update(TMPDIR=str(work / "tmp"), UV_CACHE_DIR=str(self.root / "uv-cache"), UV_PYTHON_DOWNLOADS="never")
        return env


def _info(path: Path) -> Dict[str, str]:
    out = {}
    if path.exists():
        for m in re.finditer(r'(\w+)\s*=\s*"([^"]*)"', path.read_text(errors="replace")):
            out[m.group(1)] = m.group(2)
    return out


def _text(path: Path) -> str:
    raw = path.read_bytes() if path.exists() else b""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    return raw.decode("utf-8", errors="replace")


# ------------------------------------------------------------------------------------------------ environment
def checkout(url: str, sha: str, dest: Path, cache: Path, env: dict, fixed: str = "", tests_from_fixed: List[str] = ()) -> bool:
    """Buggy tree with the bug's test files taken from the fixed commit (what bugsinpy-checkout does)."""
    owner_repo = url.rstrip("/").split("github.com/")[-1].removesuffix(".git")
    g = cache / owner_repo.replace("/", "__")
    if not (g / "HEAD").exists():
        g.mkdir(parents=True, exist_ok=True)
        _run(["git", "init", "-q", "--bare"], g, env)
        _run(["git", "remote", "add", "origin", f"https://github.com/{owner_repo}"], g, env)
    full = []
    for c in [sha] + ([fixed] if fixed else []):
        if _run(["git", "cat-file", "-e", f"{c}^{{commit}}"], g, env)[0] != 0:
            if len(c) == 40:
                ok = _run(["git", "fetch", "-q", "--depth", "1", "origin", c], g, env, timeout=1800)[0] == 0
            else:                                       # BugsInPy gives some commits as short SHAs: resolve them first
                ok = _run(["git", "fetch", "-q", "--filter=blob:none", "origin",
                           "+refs/heads/*:refs/remotes/origin/*"], g, env, timeout=3600)[0] == 0
            if not ok or _run(["git", "cat-file", "-e", f"{c}^{{commit}}"], g, env)[0] != 0:
                return False
        full.append(subprocess.run(["git", "rev-parse", f"{c}^{{commit}}"], cwd=g, env=env, capture_output=True,
                                   text=True).stdout.strip())
    sha, fixed = full[0], (full[1] if fixed else fixed)
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    arch = subprocess.run(["git", "archive", "--format=tar", sha], cwd=g, env=env, capture_output=True)
    if arch.returncode != 0:
        return False
    subprocess.run(["tar", "-xf", "-", "-C", str(dest)], input=arch.stdout, check=True)
    for t in tests_from_fixed:
        blob = subprocess.run(["git", "show", f"{fixed}:{t}"], cwd=g, env=env, capture_output=True)
        if blob.returncode == 0:
            (dest / t).parent.mkdir(parents=True, exist_ok=True)
            (dest / t).write_bytes(blob.stdout)
    _run(["git", "init", "-q"], dest, env)                          # a local repo so patches apply with git apply
    _run(["git", "add", "-A", "-f"], dest, env)   # -f: committed files a .gitignore matches
    _run(["git", "commit", "-q", "--no-verify", "-m", "buggy"], dest, env)
    return True


def make_env(setup_: Setup, bug_dir: Path, repo: Path, venv: Path, py: str, env: dict) -> Tuple[bool, str]:
    if venv.exists():
        shutil.rmtree(venv)
    ver = ".".join(py.split(".")[:2]) if py else "3.8"
    rc, out = _run(["uv", "venv", "-q", "-p", str(setup_.tool(f"py{ver}") / "bin" / "python"), str(venv)], repo, env, timeout=600)
    if rc != 0:
        return False, "venv: " + out[-300:]
    reqs = [ln.strip() for ln in _text(bug_dir / "requirements.txt").splitlines()]
    reqs = [r for r in reqs if r and not r.startswith(("-e", "#", "git+")) and "@ file:" not in r]
    req_f = venv / "reqs.txt"
    req_f.write_text("\n".join(reqs) + "\n")
    _run(["uv", "pip", "install", "-q", "setuptools", "wheel", "pip"], repo, env, timeout=600)   # old setup.py needs pkg_resources
    # Exact versions are taken whatever their upload date says (some were uploaded again later). The rest, and what the list
    # forgot, comes from the time of the project.
    exact, exact_env = [r for r in reqs if "==" in r], {k: v for k, v in env.items() if k != "UV_CONFIG_FILE"}
    if exact and _run(["uv", "pip", "install", "-q", "--no-deps", *exact], repo, exact_env, timeout=1800)[0] != 0:
        for r in exact:                                      # one bad line should not sink the rest
            _run(["uv", "pip", "install", "-q", "--no-deps", r], repo, exact_env, timeout=600)
    if reqs:
        _run(["uv", "pip", "install", "-q", "-r", str(req_f)], repo, env, timeout=1800)
    if _run(["uv", "pip", "install", "-q", "--no-deps", "-e", "."], repo, env, timeout=900)[0] != 0 and (repo / "setup.py").exists():
        _run([f"{venv}/bin/python", "setup.py", "-q", "develop", "--no-deps"], repo, env, timeout=900)    # Python 3.6
    if _run([f"{venv}/bin/python", "-c", "import pytest"], repo, env)[0] != 0:
        _run(["uv", "pip", "install", "-q", "pytest<8"], repo, env, timeout=600)
    setup = bug_dir / "setup.sh"
    if setup.exists() and _text(setup).strip():
        rc, out = _run(["bash", "-c", setup_script(_text(setup))], repo, env, timeout=3600)
        if rc != 0:
            return True, "setup.sh failed: " + out[-600:]      # recorded; reproduction decides whether it mattered
    return True, ""


NATIVE = (".c", ".h", ".cpp", ".pyx", ".pxd", ".pxi")


def setup_script(text: str) -> str:
    """The bug's setup.sh, made to install the project in place: `setup.py install` / `pip install .` copy the package into
    site-packages, where it shadows the working tree, so neither the human fix nor a CodeGhost patch would be tested."""
    text = text.replace("\r", "")
    text = re.sub(r"\bsetup\.py\s+(install|develop)\b", "setup.py develop --no-deps", text)     # its own downloader ignores the date
    text = re.sub(r"\b(pip3?\s+install)\s+(\.(?:\[[^\]]*\])?)(?=\s|$)", r"\1 -e \2", text)
    return re.sub(r"\b(?:python3?\s+-m\s*)?pip3?\s+install\b", "uv pip install", text)       # uv honours the package date


def rebuild(bug_dir: Path, repo: Path, venv: Path, env: dict) -> Tuple[bool, str]:
    """Rebuild C/Cython extensions in place (the bug's setup.sh when it has one)."""
    setup = bug_dir / "setup.sh"
    cmd = ["bash", "-c", setup_script(_text(setup))] if setup.exists() and _text(setup).strip() else \
        [f"{venv}/bin/python", "setup.py", "build_ext", "--inplace", "--force"]
    rc, out = _run(cmd, repo, env, timeout=3600)
    return rc == 0, out


def env_of(setup_: Setup, work: Path, venv: Path) -> dict:
    env = setup_.env(work, [f"{venv}/bin"])
    gcc = setup_.tool("gcc9")               # C extensions of these old releases do not build with a current gcc
    env.pop("UV_EXCLUDE_NEWER", None)       # these projects use the older date in this file instead
    env.update(VIRTUAL_ENV=str(venv), UV_CONFIG_FILE=str(setup_.root / "uv-bugsinpy.toml"), CC=f"{gcc}/bin/gcc", CXX=f"{gcc}/bin/g++", CFLAGS=f"-I{gcc}/include",
               LDSHARED=f"{gcc}/bin/gcc -pthread -shared", LDFLAGS=f"-L{gcc}/lib -Wl,-rpath,{gcc}/lib",
               PKG_CONFIG_PATH=f"{gcc}/lib/pkgconfig",
               # Python files are compiled afresh in every run, and a project that turns warnings into errors would then stop here
               PYTEST_ADDOPTS="-W 'ignore:invalid escape sequence:DeprecationWarning'")
    return env


# ------------------------------------------------------------------------------------------------ tests
def target_tests(bug_dir: Path) -> List[str]:
    """The bug's test commands. ``tox X`` becomes ``pytest X``, which is what it runs: tox would build its own environments,
    from the network and with today's packages."""
    lines = [ln.strip() for ln in _text(bug_dir / "run_test.sh").splitlines() if ln.strip() and not ln.startswith("#")]
    return [re.sub(r"^tox\s+(?=tests?/)", "pytest ", ln) for ln in lines]


def run_target(repo: Path, env: dict, cmds: List[str], offline: bool = True) -> Tuple[bool, str]:
    log = []
    for c in cmds:
        rc, out = _run(c, repo, env, shell=True, offline=offline, tail=10**6)      # long: the error can be far above the end
        log.append(f"$ {c}\n[{rc}] {out}")
        if rc != 0:
            return False, "\n".join(log)
    return True, "\n".join(log)


PIP_NAME = {"yaml": "pyyaml", "dateutil": "python-dateutil", "bs4": "beautifulsoup4", "PIL": "pillow",
            "sklearn": "scikit-learn", "cv2": "opencv-python", "attr": "attrs", "google.protobuf": "protobuf",
            "Crypto": "pycryptodome", "OpenSSL": "pyopenssl", "jwt": "pyjwt", "magic": "python-magic", "pytest_cov": "pytest-cov", "pytest_mock": "pytest-mock",
            "past": "future"}


def install_missing_imports(repo: Path, env: dict, cmds: List[str], rounds: int = 15) -> List[str]:
    """BugsInPy's requirements often miss test-only packages: install what the target tests fail to import.
    Same rule for every bug, recorded in the result; it never touches the repository's code."""
    added: List[str] = []
    for _ in range(rounds):
        _, log = run_target(repo, env, cmds, offline=False)
        m = re.search(r"No module named '([\w.]+)'", log)
        plugin = "pytest_cov" if re.search(r"unrecognized arguments: .*--cov", log) else "pytest_mock" if "fixture 'mocker' not found" in log else ""
        if not m and not plugin:
            break
        mod = m.group(1) if m else plugin
        top = mod.split(".")[0]
        if (repo / top).exists() or (repo / f"{top}.py").exists() or top in added:
            break                                          # the project's own module: a real failure, not the env
        name = PIP_NAME.get(mod, PIP_NAME.get(top, top))
        if _run(["uv", "pip", "install", "-q", name], repo, env, timeout=900)[0] != 0:
            break
        added.append(name)
    return added


def run_regression(repo: Path, env: dict, test_files: List[str], tag: str, offline: bool = True) -> Optional[Dict[str, str]]:
    """Outcome of every test in the bug's test files: nodeid -> passed/failed/error/skipped (None if not runnable)."""
    files = [f for f in test_files if (repo / f).exists()]
    if not files:
        return None
    xml = repo / f".cg-junit-{tag}.xml"
    _run([f"{env['VIRTUAL_ENV']}/bin/python", "-m", "pytest", "-q", "-p", "no:cacheprovider", "-q",
          "--continue-on-collection-errors",                       # BugsInPy lists data files as test files too
          f"--junitxml={xml}", *files], repo, env, offline=offline)
    if not xml.exists():
        return None
    out: Dict[str, str] = {}
    for m in re.finditer(r'<testcase ([^>]*?)(/>|>(.*?)</testcase>)', xml.read_text(errors="replace"), re.S):
        attrs = dict(re.findall(r'(\w+)="([^"]*)"', m.group(1)))
        body = m.group(3) or ""
        st = "failed" if "<failure" in body else "error" if "<error" in body else "skipped" if "<skipped" in body else "passed"
        out[f"{attrs.get('classname', '')}::{attrs.get('name', '')}"] = st
    xml.unlink()
    return out


# ------------------------------------------------------------------------------------------------ patches
def patch_files_lines(patch: str, side: str = "old") -> Dict[str, Set[int]]:
    """File -> lines a unified diff touches, on the old side (the buggy tree for a buggy->fixed patch) or the new side."""
    out: Dict[str, Set[int]] = {}
    cur = None
    head, hunk = ("--- ", r"@@ -(\d+)(?:,(\d+))? ") if side == "old" else ("+++ ", r"@@ -\S+ \+(\d+)(?:,(\d+))? ")
    for ln in patch.splitlines():
        if ln.startswith(head):
            p = ln[4:].strip().split("\t")[0]
            cur = None if p == "/dev/null" else re.sub(r"^[ab]/", "", p)
            if cur:
                out.setdefault(cur, set())
        m = re.match(hunk, ln)
        if m and cur:
            start = int(m.group(1))
            n = int(m.group(2) or 1)
            out[cur] |= set(range(start, start + max(n, 1)))
    return out


def describe_patch(patch: str, rf: Dict[str, Set[int]], ref_text: str = "") -> dict:
    """Locality of a CodeGhost patch against the human fix (both measured on the buggy tree's line numbers)."""
    pf = patch_files_lines(patch)
    shared = set(pf) & set(rf)
    return {"sha256": hashlib.sha256(patch.encode()).hexdigest(), "files": sorted(pf),
            "lines_changed": sum(1 for ln in patch.splitlines() if ln[:1] in "+-" and not ln.startswith(("+++", "---"))),
            "files_shared_with_reference": sorted(shared),
            "lines_shared_with_reference": sum(len(pf[f] & rf[f]) for f in shared),
            "unintended_files": sorted(set(pf) - set(rf)),
            "identical_to_reference": bool(ref_text) and patch.strip() == ref_text.strip()}


def codeghost_patch(setup_: Setup, repo: Path, work: Path) -> Tuple[str, dict]:
    out = work / "cg-out"
    if out.exists():
        shutil.rmtree(out)
    env = {**setup_.env(work), "CODEGHOST_C_TIME_BUDGET_S": "0"}     # a time limit would make results depend on machine load
    rc, log = _run([str(setup_.tool("codeghost") / "bin" / "python"), str(ROOT / "codeghost.py"), "fix", str(repo), "--out", str(out),
                    "--json", "--no-model", "--no-folder", "--quiet"], ROOT, env, timeout=3600, offline=setup_.offline)
    summary = json.loads((out / "summary.json").read_text()) if (out / "summary.json").exists() else {}
    f = out / "codeghost-fixes.patch"
    patch = f.read_bytes().decode("utf-8", errors="replace") if f.exists() else ""
    return patch, {"exit_code": rc, **({"log_tail": log[-600:]} if rc not in (0, 10) else {}),
                   **{k: summary.get(k) for k in ("status", "findings_before", "findings_fixed", "files_changed")}}


def builds(build: Callable[[], Tuple[object, str]], switch: Callable[[bool], None]) -> Tuple[bool, str]:
    """Does the patched project still build? A build that fails without the patch too is not the patch's fault.
    ``build()`` returns (exit code 0 or True when it worked, output); ``switch(False)`` takes the patch out, ``switch(True)`` puts it back."""
    def works(result: object) -> bool:
        return result is True or (result is not False and result == 0)

    done, out = build()
    if works(done):
        return True, "ok"
    switch(False)
    without = works(build()[0])
    switch(True)
    return (False, "failed: " + out[-400:]) if without else (True, "not judged, fails without the patch too: " + out[-400:])


def confirmed(first: Set[str], again) -> Tuple[List[str], List[str]]:
    """(regressions, unstable tests). ``again()`` runs the tests once more and returns what is broken then; a test that breaks
    only once is unstable, not a regression."""
    if not first:
        return [], []
    second = again()
    return sorted(first & second), sorted(first - second)


def score_bug(setup_: Setup, bug: str, work: Path) -> dict:
    proj, num = bug.split("/")
    data = setup_.root / "BugsInPy" / "projects" / proj
    bug_dir = data / "bugs" / num
    info, pinfo = _info(bug_dir / "bug.info"), _info(data / "project.info")
    res: dict = {"bug": bug, "python": info.get("python_version"), "buggy_commit": info.get("buggy_commit_id")}
    repo, venv, offline = work / "repo", work / "venv", setup_.offline
    env = env_of(setup_, work, venv)
    test_files = [t for t in info.get("test_file", "").split(";") if t]
    with setup_.locks[proj]:                                  # bugs of one project share one download
        got = checkout(pinfo.get("github_url", ""), info.get("buggy_commit_id", ""), repo, setup_.root / "git", env,
                       info.get("fixed_commit_id", ""), test_files)
    if not got:
        return {**res, "outcome": "env_failed", "reason": "checkout"}
    ok, why = make_env(setup_, bug_dir, repo, venv, info.get("python_version", ""), env)
    if not ok:
        return {**res, "outcome": "env_failed", "reason": why}
    if why:
        res["env_note"] = why
    cmds = target_tests(bug_dir)
    res["env_added_packages"] = install_missing_imports(repo, env, cmds)
    passed, log_b = run_target(repo, env, cmds, offline)
    reg_buggy = run_regression(repo, env, test_files, "buggy", offline)
    ref = _text(bug_dir / "bug_patch.txt")
    res["reference_files"] = sorted(patch_files_lines(ref))
    # reproduction with the human patch, applied in place (the project is installed in editable mode, so a copy of the
    # tree would still import the buggy code) and reversed afterwards
    (work / "ref.patch").write_bytes(ref.encode("utf-8"))
    ref_native = [f for f in patch_files_lines(ref) if f.endswith(NATIVE)]
    applied = _run(["git", "apply", "--whitespace=nowarn", str(work / "ref.patch")], repo, env)[0] == 0
    late: List[str] = []
    ref_pass, log_r = False, "reference patch does not apply"
    if applied and ref_native and not rebuild(bug_dir, repo, venv, env)[0]:
        log_r = "reference patch: native rebuild failed"
    elif applied:
        late = install_missing_imports(repo, env, cmds)
        res["env_added_packages"] += late
        ref_pass, log_r = run_target(repo, env, cmds, offline)
    if applied:
        if _run(["git", "apply", "-R", "--whitespace=nowarn", str(work / "ref.patch")], repo, env)[0] != 0:
            _run(["git", "checkout", "-q", "--", "."], repo, env)
        if ref_native:
            rebuild(bug_dir, repo, venv, env)
    if late:                                   # a package added for the reference run changes the buggy runs too
        passed, log_b = run_target(repo, env, cmds, offline)
        reg_buggy = run_regression(repo, env, test_files, "buggy", offline)
    res["packages"] = [ln for ln in _run(["uv", "pip", "freeze", "--exclude-editable"], repo, env, tail=10**6)[1].splitlines() if "==" in ln]
    res["reproduced"] = (not passed) and ref_pass
    if passed or not ref_pass:
        res["reproduction_log"] = (log_b if passed else log_r)[-1500:]
        res["reproduction_failure"] = "buggy_passes" if passed else "reference_fails"
    if setup_.ways:
        from evaluation.bench_model import python_tests, repair_in_every_way
        if not res["reproduced"]:
            return {**res, "outcome": "not_reproduced"}
        return {**res, "outcome": "model_run", "ways": repair_in_every_way(repo, work, python_tests(repo, env, cmds, test_files, _run, offline), "python", setup_.ways, setup_.model)}
    # CodeGhost (deterministic only)
    patch, meta = codeghost_patch(setup_, repo, work)
    res["codeghost"] = meta
    if not patch.strip():
        return {**res, "outcome": "abstained" if meta["status"] else "codeghost_failed"}
    res["patch"] = describe_patch(patch, patch_files_lines(ref), ref)
    (work / "cg.patch").write_bytes(patch.encode("utf-8"))      # bytes: keep CRLF exactly
    if _run(["git", "apply", "--whitespace=nowarn", str(work / "cg.patch")], repo, env)[0] != 0:
        return {**res, "outcome": "patch_not_applicable"}
    def switch(on: bool) -> None:
        _run(["git", "apply", *([] if on else ["-R"]), "--whitespace=nowarn", str(work / "cg.patch")], repo, env)

    py_files = [f for f in res["patch"]["files"] if f.endswith(".py")]
    compiled, _ = builds(lambda: _run([f"{venv}/bin/python", "-m", "compileall", "-q", "-f", *py_files], repo, env), switch) if py_files else (True, "")
    native = [f for f in res["patch"]["files"] if f.endswith(NATIVE)]
    if native and compiled:                   # a patched C/Cython file only counts once the extension is rebuilt with it
        compiled, res["patch"]["native_rebuild"] = builds(lambda: rebuild(bug_dir, repo, venv, env), switch)
    res["patch"]["compiles"] = compiled
    res["target_tests_pass"], _ = run_target(repo, env, cmds, offline)

    def broken() -> Set[str]:
        after = run_regression(repo, env, test_files, "after", offline) or {}      # nothing runs any more: everything is broken
        return {k for k, v in (reg_buggy or {}).items() if v == "passed" and after.get(k) != "passed"}

    res["regression_tests"] = sum(v == "passed" for v in (reg_buggy or {}).values())
    res["regressions"], res["unstable_tests"] = confirmed(broken(), broken) if reg_buggy else ([], [])
    if not compiled or res["regressions"]:
        res["outcome"] = "incorrect_breaks_tests"
    elif not res["reproduced"]:
        res["outcome"] = "patch_on_unreproduced_bug"
    elif res["target_tests_pass"]:
        res["outcome"] = "plausible"
    else:
        res["outcome"] = "incorrect_bug_remains"
    return res


def summarise(rows: List[dict]) -> dict:
    out = Counter(r["outcome"] for r in rows)
    repro = [r for r in rows if r.get("reproduced")]
    patched = [r for r in rows if r.get("patch")]
    return {"bugs": len(rows), "outcomes": dict(out), "reproduced": len(repro),
            "on_reproduced_bugs": dict(Counter(r["outcome"] for r in repro)),
            "patches": len(patched),
            "patches_touching_a_reference_file": sum(1 for r in patched if r["patch"]["files_shared_with_reference"]),
            "patches_with_unintended_files": sum(1 for r in patched if r["patch"]["unintended_files"]),
            "patches_identical_to_reference": sum(1 for r in patched if r["patch"]["identical_to_reference"]),
            "patches_that_break_tests": out.get("incorrect_breaks_tests", 0),
            "abstention_rate": round(out.get("abstained", 0) / len(rows), 4) if rows else None,
            "per_project": {p: dict(Counter(r["outcome"] for r in rows if r["bug"].split("/")[0] == p))
                            for p in sorted({r["bug"].split("/")[0] for r in rows})}}
