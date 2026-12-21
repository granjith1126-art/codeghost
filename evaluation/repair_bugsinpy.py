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

    python -m evaluation.repair_bugsinpy --bugsinpy <datasets>/raw/soarsmu_BugsInPy --splits <datasets>/splits \\
        --work <scratch> --split dev [--bugs black/1 ...] [--limit N]

This RUNS each project's own test suite and setup script on this machine (needs network for pip/git). Held-out is run
once; tune only with --split dev.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parent.parent
HARNESS_VERSION = 1
CMD_TIMEOUT = 900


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


def _run(cmd, cwd: Path, env=None, timeout: int = CMD_TIMEOUT, shell: bool = False) -> Tuple[int, str]:
    try:
        p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, timeout=timeout, shell=shell)
        return p.returncode, (p.stdout + p.stderr).decode("utf-8", errors="replace")[-4000:]
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    except OSError as e:
        return 127, str(e)


# ------------------------------------------------------------------------------------------------ environment
def checkout(url: str, sha: str, dest: Path, cache: Path, fixed: str = "", tests_from_fixed: List[str] = ()) -> bool:
    """Buggy tree with the bug's test files taken from the fixed commit (what bugsinpy-checkout does)."""
    owner_repo = url.rstrip("/").split("github.com/")[-1].removesuffix(".git")
    g = cache / "git" / owner_repo.replace("/", "__")
    if not (g / "HEAD").exists():
        g.mkdir(parents=True, exist_ok=True)
        _run(["git", "init", "-q", "--bare"], g)
        _run(["git", "remote", "add", "origin", f"https://github.com/{owner_repo}"], g)
    full = []
    for c in [sha] + ([fixed] if fixed else []):
        if _run(["git", "cat-file", "-e", f"{c}^{{commit}}"], g)[0] != 0:
            if len(c) == 40:
                ok = _run(["git", "fetch", "-q", "--depth", "1", "origin", c], g, timeout=1800)[0] == 0
            else:                                       # BugsInPy gives some commits as short SHAs: resolve them first
                ok = _run(["git", "fetch", "-q", "--filter=blob:none", "origin",
                           "+refs/heads/*:refs/remotes/origin/*"], g, timeout=3600)[0] == 0
            if not ok or _run(["git", "cat-file", "-e", f"{c}^{{commit}}"], g)[0] != 0:
                return False
        full.append(subprocess.run(["git", "rev-parse", f"{c}^{{commit}}"], cwd=g, capture_output=True,
                                   text=True).stdout.strip())
    sha, fixed = full[0], (full[1] if fixed else fixed)
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    arch = subprocess.run(["git", "archive", "--format=tar", sha], cwd=g, capture_output=True)
    if arch.returncode != 0:
        return False
    subprocess.run(["tar", "-xf", "-", "-C", str(dest)], input=arch.stdout, check=True)
    for t in tests_from_fixed:
        blob = subprocess.run(["git", "show", f"{fixed}:{t}"], cwd=g, capture_output=True)
        if blob.returncode == 0:
            (dest / t).parent.mkdir(parents=True, exist_ok=True)
            (dest / t).write_bytes(blob.stdout)
    _run(["git", "init", "-q"], dest)                          # a local repo so patches apply with git apply
    _run(["git", "-c", "user.email=b@b", "-c", "user.name=b", "add", "-A", "-f"], dest)   # -f: committed files a .gitignore matches
    _run(["git", "-c", "user.email=b@b", "-c", "user.name=b", "commit", "-q", "-m", "buggy"], dest)
    return True


TOOLCHAIN: Optional[Path] = None    # --toolchain: an older gcc (conda-forge gcc=9) for C extensions that fail with -Werror on gcc 13
PYTHONS: Optional[Path] = None      # --pythons: folder with py3.6/, py3.7/ ... for versions uv cannot download


def make_env(bug_dir: Path, repo: Path, venv: Path, py: str) -> Tuple[bool, str]:
    if venv.exists():
        shutil.rmtree(venv)
    ver = ".".join(py.split(".")[:2]) if py else "3.8"
    local = PYTHONS / f"py{ver}" / "bin" / "python" if PYTHONS else None
    rc, out = _run(["uv", "venv", "-q", "-p", str(local) if local and local.exists() else ver, str(venv)], repo, timeout=600)
    if rc != 0:
        return False, "venv: " + out[-300:]
    reqs = [ln.strip() for ln in _text(bug_dir / "requirements.txt").splitlines()]
    reqs = [r for r in reqs if r and not r.startswith(("-e", "#", "git+")) and "@ file:" not in r]
    req_f = venv / "reqs.txt"
    req_f.write_text("\n".join(reqs) + "\n")
    env = env_of(venv)
    _run(["uv", "pip", "install", "-q", "setuptools<70", "wheel", "pip"], repo, env, timeout=600)   # old setup.py needs pkg_resources
    if reqs:
        rc, out = _run(["uv", "pip", "install", "-q", "-r", str(req_f)], repo, env, timeout=1800)
        if rc != 0:                                          # one bad pin should not sink the rest
            for r in reqs:
                _run(["uv", "pip", "install", "-q", "--no-deps", r], repo, env, timeout=600)
    _run(["uv", "pip", "install", "-q", "--no-deps", "-e", "."], repo, env, timeout=900)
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
    text = re.sub(r"\bsetup\.py\s+install\b", "setup.py develop", text)
    text = re.sub(r"\b(pip3?\s+install)\s+(\.(?:\[[^\]]*\])?)(?=\s|$)", r"\1 -e \2", text)
    return text


def rebuild(bug_dir: Path, repo: Path, venv: Path, env: dict) -> Tuple[bool, str]:
    """Rebuild C/Cython extensions in place (the bug's setup.sh when it has one)."""
    setup = bug_dir / "setup.sh"
    cmd = ["bash", "-c", setup_script(_text(setup))] if setup.exists() and _text(setup).strip() else \
        [f"{venv}/bin/python", "setup.py", "build_ext", "--inplace", "--force"]
    rc, out = _run(cmd, repo, env, timeout=3600)
    return rc == 0, out


def env_of(venv: Path) -> dict:
    env = {**os.environ, "VIRTUAL_ENV": str(venv), "PATH": f"{venv}/bin:" + os.environ.get("PATH", "")}
    env.pop("PYTHONPATH", None)
    if TOOLCHAIN:
        env.update(CC=f"{TOOLCHAIN}/bin/gcc", CXX=f"{TOOLCHAIN}/bin/g++", CFLAGS=f"-I{TOOLCHAIN}/include",
                   LDSHARED=f"{TOOLCHAIN}/bin/gcc -pthread -shared")
    return env


# ------------------------------------------------------------------------------------------------ tests
def target_tests(bug_dir: Path) -> List[str]:
    return [ln.strip() for ln in _text(bug_dir / "run_test.sh").splitlines() if ln.strip() and not ln.startswith("#")]


def run_target(repo: Path, env: dict, cmds: List[str]) -> Tuple[bool, str]:
    log = []
    for c in cmds:
        rc, out = _run(c, repo, env, shell=True)
        log.append(f"$ {c}\n[{rc}] {out}")
        if rc != 0:
            return False, "\n".join(log)
    return True, "\n".join(log)


PIP_NAME = {"yaml": "pyyaml", "dateutil": "python-dateutil", "bs4": "beautifulsoup4", "PIL": "pillow",
            "sklearn": "scikit-learn", "cv2": "opencv-python", "attr": "attrs", "google.protobuf": "protobuf",
            "Crypto": "pycryptodome", "OpenSSL": "pyopenssl", "jwt": "pyjwt", "magic": "python-magic"}


def install_missing_imports(repo: Path, env: dict, cmds: List[str], rounds: int = 4) -> List[str]:
    """BugsInPy's requirements often miss test-only packages: install what the target tests fail to import.
    Same rule for every bug, recorded in the result; it never touches the repository's code."""
    added: List[str] = []
    for _ in range(rounds):
        _, log = run_target(repo, env, cmds)
        m = re.search(r"No module named '([\w.]+)'", log)
        if not m:
            break
        mod = m.group(1)
        top = mod.split(".")[0]
        if (repo / top).exists() or (repo / f"{top}.py").exists() or top in added:
            break                                          # the project's own module: a real failure, not the env
        name = PIP_NAME.get(mod, PIP_NAME.get(top, top))
        if _run(["uv", "pip", "install", "-q", name], repo, env, timeout=900)[0] != 0:
            break
        added.append(name)
    return added


def run_regression(repo: Path, env: dict, test_files: List[str], tag: str) -> Optional[Dict[str, str]]:
    """Outcome of every test in the bug's test files: nodeid -> passed/failed/error/skipped (None if not runnable)."""
    files = [f for f in test_files if (repo / f).exists()]
    if not files:
        return None
    xml = repo / f".cg-junit-{tag}.xml"
    _run([f"{env['VIRTUAL_ENV']}/bin/python", "-m", "pytest", "-q", "-p", "no:cacheprovider", "-x" if False else "-q",
          f"--junitxml={xml}", *files], repo, env)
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


def codeghost_patch(repo: Path, out: Path) -> Tuple[str, dict]:
    if out.exists():
        shutil.rmtree(out)
    rc, log = _run([sys.executable, str(ROOT / "codeghost.py"), "fix", str(repo), "--out", str(out), "--json",
                    "--no-model", "--no-folder", "--quiet"], ROOT, timeout=3600)
    summary = {}
    if (out / "summary.json").exists():
        summary = json.loads((out / "summary.json").read_text())
    patch = (out / "codeghost-fixes.patch").read_bytes().decode("utf-8", errors="replace") if (out / "codeghost-fixes.patch").exists() else ""
    return patch, {"exit_code": rc, **({"log_tail": log[-600:]} if rc not in (0, 10) else {}), **{k: summary.get(k) for k in ("status", "findings_before", "findings_fixed",
                                                                     "files_changed")}}


def score_bug(bugsinpy: Path, bug: str, work: Path, cache: Path) -> dict:
    proj, num = bug.split("/")
    bug_dir = bugsinpy / "projects" / proj / "bugs" / num
    info, pinfo = _info(bug_dir / "bug.info"), _info(bugsinpy / "projects" / proj / "project.info")
    res: dict = {"bug": bug, "python": info.get("python_version"), "buggy_commit": info.get("buggy_commit_id")}
    repo, venv = work / "repo", work / "venv"
    test_files = [t for t in info.get("test_file", "").split(";") if t]
    if not checkout(pinfo.get("github_url", ""), info.get("buggy_commit_id", ""), repo, cache,
                    info.get("fixed_commit_id", ""), test_files):
        return {**res, "outcome": "env_failed", "reason": "checkout"}
    ok, why = make_env(bug_dir, repo, venv, info.get("python_version", ""))
    if not ok:
        return {**res, "outcome": "env_failed", "reason": why}
    if why:
        res["env_note"] = why
    env = env_of(venv)
    cmds = target_tests(bug_dir)
    res["env_added_packages"] = install_missing_imports(repo, env, cmds)
    passed, log_b = run_target(repo, env, cmds)
    reg_buggy = run_regression(repo, env, test_files, "buggy")
    ref = _text(bug_dir / "bug_patch.txt")
    res["reference_files"] = sorted(patch_files_lines(ref))
    # reproduction with the human patch, applied in place (the project is installed in editable mode, so a copy of the
    # tree would still import the buggy code) and reversed afterwards
    (work / "ref.patch").write_bytes(ref.encode("utf-8"))
    ref_native = [f for f in patch_files_lines(ref) if f.endswith(NATIVE)]
    applied = _run(["git", "apply", "--whitespace=nowarn", str(work / "ref.patch")], repo)[0] == 0
    ref_pass, log_r = False, "reference patch does not apply"
    if applied and ref_native and not rebuild(bug_dir, repo, venv, env)[0]:
        log_r = "reference patch: native rebuild failed"
    elif applied:
        res["env_added_packages"] += install_missing_imports(repo, env, cmds)
        ref_pass, log_r = run_target(repo, env, cmds)
    if applied:
        if _run(["git", "apply", "-R", "--whitespace=nowarn", str(work / "ref.patch")], repo)[0] != 0:
            _run(["git", "checkout", "-q", "--", "."], repo)
        if ref_native:
            rebuild(bug_dir, repo, venv, env)
    if res["env_added_packages"]:              # a package added for the reference run changes the buggy run too
        passed, log_b = run_target(repo, env, cmds)
    res["reproduced"] = (not passed) and ref_pass
    if passed or not ref_pass:
        res["reproduction_log"] = (log_b if passed else log_r)[-1500:]
        res["reproduction_failure"] = "buggy_passes" if passed else "reference_fails"
    # CodeGhost (deterministic only)
    patch, meta = codeghost_patch(repo, work / "cg-out")
    res["codeghost"] = meta
    if not patch.strip():
        return {**res, "outcome": "abstained"}
    res["patch"] = describe_patch(patch, patch_files_lines(ref), ref)
    (work / "cg.patch").write_bytes(patch.encode("utf-8"))      # bytes: keep CRLF exactly
    if _run(["git", "apply", "--whitespace=nowarn", str(work / "cg.patch")], repo)[0] != 0:
        return {**res, "outcome": "patch_not_applicable"}
    py_files = [f for f in res["patch"]["files"] if f.endswith(".py")]
    compiled = not py_files or _run([f"{venv}/bin/python", "-m", "compileall", "-q", *py_files], repo)[0] == 0
    native = [f for f in res["patch"]["files"] if f.endswith(NATIVE)]
    if native and compiled:                   # a patched C/Cython file only counts once the extension is rebuilt with it
        ok, out = rebuild(bug_dir, repo, venv, env)
        res["patch"]["native_rebuild"] = "ok" if ok else "failed: " + out[-400:]
        compiled = ok
    res["patch"]["compiles"] = compiled
    t_pass, _ = run_target(repo, env, cmds)
    reg_after = run_regression(repo, env, test_files, "after")
    regressions = sorted(k for k, v in (reg_buggy or {}).items() if v == "passed" and (reg_after or {}).get(k) != "passed") \
        if reg_buggy is not None and reg_after is not None else None
    res["target_tests_pass"] = t_pass
    res["regressions"] = regressions
    if not compiled or regressions:
        res["outcome"] = "incorrect_breaks_tests"
    elif not res["reproduced"]:
        res["outcome"] = "patch_on_unreproduced_bug"
    elif t_pass:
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


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bugsinpy", type=Path, required=True)
    ap.add_argument("--splits", type=Path, required=True)
    ap.add_argument("--work", type=Path, required=True, help="scratch folder (clones, venvs)")
    ap.add_argument("--split", choices=["dev", "heldout"], default="dev")
    ap.add_argument("--bugs", nargs="*", help="dev only: these bugs")
    ap.add_argument("--limit", type=int)
    ap.add_argument("--keep", action="store_true", help="keep each bug's work folder (debugging)")
    ap.add_argument("--out", type=Path, default=ROOT / "reports" / "validation" / "repair_benchmark")
    ap.add_argument("--pythons", type=Path, help="folder holding py3.6/, py3.7/ interpreters (e.g. made with micromamba)")
    ap.add_argument("--toolchain", type=Path, help="folder of an older gcc (bin/gcc, include/) for C extensions")
    args = ap.parse_args(argv)
    global PYTHONS, TOOLCHAIN
    PYTHONS, TOOLCHAIN = args.pythons, args.toolchain
    if args.bugs and args.split == "heldout":
        ap.error("--bugs is for dev only")
    ids = [x for x in (args.splits / "bugsinpy" / f"{args.split}.txt").read_text().split() if x]
    if args.bugs and set(args.bugs) - set(ids):
        ap.error(f"not in the {args.split} list (held-out bugs can't be picked one by one): {sorted(set(args.bugs) - set(ids))}")
    bugs = args.bugs or sorted(ids, key=lambda b: (b.split("/")[0], int(b.split("/")[1])))
    if args.limit:
        bugs = bugs[:args.limit]
    args.out.mkdir(parents=True, exist_ok=True)
    state = args.out / f"bugsinpy-{args.split}.partial.jsonl"           # resumable
    done = {json.loads(ln)["bug"]: json.loads(ln) for ln in state.read_text().splitlines()} if state.exists() else {}
    head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    dirty = bool(subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain", "--untracked-files=no"],
                                capture_output=True, text=True).stdout.strip())
    stale = {r.get("codeghost_commit") for r in done.values()} - {head}
    if stale:
        ap.error(f"{state} was made with CodeGhost {sorted(stale)}, not {head}: move it away to start over")
    started = time.time()
    for n, bug in enumerate(bugs, 1):
        if bug in done:
            continue
        work = args.work / bug.replace("/", "_")
        t0 = time.time()
        try:
            row = score_bug(args.bugsinpy, bug, work, args.work)
        except Exception as e:                                         # noqa: BLE001 - recorded, never dropped
            row = {"bug": bug, "outcome": "harness_error", "reason": repr(e)[:300]}
        row["seconds"] = round(time.time() - t0, 1)
        row["codeghost_commit"], row["worktree_dirty"] = head, dirty
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)
        done[bug] = row
        with state.open("a") as fh:
            fh.write(json.dumps(row) + "\n")
        print(f"[bugsinpy] {n}/{len(bugs)} {bug} {row['outcome']} ({row['seconds']}s, total {time.time() - started:.0f}s)",
              file=sys.stderr, flush=True)
    rows = [done[b] for b in bugs if b in done]
    commit = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
    res = {"dataset": "BugsInPy (soarsmu/BugsInPy)", "split": args.split, "harness_version": HARNESS_VERSION,
           "repair": "CodeGhost deterministic rules only (--no-model); no AI repairs were run", **summarise(rows),
           "rows": rows,
           "meta": {"codeghost_commit": commit, "split_list_sha256": hashlib.sha256(
               (args.splits / "bugsinpy" / f"{args.split}.txt").read_bytes()).hexdigest(),
                    "command": "python -m evaluation.repair_bugsinpy " + " ".join(argv if argv is not None else sys.argv[1:])}}
    path = args.out / f"bugsinpy-{args.split}.json"
    path.write_text(json.dumps(res, indent=1))
    print(json.dumps({k: v for k, v in res.items() if k != "rows"}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
