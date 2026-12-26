"""Reproducible repair benchmark: one command to install it, one to run it, one to check that two runs agree.

    python -m evaluation.bench setup   --root /data/bench                 # pinned tools and both datasets (Linux x86-64, ~6 GB)
    python -m evaluation.bench run     --root /data/bench --bugs repeat   # 20 + 20 development bugs
    python -m evaluation.bench run     --root /data/bench --bugs baseline # 100 + 100 development bugs, includes the 40
    python -m evaluation.bench compare RUN_A RUN_B                        # every difference, exit 1 if there is one

Only development bugs can run here. The held-out lists are computed only to keep them out. A model is used only with `run --ways`.
WARNING: `run` executes other projects' build scripts and tests. Use a throwaway machine. They get no tokens or keys from your
environment and the tests get no network, but they can read what your user account can read.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import tarfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable, Dict, List, Optional

from evaluation import repair_bugsinpy, repair_defects4j
from evaluation.bench_runtime import can_run_offline, clean_env, run, stop_all
from evaluation.repair_bugsinpy import ROOT, Setup, summarise

HERE = Path(__file__).resolve().parent / "bench_env"
PINS = json.loads((HERE / "pins.json").read_text())
BUG_LIST = HERE / "dev-bugs.json"
OUT = ROOT / "reports" / "validation" / "repair_benchmark"
DATASETS = ("bugsinpy", "defects4j")
SCORERS: Dict[str, Callable] = {"bugsinpy": repair_bugsinpy.score_bug, "defects4j": repair_defects4j.score_bug}
SEED = "baseline-v1"
UNUSED = {"generation": ["evosuite-current.jar", "randoop-current.jar"], "runtime": ["evosuite-rt.jar"]}
# What has to be equal in two runs. Not compared: seconds, log text and findings that no patch came from.
COMPARED = ("outcome", "reproduced", "target_tests_pass", "regressions", "env_added_packages", "packages", "failing_before")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def say(text: str) -> None:
    print(f"[bench] {text}", file=sys.stderr, flush=True)


# ------------------------------------------------------------------------------------------------ which bugs
def is_held_out(dataset: str, bug: str) -> bool:
    return int(sha256(f"{dataset}:{bug}".encode()), 16) % 100 < 30


def all_bugs(root: Path) -> Dict[str, List[str]]:
    b = root / "BugsInPy" / "projects"
    d = root / "defects4j" / "framework" / "projects"
    return {"bugsinpy": sorted(f"{p.parents[2].name}/{p.parent.name}" for p in b.glob("*/bugs/*/bug.info")),
            "defects4j": sorted(f"{p.parent.name}-{ln.split(',')[0]}" for p in d.glob("*/active-bugs.csv")
                                for ln in p.read_text().splitlines()[1:] if ln)}


def list_hash(bugs: List[str]) -> str:
    return sha256(("\n".join(bugs) + "\n").encode())


def split_hashes(bugs: Dict[str, List[str]]) -> Dict[str, str]:
    return {f"{ds}-{part}": list_hash([b for b in ids if is_held_out(ds, b) == (part == "heldout")])
            for ds, ids in bugs.items() for part in ("dev", "heldout")}


def pick(dataset: str, ids: List[str], count: int) -> List[str]:
    """Development bugs in a fixed random order that takes one bug from each project in turn, so big projects don't dominate."""
    def rank(x: str) -> str:
        return sha256(f"{SEED}:{dataset}:{x}".encode())

    queues: Dict[str, List[str]] = {}
    for bug in sorted((b for b in ids if not is_held_out(dataset, b)), key=rank):
        queues.setdefault(bug.replace("/", "-").rsplit("-", 1)[0], []).append(bug)
    out: List[str] = []
    while len(out) < count and any(queues.values()):
        out += [queues[p].pop(0) for p in sorted(queues, key=rank) if queues[p]]
    return out[:count]


def chosen(which: str) -> Dict[str, List[str]]:
    lists = json.loads(BUG_LIST.read_text())
    return {ds: lists[ds][:lists["sizes"][which]] for ds in DATASETS}


# ------------------------------------------------------------------------------------------------ setup
def _must(cmd: List[str], cwd: Path, env: dict, timeout: int = 1800) -> str:
    rc, out = run(cmd, cwd, env, timeout=timeout)
    if rc != 0:
        raise SystemExit(f"[bench] failed ({rc}): {' '.join(map(str, cmd))[:300]}\n{out[-1500:]}")
    return out


def download(url: str, digest: str, dest: Path, env: dict) -> Path:
    if not dest.exists() or sha256(dest.read_bytes()) != digest:
        dest.parent.mkdir(parents=True, exist_ok=True)
        _must(["curl", "-sSfL", "--retry", "3", "-o", str(dest), url], dest.parent, env)
        got = sha256(dest.read_bytes())
        if got != digest:
            dest.unlink()
            raise SystemExit(f"[bench] {url} is not the pinned file: sha256 {got}, expected {digest}")
    return dest


def _clone(name: str, dest: Path, env: dict) -> None:
    pin = PINS["datasets"][name]
    if not (dest / ".git").exists():
        dest.mkdir(parents=True, exist_ok=True)
        _must(["git", "init", "-q"], dest, env)
    if run(["git", "rev-parse", "HEAD"], dest, env)[1].strip() != pin["commit"]:
        _must(["git", "fetch", "-q", "--depth", "1", pin["url"], pin["commit"]], dest, env)
        _must(["git", "checkout", "-q", "-f", pin["commit"]], dest, env)


def _install_defects4j(root: Path, env: dict) -> None:
    """What Defects4J's own init.sh does, from pinned files. Left out: EvoSuite and Randoop (they generate tests) and Major (mutation
    testing), none of which is used. Defects4J starts Ant through Major, so a stand-in calls the pinned Ant.

    JUnit is on Ant's own class path only while compiling, which the tests of old Commons Math and CLI need. While tests run it must
    not be there: those that use Hamcrest matchers then fail with a LinkageError on every version, which hides regressions. The two
    properties say it is there all the same, or old builds skip their tests or copy it in for every bug that runs after them.
    BENCH_ANT_JUNIT puts it there for a bug whose tests cannot start otherwise."""
    home, files = root / "defects4j", PINS["defects4j_files"]
    got = {n: root / "downloads" / n for n in files}
    if not (home / "project_repos" / "README").exists():
        _must(["unzip", "-q", "-o", str(got["defects4j-repos-v3.zip"]), "-d", str(root / "unpack")], root, env)
        for p in (root / "unpack" / "defects4j" / "project_repos").iterdir():
            shutil.move(str(p), str(home / "project_repos" / p.name))
        shutil.rmtree(root / "unpack")
    gradle = home / "framework" / "lib" / "build_systems" / "gradle"
    if not (gradle / "dists").exists():
        (gradle / "dists").mkdir(parents=True)
        _must(["unzip", "-q", "-o", str(got["defects4j-gradle-deps-v3.zip"]), "-d", str(gradle)], root, env)
        _must(["unzip", "-q", "-o", str(got["defects4j-gradle-dists-v3.zip"]), "-d", str(gradle / "dists")], root, env)
    shutil.copy(got["build-analyzer-0.0.1.jar"], home / "framework" / "lib" / "analyzer.jar")
    ant = home / "major" / "bin" / "ant"
    ant.parent.mkdir(parents=True, exist_ok=True)
    ant.write_text(f'''#!/bin/sh
export ANT_OPTS="-Djava.awt.headless=true $ANT_OPTS"
case " $* ${{BENCH_ANT_JUNIT:+compile}} " in
  *" compile "*|*" compile.tests "*) set -- -lib "{home}/framework/projects/lib/junit-4.12-hamcrest-1.3.jar" "$@" ;;
esac
exec "{root}/tools/java/bin/ant" -Djunit.ant=true -DJunit.present=true "$@"
''')
    ant.chmod(0o755)
    for part in ("generation", "runtime"):                 # Defects4J only checks that these files exist
        stand_in = home / "framework" / "lib" / "test_generation" / part
        stand_in.mkdir(parents=True, exist_ok=True)
        for name in UNUSED[part]:
            (stand_in / name).touch()


def setup(root: Path) -> dict:
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise SystemExit("[bench] the pinned tools are for Linux on x86-64")
    root.mkdir(parents=True, exist_ok=True)
    env = clean_env(root / "home", [f"{root}/tools/bin"], PINS["packages_not_newer_than"])
    env.update(MAMBA_ROOT_PREFIX=str(root / "mamba"), UV_CACHE_DIR=str(root / "uv-cache"))
    jobs: Dict[str, Callable] = {}
    for name, f in PINS["defects4j_files"].items():
        jobs[name] = lambda name=name, f=f: download(f["url"], f["sha256"], root / "downloads" / name, env)
    jobs["BugsInPy"] = lambda: _clone("bugsinpy", root / "BugsInPy", env)
    jobs["Defects4J"] = lambda: _clone("defects4j", root / "defects4j", env)

    def tools() -> None:
        mm = root / "tools" / "micromamba"
        if not mm.exists():
            tar = download(PINS["micromamba"]["url"], PINS["micromamba"]["sha256"], root / "downloads" / "micromamba.tar.bz2", env)
            mm.parent.mkdir(parents=True, exist_ok=True)
            with tarfile.open(tar) as t:
                mm.write_bytes(t.extractfile("bin/micromamba").read())
            mm.chmod(0o755)
        for lock in sorted(HERE.glob("*.lock")):
            stamp = root / "tools" / lock.stem / ".lock-sha256"
            if not stamp.exists() or stamp.read_text() != sha256(lock.read_bytes()):
                shutil.rmtree(stamp.parent, ignore_errors=True)
                _must([str(mm), "create", "-y", "-q", "--no-rc", "-p", str(stamp.parent), "--file", str(lock)], root, env)
                stamp.write_text(sha256(lock.read_bytes()))
                say(f"tool {lock.stem} ready")
        links = root / "tools" / "bin"                     # only these: the folder they come from also has a Perl without our modules
        links.mkdir(exist_ok=True)
        for prog in ("java", "javac", "jar", "javadoc", "svn", "uv"):
            (links / prog).unlink(missing_ok=True)
            (links / prog).symlink_to(root / "tools" / "java" / "bin" / prog)
        venv = root / "tools" / "codeghost"
        if not (venv / "bin" / "python").exists():
            _must(["uv", "venv", "-q", "-p", str(root / "tools" / "py3.12" / "bin" / "python"), str(venv)], root, env)
        _must(["uv", "pip", "install", "-q", "-p", str(venv / "bin" / "python"), "-r", str(ROOT / "requirements-cli.txt")], root, env)

    jobs["tools"] = tools
    with ThreadPoolExecutor(6) as pool:
        for name, done in {n: pool.submit(j) for n, j in jobs.items()}.items():
            done.result()
            say(f"{name} ready")
    missing = [p for p in PINS["perl_packages_apt"] if run(["dpkg", "-s", p], root, env)[0] != 0]
    if missing:                                            # Perl modules of the Defects4J command line; they don't affect results
        if os.geteuid() != 0:
            raise SystemExit("[bench] install these first: sudo apt-get install -y " + " ".join(missing))
        _must(["apt-get", "install", "-yq", *missing], root, {**env, "DEBIAN_FRONTEND": "noninteractive"})
    _install_defects4j(root, env)
    old = PINS["bugsinpy_packages"]
    (root / "uv-bugsinpy.toml").write_text(f'exclude-newer = "{old["not_newer_than"]}"\nexclude-newer-package = {{ '
                                           + ", ".join(f'{t} = "{old["build_tools_not_newer_than"]}"' for t in old["build_tools"]) + " }\n")
    return record(root, env)


def tools_state(root: Path) -> str:
    """Names and sizes of everything the bugs share. A project's build must not change it: the bugs after it would run differently."""
    names = []
    for top in (root / "tools", root / "defects4j" / "major"):
        for folder, dirs, files in os.walk(top):
            dirs[:] = [d for d in dirs if d not in ("__pycache__", "cache")]     # java/var/cache: the list of installed fonts
            names += [f"{os.path.relpath(p, root)} {os.lstat(p).st_size}" for p in (os.path.join(folder, f) for f in files)]
    return sha256("\n".join(sorted(names)).encode())


def record(root: Path, env: dict) -> dict:
    """Describe the installed benchmark, after checking that it is what the pins say. Written to <root>/setup.json."""
    bugs = all_bugs(root)
    if split_hashes(bugs) != PINS["split"]["sha256_of_lists"]:
        raise SystemExit(f"[bench] the bug lists differ from the pinned ones: {split_hashes(bugs)}")
    lists = json.loads(BUG_LIST.read_text())
    for ds in DATASETS:
        if pick(ds, bugs[ds], len(lists[ds])) != lists[ds]:
            raise SystemExit(f"[bench] {BUG_LIST.name} does not follow the selection rule for {ds}")
    cg = run(["uv", "pip", "freeze", "-p", str(root / "tools" / "codeghost" / "bin" / "python")], root, env)[1]
    out = {"pins_sha256": sha256((HERE / "pins.json").read_bytes()),
           "tools_state": tools_state(root),
           "tools": {lk.stem: sha256(lk.read_bytes()) for lk in sorted(HERE.glob("*.lock"))},
           "datasets": {ds: run(["git", "rev-parse", "HEAD"], root / d, env)[1].strip() for ds, d in (("bugsinpy", "BugsInPy"), ("defects4j", "defects4j"))},
           "packages_not_newer_than": PINS["packages_not_newer_than"], "codeghost_packages": [ln for ln in cg.splitlines() if "==" in ln],
           "perl_packages": run(["dpkg-query", "-W", "-f", "${Package}=${Version}\n", *PINS["perl_packages_apt"]], root, env)[1].split()}
    (root / "setup.json").write_text(json.dumps(out, indent=1) + "\n")
    return out


# ------------------------------------------------------------------------------------------------ running
def _git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True).stdout.strip()


def _memory_gb() -> Optional[int]:
    if not hasattr(os, "sysconf"):                         # Windows
        return None
    return round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30)


def run_bugs(root: Path, which: str, out: Path, jobs: int, name: str = "", only: Optional[List[str]] = None, keep: bool = False,
             ways: Optional[List[str]] = None, model_file: Optional[Path] = None, shard: str = "1/1") -> dict:
    if not (root / "setup.json").exists():
        raise SystemExit("[bench] run `python -m evaluation.bench setup` first")
    installed = json.loads((root / "setup.json").read_text())
    if installed["pins_sha256"] != sha256((HERE / "pins.json").read_bytes()):
        raise SystemExit("[bench] the pins changed since setup: run setup again")
    if installed.get("tools_state") != tools_state(root):
        raise SystemExit("[bench] the shared tools changed since setup: use a new --root")
    bugs = chosen(which)
    wanted = [(ds, b) for ds in DATASETS for b in bugs[ds] if not only or b in only]
    part, parts = map(int, shard.split("/"))
    wanted = wanted[part - 1::parts]
    offline = can_run_offline(root)
    if not offline:
        say("WARNING: this machine does not allow running tests without network (needs root or CAP_SYS_ADMIN); recorded in the run")
    model, about = None, "none (built-in rules only, --no-model)"
    if ways:
        from codeghost_core.evidence import about_model
        from codeghost_core.healing.local_model import LlamaCppModel, _LockedModel
        if model_file:
            model = _LockedModel(LlamaCppModel(model_file))
            about = about_model(model)
    s = Setup(root, PINS["packages_not_newer_than"], offline, ways or [], model)
    meta = {"run": name or out.name, "bugs": which, "codeghost_commit": _git("rev-parse", "HEAD"),
            "worktree_dirty": bool(_git("status", "--porcelain", "--untracked-files=no")), "model": about, "ways": ways or [], "shard": shard,
            "harness_version": repair_bugsinpy.HARNESS_VERSION, "split": "dev", "bug_list_sha256": {ds: list_hash(bugs[ds]) for ds in DATASETS},
            "setup": installed, "tests_have_network": not offline, "parallel_jobs": jobs,
            "machine": {"cpus": os.cpu_count(), "memory_gb": _memory_gb(),
                        "kernel": platform.release()}}
    out.mkdir(parents=True, exist_ok=True)
    rows_file, meta_file = out / "rows.jsonl", out / "run.json"
    if meta_file.exists():                                 # resuming: it must be the same experiment
        old = json.loads(meta_file.read_text())
        differs = [k for k in meta if old.get(k) != meta[k] and k not in ("run", "machine", "parallel_jobs")]
        if differs:
            raise SystemExit(f"[bench] {out} holds a run with a different {', '.join(differs)}: use another --out")
        meta = {**meta, "started": old["started"], "resumed": old.get("resumed", 0) + 1}
    else:
        meta["started"] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    meta_file.write_text(json.dumps(meta, indent=1) + "\n")
    rows = {(r["dataset"], r["bug"]): r for r in map(json.loads, rows_file.read_text().splitlines())} if rows_file.exists() else {}
    lock, spoiled = threading.Lock(), []

    def one(ds: str, bug: str) -> None:
        if spoiled:
            return
        work = root / "work" / out.name / bug.replace("/", "_")
        shutil.rmtree(work, ignore_errors=True)
        work.mkdir(parents=True)
        t0 = time.time()
        try:
            row = SCORERS[ds](s, bug, work)
        except Exception as e:                             # noqa: BLE001 - recorded, never dropped
            row = {"bug": bug, "outcome": "harness_error", "reason": repr(e)[:300]}
        row = {"dataset": ds, **row, "seconds": round(time.time() - t0, 1)}
        if not keep:
            shutil.rmtree(work, ignore_errors=True)
        if tools_state(root) != installed["tools_state"]:
            spoiled.append(bug)
            return
        with lock:
            rows[ds, bug] = row
            with rows_file.open("a") as fh:
                fh.write(json.dumps(row) + "\n")
            say(f"{sum(k in rows for k in wanted)}/{len(wanted)} {bug} {row['outcome']} ({row['seconds']:.0f}s)")

    with ThreadPoolExecutor(jobs) as pool:
        for f in [pool.submit(one, *k) for k in wanted if k not in rows]:
            f.result()
    if spoiled:
        raise SystemExit(f"[bench] stopped: a build changed the shared tools while these ran: {', '.join(spoiled)}. Use a new --root")
    return finish(out, meta, [rows[k] for k in wanted])


def finish(out: Path, meta: dict, rows: List[dict]) -> dict:
    meta["finished"] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    (out / "run.json").write_text(json.dumps(meta, indent=1) + "\n")
    summary = {ds: summarise([{**r, "bug": r["bug"].replace("-", "/", 1) if ds == "defects4j" else r["bug"]} for r in rows if r["dataset"] == ds])
               for ds in DATASETS}
    (out / "results.json").write_text(json.dumps({"meta": meta, "summary": summary, "rows": rows}, indent=1) + "\n")
    return summary


# ------------------------------------------------------------------------------------------------ comparing
def _facts(row: dict) -> dict:
    return {**{k: row.get(k) for k in COMPARED}, "patch": (row.get("patch") or {}).get("sha256")}


def compare(a: Path, b: Path) -> dict:
    """Differences between two runs, bug by bug, for the bugs both have."""
    ra, rb = ({(r["dataset"], r["bug"]): r for r in map(json.loads, (p / "rows.jsonl").read_text().splitlines())} for p in (a, b))
    both = sorted(set(ra) & set(rb))
    diffs = []
    for key in both:
        fa, fb = _facts(ra[key]), _facts(rb[key])
        changed = {k: [fa[k], fb[k]] for k in fa if fa[k] != fb[k]}
        if changed:
            diffs.append({"dataset": key[0], "bug": key[1], "changed": changed})
    ma, mb = (json.loads((p / "run.json").read_text()) for p in (a, b))
    for m in (ma, mb):                                     # contains file sizes that depend on where the root is
        m["setup"] = {k: v for k, v in m.get("setup", {}).items() if k != "tools_state"}
    return {"runs": [ma["run"], mb["run"]], "bugs_compared": len(both), "only_in_one_run": len(set(ra) ^ set(rb)), "identical": len(both) - len(diffs),
            "same_outcome": sum(ra[k]["outcome"] == rb[k]["outcome"] for k in both), "differences": diffs,
            "conditions_that_differ": [k for k in ("codeghost_commit", "setup", "model", "harness_version", "tests_have_network") if ma.get(k) != mb.get(k)]}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("setup")
    p.add_argument("--root", type=Path, required=True, help="folder for tools, datasets and scratch files (~6 GB, keep the path short)")
    p = sub.add_parser("run")
    p.add_argument("--root", type=Path, required=True)
    p.add_argument("--bugs", choices=["repeat", "baseline"], default="repeat")
    p.add_argument("--only", nargs="*", help="just these bugs of the list (debugging)")
    p.add_argument("--keep", action="store_true", help="keep each bug's scratch folder (debugging)")
    p.add_argument("--out", type=Path, help="default: reports/validation/repair_benchmark/<list>")
    p.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 1))
    p.add_argument("--ways", help="ask the local model instead of `fix --no-model`: a comma-separated list of rules, without, with, with-3 (see bench_model.py)")
    p.add_argument("--model", type=Path, help="with --ways: the model file")
    p.add_argument("--shard", default="1/1", help="only this part of the bugs, for example 2/20")
    p = sub.add_parser("compare")
    p.add_argument("a", type=Path)
    p.add_argument("b", type=Path)
    args = ap.parse_args(argv)
    if args.cmd == "setup":
        print(json.dumps(setup(args.root.resolve()), indent=1))
    elif args.cmd == "run":
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, stop_all)
        print(json.dumps(run_bugs(args.root.resolve(), args.bugs, (args.out or OUT / args.bugs).resolve(), args.jobs, only=args.only, keep=args.keep,
                                  ways=args.ways.split(",") if args.ways else None, model_file=args.model, shard=args.shard), indent=1))
    else:
        res = compare(args.a, args.b)
        print(json.dumps(res, indent=1))
        return 1 if res["differences"] or res["only_in_one_run"] else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
