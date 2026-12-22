"""Repository-level real-CVE benchmark for C/C++: scan the whole repository before and after each CVE fix.

For each CVEfixes C/C++ CVE (CWE ids from PrimeVul, see evaluation.cve_pairs), every C/C++ file of the repository is
scanned at the fix commit's parent (vulnerable) and at the fix commit (fixed), so cross-file sources, callers and macros
are visible, as they are when a user scans the project. Each CVE is scored at four levels:

    repository  a finding of a rule mapped to the CVE's CWE anywhere in the snapshot
    file        ... inside a file the fix modified
    function    ... inside a function the fix changed (the ground truth; PrimeVul-style P-C/P-V/P-B/P-R)
    CWE         the function level, per CWE

plus fix verification (the vulnerable function's finding disappears and no new finding appears in the modified files),
security findings per repository (alert volume), and a coarse reason for each function-level miss.

Before scoring, the snapshot is checked against the fix: each modified file must hash to the content recorded from the
commit diff (vulnerable and fixed side). CVEs that fail the check are reported, not silently dropped.

Scope rules (fixed before any held-out scan; nothing is excluded after seeing results):
  * C/C++ files only (.c .h .cc .cpp .cxx .hpp .hh .hxx), test folders included (as a user scan would).
  * A repository whose C/C++ source at the vulnerable commit is over 30 MB (the scanner's own limit for C data-flow
    analysis) is out of scope; it is counted per repository and listed.
  * At most 3 CVEs per repository (lowest sha256 of the CVE id), so one large project cannot dominate.
  * No time limit: the C analysis time budget is off; a deterministic cap of 20 million statements per snapshot is used
    instead, and whether it was reached is recorded.

    python -m evaluation.cve_repo run --cache <datasets>/raw/cve-pairs-c --repo-cache <datasets>/raw/cve-repo-c \\
        --split dev [--keys CVE-...]  [--workers 2]

It needs the commit metadata written by `python -m evaluation.cve_pairs fetch --lang c` (same cache) and git access to
github.com. Findings per snapshot are cached, so a score can be re-run offline. Held-out is scored once.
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
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from evaluation.cve_pairs import C_EXT, LANG, _git, _hunk_lines, c_functions, rates  # noqa: E402
from evaluation.independent_benchmark import MAPPINGS  # noqa: E402

REPO_MAPPING_VERSION = 1
MAX_C_BYTES = 30_000_000
MAX_PER_REPO = 3
MAX_TOTAL_STEPS = 20_000_000
from evaluation.cve_pairs import ADV_SUFFIX, C_MAPPING  # noqa: E402
SECURITY_RULES: Set[str] = MAPPINGS[C_MAPPING]["c_security"]
CWE_RULES = LANG["c"]["cwe_rules"]


# ------------------------------------------------------------------------------------------------ selection
def select(advs: List[dict]) -> List[dict]:
    """At most MAX_PER_REPO CVEs per repository, by sha256 of the CVE id (fixed before any scan)."""
    by_repo: Dict[str, List[dict]] = defaultdict(list)
    for a in advs:
        owner, repo, _ = a["commits"][0]
        by_repo[f"{owner}/{repo}".lower()].append(a)
    out = []
    for repo, items in sorted(by_repo.items()):
        items.sort(key=lambda a: hashlib.sha256(a["key"].encode()).hexdigest())
        out += items[:MAX_PER_REPO]
    return sorted(out, key=lambda a: a["key"])


# ------------------------------------------------------------------------------------------------ snapshots
def _repo_git(repo_cache: Path, owner: str, repo: str) -> Optional[Path]:
    g = repo_cache / "git" / f"{owner}__{repo}"
    if not (g / "HEAD").exists():
        g.mkdir(parents=True, exist_ok=True)
        if _git(["init", "-q", "--bare"], g) is None or \
                _git(["remote", "add", "origin", f"https://github.com/{owner}/{repo}"], g) is None:
            return None
    return g


def _c_tree(g: Path, sha: str) -> List[Tuple[str, int]]:
    """(path, size) of the C/C++ files in a commit (blobs must be present)."""
    out = []
    for line in (_git(["ls-tree", "-r", "-l", sha], g, 600) or "").splitlines():
        meta, _, path = line.partition("\t")
        parts = meta.split()
        if len(parts) == 4 and parts[1] == "blob" and path.lower().endswith(C_EXT) and parts[3].isdigit():
            out.append((path, int(parts[3])))
    return out


def _scan_snapshot(g: Path, sha: str, paths: List[str]) -> Tuple[List[dict], float]:
    from evaluation.independent_benchmark import scan
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "repo"
        work.mkdir()
        arch = subprocess.run(["git", "archive", "--format=tar", sha, "--", *paths] if len(paths) < 2000 else
                              ["git", "archive", "--format=tar", sha], cwd=g, capture_output=True, timeout=1800)
        if arch.returncode != 0:
            raise RuntimeError(arch.stderr.decode(errors="replace")[:300])
        tar = Path(tmp) / "s.tar"
        tar.write_bytes(arch.stdout)
        subprocess.run(["tar", "-xf", str(tar), "-C", str(work)], check=True)
        tar.unlink()
        if len(paths) >= 2000:                       # archive took everything: keep only C/C++ files
            for p in work.rglob("*"):
                if p.is_file() and not p.name.lower().endswith(C_EXT):
                    p.unlink()
        t0 = time.time()
        findings = scan(work)
        return findings, time.time() - t0


def snapshot_findings(repo_cache: Path, owner: str, repo: str, sha: str, parent: str) -> dict:
    """Findings for the vulnerable (parent) and fixed (sha) snapshots, cached as JSON."""
    out_p = Path(os.environ.get("CODEGHOST_FINDINGS_DIR") or repo_cache / "findings") / f"{owner}__{repo}__{sha}.json"
    if out_p.exists():
        return json.loads(out_p.read_text())
    out_p.parent.mkdir(parents=True, exist_ok=True)
    g = _repo_git(repo_cache, owner, repo)
    if g is None or _git(["fetch", "-q", "--depth", "2", "origin", sha], g, 3600) is None:
        res = {"status": "fetch_failed"}
        out_p.write_text(json.dumps(res))
        return res
    res: dict = {"status": "ok", "sides": {}}
    for side, commit in (("vulnerable", parent), ("fixed", sha)):
        tree = _c_tree(g, commit)
        size = sum(s for _, s in tree)
        if side == "vulnerable" and size > MAX_C_BYTES:
            res = {"status": "out_of_scope_c_source_over_30MB", "c_bytes": size, "c_files": len(tree)}
            break
        # each side is saved as soon as it is scanned, so a run killed between the two sides resumes with the second
        # (large repositories take longer per side than the interval between container restarts)
        side_p = out_p.with_name(out_p.stem + f".{side}.partial.json")
        if side_p.exists():
            res["sides"][side] = json.loads(side_p.read_text())
            continue
        try:
            findings, secs = _scan_snapshot(g, commit, [p for p, _ in tree])
        except (RuntimeError, subprocess.SubprocessError, OSError) as e:
            res = {"status": "scan_failed", "error": str(e)[:300]}
            break
        res["sides"][side] = {"commit": commit, "c_bytes": size, "c_files": len(tree), "scan_seconds": round(secs, 1),
                              "findings": [{"file": f["file_path"], "line": int(f.get("line") or 0), "rule": f["rule_id"],
                                            "snippet": (f.get("code_snippet") or f.get("snippet") or "")[:200],
                                            "message": (f.get("message") or "")[-300:]}
                                           for f in findings]}
        side_p.write_text(json.dumps(res["sides"][side]))
    out_p.write_text(json.dumps(res))
    for side in ("vulnerable", "fixed"):
        out_p.with_name(out_p.stem + f".{side}.partial.json").unlink(missing_ok=True)
    return res


def file_bytes(g: Path, commit: str, path: str) -> Optional[bytes]:
    out = subprocess.run(["git", "show", f"{commit}:{path}"], cwd=g, capture_output=True)
    return out.stdout if out.returncode == 0 else None


def file_text(g: Path, commit: str, path: str) -> Optional[str]:
    b = file_bytes(g, commit, path)
    return None if b is None else b.decode("utf-8", errors="replace")


# ------------------------------------------------------------------------------------------------ scoring
def score_cve(adv: dict, meta: dict, snap: dict, g: Path) -> dict:
    wanted = set().union(*(CWE_RULES.get(c, set()) for c in adv["cwes"]))
    vul, fix = snap["sides"]["vulnerable"], snap["sides"]["fixed"]
    changed = [f for f in meta["files"]]
    r: dict = {"key": adv["key"], "cwes": adv["cwes"], "commit": f"{meta['owner']}/{meta['repo']}@{meta['sha']}"}
    # reconstruction: the snapshot holds exactly the code the fix changed
    recon_ok = True
    funcs: List[Tuple[str, Tuple[int, int], Tuple[int, int], str]] = []
    for f in changed:
        bb, ab = file_bytes(g, meta["parent"], f["path"]), file_bytes(g, meta["sha"], f["path"])
        if bb is None or ab is None:
            recon_ok = False
            continue
        if hashlib.sha256(bb).hexdigest() != f["sha256_before"] or hashlib.sha256(ab).hexdigest() != f["sha256_after"]:
            recon_ok = False
        before, after = bb.decode("utf-8", errors="replace"), ab.decode("utf-8", errors="replace")
        old_l, new_l = _hunk_lines(f.get("patch", ""))
        fb, fa = c_functions(before), c_functions(after)
        for name in sorted(set(fb) & set(fa)):
            (b0, b1), (a0, a1) = fb[name], fa[name]
            if any(b0 <= ln <= b1 for ln in old_l) or any(a0 <= ln <= a1 for ln in new_l):
                funcs.append((f["path"], fb[name], fa[name], name))
    r["reconstruction_ok"] = recon_ok
    r["changed_files"] = [f["path"] for f in changed]
    r["changed_functions"] = [n for _, _, _, n in funcs]

    def hits(side: dict, rules: Set[str]) -> List[dict]:
        return [x for x in side["findings"] if x["rule"] in rules]

    paths = set(r["changed_files"])
    def call_path(x: dict) -> List[Tuple[str, int]]:
        m = re.search(r"Reached through the call at (.*?)\.$", x.get("message") or "")
        return [(a, int(b)) for a, b in re.findall(r"([^\s<]+):(\d+)", m.group(1))] if m else []

    for level in ("repository", "file", "function", "function_or_call_path"):
        def flagged(side: dict, which: str) -> bool:
            hs = hits(side, wanted)
            if level == "repository":
                return bool(hs)
            if level == "file":
                return any(x["file"] in paths for x in hs)
            spans = [(p, span_b if which == "vulnerable" else span_a) for p, span_b, span_a, _ in funcs]
            for x in hs:
                locs = [(x["file"], x["line"])] + (call_path(x) if level == "function_or_call_path" else [])
                if any(f == p and sp[0] <= ln <= sp[1] for f, ln in locs for p, sp in spans):
                    return True
            return False
        r[level] = {"vulnerable_flagged": flagged(vul, "vulnerable"), "fixed_flagged": flagged(fix, "fixed")}
    # fix verification: findings (any security rule) in the modified files that only the fixed version has
    def keyset(side: dict) -> Counter:
        return Counter((x["file"], x["rule"], re.sub(r"\s+", " ", x["snippet"]).strip())
                       for x in side["findings"] if x["file"] in paths and x["rule"] in SECURITY_RULES)
    r["new_findings_after_fix"] = sum((keyset(fix) - keyset(vul)).values())
    r["security_findings"] = {"vulnerable": len(hits(vul, SECURITY_RULES)), "fixed": len(hits(fix, SECURITY_RULES))}
    r["c_bytes"] = vul["c_bytes"]
    # coarse reason for a function-level miss
    if funcs and not r["function"]["vulnerable_flagged"]:
        reasons = []
        if not any(x["file"] in paths for x in vul["findings"] if x["rule"] in SECURITY_RULES):
            reasons.append("no_security_finding_in_modified_files")
        callers = 0
        for _, _, _, name in funcs:
            short = name.split("::")[-1]
            pat = re.compile(r"\b" + re.escape(short) + r"\s*\(")
            for p in paths:
                t = file_text(g, meta["parent"], p) or ""
                callers += max(0, len(pat.findall(t)) - 1)
        reasons.append("changed_function_called_in_modified_files" if callers else
                       "no_caller_in_modified_files (library entry or called from elsewhere)")
        r["miss_reasons"] = reasons
    elif not funcs:
        r["miss_reasons"] = ["no_changed_function_on_both_sides"]
    return r


def summarise(rows: List[dict], status: Counter, out_of_scope: Dict[str, dict]) -> dict:
    scored = [r for r in rows if r.get("function")]
    levels = {}
    for level in ("repository", "file", "function", "function_or_call_path"):
        c, pc = Counter(), Counter()
        for r in scored:
            fv, ff = r[level]["vulnerable_flagged"], r[level]["fixed_flagged"]
            c["tp" if fv else "fn"] += 1
            c["fp" if ff else "tn"] += 1
            pc["P-C" if fv and not ff else "P-V" if fv and ff else "P-B" if not fv and not ff else "P-R"] += 1
        levels[level] = {**rates(c), "pairs": dict(pc)}
    per_cwe: Dict[int, Counter] = defaultdict(Counter)
    for r in scored:
        for cw in r["cwes"]:
            per_cwe[cw]["tp" if r["function"]["vulnerable_flagged"] else "fn"] += 1
            per_cwe[cw]["fp" if r["function"]["fixed_flagged"] else "tn"] += 1
    repos: Dict[str, dict] = {}
    for r in scored:
        repo = r["commit"].split("@")[0]
        e = repos.setdefault(repo, {"cves": 0, "security_findings_fixed_snapshot": [], "c_mb": []})
        e["cves"] += 1
        e["security_findings_fixed_snapshot"].append(r["security_findings"]["fixed"])
        e["c_mb"].append(round(r["c_bytes"] / 1e6, 2))
    fixver = Counter()
    for r in scored:
        if r["function"]["vulnerable_flagged"]:
            fixver["finding_disappears" if not r["function"]["fixed_flagged"] else "finding_stays"] += 1
        fixver["fixes_with_new_findings_in_modified_files"] += bool(r["new_findings_after_fix"])
    return {"cves_scored": len(scored), "status": dict(status), "reconstruction_failed": sum(not r["reconstruction_ok"] for r in scored),
            "levels": levels, "per_cwe": {f"CWE-{k}": rates(v) for k, v in sorted(per_cwe.items())},
            "fix_verification": dict(fixver),
            "miss_reasons": dict(Counter(m for r in scored for m in r.get("miss_reasons", []))),
            "per_repository": repos, "out_of_scope_repositories": out_of_scope}


def _scan_repo(job) -> None:
    repo_cache, owner, repo, commits = job
    for sha, parent in commits:
        snap = snapshot_findings(repo_cache, owner, repo, sha, parent)
        if snap["status"].startswith("out_of_scope"):
            break


def run(cache: Path, repo_cache: Path, split: str, keys: Optional[List[str]] = None, dev_source: Optional[dict] = None,
        workers: int = 1, reserve: Optional[List[dict]] = None) -> dict:
    if reserve is not None:                          # reserve v3: the frozen list, scored once (see main)
        from evaluation.cve_pairs import _fetch_one
        chosen = reserve
        for a in chosen:
            for owner, repo, sha in a["commits"][:1]:
                _fetch_one(cache, LANG["c"], owner, repo, sha)
    elif keys:                                         # dev diagnosis: these CVEs, fetched on demand
        from evaluation.cve_pairs import _fetch_one, cvefixes_advisories
        all_dev = cvefixes_advisories(dev_source["cvefixes"], dev_source["primevul"], "dev", dev_source["splits"], CWE_RULES)
        chosen = [all_dev[k] for k in keys if k in all_dev]
        for k, cw in (dev_source.get("cwe_override") or {}).items():   # dev diagnosis of CVEs PrimeVul has no CWE for
            rows = [ln.split("\t") for ln in dev_source["cvefixes"].read_text().splitlines() if ln.startswith(k + "\t")]
            held = set((dev_source["splits"] / "cvefixes" / "heldout.txt").read_text().split())
            commits = []
            for _, sha, url in rows:
                m = re.match(r"https?://github\.com/([^/\s]+)/([^/\s]+?)(?:\.git)?/?$", url.strip())
                if m and sha.strip() not in held:
                    commits.append((m.group(1), m.group(2), sha.strip().lower()))
            if commits and len(commits) == len(rows):
                chosen.append({"key": k, "cwes": cw, "commits": commits, "ids": [k], "cwe_from": "manual (dev diagnosis)"})
        for a in chosen:
            for owner, repo, sha in a["commits"][:1]:
                _fetch_one(cache, LANG["c"], owner, repo, sha)
    else:
        chosen = select(json.loads((cache / f"advisories-c-{split}{ADV_SUFFIX}.json").read_text()))
    os.environ["CODEGHOST_C_TIME_BUDGET_S"] = "0"
    os.environ["CODEGHOST_C_MAX_TOTAL_STEPS"] = str(MAX_TOTAL_STEPS)
    rows, status, out_of_scope = [], Counter(), {}
    started = time.time()
    # scan the snapshots first, one repository per worker (a repository's commits run in order in one git dir)
    by_repo: Dict[Tuple[str, str], List[Tuple[str, str]]] = defaultdict(list)
    for adv in chosen:
        owner, repo, sha = adv["commits"][0]
        mp = cache / "commits" / f"{owner}__{repo}__{sha}" / "commit.json"
        meta = json.loads(mp.read_text()) if mp.exists() else {}
        if meta.get("files") and not meta.get("unavailable"):
            by_repo[(owner, repo)].append((meta["sha"], meta["parent"]))
    if workers > 1 and by_repo:
        from concurrent.futures import ProcessPoolExecutor
        jobs = [(repo_cache, o, r, commits) for (o, r), commits in sorted(by_repo.items(), key=lambda x: -len(x[1]))]
        with ProcessPoolExecutor(max_workers=workers) as pool:
            for k, _ in enumerate(pool.map(_scan_repo, jobs), 1):
                print(f"[cve-repo] scanned {k}/{len(jobs)} repositories ({time.time() - started:.0f}s)", file=sys.stderr, flush=True)
    for n, adv in enumerate(chosen, 1):
        owner, repo, sha = adv["commits"][0]                 # the first fix commit of the CVE
        mp = cache / "commits" / f"{owner}__{repo}__{sha}" / "commit.json"
        meta = json.loads(mp.read_text()) if mp.exists() else {"unavailable": True}
        if meta.get("unavailable"):
            status["commit_unavailable"] += 1
            rows.append({"key": adv["key"], "status": "commit_unavailable"})
            continue
        if not meta.get("files"):
            status["no_c_file_modified"] += 1
            rows.append({"key": adv["key"], "status": "no_c_file_modified"})
            continue
        if f"{owner}/{repo}" in out_of_scope:
            status["out_of_scope_repository"] += 1
            rows.append({"key": adv["key"], "status": "out_of_scope_repository"})
            continue
        snap = snapshot_findings(repo_cache, owner, repo, meta["sha"], meta["parent"])
        if snap["status"] != "ok":
            status[snap["status"]] += 1
            rows.append({"key": adv["key"], "status": snap["status"]})
            if snap["status"].startswith("out_of_scope"):
                out_of_scope[f"{owner}/{repo}"] = {"c_bytes": snap.get("c_bytes"), "c_files": snap.get("c_files")}
                shutil.rmtree(repo_cache / "git" / f"{owner}__{repo}", ignore_errors=True)
            continue
        g = _repo_git(repo_cache, owner, repo)
        row = score_cve(adv, meta, snap, g)
        row["status"] = "scored"
        row["scan_seconds"] = [snap["sides"][s]["scan_seconds"] for s in ("vulnerable", "fixed")]
        status["scored"] += 1
        rows.append(row)
        print(f"[cve-repo] {n}/{len(chosen)} {adv['key']} {owner}/{repo} function={row['function']} "
              f"({time.time() - started:.0f}s)", file=sys.stderr, flush=True)
    return {"dataset": ("DiverseVul reserve v3 C/C++ (frozen before scoring), repository-level" if reserve is not None else
                        "CVEfixes v1.0.8 C/C++, repository-level (whole C/C++ snapshot before and after the fix)"),
            "split": "reserve-v3" if reserve is not None else split, "mapping": f"independent benchmark v{C_MAPPING} CWE map", "repo_mapping_version": REPO_MAPPING_VERSION,
            "selected": len(chosen), **summarise(rows, status, out_of_scope), "cves": rows}


RESERVE_V3_SHA256 = "fa038234ee46cb60b3d7c0dc6133ac9d53115f01b1c5d22e692289d502d3eac1"


def _run_reserve(args, argv) -> int:
    """Score reserve v3 exactly once: the advisory list must hash to the value frozen before any scoring, the mapping
    must be v3 (the one the list was built with), and an existing result is never overwritten."""
    if C_MAPPING != 3:
        raise SystemExit("reserve v3 was built with mapping v3: run with CODEGHOST_C_MAPPING=3")
    data = json.loads(args.reserve.read_text())
    advs = data["advisories"]
    digest = hashlib.sha256(json.dumps(advs, sort_keys=True).encode()).hexdigest()
    frozen = data.get("meta", {}).get("advisories_sha256")
    if digest != RESERVE_V3_SHA256 or frozen != RESERVE_V3_SHA256:
        raise SystemExit(f"reserve list changed since it was frozen (sha256 {digest}); refusing to score")
    path = args.out / "cve-repo-c-reserve-v3.json"
    if path.exists():
        raise SystemExit(f"{path} exists: reserve v3 is scored once and never rescored")
    started = time.time()
    res = run(args.cache, args.repo_cache, "reserve-v3", workers=args.workers, reserve=advs)
    commit = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    res["meta"] = {"codeghost_commit": commit, "seconds": round(time.time() - started, 1), "mode": "rules only, no model, scan only",
                   "advisories_sha256": digest, "reserve_meta": data.get("meta"), "mapping_version": C_MAPPING,
                   "command": "python -m evaluation.cve_repo " + " ".join(argv if argv is not None else sys.argv[1:])}
    args.out.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(res, indent=1))
    print(json.dumps({k: v for k, v in res.items() if k != "cves"}, indent=1))
    print(f"wrote {path}", file=sys.stderr)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["run", "select"])
    ap.add_argument("--cache", type=Path, required=True, help="cve_pairs --lang c cache (advisories + commit metadata)")
    ap.add_argument("--repo-cache", type=Path, help="git clones and per-snapshot findings")
    ap.add_argument("--splits", type=Path, help="split lists (recorded in the output)")
    ap.add_argument("--split", choices=["dev", "heldout"], default="dev")
    ap.add_argument("--keys", nargs="*", help="dev only: these CVEs instead of the selection")
    ap.add_argument("--cvefixes", type=Path, help="with --keys: CVEfixes fixes table")
    ap.add_argument("--primevul", type=Path, help="with --keys: PrimeVul_v0.1 folder")
    ap.add_argument("--cwe-override", nargs="*", default=[], help="dev diagnosis only: CVE=CWE[,CWE] for CVEs PrimeVul lacks")
    ap.add_argument("--workers", type=int, default=1, help="repositories scanned in parallel")
    ap.add_argument("--out", type=Path, default=ROOT / "reports" / "validation")
    ap.add_argument("--reserve", type=Path, help="score the frozen reserve-v3 list ONCE (needs CODEGHOST_C_MAPPING=3)")
    args = ap.parse_args(argv)
    if args.reserve:
        return _run_reserve(args, argv)
    if C_MAPPING != 2 and args.split == "heldout":
        ap.error("the CVEfixes held-out set was scored once with mapping v2 (frozen); it is never rescored")
    if args.keys and args.split == "heldout":
        ap.error("--keys is for dev diagnosis only; held-out uses the pre-registered selection")
    if args.action == "select":
        advs = json.loads((args.cache / f"advisories-c-{args.split}{ADV_SUFFIX}.json").read_text())
        print(json.dumps([a["key"] for a in select(advs)], indent=0))
        return 0
    started = time.time()
    res = run(args.cache, args.repo_cache, args.split, args.keys,
              {"cvefixes": args.cvefixes, "primevul": args.primevul, "splits": args.splits,
               "cwe_override": {k: [int(c) for c in v.split(",")] for k, v in (x.split("=") for x in args.cwe_override)}}, workers=args.workers)
    commit = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
    res["meta"] = {"codeghost_commit": commit, "seconds": round(time.time() - started, 1), "mode": "rules only, no model, scan only",
                   "advisories_sha256": None if args.keys else
                   hashlib.sha256((args.cache / f"advisories-c-{args.split}{ADV_SUFFIX}.json").read_bytes()).hexdigest(),
                   "command": "python -m evaluation.cve_repo " + " ".join(argv if argv is not None else sys.argv[1:])}
    if args.splits:
        res["meta"]["split_list_sha256"] = hashlib.sha256((args.splits / "cvefixes" / f"{args.split}.txt").read_bytes()).hexdigest()
    args.out.mkdir(parents=True, exist_ok=True)
    path = args.out / f"cve-repo-c{'' if args.split == 'heldout' else '-dev'}{ADV_SUFFIX}.json"
    path.write_text(json.dumps(res, indent=1))
    print(json.dumps({k: v for k, v in res.items() if k != "cves"}, indent=1))
    print(f"wrote {path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
