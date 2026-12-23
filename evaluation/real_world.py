"""Real-world repository suite: scan pinned commits of public projects and record what CodeGhost reports.

These repositories are not assumed to be vulnerable. The suite measures behaviour on real code: scan time, peak memory,
how many findings appear (per rule, severity and confidence), files that failed to parse, and cold / warm / incremental
scan latency with the scan cache. Findings are NOT ground truth; a sample is labelled by hand in a separate step
(`label` sub-command) and precision is only reported for labelled findings.

    python -m evaluation.real_world pin   --manifest evaluation/real_world_manifest.json      # resolve HEAD to a SHA once
    python -m evaluation.real_world run   --manifest ... --work /tmp/rw --out reports/validation/real_world
    python -m evaluation.real_world sample --out reports/validation/real_world --per-repo 5 --seed 1

Nothing is ever pushed or submitted to these projects.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import resource
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]


def _git(args: List[str], cwd: Path | None = None, timeout: int = 1800) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True, timeout=timeout).stdout


def pin(manifest: Path) -> None:
    data = json.loads(manifest.read_text())
    for r in data["repositories"]:
        if r.get("sha"):
            continue
        out = _git(["ls-remote", r["url"], r.get("ref", "HEAD")]).split()
        r["sha"] = out[0]
        r["pinned_at"] = time.strftime("%Y-%m-%d")
        print(f"{r['name']}: {r['sha']}", file=sys.stderr)
    manifest.write_text(json.dumps(data, indent=2) + "\n")


def checkout(r: Dict[str, Any], work: Path) -> Path:
    d = work / r["name"]
    if (d / ".git").is_dir() and _git(["rev-parse", "HEAD"], d).strip() == r["sha"]:
        _git(["checkout", "-q", "--", "."], d)
        _git(["clean", "-qfdx"], d)
        return d
    d.mkdir(parents=True, exist_ok=True)
    _git(["init", "-q"], d)
    try:
        _git(["remote", "add", "origin", r["url"]], d)
    except subprocess.CalledProcessError:
        pass
    _git(["fetch", "-q", "--depth", "1", "origin", r["sha"]], d, timeout=3600)
    _git(["checkout", "-q", "FETCH_HEAD"], d)
    return d


def _scan(target: Path, out: Path, cache: Path | None) -> Dict[str, Any]:
    cmd = [sys.executable, str(ROOT / "codeghost.py"), "scan", str(target), "--out", str(out), "--json", "--quiet"]
    if cache is not None:
        cmd += ["--cache-dir", str(cache)]
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    t0 = time.time()
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=7200)
    wall = time.time() - t0
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    res: Dict[str, Any] = {"exit_code": p.returncode, "wall_s": round(wall, 1),
                           "cpu_s": round((after.ru_utime + after.ru_stime) - (before.ru_utime + before.ru_stime), 1),
                           # ru_maxrss of children is the largest child so far, so it is an upper bound per scan
                           "max_rss_mb_upper_bound": round(after.ru_maxrss / 1024, 1)}
    if p.returncode not in (0, 10):
        res["stderr_tail"] = p.stderr[-2000:]
    return res


def _load_findings(out: Path) -> List[Dict[str, Any]]:
    for name in ("findings.json", "summary.json"):
        f = out / name
        if f.is_file():
            data = json.loads(f.read_text())
            if isinstance(data, list):
                return data
            for key in ("findings", "all_findings", "issues"):
                if isinstance(data.get(key), list):
                    return data[key]
    return []


def _summarise(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    def g(f, *keys):
        for k in keys:
            if f.get(k) is not None:
                return f[k]
        return "?"
    by_rule = Counter(str(g(f, "rule_id", "rule", "type")) for f in findings)
    by_sev = Counter(str(g(f, "severity")) for f in findings)
    by_conf = Counter(str(g(f, "confidence_level", "confidence")) for f in findings
                      if not isinstance(g(f, "confidence_level", "confidence"), float))
    files = Counter(str(g(f, "file_path", "file", "path")) for f in findings)
    rid = lambda f: str(g(f, "rule_id", "rule", "type")).upper()
    parse = [f for f in findings if rid(f).endswith(("_SYNTAX_ERROR", "PARSE_ERROR", "PARSE_FAILURE", "_LIMITATION"))]
    return {"findings": len(findings), "by_rule": dict(by_rule.most_common()), "by_severity": dict(by_sev),
            "by_confidence": dict(by_conf), "files_with_findings": len(files), "parse_or_limitation": len(parse)}


def _count_files(d: Path) -> Dict[str, int]:
    exts = Counter()
    for p in d.rglob("*"):
        if ".git" in p.parts or not p.is_file():
            continue
        exts[p.suffix.lower() or "(none)"] += 1
    return dict(exts.most_common(12))


def run(manifest: Path, work: Path, out: Path, only: List[str]) -> None:
    data = json.loads(manifest.read_text())
    out.mkdir(parents=True, exist_ok=True)
    head = _git(["rev-parse", "HEAD"], ROOT).strip()
    repos = {r["name"]: r for r in data["repositories"]}
    for r in ([repos[n] for n in only if n in repos] if only else data["repositories"]):
        res_file = out / f"{r['name']}.json"
        if res_file.is_file() and json.loads(res_file.read_text()).get("codeghost_commit") == head:
            print(f"[real-world] {r['name']}: done already", file=sys.stderr)
            continue
        print(f"[real-world] {r['name']} @ {r['sha'][:10]}", file=sys.stderr)
        try:
            d = checkout(r, work)
        except Exception as e:  # recorded, never silently dropped
            res_file.write_text(json.dumps({"name": r["name"], "sha": r["sha"], "status": "checkout_failed",
                                            "error": str(e)[-500:], "codeghost_commit": head}, indent=2))
            continue
        scan_out = work / "_out" / r["name"]
        cache = work / "_cache" / r["name"]
        subprocess.run(["rm", "-rf", str(scan_out), str(cache)])
        cold = _scan(d, scan_out, cache)
        findings = _load_findings(scan_out)
        warm = _scan(d, work / "_out" / (r["name"] + "-warm"), cache)
        # incremental: append a comment line to one source file, rescan with the same cache, then restore
        src = sorted(p for p in d.rglob("*") if p.is_file() and ".git" not in p.parts
                     and p.suffix in (".c", ".py", ".java", ".js", ".ts", ".go", ".rs", ".php"))
        inc: Dict[str, Any] = {"status": "no_source_file"}
        if src:
            victim = src[int(hashlib.sha256(r["name"].encode()).hexdigest(), 16) % len(src)]
            orig = victim.read_bytes()
            try:
                victim.write_bytes(orig + (b"\n// codeghost incremental probe\n" if victim.suffix != ".py"
                                           else b"\n# codeghost incremental probe\n"))
                inc = _scan(d, work / "_out" / (r["name"] + "-inc"), cache)
                inc["changed_file"] = str(victim.relative_to(d))
            finally:
                victim.write_bytes(orig)
        res = {"name": r["name"], "url": r["url"], "sha": r["sha"], "language": r["language"],
               "license": r.get("license"), "status": "scanned" if cold["exit_code"] in (0, 10) else "scan_failed",
               "codeghost_commit": head, "mode": "scan, rules only, no model", "files_by_extension": _count_files(d),
               "cold": cold, "warm": warm, "incremental": inc, "summary": _summarise(findings)}
        res_file.write_text(json.dumps(res, indent=2) + "\n")
        (out / "findings").mkdir(exist_ok=True)
        (out / "findings" / f"{r['name']}.json").write_text(json.dumps(findings, indent=1) + "\n")
        print(f"[real-world] {r['name']}: {res['summary']['findings']} findings, cold {cold['wall_s']}s, "
              f"warm {warm['wall_s']}s, incremental {inc.get('wall_s')}s", file=sys.stderr)


def sample(out: Path, per_repo: int, seed: int, only: Optional[List[str]] = None) -> None:
    """Draw a reproducible sample of findings per repository for hand labelling (errors first, then warnings). Each
    repository has its own random stream (seed + name), so sampling a subset first gives the same rows later."""
    rows = []
    for f in sorted((out / "findings").glob("*.json")):
        if only and f.stem not in only:
            continue
        rng = random.Random(f"{seed}:{f.stem}")
        fs = sorted(json.loads(f.read_text()), key=lambda x: (str(x.get("file_path")), x.get("line") or 0, str(x.get("rule_id"))))
        rng.shuffle(fs)
        # errors first, then warnings; info-level notes and analysis limitations are not claims, so they are not sampled
        sec = [x for x in fs if str(x.get("severity")) == "error"] + [x for x in fs if str(x.get("severity")) == "warning"]
        for x in sec[:per_repo]:
            rows.append({"repo": f.stem, "rule": x.get("rule_id") or x.get("rule") or x.get("type"),
                         "severity": x.get("severity"),
                         "file": x.get("file_path") or x.get("file") or x.get("path"), "line": x.get("line"),
                         "snippet": (x.get("snippet") or "")[:200],
                         "message": (x.get("message") or "")[:300], "label": None, "reason": None})
    name = "labels-sample.json" if not only else f"labels-sample-{'-'.join(only)[:60]}.json"
    (out / name).write_text(json.dumps({"seed": seed, "per_repo": per_repo, "rows": rows}, indent=1) + "\n")
    print(f"{len(rows)} findings sampled", file=sys.stderr)


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pin"); p.add_argument("--manifest", type=Path, required=True)
    p = sub.add_parser("run"); p.add_argument("--manifest", type=Path, required=True)
    p.add_argument("--work", type=Path, required=True); p.add_argument("--out", type=Path, required=True)
    p.add_argument("--only", nargs="*", default=[])
    p = sub.add_parser("sample"); p.add_argument("--out", type=Path, required=True)
    p.add_argument("--per-repo", type=int, default=5); p.add_argument("--seed", type=int, default=1)
    p.add_argument("--only", nargs="*", default=[])
    a = ap.parse_args()
    if a.cmd == "pin":
        pin(a.manifest)
    elif a.cmd == "run":
        run(a.manifest, a.work, a.out, a.only)
    else:
        sample(a.out, a.per_repo, a.seed, a.only)


if __name__ == "__main__":
    main()
