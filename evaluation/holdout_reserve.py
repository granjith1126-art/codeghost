"""Build and freeze a NEW untouched C/C++ evaluation set ("reserve v3") for future independent comparisons.

Why: the 171 CVEfixes held-out CVEs scored at analyzer 249ac20 (reports/validation/cve-repo-c.json) are spent. They must
not be used as development data, and rescoring them after analyzer changes would not be an independent result.

Source: DiverseVul 20230702 metadata (project, commit, CWE, CVE, repository URL). A commit is kept only if all hold:

* it is on the held-out side of the shared commit split (``splits/diversevul/heldout.txt``), so it was never dev data;
* it is NOT a CVEfixes commit (any split) and NOT a PrimeVul commit (any file): those are the commits earlier held-out
  runs (PrimeVul v2 pairs, CVEfixes repository level) and dev diagnosis could have touched;
* its repository is NOT one of the repositories scored in the CVEfixes held-out run, so no scored code base reappears;
* its CWE maps to a CodeGhost C rule under mapping v3 (independent_benchmark.MAPPINGS[3], fixed before this list was
  built), otherwise it could only ever count as a miss.

Then the same scope rules as the CVEfixes run apply when it is eventually scored (C/C++ only, repository source <= 30 MB,
at most 3 commits per repository by sha256 of the commit id). Building the list reads metadata only: no code is fetched,
nothing is scanned. The list and its sha256 go to the project's dataset folder (never into this repository).

    python -m evaluation.holdout_reserve --diversevul META.json --splits SPLITS --cvefixes fixes.tsv \
        --primevul PRIMEVUL_DIR --scored reports/validation/cve-repo-c.json --out reserve-v3.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List, Set

from evaluation.cve_repo import MAX_PER_REPO
from evaluation.independent_benchmark import MAPPINGS

CWE_RULES = {c: r for c, r in MAPPINGS[3]["cwe"].items() if r}
MAPPING_VERSION = 3


def _cwe(s) -> List[int]:
    return [int(x) for x in re.findall(r"CWE-(\d+)", str(s or ""))]


def build(meta_rows: List[dict], held: Set[str], cvefixes: Set[str], primevul: Set[str], scored_repos: Set[str]) -> dict:
    stats: Counter = Counter()
    by_commit: Dict[str, dict] = {}
    for r in meta_rows:
        c = (r.get("commit_id") or "").lower()
        if c not in held:
            stats["not_heldout"] += 1
            continue
        if c in cvefixes:
            stats["in_cvefixes"] += 1
            continue
        if c in primevul:
            stats["in_primevul"] += 1
            continue
        m = re.match(r"https?://github\.com/([^/\s]+)/([^/\s]+?)(?:\.git)?/?$", (r.get("repo_url") or "").strip())
        if not m:
            stats["not_github"] += 1
            continue
        repo = f"{m.group(1)}/{m.group(2)}".lower()
        if repo in scored_repos:
            stats["repository_already_scored"] += 1
            continue
        cwes = [w for w in _cwe(r.get("CWE")) if w in CWE_RULES]
        if not cwes:
            stats["cwe_not_mapped"] += 1
            continue
        e = by_commit.setdefault(c, {"key": r.get("CVE") or f"DV-{c[:12]}", "cwes": set(), "repo": repo,
                                     "commits": [[m.group(1), m.group(2), c]], "cve": r.get("CVE")})
        e["cwes"].update(cwes)
    per_repo: Dict[str, List[dict]] = defaultdict(list)
    for c, e in by_commit.items():
        per_repo[e["repo"]].append(e)
    chosen = []
    for repo, items in sorted(per_repo.items()):
        items.sort(key=lambda e: hashlib.sha256(e["commits"][0][2].encode()).hexdigest())
        stats["over_per_repo_cap"] += max(0, len(items) - MAX_PER_REPO)
        for e in items[:MAX_PER_REPO]:
            chosen.append({"key": e["key"], "cwes": sorted(e["cwes"]), "commits": e["commits"], "ids": [e["key"]]})
    chosen.sort(key=lambda e: e["commits"][0][2])
    return {"advisories": chosen, "stats": dict(stats), "repositories": len(per_repo)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--diversevul", type=Path, required=True)
    ap.add_argument("--splits", type=Path, required=True)
    ap.add_argument("--cvefixes", type=Path, required=True)
    ap.add_argument("--primevul", type=Path, required=True)
    ap.add_argument("--scored", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    rows = [json.loads(ln) for ln in a.diversevul.read_text(encoding="utf-8").splitlines() if ln.strip()]
    held = set((a.splits / "diversevul" / "heldout.txt").read_text().split())
    cvf = {ln.split("\t")[1].strip().lower() for ln in a.cvefixes.read_text(encoding="utf-8").splitlines() if ln.count("\t") >= 1}
    pv: Set[str] = set()
    for f in sorted(a.primevul.glob("*.jsonl")):
        for ln in f.read_text(encoding="utf-8").splitlines():
            if ln.strip():
                pv.add(json.loads(ln)["commit_id"].lower())
    scored = json.loads(a.scored.read_text())
    scored_repos = {c["commit"].split("@")[0].lower() for c in scored["cves"] if c.get("commit")} | {k.lower() for k in scored.get("out_of_scope_repositories", {})}
    res = build(rows, held, cvf, pv, scored_repos)
    res["meta"] = {"diversevul_metadata_sha256": hashlib.sha256(a.diversevul.read_bytes()).hexdigest(),
                   "split_list_sha256": hashlib.sha256((a.splits / "diversevul" / "heldout.txt").read_bytes()).hexdigest(),
                   "scored_report_sha256": hashlib.sha256(a.scored.read_bytes()).hexdigest(),
                   "status": "frozen, NOT scored", "max_per_repo": MAX_PER_REPO,
                   "mapping_version": MAPPING_VERSION}
    blob = json.dumps(res["advisories"], sort_keys=True).encode()
    res["meta"]["advisories_sha256"] = hashlib.sha256(blob).hexdigest()
    a.out.write_text(json.dumps(res, indent=1))
    print(json.dumps({"advisories": len(res["advisories"]), "repositories": res["repositories"], **res["stats"],
                      "advisories_sha256": res["meta"]["advisories_sha256"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
