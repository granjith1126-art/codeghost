"""Real-CVE function pairs: score CodeGhost on the code a security fix changed, before and after the fix.

For each advisory with a GitHub fix commit, the files the commit modified are fetched at the commit's parent (vulnerable)
and at the commit (fixed). The functions the fix touched are paired by name. A pair is scored like PrimeVul:

    P-C  the vulnerable function is flagged and the fixed one is not  (the only correct outcome)
    P-V  both flagged             P-B  neither flagged             P-R  only the fixed one flagged

and, per function, TP/FN on the vulnerable side and FP/TN on the fixed side, giving precision, recall, specificity and F1.
Only findings of a rule mapped to the advisory's CWE count, and only inside the changed function. Each CVE counts once:
advisories are de-duplicated by their canonical id (lowest CVE alias, else GHSA id), the same key the splits use.

    python -m evaluation.cve_pairs fetch  --lang python --osv <datasets>/raw/osv/PyPI.zip --splits <datasets>/splits \
        --cache <datasets>/raw/cve-pairs --split dev
    python -m evaluation.cve_pairs score  --lang python --cache <datasets>/raw/cve-pairs --splits <datasets>/splits --split dev

C/C++ uses CVEfixes v1.0.8's fix commits (datasets/cvefixes-fixes.tsv: CVE, commit, repository URL) with the CVE's CWE ids
taken from PrimeVul v0.1 (the CVEfixes table has none); split by commit with the `cvefixes` lists:

    python -m evaluation.cve_pairs fetch  --lang c --cvefixes <datasets>/cvefixes-fixes.tsv \
        --primevul <datasets>/raw/primevul/PrimeVul_v0.1 --splits <datasets>/splits --cache <datasets>/raw/cve-pairs-c --split dev
    python -m evaluation.cve_pairs score  --lang c --cache <datasets>/raw/cve-pairs-c --splits <datasets>/splits --split dev

C/C++ results also carry `views`: the same scan scored with the v1 rules only and with the new data-flow rules only.

`fetch` needs git access to github.com (a blobless, depth-2 fetch of each fix commit). The cache keeps every fetched file and a
manifest with the advisory, commit, parent and file hashes, so a score can be re-run offline. Held-out scoring is a
one-shot evaluation: tune only with --split dev.

Limits: only the files the fix changed are scanned (no other project files, so cross-file sources are not visible);
fixes that only add a new function, only touch tests, or change no function of the language are left out and counted.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from benchmarks.false_negatives.classes import CLASSES  # noqa: E402

# CWE -> accepted CodeGhost rule ids, per language. Fixed before any held-out run; a change is a new version.
PAIRS_MAPPING_VERSION = 1
PY_CWE_RULES: Dict[int, Set[str]] = {
    22: CLASSES["path_traversal"], 23: CLASSES["path_traversal"], 36: CLASSES["path_traversal"],
    73: CLASSES["path_traversal"],
    77: CLASSES["command_injection"], 78: CLASSES["command_injection"], 88: CLASSES["command_injection"],
    89: CLASSES["sql_injection"],
    94: CLASSES["code_injection"], 95: CLASSES["code_injection"],
    502: CLASSES["deserialization"],
    601: CLASSES["open_redirect"],
    79: CLASSES["xss"],
    918: CLASSES["ssrf"],
}
# C/C++ (added before any C/C++ held-out run): the independent benchmark's mapping v2 (v1 rules plus the PR 6 data-flow
# rules), so a CWE counts the same way here as on Juliet and PrimeVul.
from evaluation.independent_benchmark import MAPPINGS as _IB_MAPPINGS  # noqa: E402
# CODEGHOST_C_MAPPING=3 selects mapping v3 (post-benchmark rules) for C; v2 stays the default so the frozen runs reproduce.
C_MAPPING = int(os.environ.get("CODEGHOST_C_MAPPING", "2"))
C_CWE_RULES: Dict[int, Set[str]] = {c: r for c, r in _IB_MAPPINGS[C_MAPPING]["cwe"].items() if r}
ADV_SUFFIX = "" if C_MAPPING == 2 else f"-m{C_MAPPING}"     # advisory lists of another mapping get their own file
C_EXT = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx")
LANG = {
    "python": {"ext": (".py",), "cwe_rules": PY_CWE_RULES, "split_ns": "osv-PyPI", "mapping_version": 1,
               "source": "OSV/GHSA PyPI advisories with a GitHub fix commit"},
    "c": {"ext": C_EXT, "cwe_rules": C_CWE_RULES, "split_ns": "cvefixes", "mapping_version": 1,
          "source": "CVEfixes v1.0.8 fix commits (GitHub), CWE ids from PrimeVul v0.1 (NVD)",
          "views": {"v1_rules": {c: r for c, r in _IB_MAPPINGS[1]["cwe"].items() if r},
                    "new_rules_only": {c: r - _IB_MAPPINGS[1]["cwe"].get(c, set()) for c, r in C_CWE_RULES.items()}}},
}
_COMMIT_URL = re.compile(r"https?://github\.com/([^/\s]+)/([^/\s]+)/commit/([0-9a-f]{7,40})", re.I)
_TEST_PATH = re.compile(r"(^|/)(tests?|testing|test_\w+\.py|\w+_test\.py|conftest\.py)(/|$)|(^|/)test_[^/]*$|_test\.py$", re.I)


# ------------------------------------------------------------------------------------------------ advisories
def canonical_key(rec: dict) -> str:
    ids = [rec["id"]] + list(rec.get("aliases") or [])
    cves = sorted(i for i in ids if i.startswith("CVE-"))
    ghsa = sorted(i for i in ids if i.startswith("GHSA-"))
    return (cves or ghsa or [rec["id"]])[0]


def cvefixes_advisories(tsv: Path, primevul: Path, split: str, splits: Path, cwe_rules: Dict[int, Set[str]],
                        stats: Optional[Counter] = None) -> Dict[str, dict]:
    """CVE -> {cwes, commits, ids} from CVEfixes' fixes table (CVE, commit, repository URL).

    CVEfixes' TSV has no CWE, so the CWE ids come from PrimeVul (NVD's CWE of the CVE, recorded on the vulnerable
    functions of each commit). Commits PrimeVul does not know have no CWE and are left out (counted). The CVEfixes split is
    by commit; a CVE whose commits fall on both sides is left out of both (counted), so no held-out commit is ever
    fetched for dev."""
    stats = stats if stats is not None else Counter()
    held = set((splits / "cvefixes" / "heldout.txt").read_text().split())
    cwe_by_commit: Dict[str, Set[int]] = defaultdict(set)
    for name in ("primevul_train.jsonl", "primevul_valid.jsonl", "primevul_test.jsonl"):
        for line in (primevul / name).read_text(encoding="utf-8").splitlines():
            if not line:
                continue
            r = json.loads(line)
            if str(r.get("target")) == "1":
                cwe_by_commit[r["commit_id"]] |= {int(m) for m in re.findall(r"CWE-(\d+)", json.dumps(r.get("cwe")))}
    by_cve: Dict[str, List[Tuple[str, str, str]]] = defaultdict(list)
    for line in tsv.read_text(encoding="utf-8").splitlines():
        parts = line.split("\t")
        if len(parts) < 3 or not parts[0].startswith("CVE-"):
            continue
        cve, sha, url = parts[0], parts[1].strip().lower(), parts[2].strip()
        m = re.match(r"https?://github\.com/([^/\s]+)/([^/\s]+?)(?:\.git)?/?$", url)
        if not m or not re.fullmatch(r"[0-9a-f]{7,40}", sha):
            stats["not_a_github_commit"] += 1
            continue
        by_cve[cve].append((m.group(1), m.group(2), sha))
    out: Dict[str, dict] = {}
    for cve, commits in sorted(by_cve.items()):
        sides = {sha in held for _, _, sha in commits}
        if len(sides) > 1:
            stats["cve_split_across_sides"] += 1
            continue
        if (split == "heldout") != sides.pop():
            continue
        cwes = set().union(*(cwe_by_commit.get(sha, set()) for _, _, sha in commits))
        if not cwes:
            stats["no_cwe_label"] += 1
            continue
        cwes &= set(cwe_rules)
        if not cwes:
            stats["cwe_without_a_codeghost_rule"] += 1
            continue
        out[cve] = {"key": cve, "cwes": sorted(cwes), "commits": sorted(set(commits)), "ids": [cve]}
    return out


def advisories(osv_zip: Path, split_ids: Set[str], cwe_rules: Dict[int, Set[str]]) -> Dict[str, dict]:
    """canonical key -> {cwes, commits, ids}; only advisories in the split with a mapped CWE and a GitHub fix commit."""
    out: Dict[str, dict] = {}
    zf = zipfile.ZipFile(osv_zip)
    for name in sorted(zf.namelist()):
        if not name.endswith(".json"):
            continue
        rec = json.loads(zf.read(name))
        if rec["id"] not in split_ids:
            continue
        cwes = {int(c.split("-")[1]) for c in ((rec.get("database_specific") or {}).get("cwe_ids") or []) if c.startswith("CWE-")}
        cwes &= set(cwe_rules)
        if not cwes:
            continue
        commits = []
        for ref in rec.get("references") or []:
            m = _COMMIT_URL.search(ref.get("url", ""))
            if m:
                commits.append((m.group(1), re.sub(r"\.git$", "", m.group(2)), m.group(3).lower()))
        if not commits:
            continue
        key = canonical_key(rec)
        a = out.setdefault(key, {"key": key, "cwes": set(), "commits": [], "ids": []})
        a["cwes"] |= cwes
        a["ids"].append(rec["id"])
        for c in commits:
            if c not in a["commits"]:
                a["commits"].append(c)
    for a in out.values():
        a["cwes"] = sorted(a["cwes"])
        a["ids"] = sorted(a["ids"])
    return out


# ------------------------------------------------------------------------------------------------ fetching
def _git(args: List[str], cwd: Path, timeout: int = 300) -> Optional[str]:
    try:
        out = subprocess.run(["git", *args], cwd=cwd, capture_output=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return out.stdout.decode("utf-8", errors="replace") if out.returncode == 0 else None


def _git_bytes(args: List[str], cwd: Path, timeout: int = 300) -> Optional[bytes]:
    try:
        out = subprocess.run(["git", *args], cwd=cwd, capture_output=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return out.stdout if out.returncode == 0 else None


def _fetch_commit(cache: Path, owner: str, repo: str, sha: str) -> Optional[Path]:
    """A blobless bare clone holding the commit and its parent (blobs are fetched lazily by `git show`)."""
    g = cache / "git" / f"{owner}__{repo}"
    if not (g / "HEAD").exists():
        g.mkdir(parents=True, exist_ok=True)
        if _git(["init", "-q", "--bare"], g) is None or _git(["remote", "add", "origin", f"https://github.com/{owner}/{repo}"], g) is None:
            return None
    if _git(["cat-file", "-e", f"{sha}^{{commit}}"], g, 30) is None:
        if _git(["fetch", "-q", "--filter=blob:none", "--depth", "2", "origin", sha], g) is None:
            return None
    return g


def _fetch_one(cache: Path, cfg: dict, owner: str, repo: str, sha: str) -> str:
    cdir = cache / "commits" / f"{owner}__{repo}__{sha}"
    meta_p = cdir / "commit.json"
    if meta_p.exists():
        return "cached"
    cdir.mkdir(parents=True, exist_ok=True)
    g = _fetch_commit(cache, owner, repo, sha)
    full = _git(["rev-parse", f"{sha}^{{commit}}"], g, 30) if g else None
    parent = _git(["rev-parse", f"{sha}^1"], g, 30) if full else None
    if not full or not parent:
        meta_p.write_text(json.dumps({"unavailable": True}))
        return "commit_unavailable"
    full, parent = full.strip(), parent.strip()
    files = []
    for row in (_git(["diff", "--no-renames", "--name-status", parent, full], g) or "").splitlines():
        status, _, fn = row.partition("\t")
        if status != "M" or not fn.endswith(cfg["ext"]) or _TEST_PATH.search(fn):
            continue
        before = _git_bytes(["show", f"{parent}:{fn}"], g)
        after = _git_bytes(["show", f"{full}:{fn}"], g)
        patch = _git(["diff", "--no-renames", "-U0", parent, full, "--", fn], g) or ""
        if before is None or after is None:
            continue
        safe = fn.replace("/", "__")
        (cdir / "before").mkdir(parents=True, exist_ok=True)
        (cdir / "after").mkdir(parents=True, exist_ok=True)
        (cdir / "before" / safe).write_bytes(before)
        (cdir / "after" / safe).write_bytes(after)
        files.append({"path": fn, "stored": safe, "patch": patch,
                      "sha256_before": hashlib.sha256(before).hexdigest(),
                      "sha256_after": hashlib.sha256(after).hexdigest()})
    meta_p.write_text(json.dumps({"owner": owner, "repo": repo, "sha": full, "parent": parent, "files": files}, indent=1))
    return "fetched"


def fetch(lang: str, osv_zip: Optional[Path], splits: Path, cache: Path, split: str, limit: Optional[int] = None,
          workers: int = 8, cvefixes: Optional[Path] = None, primevul: Optional[Path] = None) -> Dict:
    cfg = LANG[lang]
    stats: Counter = Counter()
    if lang == "c":
        advs = cvefixes_advisories(cvefixes, primevul, split, splits, cfg["cwe_rules"], stats)
    else:
        ids = set((splits / cfg["split_ns"] / f"{split}.txt").read_text().split())
        advs = advisories(osv_zip, ids, cfg["cwe_rules"])
    keys = sorted(advs)[:limit] if limit else sorted(advs)
    cache.mkdir(parents=True, exist_ok=True)
    by_repo: Dict[Tuple[str, str], List[str]] = defaultdict(list)
    for key in keys:
        for owner, repo, sha in advs[key]["commits"]:
            if sha not in by_repo[(owner, repo)]:
                by_repo[(owner, repo)].append(sha)

    def one_repo(item) -> Counter:                 # commits of one repository run in order (one git dir each)
        (owner, repo), shas = item
        c: Counter = Counter()
        for sha in shas:
            c[_fetch_one(cache, cfg, owner, repo, sha)] += 1
        return c

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for n, c in enumerate(pool.map(one_repo, sorted(by_repo.items())), 1):
            stats.update(c)
            if n % 25 == 0:
                print(f"[fetch] {n}/{len(by_repo)} repositories {dict(stats)}", file=sys.stderr, flush=True)
    (cache / f"advisories-{lang}-{split}{ADV_SUFFIX if lang == 'c' else ''}.json").write_text(json.dumps([advs[k] for k in keys], indent=1))
    return {"advisories": len(keys), **stats}


# ------------------------------------------------------------------------------------------------ changed functions
def _hunk_lines(patch: str) -> Tuple[Set[int], Set[int]]:
    """Lines deleted from the old file and added to the new file, from a unified diff."""
    old_l, new_l = set(), set()
    o = nw = 0
    for line in patch.splitlines():
        m = re.match(r"@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@", line)
        if m:
            o, nw = int(m.group(1)), int(m.group(2))
            continue
        if line.startswith("-"):
            old_l.add(o)
            o += 1
        elif line.startswith("+"):
            new_l.add(nw)
            nw += 1
        elif line.startswith("\\"):
            continue
        else:
            o += 1
            nw += 1
    return old_l, new_l


def py_functions(text: str) -> Dict[str, Tuple[int, int]]:
    """qualified function name -> (first line, last line); decorators included."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return {}
    out: Dict[str, Tuple[int, int]] = {}

    def walk(node: ast.AST, prefix: str) -> None:
        for ch in ast.iter_child_nodes(node):
            if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                q = f"{prefix}{ch.name}"
                if not isinstance(ch, ast.ClassDef):
                    start = min([ch.lineno] + [d.lineno for d in ch.decorator_list])
                    out.setdefault(q, (start, ch.end_lineno or ch.lineno))
                walk(ch, q + ".")
    walk(tree, "")
    return out


_C_FUNC_PARSER = None


def c_functions(text: str) -> Dict[str, Tuple[int, int]]:
    """C/C++ function definitions: qualified name (Class::name, namespace::name) -> (first line, last line)."""
    global _C_FUNC_PARSER
    try:
        if _C_FUNC_PARSER is None:
            import tree_sitter_cpp
            from tree_sitter import Language, Parser
            _C_FUNC_PARSER = Parser(Language(tree_sitter_cpp.language()))
        tree = _C_FUNC_PARSER.parse(text.encode("utf-8", errors="replace"))
    except Exception:                               # noqa: BLE001 - no parser: no C/C++ functions
        return {}
    out: Dict[str, Tuple[int, int]] = {}

    def name_of(decl) -> Optional[str]:
        while decl is not None and decl.type not in ("function_declarator",):
            decl = decl.child_by_field_name("declarator")
        if decl is None:
            return None
        n = decl.child_by_field_name("declarator")
        return n.text.decode("utf-8", "replace") if n is not None else None

    def walk(node, prefix: str) -> None:
        for ch in node.children:
            if ch.type == "function_definition":
                nm = name_of(ch.child_by_field_name("declarator"))
                if nm:
                    out.setdefault(prefix + nm, (ch.start_point[0] + 1, ch.end_point[0] + 1))
            elif ch.type in ("namespace_definition", "class_specifier", "struct_specifier"):
                nm = ch.child_by_field_name("name")
                body = ch.child_by_field_name("body")
                if body is not None:
                    walk(body, prefix + (nm.text.decode("utf-8", "replace") + "::" if nm is not None else ""))
            elif ch.type in ("linkage_specification", "declaration_list", "preproc_if", "preproc_ifdef", "preproc_else",
                             "preproc_elif", "template_declaration", "field_declaration_list"):
                walk(ch, prefix)
    walk(tree.root_node, "")
    return out


def changed_pairs(meta: dict, cdir: Path, lang: str = "python") -> List[dict]:
    """[{file, func, before: (a, b), after: (a, b)}] for functions changed by the fix that exist on both sides."""
    out = []
    for f in meta.get("files", []):
        before = (cdir / "before" / f["stored"]).read_text(encoding="utf-8", errors="replace")
        after = (cdir / "after" / f["stored"]).read_text(encoding="utf-8", errors="replace")
        old_l, new_l = _hunk_lines(f.get("patch", ""))
        funcs = c_functions if lang == "c" else py_functions
        fb, fa = funcs(before), funcs(after)
        for name in sorted(set(fb) & set(fa)):
            (b0, b1), (a0, a1) = fb[name], fa[name]
            inner = [m for m in fb if m.startswith(name + ".")]       # a change inside a nested function belongs to it
            touched_b = {ln for ln in old_l if b0 <= ln <= b1 and not any(fb[m][0] <= ln <= fb[m][1] for m in inner)}
            touched_a = {ln for ln in new_l if a0 <= ln <= a1 and not any(fa[m][0] <= ln <= fa[m][1] for m in inner if m in fa)}
            if touched_b or touched_a:
                out.append({"file": f["stored"], "func": name, "before": (b0, b1), "after": (a0, a1)})
    return out


# ------------------------------------------------------------------------------------------------ scoring
def _scan(folder: Path) -> List[dict]:
    """Rules only, no model, scan only (the same entry point as evaluation.independent_benchmark)."""
    from evaluation.independent_benchmark import scan
    return scan(folder)


def rates(c: Dict[str, int]) -> Dict:
    tp, fp, fn, tn = (c.get(k, 0) for k in ("tp", "fp", "fn", "tn"))
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    spec = tn / (tn + fp) if tn + fp else None
    f1 = 2 * prec * rec / (prec + rec) if prec and rec else (0.0 if prec is not None and rec is not None else None)
    r4 = lambda x: None if x is None else round(x, 4)
    from evaluation.metrics import mcc
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": r4(prec), "recall": r4(rec), "specificity": r4(spec), "f1": r4(f1),
            "mcc": mcc(tp, fp, fn, tn)}


def score(lang: str, cache: Path, split: str, *, keep_details: bool = True, workers: int = 4) -> Dict:
    cfg = LANG[lang]
    advs = json.loads((cache / f"advisories-{lang}-{split}.json").read_text())
    excluded = Counter()
    other = cache / f"advisories-{lang}-{'dev' if split == 'heldout' else 'heldout'}.json"
    # a fix commit can fix CVEs on both sides of the split; such a commit is scored on neither side (counted)
    shared = {tuple(c) for a in json.loads(other.read_text()) for c in a["commits"]} if other.exists() else set()
    units: List[dict] = []                                # one per (advisory, commit) with at least one pair
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        jobs = []
        for adv in advs:
            for owner, repo, sha in adv["commits"]:
                if (owner, repo, sha) in shared:
                    excluded["commit_also_fixes_a_cve_on_the_other_side"] += 1
                    continue
                cdir = cache / "commits" / f"{owner}__{repo}__{sha}"
                mp = cdir / "commit.json"
                if not mp.exists():
                    excluded["not_fetched"] += 1
                    continue
                meta = json.loads(mp.read_text())
                if meta.get("unavailable"):
                    excluded["commit_unavailable"] += 1
                    continue
                if not meta.get("files"):
                    excluded["no_non_test_source_file_modified"] += 1
                    continue
                pairs = changed_pairs(meta, cdir, lang)
                if not pairs:
                    excluded["no_changed_function"] += 1
                    continue
                jobs.append((adv, cdir, meta, pairs))
        # each commit side is scanned as a repository of its own (no cross-file links between unrelated projects)
        folders = []
        for i, (adv, cdir, meta, pairs) in enumerate(jobs):
            for side in ("before", "after"):
                d = base / f"u{i:05d}" / side
                d.mkdir(parents=True)
                for f in meta["files"]:
                    (d / f["stored"]).write_bytes((cdir / side / f["stored"]).read_bytes())
                folders.append(d)
        findings: List[dict] = []
        if jobs:
            from concurrent.futures import ProcessPoolExecutor
            with ProcessPoolExecutor(max_workers=max(1, workers)) as pool:
                for d, part in zip(folders, pool.map(_scan, folders, chunksize=4)):
                    rel = d.relative_to(base)
                    for f in part:
                        f["file_path"] = str(rel / f["file_path"])
                        findings.append(f)
    hits: Dict[Tuple[int, str, str], List[Tuple[int, str]]] = defaultdict(list)
    for f in findings:
        parts = Path(f["file_path"]).parts
        if len(parts) < 3 or not parts[0].startswith("u"):
            continue
        hits[(int(parts[0][1:]), parts[1], parts[2])].append((int(f.get("line") or 0), f["rule_id"]))
    func_c, pair_c, adv_c = Counter(), Counter(), Counter()
    per_cwe: Dict[int, Counter] = defaultdict(Counter)
    seen_adv: Dict[str, Tuple[bool, bool]] = {}
    view_adv: Dict[str, Dict[str, Tuple[bool, bool]]] = {v: {} for v in cfg.get("views", {})}
    for i, (adv, cdir, meta, pairs) in enumerate(jobs):
        wanted = set().union(*(cfg["cwe_rules"][c] for c in adv["cwes"]))
        any_v = any_f = False
        detail = []
        for p in pairs:
            def flagged(side: str, span) -> bool:
                return any(span[0] <= ln <= span[1] and r in wanted for ln, r in hits.get((i, side, p["file"]), []))
            fv, ff = flagged("before", p["before"]), flagged("after", p["after"])
            any_v |= fv
            any_f |= ff
            detail.append({**p, "vuln_flagged": fv, "fixed_flagged": ff})
        prev = seen_adv.get(adv["key"], (False, False))
        seen_adv[adv["key"]] = (prev[0] or any_v, prev[1] or any_f)
        for view, cmap in cfg.get("views", {}).items():          # same scan, other rule sets
            w = set().union(*(cmap.get(c, set()) for c in adv["cwes"]))
            fv = any(p["before"][0] <= ln <= p["before"][1] and r in w
                     for p in pairs for ln, r in hits.get((i, "before", p["file"]), []))
            ff = any(p["after"][0] <= ln <= p["after"][1] and r in w
                     for p in pairs for ln, r in hits.get((i, "after", p["file"]), []))
            pv = view_adv[view].get(adv["key"], (False, False))
            view_adv[view][adv["key"]] = (pv[0] or fv, pv[1] or ff)
        units.append({"key": adv["key"], "cwes": adv["cwes"], "commit": f"{meta['owner']}/{meta['repo']}@{meta['sha']}",
                      "pairs": detail if keep_details else len(detail)})
    # per advisory (each CVE once): the vulnerable side is flagged if any changed function before the fix is
    for key, (fv, ff) in seen_adv.items():
        func_c["tp" if fv else "fn"] += 1
        func_c["fp" if ff else "tn"] += 1
        pair_c["P-C" if fv and not ff else "P-V" if fv and ff else "P-B" if not fv and not ff else "P-R"] += 1
        cwes = next(u["cwes"] for u in units if u["key"] == key)
        for c in cwes:
            per_cwe[c]["tp" if fv else "fn"] += 1
            per_cwe[c]["fp" if ff else "tn"] += 1
    views_out = {}
    for view, adv_map in view_adv.items():
        vc, vp = Counter(), Counter()
        for fv, ff in adv_map.values():
            vc["tp" if fv else "fn"] += 1
            vc["fp" if ff else "tn"] += 1
            vp["P-C" if fv and not ff else "P-V" if fv and ff else "P-B" if not fv and not ff else "P-R"] += 1
        views_out[view] = {"per_advisory": rates(vc), "pairs": dict(vp)}
    return {"dataset": f"real CVE fix pairs ({lang}, {cfg['source']})", "split": split, "views": views_out,
            "mapping_version": cfg["mapping_version"], "advisories_scored": len(seen_adv), "commits_scored": len(jobs),
            "excluded": dict(excluded), "per_advisory": rates(func_c), "pairs": dict(pair_c),
            "per_cwe": {f"CWE-{c}": rates(v) for c, v in sorted(per_cwe.items())}, "units": units,
            "note": "Each advisory counts once. Positive: the changed functions before the fix; negative: the same functions "
                    "after it. A finding counts only if its rule maps to the advisory's CWE and it is inside a changed function."}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["fetch", "score"])
    ap.add_argument("--lang", choices=sorted(LANG), default="python")
    ap.add_argument("--osv", type=Path, help="OSV ecosystem zip (fetch, python)")
    ap.add_argument("--cvefixes", type=Path, help="CVEfixes fixes table, TSV: CVE, commit, repository URL (fetch, c)")
    ap.add_argument("--primevul", type=Path, help="PrimeVul_v0.1 folder, for CWE ids (fetch, c)")
    ap.add_argument("--splits", type=Path, required=True)
    ap.add_argument("--cache", type=Path, required=True)
    ap.add_argument("--split", choices=["dev", "heldout"], default="dev")
    ap.add_argument("--limit", type=int)
    ap.add_argument("--workers", type=int, default=4, help="parallel scan processes (score) / repositories fetched at once")
    ap.add_argument("--out", type=Path, default=ROOT / "reports" / "validation")
    args = ap.parse_args(argv)
    if args.lang == "c" and C_MAPPING != 2 and args.split == "heldout":
        ap.error("the CVEfixes held-out set was scored once with mapping v2 (frozen); it is never refetched or rescored")
    if args.action == "fetch":
        print(json.dumps(fetch(args.lang, args.osv, args.splits, args.cache, args.split, args.limit, workers=args.workers,
                               cvefixes=args.cvefixes, primevul=args.primevul), indent=1))
        return 0
    started = time.time()
    if args.lang == "c":
        os.environ["CODEGHOST_C_TIME_BUDGET_S"] = "0"        # no time cut-off: results independent of machine speed
    res = score(args.lang, args.cache, args.split, workers=args.workers)
    try:
        commit = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
    except OSError:
        commit = ""
    split_file = args.splits / LANG[args.lang]["split_ns"] / f"{args.split}.txt"
    res["meta"] = {"codeghost_commit": commit, "seconds": round(time.time() - started, 1), "mode": "rules only, no model, scan only",
                   "split_list_sha256": hashlib.sha256(split_file.read_bytes()).hexdigest(),
                   "command": "python -m evaluation.cve_pairs " + " ".join(argv if argv is not None else sys.argv[1:])}
    args.out.mkdir(parents=True, exist_ok=True)
    path = args.out / f"cve-pairs-{args.lang}{'' if args.split == 'heldout' else '-dev'}.json"
    path.write_text(json.dumps(res, indent=1))
    print(json.dumps({k: v for k, v in res.items() if k != "units"}, indent=1))
    print(f"wrote {path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
