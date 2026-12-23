"""Independent detection benchmark: score CodeGhost (rules only, no model) on the HELD-OUT slices of four public
datasets that CodeGhost was never written against.

    python -m evaluation.independent_benchmark owasp-python --data <datasets>/raw --splits <datasets>/splits
    python -m evaluation.independent_benchmark secbench-js  --data ... --splits ...
    python -m evaluation.independent_benchmark juliet-java  --data ... --splits ...
    python -m evaluation.independent_benchmark juliet-c     --data ... --splits ...
    python -m evaluation.independent_benchmark primevul     --data ... --splits ...

Pre-registration: this file (the category/CWE mappings, the windows and the scoring rules) was committed BEFORE
CodeGhost was run on any of these datasets. A change after the first run must be a new mapping version, with the
first-run numbers kept. Held-out cases are only counted: no rule, prompt or model is tuned on them.

The datasets and split lists are not in this repository (licences and size); see the project's datasets/MANIFEST.json.
The held-out rule is sha256("<namespace>:<key>") % 100 < 30, split by commit or CVE so the same bug is on the same side
in every dataset.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from benchmarks.false_negatives.classes import CLASSES  # noqa: E402

MAPPING_VERSION = 1
NO_RULE: Set[str] = set()

# ------------------------------------------------------------------------------------------------ mappings (v1)
# OWASP Benchmark Python category -> accepted CodeGhost rule ids (from the rule classes, chosen from what each
# category means). Categories CodeGhost has no Python rule for map to NO_RULE and are reported as not covered.
OWASP_PY_CATEGORY: Dict[str, Set[str]] = {
    "cmdi": CLASSES["command_injection"],
    "codeinj": CLASSES["code_injection"],
    "deserialization": CLASSES["deserialization"],
    "hash": CLASSES["weak_hash"],
    "ldapi": NO_RULE,
    "pathtraver": CLASSES["path_traversal"],
    "redirect": CLASSES["open_redirect"],
    "securecookie": CLASSES["insecure_cookie"],
    "sqli": CLASSES["sql_injection"],
    "trustbound": NO_RULE,
    "weakrand": CLASSES["weak_random"],
    "xpathi": NO_RULE,
    "xss": CLASSES["xss"],
    "xxe": CLASSES["xxe"],
}

# SecBench.js vulnerability class -> rule ids. CodeGhost has no prototype-pollution or ReDoS rule.
SECBENCH_CLASS: Dict[str, Set[str]] = {
    "code-injection": CLASSES["code_injection"],
    "command-injection": CLASSES["command_injection"],
    "path-traversal": CLASSES["path_traversal"],
    "prototype-pollution": NO_RULE,
    "redos": NO_RULE,
}
SECBENCH_SINK_WINDOW = 2          # a finding counts for the sink when it is within +-2 lines of the labelled sink line

# CWE number -> rule ids, used for Juliet and for PrimeVul's CWE-matched view. CWEs not listed: no CodeGhost rule.
_MEM = CLASSES["unsafe_memory"]
CWE_RULES: Dict[int, Set[str]] = {
    22: CLASSES["path_traversal"], 23: CLASSES["path_traversal"], 36: CLASSES["path_traversal"],
    78: CLASSES["command_injection"],
    79: CLASSES["xss"], 80: CLASSES["xss"], 81: CLASSES["xss"], 83: CLASSES["xss"],
    89: CLASSES["sql_injection"],
    90: {"JAVA_LDAP_INJECTION"},
    643: {"JAVA_XPATH_INJECTION"},
    601: CLASSES["open_redirect"],
    134: {"C_FORMAT_STRING"},
    119: _MEM, 120: _MEM, 121: _MEM, 122: _MEM, 124: _MEM, 125: _MEM, 126: _MEM, 127: _MEM, 131: _MEM, 242: _MEM,
    680: _MEM, 785: _MEM, 787: _MEM, 805: _MEM, 806: _MEM,
    415: {"C_DOUBLE_FREE"},
    467: {"C_SIZEOF_POINTER"},
    259: CLASSES["hardcoded_secret"], 321: CLASSES["hardcoded_secret"], 798: CLASSES["hardcoded_secret"],
    327: CLASSES["weak_hash"], 328: CLASSES["weak_hash"], 759: CLASSES["weak_hash"], 760: CLASSES["weak_hash"],
    330: CLASSES["weak_random"], 338: CLASSES["weak_random"],
    614: CLASSES["insecure_cookie"],
    369: CLASSES["division_by_zero"],
    390: CLASSES["bare_except"], 396: CLASSES["bare_except"], 1069: CLASSES["bare_except"],
    561: CLASSES["unreachable_code"],
}

# PrimeVul "any finding" view: a function is flagged by any rule in these security classes.
C_SECURITY_RULES: Set[str] = set().union(*(CLASSES[c] for c in (
    "unsafe_memory", "command_injection", "path_traversal", "hardcoded_secret", "weak_hash", "weak_random",
    "tls_verification_off", "sql_injection", "code_injection")))


# ------------------------------------------------------------------------------------------------ mappings (v2)
# Mapping v2, fixed before any held-out run of the taint phase (PR 5 Python taint, PR 6 C/C++ data flow). v2 = every
# v1 rule set plus the rule ids those PRs added; nothing is removed, so a v2 number is never helped by dropping a rule.
# Each runner also reports the same scan scored with the v1 rules ("v1_rules") and with only the new rules
# ("new_rules_only"), so old-rule and new-rule detection can be told apart.
C_NEW_MEM: Set[str] = {"C_BUFFER_OVERFLOW", "C_BUFFER_UNDERWRITE", "C_BUFFER_OVERREAD", "C_BUFFER_UNDERREAD",
                       "C_TAINT_BUFFER_ACCESS", "C_ALLOC_SIZE"}
NEW_RULES_V2: Dict[int, Set[str]] = {
    22: {"C_TAINT_PATH_TRAVERSAL"}, 23: {"C_TAINT_PATH_TRAVERSAL"}, 36: {"C_TAINT_PATH_TRAVERSAL"},
    78: {"C_TAINT_COMMAND_INJECTION"},
    89: {"C_TAINT_SQL_INJECTION"},
    90: {"C_TAINT_LDAP_INJECTION"},
    134: {"C_TAINT_FORMAT_STRING"},
    **{c: C_NEW_MEM for c in (119, 120, 121, 122, 124, 125, 126, 127, 129, 131, 680, 787, 789, 805, 806)},
    415: {"C_FLOW_DOUBLE_FREE"},
    416: {"C_USE_AFTER_FREE", "C_FLOW_USE_AFTER_FREE"},
    369: {"C_DIVIDE_BY_ZERO"},
}
_V1 = {"owasp": OWASP_PY_CATEGORY, "secbench": SECBENCH_CLASS, "cwe": CWE_RULES, "c_security": C_SECURITY_RULES}
_V2 = {
    "owasp": {**OWASP_PY_CATEGORY, "codeinj": OWASP_PY_CATEGORY["codeinj"] | {"TAINT_TEMPLATE_INJECTION"}},
    "secbench": SECBENCH_CLASS,
    "cwe": {**CWE_RULES, **{c: CWE_RULES.get(c, NO_RULE) | r for c, r in NEW_RULES_V2.items()}},
    "c_security": C_SECURITY_RULES | {"C_TAINT_COMMAND_INJECTION", "C_TAINT_FORMAT_STRING", "C_TAINT_PATH_TRAVERSAL",
                                      "C_TAINT_LDAP_INJECTION", "C_TAINT_SQL_INJECTION", "C_FLOW_DOUBLE_FREE",
                                      "C_FLOW_USE_AFTER_FREE", "C_DIVIDE_BY_ZERO"} | C_NEW_MEM,
}
# v2 also changes how Juliet C/C++ is fed to the scanner: case headers (.h) are copied too (v1: .c/.cpp only, so
# multi-file cases lost their shared declarations), cases are scanned in fixed batches, and the C analysis time
# budget is switched off so results do not depend on machine speed.
JULIET_C_BATCH_V2 = 50
# Mapping v3 (post-benchmark engineering, fixed BEFORE any scan of reserve v3): v2 plus the rule ids for the memory
# lifetime, null pointer and integer classes added after the CVEfixes held-out run. Nothing is removed. v2 numbers keep
# being computed with v2, so the frozen CVEfixes result (cve-repo-c.json) is untouched.
NEW_RULES_V3: Dict[int, Set[str]] = {
    416: {"C_FLOW_USE_AFTER_FREE", "C_USE_AFTER_FREE", "C_FLOW_RETURN_LOCAL"},
    415: {"C_FLOW_DOUBLE_FREE"},
    **{c: {"C_FLOW_INVALID_FREE"} for c in (590, 761, 763)},
    762: {"C_FLOW_ALLOC_MISMATCH"},
    562: {"C_FLOW_RETURN_LOCAL"},
    **{c: {"C_NULL_DEREFERENCE"} for c in (476, 690)},
    190: {"C_INT_OVERFLOW"}, 680: {"C_INT_OVERFLOW"},
    191: {"C_INT_UNDERFLOW"},
    **{c: {"C_INT_TRUNCATION"} for c in (194, 195, 197, 681)},
    **{c: {"C_FLOW_RESOURCE_LIFETIME"} for c in (672, 910, 1341)},
    369: {"C_DIVIDE_BY_ZERO"},
}
_V3_NEW_C = set().union(*NEW_RULES_V3.values())
_V3 = {
    "owasp": _V2["owasp"], "secbench": _V2["secbench"],
    "cwe": {**_V2["cwe"], **{c: _V2["cwe"].get(c, NO_RULE) | r for c, r in NEW_RULES_V3.items()}},
    "c_security": _V2["c_security"] | _V3_NEW_C,
}
# also: the integer rules count for the memory CWEs they lead to (an overflowed size is how most CWE-787/122 happen)
for _c in (119, 120, 122, 131, 787, 805):
    _V3["cwe"][_c] = _V3["cwe"][_c] | {"C_INT_OVERFLOW", "C_INT_UNDERFLOW", "C_INT_TRUNCATION"}
MAPPINGS = {1: _V1, 2: _V2, 3: _V3}


def set_mapping(version: int) -> None:
    """Select the rule mapping every runner uses. v1 stays the default so earlier results reproduce."""
    global MAPPING_VERSION, OWASP_PY_CATEGORY, SECBENCH_CLASS, CWE_RULES, C_SECURITY_RULES
    m = MAPPINGS[version]
    MAPPING_VERSION = version
    OWASP_PY_CATEGORY, SECBENCH_CLASS, CWE_RULES, C_SECURITY_RULES = m["owasp"], m["secbench"], m["cwe"], m["c_security"]


def views() -> Dict[str, Dict]:
    """Extra scoring views of one scan under v2: the v1 rules alone and the new rules alone."""
    if MAPPING_VERSION < 2:
        return {}
    new = {"owasp": {k: v - _V1["owasp"].get(k, NO_RULE) for k, v in _V2["owasp"].items()},
           "secbench": {k: NO_RULE for k in _V2["secbench"]},
           "cwe": {k: v - _V1["cwe"].get(k, NO_RULE) for k, v in _V2["cwe"].items()},
           "c_security": _V2["c_security"] - _V1["c_security"]}
    return {"v1_rules": _V1, "new_rules_only": new}


# ------------------------------------------------------------------------------------------------ helpers
SPLIT = "heldout"                 # --split dev only to check the scoring plumbing; reported numbers are held-out


def heldout(splits: Path, name: str) -> Set[str]:
    return {x for x in (splits / name / f"{SPLIT}.txt").read_text(encoding="utf-8").split("\n") if x}


def scan(folder: Path) -> List[dict]:
    """Rules only, no model, scan only: CodeGhost's findings for every file under ``folder``."""
    from codeghost_core.pipeline import run_fix
    with tempfile.TemporaryDirectory() as out:
        run_fix(str(folder), out, scan_only=True, write_tree=False, use_model=False)
        data = json.loads((Path(out) / "findings.json").read_text(encoding="utf-8"))
    return data["findings"] if isinstance(data, dict) else data


def rates(c: Dict[str, int]) -> Dict:
    pos, neg = c.get("tp", 0) + c.get("fn", 0), c.get("fp", 0) + c.get("tn", 0)
    tpr = c.get("tp", 0) / pos if pos else None
    fpr = c.get("fp", 0) / neg if neg else None
    out = {**c, "vulnerable": pos, "safe": neg,
           "tpr": None if tpr is None else round(tpr, 4), "fpr": None if fpr is None else round(fpr, 4)}
    if tpr is not None and fpr is not None:
        out["score"] = round(tpr - fpr, 4)
    if MAPPING_VERSION >= 2:                      # v2 adds the remaining confusion-matrix rates (v1 output unchanged)
        tp, fp = c.get("tp", 0), c.get("fp", 0)
        prec = tp / (tp + fp) if tp + fp else None
        out["precision"] = None if prec is None else round(prec, 4)
        out["recall"] = out["tpr"]
        out["specificity"] = None if fpr is None else round(1 - fpr, 4)
        out["f1"] = round(2 * prec * tpr / (prec + tpr), 4) if prec and tpr else (0.0 if tpr is not None else None)
        from evaluation.metrics import mcc
        out["mcc"] = mcc(tp, fp, c.get("fn", 0), c.get("tn", 0))
    return out


def add(total: Dict[str, int], c: Dict[str, int]) -> None:
    for k, v in c.items():
        total[k] = total.get(k, 0) + v


def meta(extra: Dict) -> Dict:
    from codeghost_core.cli import _version
    sha = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
    return {"codeghost_version": _version(), "codeghost_commit": sha, "mapping_version": MAPPING_VERSION,
            "mode": "rules only, no model, scan only", "split": SPLIT, **extra}


# ------------------------------------------------------------------------------------------------ OWASP Python
def run_owasp_python(data: Path, splits: Path) -> Dict:
    bench = data / "OWASP-Benchmark_BenchmarkPython"
    held = heldout(splits, "owasp-benchmark-python")
    expected = {}
    for line in (bench / "expectedresults-0.1.csv").read_text(encoding="utf-8").splitlines():
        row = line.split(",")
        if row and not row[0].startswith("#") and row[0] in held:
            expected[row[0]] = {"category": row[1], "vulnerable": row[2].strip().lower() == "true"}
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "testcode"
        work.mkdir()
        for case in expected:                     # only held-out test files (helpers are copied so imports resolve)
            shutil.copy2(bench / "testcode" / f"{case}.py", work / f"{case}.py")
        if (bench / "helpers").is_dir():
            shutil.copytree(bench / "helpers", work / "helpers")
        findings = scan(work)
    rules = defaultdict(set)
    for f in findings:
        m = re.search(r"(BenchmarkTest\d+)\.py$", f["file_path"])
        if m:
            rules[m.group(1)].add(f["rule_id"])

    def score(catmap: Dict[str, Set[str]]):
        cats: Dict[str, Dict[str, int]] = defaultdict(lambda: {"tp": 0, "fn": 0, "fp": 0, "tn": 0})
        for case, info in expected.items():
            flagged = bool(rules.get(case, set()) & catmap.get(info["category"], NO_RULE))
            key = ("tp" if flagged else "fn") if info["vulnerable"] else ("fp" if flagged else "tn")
            cats[info["category"]][key] += 1
        covered, everything = {}, {}
        rows = {}
        for cat, c in sorted(cats.items()):
            rows[cat] = {**rates(c), "covered": bool(OWASP_PY_CATEGORY.get(cat))}
            add(everything, c)
            if rows[cat]["covered"]:
                add(covered, c)
        return rows, rates(everything), rates(covered)

    rows, everything, covered = score(OWASP_PY_CATEGORY)
    out = {"dataset": "OWASP Benchmark Python 0.1", "cases": len(expected), "categories": rows,
           "overall_all_categories": everything, "overall_covered_categories": covered}
    if views():
        out["views"] = {}
        for name, m in views().items():
            r, _, cov = score(m["owasp"])
            out["views"][name] = {"overall_covered_categories": cov, "categories": r}
    return out


# ------------------------------------------------------------------------------------------------ SecBench.js
def _npm_fetch(name: str, version: str, dest: Path) -> Optional[Path]:
    dest.mkdir(parents=True, exist_ok=True)
    try:
        r = subprocess.run(["npm", "pack", f"{name}@{version}", "--silent", "--pack-destination", str(dest)],
                           capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError):
        return None
    tgz = [p for p in dest.glob("*.tgz")]
    if r.returncode != 0 or not tgz:
        return None
    out = dest / "src"
    with tarfile.open(tgz[0]) as tf:
        safe = [m for m in tf.getmembers() if not (m.name.startswith("/") or ".." in Path(m.name).parts)
                and (m.isfile() or m.isdir())]
        try:
            tf.extractall(out, members=safe, filter="data")
        except TypeError:                               # Python < 3.12 without extraction filters
            tf.extractall(out, members=safe)
    tgz[0].unlink()
    roots = [p for p in out.iterdir() if p.is_dir()]
    return roots[0] if len(roots) == 1 else out


def run_secbench(data: Path, splits: Path, max_cases: Optional[int] = None) -> Dict:
    sb = data / "cristianstaicu_SecBench.js"
    held = sorted(heldout(splits, "secbench-js"))
    if max_cases:
        held = held[::max(1, len(held) // max_cases)][:max_cases]
    per_class: Dict[str, Dict[str, int]] = defaultdict(Counter)
    cases = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "pkgs"
        fetched = {}
        for unit in held:
            cls, pkgdir = unit.split("/", 1)
            meta_p = sb / cls / pkgdir / "package.json"
            info = json.loads(meta_p.read_text(encoding="utf-8")) if meta_p.is_file() else {}
            deps = info.get("dependencies") or {}
            sink = info.get("sink") or ""
            if len(deps) != 1:
                cases.append({"unit": unit, "class": cls, "status": "no single package in metadata"})
                per_class[cls]["unavailable"] += 1
                continue
            (name, version), = deps.items()
            src = _npm_fetch(name, version, root / unit.replace("/", "__"))
            if src is None:
                cases.append({"unit": unit, "class": cls, "status": "not downloadable from npm"})
                per_class[cls]["unavailable"] += 1
                continue
            fetched[unit] = (cls, src, sink)
        findings = scan(root) if fetched else []
    by_dir = defaultdict(list)
    for f in findings:
        by_dir[f["file_path"].split("/", 1)[0]].append(f)
    for unit, (cls, src, sink) in fetched.items():
        key = unit.replace("/", "__")
        wanted = SECBENCH_CLASS[cls]
        pkg_findings = by_dir.get(key, [])
        rel_base = src.relative_to(root / key)        # e.g. src/package
        of_class = [f for f in pkg_findings if f["rule_id"] in wanted]
        sink_hit = False
        m = re.match(r"(.+?):(\d+)(?::\d+)?$", sink)
        if m and of_class:
            sink_file = (Path(key) / rel_base / m.group(1)).as_posix()
            line = int(m.group(2))
            sink_hit = any(f["file_path"] == sink_file and abs(int(f.get("line") or 0) - line) <= SECBENCH_SINK_WINDOW
                           for f in of_class)
        per_class[cls]["scored"] += 1
        per_class[cls]["package_flagged"] += bool(of_class)
        per_class[cls]["sink_flagged"] += sink_hit
        per_class[cls]["findings_of_class"] += len(of_class)
        cases.append({"unit": unit, "class": cls, "status": "scored", "package_flagged": bool(of_class),
                      "sink_flagged": sink_hit, "sink": sink, "findings_of_class": len(of_class)})
    rows = {}
    tot: Dict[str, int] = Counter()
    for cls, c in sorted(per_class.items()):
        n = c["scored"]
        rows[cls] = {**c, "covered": bool(SECBENCH_CLASS[cls]),
                     "sink_recall": round(c["sink_flagged"] / n, 4) if n else None,
                     "package_recall": round(c["package_flagged"] / n, 4) if n else None}
        tot.update(c)
    n = tot["scored"]
    return {"dataset": "SecBench.js", "units": len(held), "classes": rows,
            "overall": {**tot, "sink_recall": round(tot["sink_flagged"] / n, 4) if n else None,
                        "package_recall": round(tot["package_flagged"] / n, 4) if n else None},
            "note": "Every SecBench.js package is vulnerable, so this measures recall only; there are no safe cases.",
            "cases": cases}


# ------------------------------------------------------------------------------------------------ Juliet
_JULIET_ID = re.compile(r"^(CWE.*?_\d+)([a-z]|_bad|_good\w*|_base|_helper\w*)?$")
_JAVA_METHOD = re.compile(r"^\s*(?:public|private|protected)?\s*(?:static\s+)?[\w<>\[\],\s]+?\s+((?:bad|good)\w*)\s*\(")


def _case_id(stem: str) -> str:
    m = _JULIET_ID.match(stem)
    return m.group(1) if m else stem


def _cwe_of(case: str) -> int:
    return int(re.match(r"CWE(\d+)", case).group(1))


def java_regions(text: str) -> Dict[int, str]:
    """line number -> "bad"/"good" for lines inside methods whose names start with bad / good."""
    lines = text.splitlines()
    out: Dict[int, str] = {}
    i = 0
    while i < len(lines):
        m = _JAVA_METHOD.match(lines[i])
        if not m or lines[i].rstrip().endswith(";"):
            i += 1
            continue
        kind = "bad" if m.group(1).startswith("bad") else "good"
        depth, started, j = 0, False, i
        while j < len(lines):
            depth += lines[j].count("{") - lines[j].count("}")
            started = started or "{" in lines[j]
            out[j + 1] = kind
            if started and depth <= 0:
                break
            j += 1
        i = j + 1
    return out


def c_regions(text: str) -> Dict[int, str]:
    """line number -> "bad"/"good" from Juliet's #ifndef OMITBAD / OMITGOOD blocks."""
    out: Dict[int, str] = {}
    stack: List[Optional[str]] = []
    for n, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if s.startswith("#if"):
            stack.append("bad" if "OMITBAD" in s else "good" if "OMITGOOD" in s else None)
            continue
        if s.startswith("#endif"):
            if stack:
                stack.pop()
            continue
        kind = next((k for k in reversed(stack) if k), None)
        if kind:
            out[n] = kind
    return out


def run_juliet(data: Path, splits: Path, lang: str, max_cases: Optional[int] = None, cwe: Optional[int] = None) -> Dict:
    if lang == "java":
        base = data / "UnitTestBot_juliet-java-test-suite"
        files = [p for p in base.rglob("*.java") if p.name.startswith("CWE")]
        support = base / "juliet-support" / "src" / "main" / "java"
        held = heldout(splits, "juliet-java")
        regions = java_regions
    else:
        base = data / "arichardson_juliet-test-suite-c"
        exts = (".c", ".cpp", ".h") if MAPPING_VERSION >= 2 else (".c", ".cpp")
        files = [p for p in (base / "testcases").rglob("*") if p.suffix in exts and p.name.startswith("CWE")]
        support = base / "testcasesupport"
        held = heldout(splits, "juliet-c-cpp")
        regions = c_regions
    by_case: Dict[str, List[Path]] = defaultdict(list)
    for p in files:
        cid = _case_id(p.stem)
        if cid in held:
            by_case[cid].append(p)
    chosen = sorted(c for c in by_case if cwe is None or _cwe_of(c) == cwe)
    if max_cases:
        chosen = chosen[:max_cases]
    # Scan one CWE at a time (memory), each in its own folder with the support files.
    cwe_cases: Dict[int, List[str]] = defaultdict(list)
    for cid in chosen:
        cwe_cases[_cwe_of(cid)].append(cid)
    maps = {"mapping": CWE_RULES, **{k: m["cwe"] for k, m in views().items()}}
    per_cwe: Dict[str, Dict[int, Dict[str, int]]] = {k: {} for k in maps}
    batch = JULIET_C_BATCH_V2 if MAPPING_VERSION >= 2 and lang != "java" else None
    started = time.time()
    for cwe, all_cids in sorted(cwe_cases.items()):
        groups = [all_cids[i:i + batch] for i in range(0, len(all_cids), batch)] if batch else [all_cids]
        findings, texts = [], {}
        for cids in groups:
            with tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp) / "w"
                (work / "cases").mkdir(parents=True)
                if support.is_dir():
                    shutil.copytree(support, work / "support")
                for cid in cids:
                    for p in by_case[cid]:
                        shutil.copy2(p, work / "cases" / p.name)
                findings += scan(work)
                texts.update({p.name: (work / "cases" / p.name).read_text(encoding="utf-8", errors="replace")
                              for cid in cids for p in by_case[cid] if p.suffix != ".h"})
        reg = {name: regions(t) for name, t in texts.items()}
        for view, cwe_map in maps.items():
            hit: Dict[Tuple[str, str], bool] = defaultdict(bool)
            wanted = cwe_map.get(cwe, NO_RULE)
            for f in findings:
                name = Path(f["file_path"]).name
                if not f["file_path"].startswith("cases/") or name not in reg or f["rule_id"] not in wanted:
                    continue
                kind = reg[name].get(int(f.get("line") or 0))
                if kind:
                    hit[(_case_id(Path(name).stem), kind)] = True
            c = {"tp": 0, "fn": 0, "fp": 0, "tn": 0}
            for cid in all_cids:
                c["tp" if hit[(cid, "bad")] else "fn"] += 1
                c["fp" if hit[(cid, "good")] else "tn"] += 1
            per_cwe[view][cwe] = c
        print(f"[juliet-{lang}] CWE{cwe}: {len(all_cids)} cases {per_cwe['mapping'][cwe]} ({time.time() - started:.0f}s)",
              file=sys.stderr, flush=True)

    def table(counts: Dict[int, Dict[str, int]]):
        rows, covered, everything = {}, {}, {}
        for cwe, c in sorted(counts.items()):
            rows[f"CWE-{cwe}"] = {**rates(c), "covered": bool(CWE_RULES.get(cwe))}
            add(everything, c)
            if CWE_RULES.get(cwe):
                add(covered, c)
        return rows, rates(covered), rates(everything)

    rows, covered, everything = table(per_cwe["mapping"])
    n_cov = sum(1 for r in rows.values() if r["covered"])
    out = {"dataset": f"NIST Juliet {'Java' if lang == 'java' else 'C/C++'} 1.3", "cases": len(chosen),
           "cwes": len(rows), "cwes_with_a_codeghost_rule": n_cov,
           "cases_in_covered_cwes": sum(r["vulnerable"] for r in rows.values() if r["covered"]),
           "per_cwe": rows, "overall_covered_cwes": covered, "overall_all_cwes": everything,
           "note": "Each case has bad (vulnerable) and good (fixed) functions. TP: a mapped finding inside a bad "
                   "function; FP: one inside a good function. Only findings of the case's own CWE count."}
    if batch:
        out["batch_cases_per_scan"] = batch
    if len(maps) > 1:
        out["views"] = {}
        for view in maps:
            if view != "mapping":
                r, cov, _ = table(per_cwe[view])
                out["views"][view] = {"overall_covered_cwes": cov, "per_cwe": r}
    return out


# ------------------------------------------------------------------------------------------------ PrimeVul
def run_primevul(data: Path, splits: Path) -> Dict:
    pv = data / "primevul" / "PrimeVul_v0.1"
    held = heldout(splits, "primevul")
    recs = [json.loads(line) for line in (pv / "primevul_test_paired.jsonl").read_text(encoding="utf-8").splitlines() if line]
    # Pair by (commit, function signature): one vulnerable and one fixed version. The file is mostly in adjacent
    # pairs, but not always; groups that are not exactly one of each are left out and counted.
    groups: Dict[Tuple[str, str], List[dict]] = defaultdict(list)
    for r in recs:
        groups[(r["commit_id"], r["func"].split("(", 1)[0].strip())].append(r)
    pairs, unpaired = [], 0
    for (commit, _), rs in groups.items():
        vulns = [r for r in rs if str(r["target"]) == "1"]
        fixes = [r for r in rs if str(r["target"]) == "0"]
        if len(vulns) != 1 or len(fixes) != 1:
            unpaired += len(rs)
            continue
        if commit in held:
            pairs.append((vulns[0], fixes[0]))
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "f"
        work.mkdir()
        for k, (v, f) in enumerate(pairs):
            ext = str(v.get("file_name") or "x.c").rsplit(".", 1)[-1].lower()
            ext = ext if ext in ("c", "cc", "cpp", "cxx", "h", "hpp") else "c"
            (work / f"p{k:04d}_vuln.{ext}").write_text(v["func"], encoding="utf-8")
            (work / f"p{k:04d}_fixed.{ext}").write_text(f["func"], encoding="utf-8")
        findings = scan(work)
    rules_by_file: Dict[str, Set[str]] = defaultdict(set)
    for f in findings:
        rules_by_file[Path(f["file_path"]).stem].add(f["rule_id"])

    def cwes(rec) -> Set[int]:
        return {int(x) for x in re.findall(r"CWE-(\d+)", str(rec.get("cwe")))}

    out_views = {}
    rule_maps = {"": (CWE_RULES, C_SECURITY_RULES),
                 **{f"{k}:": (m["cwe"], m["c_security"]) for k, m in views().items()}}
    for prefix, view in [(p, v) for p in rule_maps for v in ("any_security_finding", "cwe_matched")]:
        cwe_map, sec_rules = rule_maps[prefix]
        c = Counter()
        for k, (v, f) in enumerate(pairs):
            if view == "cwe_matched":
                if not any(CWE_RULES.get(w) for w in cwes(v)):      # same denominator in every rule view
                    c["pairs_without_a_codeghost_rule"] += 1
                    continue
                wanted = set().union(*(cwe_map.get(w, NO_RULE) for w in cwes(v)))
            else:
                wanted = sec_rules
            fv = bool(rules_by_file[f"p{k:04d}_vuln"] & wanted)
            ff = bool(rules_by_file[f"p{k:04d}_fixed"] & wanted)
            c["pairs"] += 1
            c["P-C (vulnerable flagged, fixed not)" if fv and not ff else
              "P-V (both flagged)" if fv and ff else
              "P-B (neither flagged)" if not fv and not ff else
              "P-R (only the fixed one flagged)"] += 1
        out_views[prefix + view] = dict(c)
    return {"dataset": "PrimeVul v0.1 paired test (held-out commits)", "pairs": len(pairs), "views": out_views,
            "records_left_out_unpaired": unpaired,
            "note": "PrimeVul's pairwise metrics: P-C is the only correct outcome (the vulnerable function is "
                    "flagged and its fixed version is not). A tool that flags everything gets 0% P-C."}


# ------------------------------------------------------------------------------------------------ main
RUNNERS = {"owasp-python": run_owasp_python, "secbench-js": run_secbench,
           "juliet-java": lambda d, s, **k: run_juliet(d, s, "java", **k),
           "juliet-c": lambda d, s, **k: run_juliet(d, s, "c", **k), "primevul": run_primevul}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dataset", choices=sorted(RUNNERS))
    ap.add_argument("--data", type=Path, required=True, help="folder holding the raw datasets (datasets/raw)")
    ap.add_argument("--splits", type=Path, required=True, help="folder holding the split lists (datasets/splits)")
    ap.add_argument("--out", type=Path, default=ROOT / "reports" / "validation")
    ap.add_argument("--max-cases", type=int, help="Juliet / SecBench.js: score only N cases (smoke test)")
    ap.add_argument("--cwe", type=int, help="Juliet only: one CWE (smoke test)")
    ap.add_argument("--split", choices=["heldout", "dev"], default="heldout",
                    help="dev only to check the plumbing (written with a -dev suffix); the reported numbers are held-out")
    ap.add_argument("--mapping", type=int, choices=sorted(MAPPINGS), default=1,
                    help="rule mapping version (v1: PR 3; v2: taint phase, adds the PR 5/6 rule ids)")
    args = ap.parse_args(argv)
    global SPLIT
    SPLIT = args.split
    set_mapping(args.mapping)
    if args.mapping >= 2:
        os.environ["CODEGHOST_C_TIME_BUDGET_S"] = "0"            # no time cut-off: results independent of machine speed
    started = time.time()
    kw = {k: v for k, v in (("max_cases", args.max_cases), ("cwe", args.cwe)) if v} if args.dataset.startswith("juliet") \
        else {"max_cases": args.max_cases} if args.dataset == "secbench-js" and args.max_cases else {}
    result = RUNNERS[args.dataset](args.data, args.splits, **kw)
    result["meta"] = meta({"seconds": round(time.time() - started, 1),
                           "command": "python evaluation/independent_benchmark.py " + " ".join(argv or sys.argv[1:])})
    args.out.mkdir(parents=True, exist_ok=True)
    tag = "" if args.mapping == 1 else f"-v{args.mapping}"
    path = args.out / f"independent-{args.dataset}{tag}{'' if SPLIT == 'heldout' else '-dev'}.json"
    path.write_text(json.dumps(result, indent=1), encoding="utf-8")
    summary = {k: v for k, v in result.items() if k not in ("cases", "per_cwe", "categories", "classes", "views")} \
        if args.dataset != "owasp-python" else {k: v for k, v in result.items() if k != "categories"}
    print(json.dumps(summary, indent=1))
    print(f"wrote {path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
