"""Risk model v3 features: who changed the code, how many bugs it already had, and what it is connected to.

Everything here is computed from information that exists *before* the snapshot time ``t`` (commits older than ``t``, the
code as it was at ``t``), so a row never sees its own future label.

Developer history
    ownership (share of changes by the top author, number of minor contributors), author experience, newcomer share,
    size of recent changes, bursts.
Defect density
    bug-fix commits per 100 lines for the function and for its file, days since the last fix.
Code context
    file size, how the function ranks inside its file.
Cross-file dependencies (Python)
    import graph between product files (fan-in, fan-out) and a name-resolved call graph between functions. The call
    graph is approximate: a call is matched to a definition by its simple name, and a name with more than
    ``MAX_AMBIGUOUS`` definitions is ignored. "Fix pressure" propagates risk along the graph: how many bug fixes the
    code this function calls (or is called by, or imports) received in the last year.
"""
from __future__ import annotations

import ast
import bisect
import hashlib
import math
import warnings
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

import numpy as np
import pandas as pd

from codeghost_core.risk.history_miner import ChangeEvent, GitBlobReader, identity_path

DAY = 86400.0
MAX_AMBIGUOUS = 4
NEWCOMER_EVENTS = 20

DEVELOPER_FEATURES = [
    "fn_top_author_share", "fn_minor_authors", "fn_author_experience_min", "fn_author_experience_mean",
    "fn_newcomers_365d", "fn_avg_change_size_365d", "fn_max_change_size_365d", "fn_changes_30d", "fn_fix_ratio_365d",
    "file_top_author_share", "file_minor_authors", "file_changes_total", "file_authors_total",
]
DEFECT_FEATURES = [
    "fn_defect_density", "file_defect_density", "file_fixes_total", "fn_days_since_fix", "file_days_since_fix",
]
CONTEXT_FEATURES = ["file_loc", "file_max_complexity", "fn_share_of_file", "fn_complexity_rank_in_file"]
GRAPH_FEATURES = [
    "file_fan_in", "file_fan_out", "dep_fix_pressure", "dependents_fix_pressure",
    "fn_fan_in", "fn_fan_out", "callee_fix_pressure", "caller_fix_pressure", "callee_changes_365d",
]
V3_FEATURES = DEVELOPER_FEATURES + DEFECT_FEATURES + CONTEXT_FEATURES + GRAPH_FEATURES
NEVER = 3650.0


# --------------------------------------------------------------------------- developer history and defect density
class EventIndex:
    """Change events indexed by function, by file and by author, each sorted by time."""

    def __init__(self, events: Sequence[ChangeEvent]):
        self.fn: Dict[Tuple[str, str], List[ChangeEvent]] = defaultdict(list)
        self.file: Dict[str, List[ChangeEvent]] = defaultdict(list)
        self.author_epochs: Dict[str, List[float]] = defaultdict(list)
        for ev in sorted(events, key=lambda e: e.epoch):
            self.fn[(ev.file_path, ev.function)].append(ev)
            self.file[ev.file_path].append(ev)
            self.author_epochs[ev.author].append(ev.epoch)
        self._fn_epochs = {k: [e.epoch for e in v] for k, v in self.fn.items()}
        self._file_epochs = {k: [e.epoch for e in v] for k, v in self.file.items()}

    def fn_past(self, key: Tuple[str, str], t: float) -> List[ChangeEvent]:
        evs = self.fn.get(key)
        return evs[: bisect.bisect_left(self._fn_epochs[key], t)] if evs else []

    def file_past(self, path: str, t: float) -> List[ChangeEvent]:
        evs = self.file.get(path)
        return evs[: bisect.bisect_left(self._file_epochs[path], t)] if evs else []

    def experience(self, author: str, t: float) -> int:
        return bisect.bisect_left(self.author_epochs[author], t)


def _ownership(events: Sequence[ChangeEvent]) -> Tuple[float, float]:
    """(share of changes by the most frequent author, number of authors with under 20% of the changes)."""
    if not events:
        return 1.0, 0.0
    counts = Counter(e.author for e in events)
    total = len(events)
    return max(counts.values()) / total, float(sum(1 for c in counts.values() if c / total < 0.2))


def developer_features(key: Tuple[str, str], t: float, idx: EventIndex) -> Dict[str, float]:
    past = idx.fn_past(key, t)
    recent = [e for e in past if e.epoch >= t - 365 * DAY]
    top, minor = _ownership(past)
    ftop, fminor = _ownership(idx.file_past(key[0], t))
    fpast = idx.file_past(key[0], t)
    authors = {e.author for e in recent}
    exp = [idx.experience(a, t) for a in authors]
    fixes = [e.epoch for e in past if e.is_fix]
    ffixes = [e.epoch for e in fpast if e.is_fix]
    sizes = [e.lines for e in recent]
    return {
        "fn_top_author_share": top,
        "fn_minor_authors": minor,
        "fn_author_experience_min": math.log1p(min(exp)) if exp else 0.0,
        "fn_author_experience_mean": math.log1p(sum(exp) / len(exp)) if exp else 0.0,
        "fn_newcomers_365d": float(sum(1 for x in exp if x < NEWCOMER_EVENTS)),
        "fn_avg_change_size_365d": float(np.mean(sizes)) if sizes else 0.0,
        "fn_max_change_size_365d": float(max(sizes)) if sizes else 0.0,
        "fn_changes_30d": float(sum(1 for e in recent if e.epoch >= t - 30 * DAY)),
        "fn_fix_ratio_365d": (sum(1 for e in recent if e.is_fix) / len(recent)) if recent else 0.0,
        "file_top_author_share": ftop,
        "file_minor_authors": fminor,
        "file_changes_total": float(len(fpast)),
        "file_authors_total": float(len({e.author for e in fpast})),
        "file_fixes_total": float(len(ffixes)),
        "_fn_fixes_total": float(len(fixes)),
        "fn_days_since_fix": (t - fixes[-1]) / DAY if fixes else NEVER,
        "file_days_since_fix": (t - ffixes[-1]) / DAY if ffixes else NEVER,
    }


# --------------------------------------------------------------------------- import and call graphs
_import_cache: Dict[str, Tuple[Tuple[str, int, Tuple[str, ...]], ...]] = {}
_call_cache: Dict[str, Tuple[str, ...]] = {}


def _digest(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()


def module_imports(source: str) -> Tuple[Tuple[str, int, Tuple[str, ...]], ...]:
    """(module, relative level, imported names) for every import statement in a file."""
    key = _digest(source)
    hit = _import_cache.get(key)
    if hit is not None:
        return hit
    out: List[Tuple[str, int, Tuple[str, ...]]] = []
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                out += [(a.name, 0, ()) for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                out.append((node.module or "", node.level or 0, tuple(a.name for a in node.names)))
    except (SyntaxError, ValueError, RecursionError):
        pass
    if len(_import_cache) > 20000:
        _import_cache.clear()
    result = tuple(out)
    _import_cache[key] = result
    return result


def called_names(code: str) -> Tuple[str, ...]:
    """Simple names of everything a function calls (``f()``, ``obj.f()`` -> ``f``)."""
    key = _digest(code)
    hit = _call_cache.get(key)
    if hit is not None:
        return hit
    names: Set[str] = set()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(_dedent(code))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                f = node.func
                if isinstance(f, ast.Name):
                    names.add(f.id)
                elif isinstance(f, ast.Attribute):
                    names.add(f.attr)
    except (SyntaxError, ValueError, RecursionError):
        pass
    if len(_call_cache) > 200000:
        _call_cache.clear()
    result = tuple(sorted(names))
    _call_cache[key] = result
    return result


def _dedent(code: str) -> str:
    lines = code.splitlines()
    if not lines:
        return code
    indent = min((len(l) - len(l.lstrip()) for l in lines if l.strip()), default=0)
    return "\n".join(l[indent:] for l in lines)


def _module_of(path: str) -> str:
    p = identity_path(path)
    p = p[:-3] if p.endswith(".py") else p
    parts = p.split("/")
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def file_import_edges(files: Dict[str, str]) -> Dict[str, Set[str]]:
    """{file: files it imports} for ``files`` = {path: source}, internal files only."""
    by_module = {_module_of(p): p for p in files}
    edges: Dict[str, Set[str]] = {p: set() for p in files}
    for path, source in files.items():
        pkg = _module_of(path).split(".")
        if not path.endswith("__init__.py"):
            pkg = pkg[:-1]
        for module, level, names in module_imports(source):
            if level:
                base = pkg[: len(pkg) - (level - 1)] if level - 1 <= len(pkg) else []
                module = ".".join(base + ([module] if module else []))
            candidates = [module] + [f"{module}.{n}" if module else n for n in names]
            for c in candidates:
                target = by_module.get(c)
                if target and target != path:
                    edges[path].add(target)
    return edges


# --------------------------------------------------------------------------- one snapshot
def snapshot_features(snap: pd.DataFrame, t: float, idx: EventIndex, sources: Dict[str, str]) -> pd.DataFrame:
    """The v3 feature columns for every function row of one snapshot (``snap``), in the same order."""
    keys = [(identity_path(p), f) for p, f in zip(snap["file_path"], snap["function"])]
    dev = pd.DataFrame([developer_features(k, t, idx) for k in keys], index=snap.index)
    out = dev.drop(columns=["_fn_fixes_total"]).copy()
    loc = snap["lines_of_code"].to_numpy(float)
    out["fn_defect_density"] = dev["_fn_fixes_total"].to_numpy() / np.maximum(loc, 1.0) * 100
    # the file-level columns below are computed over this snapshot's rows
    grouped = snap.groupby("file_path")
    file_loc = grouped["lines_of_code"].transform("sum").to_numpy(float)
    out["file_loc"] = file_loc
    out["file_defect_density"] = out["file_fixes_total"].to_numpy() / np.maximum(file_loc, 1.0) * 100
    out["file_max_complexity"] = grouped["cyclomatic_complexity"].transform("max").to_numpy(float)
    out["fn_share_of_file"] = loc / np.maximum(file_loc, 1.0)
    out["fn_complexity_rank_in_file"] = grouped["cyclomatic_complexity"].rank(pct=True).to_numpy(float)

    # --- import graph between files
    edges = file_import_edges(sources)
    fan_in: Counter = Counter()
    for src, targets in edges.items():
        for tg in targets:
            fan_in[tg] += 1
    file_fix = snap.groupby("file_path")["file_fixes_365d"].first().to_dict()
    importers: Dict[str, List[str]] = defaultdict(list)
    for src, targets in edges.items():
        for tg in targets:
            importers[tg].append(src)
    paths = snap["file_path"].to_numpy()
    out["file_fan_in"] = [float(fan_in.get(p, 0)) for p in paths]
    out["file_fan_out"] = [float(len(edges.get(p, ()))) for p in paths]
    out["dep_fix_pressure"] = [float(np.mean([file_fix.get(d, 0.0) for d in edges.get(p, ())])) if edges.get(p) else 0.0 for p in paths]
    out["dependents_fix_pressure"] = [float(np.mean([file_fix.get(d, 0.0) for d in importers.get(p, ())])) if importers.get(p) else 0.0 for p in paths]

    # --- call graph between functions
    defs: Dict[str, List[int]] = defaultdict(list)
    for i, name in enumerate(snap["function"].to_numpy()):
        defs[name.rsplit(".", 1)[-1]].append(i)
    fixes = snap["fn_fixes_365d"].to_numpy(float)
    changes = snap["fn_changes_365d"].to_numpy(float)
    callees: List[List[int]] = [[] for _ in range(len(snap))]
    callers: List[List[int]] = [[] for _ in range(len(snap))]
    codes = snap["_code"].to_numpy() if "_code" in snap.columns else None
    if codes is not None:
        for i, code in enumerate(codes):
            own = snap["function"].iat[i].rsplit(".", 1)[-1]
            for name in called_names(code):
                targets = defs.get(name)
                if not targets or len(targets) > MAX_AMBIGUOUS or name == own:
                    continue
                for j in targets:
                    if j != i:
                        callees[i].append(j)
                        callers[j].append(i)
    out["fn_fan_out"] = [float(len(set(c))) for c in callees]
    out["fn_fan_in"] = [float(len(set(c))) for c in callers]
    out["callee_fix_pressure"] = [float(fixes[list(set(c))].sum()) if c else 0.0 for c in callees]
    out["caller_fix_pressure"] = [float(fixes[list(set(c))].sum()) if c else 0.0 for c in callers]
    out["callee_changes_365d"] = [float(changes[list(set(c))].sum()) if c else 0.0 for c in callees]
    return out[V3_FEATURES]


def add_v3_features(df: pd.DataFrame, repo: Path, events: Sequence[ChangeEvent], log=lambda m: None) -> pd.DataFrame:
    """Add the v3 columns to a v2 snapshot dataset of one repository (needs the clone, to read each snapshot's code)."""
    from codeghost_core.risk.history_miner import extract_function_spans

    idx = EventIndex(events)
    parts: List[pd.DataFrame] = []
    with GitBlobReader(Path(repo)) as blobs:
        for n, (sha, snap) in enumerate(df.groupby("snapshot_sha", sort=False)):
            t = float(snap["snapshot_epoch"].iat[0])
            sources: Dict[str, str] = {}
            code_by_key: Dict[Tuple[str, str], str] = {}
            for path in snap["file_path"].unique():
                text = blobs.read(sha, path)
                if text is None:
                    continue
                sources[path] = text
                for span in extract_function_spans(text):
                    code_by_key[(path, span.qualname)] = span.code
            snap = snap.copy()
            snap["_code"] = [code_by_key.get((p, f), "") for p, f in zip(snap["file_path"], snap["function"])]
            parts.append(snapshot_features(snap, t, idx, sources))
            if n % 10 == 0:
                log(f"  snapshot {n}")
    feats = pd.concat(parts)
    return pd.concat([df.drop(columns=[c for c in V3_FEATURES if c in df.columns]), feats.loc[df.index]], axis=1)
