"""Per-repository settings, suppression comments and the baseline of known findings.

``.codeghost.yml`` in the repository root (all keys optional)::

    ignore_paths: ["tests/fixtures/**", "vendor/**", "*.min.js"]
    ignore_rules: [UNGUARDED_DIVISION]
    min_severity: warning          # info (default, report everything) | warning | error
    baseline: .codeghost-baseline.json
    c_contracts: {infer: medium, functions: [...], callbacks: [...]}   # C/C++ untrusted inputs, see analysis/c_contracts.py

Inline, on the flagged line or the line above it::

    password = os.environ["PW"]    # codeghost:ignore SECRET_HARDCODED_CONFIG
    // codeghost:ignore            (all rules for the next line)
    # codeghost:ignore-file        (in the first 5 lines: skip the whole file)

The baseline stores a fingerprint for each known finding (file, rule and the text of the line, not its number), so only NEW
findings are reported after it is written with ``--update-baseline``.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

from codeghost_core.files import replace_file

CONFIG_NAMES = (".codeghost.yml", ".codeghost.yaml")
DEFAULT_BASELINE = ".codeghost-baseline.json"
SEVERITY_ORDER = {"info": 0, "warning": 1, "error": 2}

_IGNORE = re.compile(r"codeghost:ignore(?!-file)(?:[ \t]+([A-Z0-9_,\s]+?))?\s*(?:\*/|-->|$)")
_IGNORE_FILE = re.compile(r"codeghost:ignore-file")


class ConfigError(ValueError):
    pass


@dataclass
class Config:
    ignore_paths: List[str] = field(default_factory=list)
    ignore_rules: Set[str] = field(default_factory=set)
    min_severity: str = "info"
    baseline: Optional[str] = None
    c_contracts: Dict = field(default_factory=dict)     # C/C++ API contracts (see analysis/c_contracts.py)


def load_config(repo: Path) -> Config:
    for name in CONFIG_NAMES:
        path = Path(repo) / name
        if path.is_file():
            break
    else:
        return Config()
    try:
        import yaml
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except Exception as exc:
        raise ConfigError(f"{path.name} is not valid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"{path.name} must contain a mapping of settings")
    sev = str(raw.get("min_severity", "info")).lower()
    if sev not in SEVERITY_ORDER:
        raise ConfigError("min_severity must be 'info', 'warning' or 'error'")
    return Config(
        ignore_paths=[str(p) for p in (raw.get("ignore_paths") or [])],
        ignore_rules={str(r).upper() for r in (raw.get("ignore_rules") or [])},
        min_severity=sev,
        baseline=str(raw["baseline"]) if raw.get("baseline") else None,
        c_contracts=raw.get("c_contracts") if isinstance(raw.get("c_contracts"), dict) else {},
    )


def _path_ignored(rel: str, patterns: Iterable[str]) -> bool:
    for pat in patterns:
        pat = pat.rstrip("/")
        if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(rel, pat + "/*") or fnmatch.fnmatch(Path(rel).name, pat):
            return True
        if pat.endswith("/**") and (rel + "/").startswith(pat[:-2]):
            return True
    return False


def _line_text(lines: List[str], line: int) -> str:
    return lines[line - 1] if 1 <= line <= len(lines) else ""


def fingerprint(rel: str, rule_id: str, line_text: str) -> str:
    """Stable id of a finding: moves with the code, not with line numbers."""
    norm = re.sub(r"\s+", " ", line_text.strip())
    return hashlib.sha1(f"{rel}\0{rule_id}\0{norm}".encode("utf-8")).hexdigest()[:16]


def _suppressed_inline(lines: List[str], line: int, rule_id: str) -> bool:
    for ln in (line, line - 1):
        text = _line_text(lines, ln)
        m = _IGNORE.search(text)
        if not m:
            continue
        ids = [x for x in re.split(r"[,\s]+", (m.group(1) or "").strip()) if x]
        if not ids or rule_id in ids:
            # a comment on the line above only counts when that line is nothing but the comment
            if ln == line or re.match(r"^\s*(#|//|/\*|<!--|--|;)", text):
                return True
    return False


def load_baseline(path: Path) -> Set[str]:
    if not path.is_file():
        return set()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"baseline {path} is not valid JSON: {exc}") from exc
    return set(data.get("fingerprints", [])) if isinstance(data, dict) else set()


def write_baseline(path: Path, fingerprints: Iterable[str]) -> int:
    fps = sorted(set(fingerprints))
    path.parent.mkdir(parents=True, exist_ok=True)
    replace_file(path, (json.dumps({"version": 1, "fingerprints": fps}, indent=1) + "\n").encode("utf-8"))
    return len(fps)


def apply_filters(repo: Path, findings: List[dict], cfg: Config,
                  baseline: Optional[Set[str]] = None) -> Tuple[List[dict], Dict[str, int], List[str]]:
    """Drop findings that are configured away. Returns (kept, how many were dropped per reason, fingerprints of ALL
    findings that passed the path/rule/severity/inline filters, i.e. what a new baseline should contain)."""
    kept: List[dict] = []
    dropped: Dict[str, int] = {"ignored_path": 0, "ignored_rule": 0, "below_min_severity": 0, "inline": 0, "baseline": 0}
    baseline_candidates: List[str] = []
    cache: Dict[str, List[str]] = {}
    min_rank = SEVERITY_ORDER[cfg.min_severity]
    for f in findings:
        rel = f["file_path"]
        if _path_ignored(rel, cfg.ignore_paths):
            dropped["ignored_path"] += 1
            continue
        if f["rule_id"] in cfg.ignore_rules:
            dropped["ignored_rule"] += 1
            continue
        if SEVERITY_ORDER.get(f.get("severity", "warning"), 1) < min_rank:
            dropped["below_min_severity"] += 1
            continue
        if rel not in cache:
            try:
                cache[rel] = (Path(repo) / rel).read_text(encoding="utf-8", errors="replace").split("\n")
            except OSError:
                cache[rel] = []
        lines = cache[rel]
        if any(_IGNORE_FILE.search(x) for x in lines[:5]):
            dropped["inline"] += 1
            continue
        if _suppressed_inline(lines, f["line"], f["rule_id"]):
            dropped["inline"] += 1
            continue
        fp = f.get("fp") or fingerprint(rel, f["rule_id"], _line_text(lines, f["line"]))
        baseline_candidates.append(fp)
        if baseline and fp in baseline:
            dropped["baseline"] += 1
            continue
        kept.append(f)
    return kept, {k: v for k, v in dropped.items() if v}, baseline_candidates
