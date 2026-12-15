"""The reviewer: reads a verified patch the way a code reviewer would and may veto it.

The fixer already proved that the finding went away and that no new finding of any rule appeared. The reviewer asks different
questions: is this the smallest sensible change, did it hide the problem instead of fixing it, did it remove a safety check, did it
change what the code promises to callers?"""

from __future__ import annotations

import ast
import difflib
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

MAX_CHANGED_LINES = 12
NEAR = 25

SUPPRESSION = re.compile(r"codeghost:ignore|#\s*noqa|#\s*nosec|#\s*type:\s*ignore|eslint-disable|@SuppressWarnings|//\s*nolint|NOSONAR|@ts-ignore|@ts-nocheck|pragma:\s*no\s*cover|phpcs:ignore", re.I)
DANGEROUS_ADDED = [
    (re.compile(r"\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|danger_accept_invalid_certs\s*\(\s*true"), "turns TLS verification off"),
    (re.compile(r"(?<![\w.])(?:eval|exec)\s*\("), "adds eval/exec"),
    (re.compile(r"\bshell\s*=\s*True\b"), "adds shell=True"),
    (re.compile(r"chmod\s+(?:-R\s+)?(?:0?777|a\+rwx)"), "makes files world-writable"),
    (re.compile(r"\bexcept\b[^:\n]*:\s*(?:\n\s*)?pass\b|catch\s*\([^)]*\)\s*\{\s*\}"), "swallows exceptions"),
    (re.compile(r"(?:password|secret|token|api_?key)\s*[=:]\s*['\"][^'\"\s]{6,}['\"]", re.I), "adds a hard-coded secret"),
]
GUARD_WORDS = re.compile(r"\b(?:assert|raise|throw|panic!?|abort|exit|die)\b|\bif\s*\(?\s*!|\bcheck\w*\s*\(|\bvalidate\w*\s*\(|\bsanitize\w*\s*\(|\bescape\w*\s*\(")
IMPORT_LINE = re.compile(r"^\s*(?:import\s|from\s+\S+\s+import\s|#include\s|use\s+[\w:\\]+;|(?:const|let|var)\s+\w+\s*=\s*require\(|package\s)")


@dataclass
class Review:
    verdict: str                                   # approve | needs_human | reject
    reasons: List[str] = field(default_factory=list)


def _changes(before: str, after: str) -> Tuple[List[Tuple[int, str]], List[Tuple[int, str]]]:
    """Removed lines and added lines as (1-based line number in its own text, text)."""
    a, b = before.split("\n"), after.split("\n")
    removed, added = [], []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag in ("replace", "delete"):
            removed += [(i + 1, a[i]) for i in range(i1, i2)]
        if tag in ("replace", "insert"):
            added += [(j + 1, b[j]) for j in range(j1, j2)]
    return removed, added


def _signatures(source: str) -> Optional[Dict[str, Tuple]]:
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return None
    out: Dict[str, Tuple] = {}

    def visit(node: ast.AST, prefix: str) -> None:
        for c in ast.iter_child_nodes(node):
            if isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef)):
                a = c.args
                out[prefix + c.name] = (isinstance(c, ast.AsyncFunctionDef),
                                        tuple(x.arg for x in a.posonlyargs + a.args), len(a.defaults),
                                        tuple(x.arg for x in a.kwonlyargs), a.vararg.arg if a.vararg else None, a.kwarg.arg if a.kwarg else None)
                visit(c, prefix + c.name + ".")
            elif isinstance(c, ast.ClassDef):
                out[prefix + c.name + " (class)"] = ()
                visit(c, prefix + c.name + ".")
    visit(tree, "")
    return out


def review(rel: str, file_type: str, before: str, after: str, finding: dict) -> Review:
    reasons_h: List[str] = []         # reasons for a human to look
    reasons_r: List[str] = []         # reasons to reject
    removed, added = _changes(before, after)
    if not removed and not added:
        return Review("reject", ["the patch changes nothing"])
    own_rule = finding.get("rule_id", "")

    for _, text in added:
        if SUPPRESSION.search(text):
            reasons_r.append("adds a comment that silences the checker instead of fixing the problem")
            break
    removed_text = "\n".join(t for _, t in removed)
    added_text = "\n".join(t for _, t in added)
    for pat, what in DANGEROUS_ADDED:
        if pat.search(added_text) and not pat.search(removed_text):
            reasons_r.append(f"the new code {what}")

    if len(added) + len(removed) > MAX_CHANGED_LINES:
        reasons_h.append(f"large change ({len(added)} lines added, {len(removed)} removed): worth reading line by line")

    line = int(finding.get("line", 1))
    far = [n for n, t in removed if abs(n - line) > NEAR] + [n for n, t in added if abs(n - line) > NEAR and not IMPORT_LINE.match(t)]
    if far and file_type not in ("json", "yaml", "toml", "xml", "tf", "ini", "env", "text"):
        reasons_h.append(f"edits line {far[0]}, far from the finding at line {line}")

    lost = [t for _, t in removed if GUARD_WORDS.search(t)]
    kept = "\n".join(t for _, t in added)
    for t in lost:
        kw = GUARD_WORDS.search(t).group(0)
        if kw not in kept:
            reasons_h.append(f"removes a check ('{t.strip()[:60]}') without putting one back")
            break

    if file_type == "python":
        sb, sa = _signatures(before), _signatures(after)
        if sb is not None and sa is not None:
            gone = sorted(set(sb) - set(sa))
            changed = sorted(k for k in set(sb) & set(sa) if sb[k] != sa[k])
            if gone:
                reasons_r.append(f"removes {gone[0]} that other code may call")
            elif changed:
                reasons_h.append(f"changes the signature of {changed[0]}, so callers may break")

    if reasons_r:
        return Review("reject", reasons_r + reasons_h)
    if reasons_h:
        return Review("needs_human", reasons_h)
    return Review("approve", [f"{len(removed)} line(s) removed, {len(added)} added, next to the finding; nothing silenced, removed or widened"])
