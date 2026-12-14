"""Accept or reject fixes one by one.

The fixer records, for every verified fix, the unified diff it made on top of the fixes before it. To build a patch or a zip from
only the fixes the user accepted, the diffs are re-applied in order to the original files. A diff that no longer fits because it
depended on a rejected neighbour is skipped and reported, never forced."""

from __future__ import annotations

import re
from typing import Dict, Iterable, List, Optional, Set, Tuple

_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
SEARCH_WINDOW = 400


def _hunks(diff: str) -> List[Tuple[int, List[str], List[str]]]:
    """[(old start line, old lines, new lines)] for every hunk of a unified diff."""
    out: List[Tuple[int, List[str], List[str]]] = []
    cur: Optional[Tuple[int, List[str], List[str]]] = None
    for raw in diff.splitlines(keepends=True):
        line = raw[:-1] if raw.endswith("\n") else raw
        m = _HUNK.match(line)
        if m:
            cur = (int(m.group(1)), [], [])
            out.append(cur)
        elif cur is None:
            continue                                  # the ---/+++ header lines before the first hunk
        elif line.startswith("\\"):
            continue
        elif line.startswith("-"):
            cur[1].append(line[1:])
        elif line.startswith("+"):
            cur[2].append(line[1:])
        elif line.startswith(" "):
            cur[1].append(line[1:])
            cur[2].append(line[1:])
    return out


def apply_diff(text: str, diff: str) -> Optional[str]:
    """``text`` with ``diff`` applied (hunks may sit a few lines away from where they were made), or None when it does not fit."""
    lines = text.split("\n")
    shift = 0
    for start, old, new in _hunks(diff):
        expected = max(0, start - 1 + shift) if old else min(len(lines), start + shift)
        at = None
        if not old:
            at = expected
        else:
            for d in range(0, SEARCH_WINDOW):
                for pos in (expected + d, expected - d):
                    if 0 <= pos <= len(lines) - len(old) and lines[pos:pos + len(old)] == old:
                        at = pos
                        break
                if at is not None:
                    break
        if at is None:
            return None
        lines[at:at + len(old)] = new
        shift += len(new) - len(old)
    return "\n".join(lines)


def select_fixes(base: Dict[str, str], fixes: Iterable[dict], accepted: Set[int]) -> Tuple[Dict[str, str], List[int]]:
    """Apply the accepted fixes (in the order they were made) to ``base`` ({path: text}).

    Returns ({path: new text} for files that changed, ids that could not be applied)."""
    current: Dict[str, str] = {}
    skipped: List[int] = []
    for fx in sorted(fixes, key=lambda f: f["id"]):
        if fx["id"] not in accepted:
            continue
        rel = fx["file_path"]
        text = current.get(rel, base.get(rel))
        new = apply_diff(text, fx["diff"]) if text is not None else None
        if new is None:
            skipped.append(fx["id"])
            continue
        current[rel] = new
    return {rel: t for rel, t in current.items() if t != base.get(rel)}, skipped
