"""Just-in-time review: score only the functions a change (PR or commit range) touches."""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from codeghost_core.gitsafe import NO_DRIVERS, git_env
from codeghost_core.risk.history_miner import is_product_python_file
from codeghost_core.risk.scoring import DEFAULT_MODEL_PATH, FunctionRisk, score_repository

NEW_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
COMMENT_MARKER = "<!-- codeghost-review -->"


@dataclass
class ChangedFunctionRisk:
    risk: FunctionRisk
    lines_changed: int


def changed_line_ranges(repo: Path, base: str, head: str = "HEAD") -> Dict[str, List[Tuple[int, int]]]:
    """New-side line ranges per Python file changed between ``base`` (merge base) and ``head``."""
    out = subprocess.run(
        ["git", "-C", str(repo), "diff", *NO_DRIVERS, "--unified=0", "--no-renames", f"{base}...{head}", "--", "*.py"],
        check=True, capture_output=True, text=True, errors="replace", env=git_env(repo),
    ).stdout
    ranges: Dict[str, List[Tuple[int, int]]] = {}
    current: Optional[str] = None
    for line in out.splitlines():
        if line.startswith("+++ b/"):
            current = line[6:]
        elif line.startswith("+++ "):
            current = None
        elif current and line.startswith("@@"):
            m = NEW_HUNK_RE.match(line)
            if m:
                start, count = int(m.group(1)), int(m.group(2) or 1)
                if count > 0:
                    ranges.setdefault(current, []).append((start, start + count - 1))
    return ranges


def review_change(repo: Path, base: str, head: str = "HEAD", model_path: Path = DEFAULT_MODEL_PATH) -> List[ChangedFunctionRisk]:
    """Risk of every product function the change modifies, riskiest first."""
    repo = Path(repo)
    ranges = {p: r for p, r in changed_line_ranges(repo, base, head).items() if is_product_python_file(p)}
    if not ranges:
        return []
    results: List[ChangedFunctionRisk] = []
    for fr in score_repository(repo, model_path=model_path):
        for lo, hi in ranges.get(fr.file_path, []):
            overlap = min(hi, fr.end_line) - max(lo, fr.start_line) + 1
            if overlap > 0:
                results.append(ChangedFunctionRisk(fr, overlap))
                break
    results.sort(key=lambda c: -c.risk.probability)
    return results


def render_markdown(results: List[ChangedFunctionRisk], repo_url: Optional[str] = None, head_sha: Optional[str] = None,
                    top: int = 5) -> str:
    lines = [COMMENT_MARKER, "### 👻 CodeGhost risk review"]
    if not results:
        lines.append("No product Python functions changed in this pull request.")
        return "\n".join(lines) + "\n"
    high = [r for r in results if r.risk.probability >= 0.06]
    lines.append(
        f"Scored **{len(results)}** changed function(s). "
        + (f"**{len(high)}** have a ≥6% chance (about 2× the average function) of needing a bug fix within 6 months." if high
           else "None look unusually risky.")
    )
    lines += ["", "| Risk | Function | Chance of a bug fix (6 mo) | Why |", "|---|---|---|---|"]
    for r in results[:top]:
        fr = r.risk
        link = f"`{fr.function}`"
        if repo_url and head_sha:
            link = f"[`{fr.function}`]({repo_url}/blob/{head_sha}/{fr.file_path}#L{fr.start_line}-L{fr.end_line})"
        why = ", ".join(x["label"] for x in fr.reasons) or "–"
        lines.append(f"| {fr.score:.1f}/10 | {link}<br><sub>{fr.file_path}</sub> | {100 * fr.probability:.1f}% | {why} |")
    lines += ["", "<sub>Risk model v2 · trained on 10 open-source Python projects · scores are relative to the rest "
              "of this repository · <a href=\"https://github.com/granjith1126-art/codeghost\">how it works</a></sub>"]
    return "\n".join(lines) + "\n"
