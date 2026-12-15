#!/usr/bin/env python3
"""Replay recent commits of a git repository through `codeghost tests` and report how many tests get selected.

    python scripts/measure_test_selection.py <path-to-clone> [--commits 60]

For each of the last N non-merge commits that touch source files, the changed (non-test) files and the changed Python
definitions are given to select_tests() using the code graph of the CURRENT checkout (renamed or deleted files are not followed).
Reported per repository: share of the test files selected by the full list and by the focused list, and, for commits that also
edited tests, how many of the tests the author edited were in each list.

That last number is a PROXY. Authors edit the tests they think matter; it does not measure failures the selection would have
missed. Nothing here executes the repository's code (it only reads files and runs `git diff` / `git show`).
"""
from __future__ import annotations

import argparse
import json
import re
import statistics
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from codeghost_core.analysis.codegraph import build_graph          # noqa: E402
from codeghost_core.testing.select import changed_symbols, is_test_file, select_tests   # noqa: E402


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=str(repo), capture_output=True, text=True, timeout=120, errors="replace").stdout


def commit_ranges(repo: Path, sha: str):
    """{file: [line numbers on the new side]} for one commit."""
    out = git(repo, "diff", "-U0", "--diff-filter=M", f"{sha}^", sha)
    ranges, cur = {}, None
    for line in out.splitlines():
        if line.startswith("+++ b/"):
            cur = line[6:]
        elif line.startswith("@@") and cur:
            m = re.match(r"@@ -\S+ \+(\d+)(?:,(\d+))? @@", line)
            if m:
                s, n = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
                ranges.setdefault(cur, []).extend(range(s, s + max(n, 1)))
    return ranges


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("repo")
    ap.add_argument("--commits", type=int, default=60)
    ap.add_argument("--json", help="write per-commit rows here")
    a = ap.parse_args()
    repo = Path(a.repo)
    graph = build_graph(repo)
    tests = {f for f in graph.files if is_test_file(f)}
    shas = git(repo, "rev-list", "--no-merges", f"-n{a.commits}", "HEAD").split()
    rows = []
    for sha in shas:
        if not git(repo, "rev-parse", "--verify", "-q", f"{sha}^").strip():
            continue
        files = [f for f in git(repo, "diff", "--name-only", "--diff-filter=ACMR", f"{sha}^", sha).split("\n") if f.strip()]
        src = [f for f in files if f in graph.files and not is_test_file(f)]
        edited_tests = {f for f in files if f in tests}
        if not src:
            continue
        ranges = commit_ranges(repo, sha)
        symbols = {}
        for f in src:
            if f.endswith(".py") and f in ranges:
                names = changed_symbols(git(repo, "show", f"{sha}:{f}"), ranges[f])
                if names:
                    symbols[f] = names
        sel = select_tests(repo, src, graph, symbols=symbols)
        full = {t["path"] for t in sel.tests}
        focus = {t["path"] for t in sel.tests if t.get("focused")}
        ranked = [t["path"] for t in sel.tests]
        budgets = {f"top{int(b*100)}": set(ranked[:max(1, round(b * len(tests)))]) for b in (0.1, 0.25, 0.5)}
        rows.append({**{f"edited_in_{k}": len(edited_tests & v) for k, v in budgets.items()}, "sha": sha[:9], "source_files": len(src), "full": len(full), "focused": len(focus), "untested": len(sel.untested),
                     "edited_tests": len(edited_tests), "edited_in_full": len(edited_tests & full), "edited_in_focus": len(edited_tests & focus),
                     "symbol_evidence": len(symbols)})
    if not rows:
        print("no commits touching source files")
        return 1
    n_tests = max(1, len(tests))
    pct = lambda xs: round(100 * statistics.median(xs), 1)
    with_edits = [r for r in rows if r["edited_tests"]]
    out = {
        "repo": repo.name, "test_files": len(tests), "commits": len(rows),
        "median_full_pct": pct([r["full"] / n_tests for r in rows]), "median_focused_pct": pct([r["focused"] / n_tests for r in rows]),
        "mean_focused_pct": round(100 * statistics.mean(r["focused"] / n_tests for r in rows), 1),
        "commits_with_no_candidate": sum(1 for r in rows if r["full"] == 0),
        "commits_with_symbol_evidence": sum(1 for r in rows if r["symbol_evidence"]),
        "commits_that_edited_tests": len(with_edits),
        "edited_tests_in_full_pct": round(100 * sum(r["edited_in_full"] for r in with_edits) / max(1, sum(r["edited_tests"] for r in with_edits)), 1),
        **{f"edited_tests_in_{k}_pct": round(100 * sum(r[f"edited_in_{k}"] for r in with_edits) / max(1, sum(r["edited_tests"] for r in with_edits)), 1)
           for k in ("top10", "top25", "top50")},
        "edited_tests_in_focus_pct": round(100 * sum(r["edited_in_focus"] for r in with_edits) / max(1, sum(r["edited_tests"] for r in with_edits)), 1),
    }
    print(json.dumps(out, indent=1))
    if a.json:
        Path(a.json).write_text(json.dumps({"summary": out, "rows": rows}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
