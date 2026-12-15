"""Build CodeGhost's repair fine-tuning dataset from real bug-fix commits.

    python training/repair/build_repair_dataset.py --repos-dir ../repos --out training/repair/data

For every bug-fix commit (commit-message heuristic) in each repository, every
product function the commit touched becomes one example:

    buggy function (before the commit)  ->  fixed function (after the commit)

Kept only when the change is semantic (not docstring/whitespace-only), small
(<= 12 changed lines) and the function is short enough for a prompt
(<= 80 lines). Split chronologically per repo: the newest 10% of fixes of each
repo are the test set, so evaluation never sees training-era code.
Chat-formatted with the same system prompt the healing loop uses.
"""

from __future__ import annotations

import argparse
import ast
import difflib
import json
import random
import sys
import textwrap
from pathlib import Path
from typing import Dict, List, Optional

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from codeghost_core.healing.local_model import SYSTEM_PROMPT  # noqa: E402
from codeghost_core.history.bug_detector import BugDetector  # noqa: E402
from codeghost_core.models.schemas import BugFixClassification  # noqa: E402
from codeghost_core.risk.history_miner import (  # noqa: E402
    GitBlobReader,
    _iter_commit_patches,
    extract_function_spans,
    functions_touching,
    is_product_python_file,
)

REPOS = [  # same 10 repositories as the risk benchmark
    "pallets/flask", "pallets/click", "pallets/werkzeug", "pallets/jinja", "psf/requests",
    "encode/httpx", "Textualize/rich", "psf/black", "python-attrs/attrs", "marshmallow-code/marshmallow",
]
MAX_FUNCTION_LINES = 80
MAX_CHANGED_LINES = 12


def _semantic_dump(code: str) -> Optional[str]:
    """AST dump without docstrings, or None if the snippet does not parse."""
    import textwrap
    import warnings

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(textwrap.dedent(code))
    except SyntaxError:
        return None
    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if isinstance(body, list) and body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) and isinstance(body[0].value.value, str):
            node.body = body[1:] or [ast.Pass()]
    return ast.dump(tree, annotate_fields=False)


def changed_line_count(a: str, b: str) -> int:
    return sum(1 for line in difflib.unified_diff(a.splitlines(), b.splitlines(), lineterm="", n=0)
               if line[:1] in "+-" and not line.startswith(("+++", "---")))


def user_prompt(file_path: str, qualname: str, buggy: str, symptom: str) -> str:
    return (
        f"Symptom: {symptom}\n\n"
        f"The most likely faulty function is `{qualname}` in `{file_path}`:\n"
        f"```python\n{buggy}\n```\n\n"
        f"Return the complete corrected `{qualname.split('.')[-1]}` function (same name and signature) "
        "in a single ```python block."
    )


def mine_pairs(repo: Path, repo_name: str) -> List[Dict]:
    detector = BugDetector()
    pairs: List[Dict] = []
    seen = set()
    with GitBlobReader(repo) as blobs:
        for sha, parent, epoch, _author, message, files in _iter_commit_patches(repo):
            if detector.analyze(message).classification != BugFixClassification.BUG_FIX_CANDIDATE:
                continue
            subject = message.strip().splitlines()[0][:200] if message.strip() else ""
            for path, ranges in files.items():
                if not is_product_python_file(path):
                    continue
                before_src, after_src = blobs.read(parent, path), blobs.read(sha, path)
                if before_src is None or after_src is None:
                    continue
                before = {s.qualname: s for s in extract_function_spans(before_src)}
                after = {s.qualname: s for s in extract_function_spans(after_src)}
                for qualname in functions_touching(list(before.values()), ranges):
                    if qualname not in after:
                        continue
                    buggy = textwrap.dedent(before[qualname].code)
                    fixed = textwrap.dedent(after[qualname].code)
                    if buggy == fixed or len(buggy.splitlines()) > MAX_FUNCTION_LINES:
                        continue
                    if changed_line_count(buggy, fixed) > MAX_CHANGED_LINES:
                        continue
                    dump_b, dump_f = _semantic_dump(buggy), _semantic_dump(fixed)
                    if dump_b is None or dump_f is None or dump_b == dump_f:
                        continue
                    key = (dump_b, dump_f)
                    if key in seen:
                        continue
                    seen.add(key)
                    pairs.append({"repo": repo_name, "sha": sha, "epoch": epoch, "message": subject,
                                  "file_path": path, "function": qualname, "buggy": buggy, "fixed": fixed})
    return pairs


def to_chat(p: Dict) -> Dict:
    return {
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt(p["file_path"], p["function"], p["buggy"], p["message"])},
            {"role": "assistant", "content": f"```python\n{p['fixed']}\n```"},
        ],
        "meta": {k: p[k] for k in ("repo", "sha", "file_path", "function")},
    }


def main() -> int:

    ap = argparse.ArgumentParser()
    ap.add_argument("--repos-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=ROOT / "training" / "repair" / "data")
    ap.add_argument("--test-fraction", type=float, default=0.10)
    args = ap.parse_args()

    train, test = [], []
    stats = {}
    for name in REPOS:
        repo = args.repos_dir / name.split("/")[1]
        if not (repo / ".git").exists():
            continue
        pairs = sorted(mine_pairs(repo, name), key=lambda p: p["epoch"])
        cut = int(len(pairs) * (1 - args.test_fraction))
        train += pairs[:cut]
        test += pairs[cut:]
        stats[name] = {"pairs": len(pairs), "train": cut, "test": len(pairs) - cut}
        print(f"{name}: {len(pairs)} pairs")

    random.Random(42).shuffle(train)
    args.out.mkdir(parents=True, exist_ok=True)
    for split, rows in (("train", train), ("test", test)):
        with open(args.out / f"{split}.jsonl", "w", encoding="utf-8") as f:
            for p in rows:
                f.write(json.dumps(to_chat(p)) + "\n")
    (args.out / "stats.json").write_text(json.dumps({"per_repo": stats, "train": len(train), "test": len(test)}, indent=2))
    print(f"train={len(train)} test={len(test)} -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
