"""Lightweight entry point for CI: `python -m codeghost_core.review_cli <repo> --base origin/main`.

Needs only requirements-core.txt (no vector DB, embeddings or tree-sitter).
"""

import argparse
import os
import sys
from pathlib import Path

from codeghost_core.risk.pr_review import render_markdown, review_change


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="CodeGhost risk review of a change")
    ap.add_argument("repo", nargs="?", default=".")
    ap.add_argument("--base", default="origin/main")
    ap.add_argument("--top", type=int, default=5)
    ap.add_argument("--markdown-out", default=None)
    args = ap.parse_args(argv)
    results = review_change(Path(args.repo).resolve(), args.base)
    md = render_markdown(results, os.environ.get("CODEGHOST_REPO_URL"), os.environ.get("CODEGHOST_HEAD_SHA"), top=args.top)
    if args.markdown_out:
        Path(args.markdown_out).write_text(md, encoding="utf-8")
    sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
