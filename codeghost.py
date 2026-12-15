#!/usr/bin/env python3
"""Entry point:  python codeghost.py fix <repo-link | owner/repo | folder>   (see `python codeghost.py --help`)"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from codeghost_core.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
