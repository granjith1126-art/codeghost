"""Download CodeGhost's built-in code model once (same as `codeghost setup`).

    python scripts/download_model.py [--size 1.5b|3b|7b] [--dir FOLDER]
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from codeghost_core.healing.model_download import MODELS, main  # noqa: E402,F401

if __name__ == "__main__":
    raise SystemExit(main())
