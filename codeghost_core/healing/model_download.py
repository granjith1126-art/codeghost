"""Download CodeGhost's built-in code model once; afterwards everything runs offline.

    codeghost setup                                 # 1.5B, ~1.1 GB, runs on any laptop CPU
    python -m codeghost_core.healing.model_download --size 3b     # 3B, ~2.1 GB, better fixes, needs ~4 GB RAM
    python -m codeghost_core.healing.model_download --size 7b     # 7B, ~4.7 GB, much better fixes, needs ~8 GB RAM

Weights come from the official Qwen GGUF releases on Hugging Face (Apache-2.0).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from codeghost_core.healing.local_model import DEFAULT_MODEL_DIR

MODELS = {
    "1.5b": ("Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF", "qwen2.5-coder-1.5b-instruct-q4_k_m.gguf"),
    "3b": ("Qwen/Qwen2.5-Coder-3B-Instruct-GGUF", "qwen2.5-coder-3b-instruct-q4_k_m.gguf"),
    "7b": ("Qwen/Qwen2.5-Coder-7B-Instruct-GGUF", "qwen2.5-coder-7b-instruct-q4_k_m.gguf"),
}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--size", choices=sorted(MODELS), default="1.5b")
    ap.add_argument("--dir", type=Path, default=DEFAULT_MODEL_DIR)
    args = ap.parse_args(argv)
    try:
        from huggingface_hub import hf_hub_download
    except ImportError:
        print("pip install huggingface_hub", file=sys.stderr)
        return 1
    repo_id, filename = MODELS[args.size]
    args.dir.mkdir(parents=True, exist_ok=True)
    path = hf_hub_download(repo_id=repo_id, filename=filename, local_dir=args.dir)
    print(f"Model ready: {path}")
    if args.size != "1.5b":
        print(f"Use it with: CODEGHOST_MODEL_PATH={path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
