"""Built-in code model. Runs entirely on your machine, with no external API.

Backends:

* ``LlamaCppModel``: a GGUF model file (e.g. Qwen2.5-Coder-1.5B/7B-Instruct,
  optionally with CodeGhost's own LoRA merged in) through llama.cpp. Runs on
  CPU, or GPU if llama.cpp was built with it. Nothing leaves the machine.
* ``ScriptedModel``: returns canned answers; used in tests and demos.

Get weights once with ``python scripts/download_model.py``; after that
CodeGhost works offline.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import List, Optional, Protocol, Sequence

DEFAULT_MODEL_DIR = Path(os.environ.get("CODEGHOST_MODEL_DIR", Path(__file__).resolve().parents[2] / "models"))
DEFAULT_MODEL_FILE = "qwen2.5-coder-1.5b-instruct-q4_k_m.gguf"

SYSTEM_PROMPT = (
    "You are CodeGhost, a careful Python repair assistant. You fix the root cause of a failing test "
    "with the smallest correct change. You never delete or weaken tests, never special-case test "
    "inputs, and never silence errors with bare try/except. Reply with the complete corrected "
    "function in one ```python code block and nothing else."
)


class CodeModel(Protocol):
    name: str

    def generate(self, prompt: str, max_tokens: int = 768, temperature: float = 0.2) -> str: ...


class LlamaCppModel:
    """Local GGUF model through llama-cpp-python."""

    def __init__(self, model_path: Optional[Path] = None, n_ctx: int = 8192, n_threads: Optional[int] = None,
                 n_gpu_layers: int = 0, seed: int = 42):
        try:
            from llama_cpp import Llama
        except ImportError as exc:  # pragma: no cover - depends on optional install
            raise RuntimeError("llama-cpp-python is not installed: pip install llama-cpp-python") from exc
        path = Path(model_path or DEFAULT_MODEL_DIR / DEFAULT_MODEL_FILE)
        if not path.exists():
            raise FileNotFoundError(f"model weights not found at {path}; run scripts/download_model.py")
        self.name = path.stem
        self._llm = Llama(model_path=str(path), n_ctx=n_ctx, n_threads=n_threads or os.cpu_count(),
                          n_gpu_layers=n_gpu_layers, seed=seed, verbose=False)

    def generate(self, prompt: str, max_tokens: int = 768, temperature: float = 0.2) -> str:  # pragma: no cover
        out = self._llm.create_chat_completion(
            messages=[{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": prompt}],
            max_tokens=max_tokens, temperature=temperature, top_p=0.95,
        )
        return out["choices"][0]["message"]["content"]


class ScriptedModel:
    """Deterministic stand-in that replays prepared answers (tests and demos)."""

    def __init__(self, answers: Sequence[str]):
        self.name = "scripted"
        self._answers: List[str] = list(answers)
        self.prompts: List[str] = []

    def generate(self, prompt: str, max_tokens: int = 768, temperature: float = 0.2) -> str:
        self.prompts.append(prompt)
        return self._answers.pop(0) if self._answers else ""


def load_default_model() -> CodeModel:
    """The built-in local model; raises a clear error if weights are missing."""
    return LlamaCppModel(Path(os.environ["CODEGHOST_MODEL_PATH"]) if "CODEGHOST_MODEL_PATH" in os.environ else None)


_shared_lock = __import__("threading").Lock()
_shared: Optional["_LockedModel"] = None


class _LockedModel:
    """One loaded model for the whole server; llama.cpp contexts are not thread-safe, so calls are serialised."""

    def __init__(self, inner) -> None:
        self._inner = inner
        self._call_lock = __import__("threading").Lock()
        self.name = inner.name

    def generate(self, prompt: str, max_tokens: int = 768, temperature: float = 0.2) -> str:
        with self._call_lock:
            return self._inner.generate(prompt, max_tokens=max_tokens, temperature=temperature)


def load_shared_model() -> CodeModel:
    """Load the default model once and reuse it (loading takes seconds and ~1 GB of RAM each time)."""
    global _shared
    with _shared_lock:
        if _shared is None:
            _shared = _LockedModel(load_default_model())
        return _shared
