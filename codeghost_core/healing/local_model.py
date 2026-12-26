"""Built-in code model. Runs entirely on your machine, with no external API.

Backends:

* ``LlamaCppModel``: a GGUF model file (e.g. Qwen2.5-Coder-1.5B/7B-Instruct,
  optionally with CodeGhost's own LoRA merged in) through llama.cpp. Runs on
  CPU, or GPU if llama.cpp was built with it. Nothing leaves the machine.
* ``ScriptedModel``: returns canned answers; used in tests and demos.

Get weights once with ``codeghost setup`` (or ``python scripts/download_model.py``); after that
CodeGhost works offline.
"""

from __future__ import annotations

import os
import zlib
from pathlib import Path
from typing import List, Optional, Protocol, Sequence

def _default_model_dir() -> Path:
    """CODEGHOST_MODEL_DIR, else ./models of a source checkout, else ~/.codeghost/models (a pip install has no checkout)."""
    if os.environ.get("CODEGHOST_MODEL_DIR"):
        return Path(os.environ["CODEGHOST_MODEL_DIR"])
    root = Path(__file__).resolve().parents[2]
    if (root / "codeghost.py").is_file():
        return root / "models"
    return Path.home() / ".codeghost" / "models"


DEFAULT_MODEL_DIR = _default_model_dir()
DEFAULT_MODEL_FILE = "qwen2.5-coder-1.5b-instruct-q4_k_m.gguf"

# Largest first. CodeGhost picks the biggest model that is present in the models folder and fits in free memory.
MODEL_FILES = (
    "qwen2.5-coder-7b-instruct-q4_k_m.gguf",
    "qwen2.5-coder-3b-instruct-q4_k_m.gguf",
    "qwen2.5-coder-1.5b-instruct-q4_k_m.gguf",
)


def available_memory_bytes() -> Optional[int]:
    """Free RAM in bytes, or None when it cannot be determined."""
    try:
        import psutil
        return int(psutil.virtual_memory().available)
    except Exception:
        pass
    try:
        if os.name == "nt":
            import ctypes

            class _Mem(ctypes.Structure):
                _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong), ("total", ctypes.c_ulonglong),
                            ("avail", ctypes.c_ulonglong), ("tpf", ctypes.c_ulonglong), ("apf", ctypes.c_ulonglong),
                            ("tv", ctypes.c_ulonglong), ("av", ctypes.c_ulonglong), ("ext", ctypes.c_ulonglong)]
            m = _Mem()
            m.length = ctypes.sizeof(_Mem)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))     # type: ignore[attr-defined]
            return int(m.avail)
        with open("/proc/meminfo", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) * 1024
    except Exception:
        pass
    return None


def resolve_model_path(model_dir: Optional[Path] = None, free_bytes: Optional[int] = None) -> Path:
    """Which model file to load.

    1. ``CODEGHOST_MODEL_PATH`` (also set by ``--model-path``) always wins.
    2. Otherwise the largest model in the models folder that fits in free RAM (file size x 1.3 + 1.5 GB for context).
       When free RAM cannot be read, models above 3B are skipped.
    3. Otherwise the default 1.5B path (the caller reports it missing).
    """
    explicit = os.environ.get("CODEGHOST_MODEL_PATH")
    if explicit:
        return Path(explicit)
    folder = model_dir or DEFAULT_MODEL_DIR
    free = free_bytes if free_bytes is not None else available_memory_bytes()
    for i, name in enumerate(MODEL_FILES):
        path = folder / name
        if not path.exists():
            continue
        if free is None:
            if i == 0:
                continue
            return path
        if path.stat().st_size * 1.3 + 1.5 * 2 ** 30 <= free or name == MODEL_FILES[-1]:
            return path
    return folder / DEFAULT_MODEL_FILE


SYSTEM_PROMPT = (
    "You are CodeGhost, a careful Python repair assistant. You fix the root cause of a failing test "
    "with the smallest correct change. You never delete or weaken tests, never special-case test "
    "inputs, and never silence errors with bare try/except. Reply with the complete corrected "
    "function in one ```python code block and nothing else."
)


_SPLIT_MARK = "<\u200b|"


def plain_text(prompt: str) -> str:
    """Chat models mark who is speaking with words such as ``<|im_start|>``. The same words in a repository's source must stay text,
    or a file could speak with the voice of the system."""
    return prompt.replace("<|", _SPLIT_MARK)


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
        path = Path(model_path) if model_path else resolve_model_path()
        if not path.exists():
            raise FileNotFoundError(f"model weights not found at {path}; run scripts/download_model.py")
        self.name = path.stem
        self.path, self.settings = path, {"n_ctx": n_ctx, "seed": seed, "n_gpu_layers": n_gpu_layers, "top_p": 0.95}         # for the evidence
        self._seed = seed
        try:
            self._llm = Llama(model_path=str(path), n_ctx=n_ctx, n_threads=n_threads or os.cpu_count(),
                              n_gpu_layers=n_gpu_layers, seed=seed, verbose=False)
        except ValueError as exc:                                 # llama.cpp says this for a damaged or half-downloaded file
            raise RuntimeError(f"the model file {path.name} could not be loaded; it may be damaged, download it again ({exc})") from exc

    def generate(self, prompt: str, max_tokens: int = 768, temperature: float = 0.2) -> str:  # pragma: no cover
        """The same prompt and temperature give the same answer, whatever was asked before."""
        self._llm.reset()                                        # no text of an earlier question is reused: that changes the rounding
        out = self._llm.create_chat_completion(
            messages=[{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": plain_text(prompt)}],
            max_tokens=max_tokens, temperature=temperature, top_p=0.95, seed=zlib.crc32(f"{self._seed}|{temperature}|{prompt}".encode()),
        )
        return out["choices"][0]["message"]["content"].replace(_SPLIT_MARK, "<|")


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
_shared_for: Optional[str] = None            # the CODEGHOST_MODEL_PATH it was loaded for


class _LockedModel:
    """One loaded model for the whole server; llama.cpp contexts are not thread-safe, so calls are serialised."""

    def __init__(self, inner) -> None:
        self._inner = inner
        self._call_lock = __import__("threading").Lock()
        self.name = inner.name
        self.path, self.settings = getattr(inner, "path", None), getattr(inner, "settings", {})

    def generate(self, prompt: str, max_tokens: int = 768, temperature: float = 0.2) -> str:
        with self._call_lock:
            return self._inner.generate(prompt, max_tokens=max_tokens, temperature=temperature)


def load_shared_model() -> CodeModel:
    """Load the default model once and reuse it (loading takes seconds and ~1 GB of RAM each time)."""
    global _shared, _shared_for
    asked = os.environ.get("CODEGHOST_MODEL_PATH")
    with _shared_lock:
        if _shared is None or asked != _shared_for:              # another --model-path in the same process means another model
            _shared = None
            _shared, _shared_for = _LockedModel(load_default_model()), asked
        return _shared
