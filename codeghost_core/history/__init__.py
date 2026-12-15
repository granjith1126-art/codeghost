"""Git history mining: bug-fix detection, commit mining, function matching (lazy imports)."""

import importlib

_EXPORTS = {
    "BugDetector": "bug_detector",
    "CommitMiner": "commit_miner",
    "FunctionMatcher": "function_matcher",
    "HistoryExtractor": "extractor",
}
__all__ = list(_EXPORTS)


def __getattr__(name):
    if name in _EXPORTS:
        return getattr(importlib.import_module(f"{__name__}.{_EXPORTS[name]}"), name)
    raise AttributeError(name)
