"""Find which function to repair from a failing test's traceback."""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

from codeghost_core.healing.runner import TestFailure
from codeghost_core.risk.history_miner import FunctionSpan, extract_function_spans, is_product_python_file


@dataclass
class Suspect:
    file_path: str
    span: FunctionSpan
    reason: str
    score: float


def _span_at(workdir: Path, rel_path: str, line: int) -> Optional[FunctionSpan]:
    path = workdir / rel_path
    if not path.exists():
        return None
    for span in extract_function_spans(path.read_text(encoding="utf-8", errors="replace")):
        if span.start <= line <= span.end:
            return span
    return None


def called_names(test_source: str) -> List[str]:
    """Function and method names a test calls, in order of first appearance."""
    try:
        tree = ast.parse(test_source)
    except SyntaxError:
        return []
    names: List[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = node.func
            name = fn.id if isinstance(fn, ast.Name) else fn.attr if isinstance(fn, ast.Attribute) else None
            if name and name not in names:
                names.append(name)
    return names


def product_functions(workdir: Path) -> List[tuple]:
    """(relative path, span) for every product function in the project."""
    out = []
    for path in sorted(Path(workdir).rglob("*.py")):
        rel = path.relative_to(workdir).as_posix()
        if is_product_python_file(rel) and "/." not in f"/{rel}":
            for span in extract_function_spans(path.read_text(encoding="utf-8", errors="replace")):
                out.append((rel, span))
    return out


def localize(
    workdir: Path,
    failure: TestFailure,
    risk_scores: Optional[Dict[tuple, float]] = None,
    limit: int = 3,
    test_source: Optional[str] = None,
) -> List[Suspect]:
    """Rank product-code functions on the failing stack, deepest frame first.

    The deepest product frame is usually where the bad value is produced or
    used. Prior risk (from risk model v2) breaks ties and lifts functions with
    a history of bugs.
    """
    workdir = Path(workdir)
    risk_scores = risk_scores or {}
    seen = set()
    suspects: List[Suspect] = []
    product_frames = [
        f for f in failure.frames
        if not Path(f.file).is_absolute() and not f.file.startswith("/") and is_product_python_file(f.file)
    ]
    for depth, frame in enumerate(reversed(product_frames)):
        span = _span_at(workdir, frame.file, frame.line)
        if span is None or (frame.file, span.qualname) in seen:
            continue
        seen.add((frame.file, span.qualname))
        prior = risk_scores.get((frame.file, span.qualname), 0.0)
        suspects.append(Suspect(frame.file, span, f"on failing stack (line {frame.line})", 1.0 / (1 + depth) + 0.2 * prior))
    if not suspects and test_source:
        # Wrong-value failures (AssertionError) stop inside the test, so fall
        # back to the product functions the test calls.
        wanted = called_names(test_source)
        for rel, span in product_functions(workdir):
            short = span.qualname.split(".")[-1]
            if short in wanted and (rel, span.qualname) not in seen:
                seen.add((rel, span.qualname))
                order = wanted.index(short)
                prior = risk_scores.get((rel, span.qualname), 0.0)
                suspects.append(Suspect(rel, span, f"called by the failing test as `{short}()`",
                                        0.5 / (1 + order) + 0.2 * prior))
    suspects.sort(key=lambda s: -s.score)
    return suspects[:limit]
