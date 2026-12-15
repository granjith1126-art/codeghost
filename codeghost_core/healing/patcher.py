"""Build repair prompts and splice model answers back into source files."""

from __future__ import annotations

import ast
import difflib
import re
import textwrap
from pathlib import Path
from typing import List, Optional

from codeghost_core.healing.localize import Suspect
from codeghost_core.healing.runner import TestFailure

CODE_BLOCK_RE = re.compile(r"```(?:python|py)?\s*\n(.*?)```", re.DOTALL)
MAX_TRACEBACK_CHARS = 2500


def numbered(code: str, start: int) -> str:
    return "\n".join(f"{start + i:>5} | {line}" for i, line in enumerate(code.splitlines()))


def build_prompt(
    suspect: Suspect,
    failure: TestFailure,
    test_source: Optional[str] = None,
    previous_attempts: Optional[List[str]] = None,
    similar_fixes: Optional[List[str]] = None,
) -> str:
    parts = [
        f"A test fails with {failure.error_type}: {failure.message.strip()[:300]}",
        "",
        f"Failing test: {failure.test_id}",
    ]
    if test_source:
        parts += ["```python", test_source.strip(), "```"]
    parts += ["", "Traceback (last part):", "```", failure.traceback.strip()[-MAX_TRACEBACK_CHARS:], "```", "",
              f"The most likely faulty function is `{suspect.span.qualname}` in `{suspect.file_path}` ({suspect.reason}):",
              "```python", numbered(suspect.span.code, suspect.span.start), "```"]
    if similar_fixes:
        parts += ["", "Past bug fixes in this repository that look similar:"]
        for fix in similar_fixes[:2]:
            parts += ["```diff", fix.strip()[:1200], "```"]
    if previous_attempts:
        parts += ["", "These earlier attempts did NOT work; do something different:"]
        for attempt in previous_attempts[-2:]:
            parts += ["```", attempt.strip()[:1500], "```"]
    parts += ["", f"Return the complete corrected `{suspect.span.qualname.split('.')[-1]}` function (same name and "
              "signature, without line numbers) in a single ```python block."]
    return "\n".join(parts)


def extract_function(answer: str, func_name: str) -> Optional[str]:
    """Pull the corrected function out of a model answer; None if unusable."""
    blocks = CODE_BLOCK_RE.findall(answer) or [answer]
    for block in blocks:
        code = textwrap.dedent(block).strip("\n")
        code = re.sub(r"^\s*\d+\s+\|\s?", "", code, flags=re.MULTILINE)  # model echoed line numbers
        try:
            tree = ast.parse(code)
        except SyntaxError:
            continue
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == func_name:
                start = min([node.lineno] + [d.lineno for d in node.decorator_list])
                lines = code.splitlines()
                return "\n".join(lines[start - 1 : node.end_lineno])
    return None


def splice(source: str, suspect: Suspect, new_function: str) -> Optional[str]:
    """Replace the suspect's lines with ``new_function``, matching its indentation."""
    lines = source.splitlines(keepends=True)
    original = lines[suspect.span.start - 1]
    indent = original[: len(original) - len(original.lstrip())]
    body = textwrap.indent(textwrap.dedent(new_function), indent, lambda line: bool(line.strip()))
    if not body.endswith("\n"):
        body += "\n"
    new_source = "".join(lines[: suspect.span.start - 1]) + body + "".join(lines[suspect.span.end :])
    try:
        ast.parse(new_source)
    except SyntaxError:
        return None
    return new_source


def unified_diff(path: str, before: str, after: str) -> str:
    return "".join(difflib.unified_diff(before.splitlines(keepends=True), after.splitlines(keepends=True),
                                        fromfile=f"a/{path}", tofile=f"b/{path}"))


def looks_like_cheating(new_function: str, original: str) -> Optional[str]:
    """Reject patches that hide errors instead of fixing them."""
    if re.search(r"except\s*:\s*\n\s*pass|except\s+Exception\s*:\s*\n\s*(pass|return\s+None)", new_function) and not re.search(
        r"except\s*:\s*\n\s*pass|except\s+Exception\s*:\s*\n\s*(pass|return\s+None)", original
    ):
        return "swallows exceptions"
    if re.search(r"\b(pytest|unittest|sys\.modules\[.?_pytest)", new_function) and "pytest" not in original:
        return "detects the test runner"
    return None
