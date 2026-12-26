"""Build repair prompts and splice model answers back into source files."""

from __future__ import annotations

import ast
import difflib
import re
import textwrap
from pathlib import Path
from typing import List, Optional

from codeghost_core.healing.localize import Suspect
from codeghost_core.healing.material import Piece, Prompt, Related, assemble, own_frames, offer_text, size
from codeghost_core.healing.runner import TestFailure

CODE_BLOCK_RE = re.compile(r"```(?:python|py)?\s*\n(.*?)```", re.DOTALL)
MAX_TRACEBACK_CHARS = 2500


def numbered(code: str, start: int) -> str:
    return "\n".join(f"{start + i:>5} | {line}" for i, line in enumerate(code.splitlines()))


def repair_prompt(suspect, failure: TestFailure, test_source: Optional[str] = None, previous_attempts: Optional[List[str]] = None,
                  similar_fixes: Optional[List[str]] = None, related: Optional[Related] = None, language: str = "python",
                  offer: bool = True) -> Prompt:
    """The question to the model for one failing test and one suspect function, within ``material.PROMPT_BUDGET``.
    Raises ``TooLarge`` when the function alone does not fit."""
    related = related or Related()
    java = language == "java"
    short = suspect.span.qualname.split(".")[-1]
    trace = own_frames(failure.traceback)
    printed = f"{failure.error_type}: {failure.message.strip()[:600]}\n{trace.strip()}" if failure.message.strip()[:80] not in trace else trace
    head = f"A {'JUnit ' if java else ''}test fails{f' with {failure.error_type}' if failure.error_type else ''}.\nFailing test: {failure.test_id[:300]}"
    pieces = [Piece("the failing test", test_source or "", 3_000, "ends"),
              Piece("what the test run printed (last part)", printed, MAX_TRACEBACK_CHARS, "tail"),
              *related.pieces]
    pieces += [Piece("a past fix in this repository that looks similar", fix, 1_200) for fix in (similar_fixes or [])[:2]]
    pieces += [Piece("an earlier attempt that did NOT work, and its test result; do something different", a, 1_800, "ends") for a in (previous_attempts or [])[-2:]]
    pieces.append(Piece(f"the most likely faulty {'method' if java else 'function'}, {suspect.span.qualname} in {suspect.file_path} ({suspect.reason})",
                        numbered(suspect.span.code, suspect.span.start), 0, required=True))
    tail = (f"`{short}` is wrong as it stands, so an unchanged copy is not an answer. Return the complete corrected `{short}` {'method (same name, signature and visibility' if java else 'function (same name and signature'}, "
            f"without line numbers) in a single ```{language} block.")
    if java:
        tail = "Read the test's expected values carefully: the fix must make the test's assertions pass, not merely avoid an exception.\n" + tail
    if offer and related.offers:
        tail = offer_text(related.offers) + "\nOtherwise: " + tail            # the patch is asked for last: a small model does what it reads last
    return assemble(head, pieces, tail)


def answer_tokens(code: str) -> int:
    """Room for an answer as long as the function and a bit more, within what the model's window leaves next to a full prompt."""
    return max(768, min(2_000, int(size(code) / 2.5) + 200))


def build_prompt(suspect: Suspect, failure: TestFailure, test_source: Optional[str] = None, previous_attempts: Optional[List[str]] = None,
                 similar_fixes: Optional[List[str]] = None) -> str:
    return repair_prompt(suspect, failure, test_source, previous_attempts, similar_fixes).text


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
