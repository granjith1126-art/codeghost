"""Language-generic localize/patch logic, built on the project's tree-sitter parsers.

``codeghost_core/healing/localize.py`` and ``patcher.py`` are Python-specific: they
use Python's ``ast`` module. This module provides the same two jobs --
"which function is broken" and "splice in a replacement" -- for any language
the project's ``ASTParserManager`` already supports (Java today; JavaScript,
TypeScript, Go, Rust and C++ share the same tree-sitter infrastructure and
could be wired in the same way once each has a test runner).
"""

from __future__ import annotations

import re
import textwrap
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

from codeghost_core.healing.languages import is_product_file
from codeghost_core.healing.runner import TestFailure
from codeghost_core.ingestion.ast_parser import ASTParserManager
from codeghost_core.models.schemas import CodeUnitType
from codeghost_core.risk.history_miner import FunctionSpan

_manager: Optional[ASTParserManager] = None


def _parser() -> ASTParserManager:
    global _manager
    if _manager is None:
        _manager = ASTParserManager()
    return _manager


FUNCTION_LIKE = {CodeUnitType.FUNCTION, CodeUnitType.METHOD, CodeUnitType.ASYNC_FUNCTION}


def extract_function_spans(language: str, source: str) -> List[FunctionSpan]:
    """Function/method spans in ``source``, in the same shape self-healing uses for Python."""
    if not _parser().is_language_supported(language):
        return []
    units = _parser().extract_units(source, language, file_path="<mem>", repository="", commit_hash="")
    spans = []
    for unit in units:
        if unit.unit_type in FUNCTION_LIKE or unit.unit_type == "function" or unit.unit_type == "method":
            spans.append(FunctionSpan(qualname=unit.name, start=unit.start_line, end=unit.end_line, code=unit.source_code))
    return spans


# -- Stack-trace frame parsing, per language -------------------------------

# "at com.foo.Bar.method(Bar.java:12)" -- JUnit/stacktrace style.
JAVA_FRAME_RE = re.compile(r"at\s+(?P<fqcn>[\w.$]+)\.(?P<method>[\w$<>]+)\((?P<file>\w+\.java):(?P<line>\d+)\)")


@dataclass
class PolyglotFrame:
    file_hint: str  # simple file name as it appears in the trace, e.g. "Greeter.java"
    line: int
    method: str


def parse_java_frames(traceback_text: str) -> List[PolyglotFrame]:
    return [PolyglotFrame(m.group("file"), int(m.group("line")), m.group("method"))
            for m in JAVA_FRAME_RE.finditer(traceback_text)]


def _find_file_by_name(workdir: Path, simple_name: str) -> List[Path]:
    """All files under workdir whose name matches ``simple_name`` (a trace only gives e.g. 'Bar.java')."""
    return sorted(p for p in workdir.rglob(simple_name) if "/." not in f"/{p.relative_to(workdir).as_posix()}")


def _span_at(source: str, language: str, line: int) -> Optional[FunctionSpan]:
    for span in extract_function_spans(language, source):
        if span.start <= line <= span.end:
            return span
    return None


def called_method_names(language: str, test_source: str) -> List[str]:
    """Method/function names a test's body calls, in order of first appearance (fallback localization)."""
    if not _parser().is_language_supported(language):
        return []
    tree = _parser().parse_source(test_source, language)
    names: List[str] = []
    source_bytes = test_source.encode("utf-8")

    def text(node) -> str:
        return source_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="replace")

    def walk(node):
        if language == "java" and node.type == "method_invocation":
            name_node = node.child_by_field_name("name")
            if name_node:
                name = text(name_node)
                if name not in names:
                    names.append(name)
        for child in node.children:
            walk(child)

    walk(tree.root_node)
    return names


def _shared_package_depth(a: str, b: str) -> int:
    """Number of leading package segments two packages have in common."""
    n = 0
    for x, y in zip(a.split("."), b.split(".")):
        if x != y:
            break
        n += 1
    return n


@dataclass
class PolyglotSuspect:
    file_path: str  # relative to workdir
    span: FunctionSpan
    reason: str
    score: float


def localize_java(
    workdir: Path,
    failure: TestFailure,
    risk_scores: Optional[Dict[tuple, float]] = None,
    limit: int = 3,
    test_source: Optional[str] = None,
) -> List[PolyglotSuspect]:
    """Java analogue of codeghost_core.healing.localize.localize: rank candidate methods."""
    workdir = Path(workdir)
    risk_scores = risk_scores or {}
    seen = set()
    suspects: List[PolyglotSuspect] = []

    frames = parse_java_frames(failure.traceback)
    for depth, frame in enumerate(reversed(frames)):
        for path in _find_file_by_name(workdir, frame.file_hint):
            rel = path.relative_to(workdir).as_posix()
            if not is_product_file("java", rel):
                continue
            source = path.read_text(encoding="utf-8", errors="replace")
            span = _span_at(source, "java", frame.line)
            if span is None or (rel, span.qualname) in seen:
                continue
            seen.add((rel, span.qualname))
            prior = risk_scores.get((rel, span.qualname), 0.0)
            suspects.append(PolyglotSuspect(rel, span, f"on failing stack (line {frame.line})",
                                            1.0 / (1 + depth) + 0.2 * prior))
            break  # first matching product file for this frame is enough

    if not suspects and test_source:
        # AssertionError-style failures (assertThat(x).isEqualTo(y)) never put the
        # product method on the stack -- fall back to what the test calls.
        wanted = called_method_names("java", test_source)
        test_pkg = failure.test_id.partition("::")[0].rpartition(".")[0]
        found = []
        for path in workdir.rglob("*.java"):
            rel = path.relative_to(workdir).as_posix()
            if not is_product_file("java", rel):
                continue
            source = path.read_text(encoding="utf-8", errors="replace")
            for span in extract_function_spans("java", source):
                short = span.qualname.split(".")[-1]
                if short in wanted and (rel, span.qualname) not in seen:
                    m = re.search(r"^\s*package\s+([\w.]+)\s*;", source, re.M)
                    found.append((_shared_package_depth(test_pkg, m.group(1) if m else ""), rel, span, short))
        # A big project has many methods with the same name (total, record, ...); the one in the test's own package
        # (or the closest package) is the one under test.
        best = max((f[0] for f in found), default=0)
        for depth, rel, span, short in found:
            if depth < best or (rel, span.qualname) in seen:
                continue
            seen.add((rel, span.qualname))
            order = wanted.index(short)
            prior = risk_scores.get((rel, span.qualname), 0.0)
            suspects.append(PolyglotSuspect(rel, span, f"called by the failing test as `{short}()`",
                                            0.5 / (1 + order) + 0.2 * prior))

    suspects.sort(key=lambda s: -s.score)
    return suspects[:limit]


# -- Prompting / patch application -----------------------------------------

JAVA_CODE_BLOCK_RE = re.compile(r"```(?:java)?\s*\n(.*?)```", re.DOTALL)


def numbered(code: str, start: int) -> str:
    return "\n".join(f"{start + i:>5} | {line}" for i, line in enumerate(code.splitlines()))


def build_prompt_java(
    suspect: PolyglotSuspect,
    failure: TestFailure,
    test_source: Optional[str] = None,
    previous_attempts: Optional[List[str]] = None,
) -> str:
    parts = [
        f"A JUnit test fails with {failure.error_type}: {failure.message.strip()[:300]}",
        "",
        f"Failing test: {failure.test_id}",
    ]
    if test_source:
        parts += ["```java", test_source.strip(), "```"]
    parts += ["", "Stack trace (last part):", "```", failure.traceback.strip()[-2500:], "```", "",
              f"The most likely faulty method is `{suspect.span.qualname}` in `{suspect.file_path}` ({suspect.reason}):",
              "```java", numbered(suspect.span.code, suspect.span.start), "```"]
    if previous_attempts:
        parts += ["", "These earlier attempts did NOT work; do something different:"]
        for attempt in previous_attempts[-2:]:
            parts += ["```", attempt.strip()[:1500], "```"]
    method_name = suspect.span.qualname.split(".")[-1]
    parts += ["", "Read the test's expected values carefully: the fix must make the test's assertions pass, "
              "not merely avoid an exception.",
              f"Return the complete corrected `{method_name}` method (same name, signature and visibility, "
              "without line numbers) in a single ```java block. Do not change the method's signature or delete tests."]
    return "\n".join(parts)


def extract_method_java(answer: str, method_name: str) -> Optional[str]:
    """Pull the corrected method out of a model answer; None if unusable."""
    blocks = JAVA_CODE_BLOCK_RE.findall(answer) or [answer]
    for block in blocks:
        code = textwrap.dedent(block).strip("\n")
        code = re.sub(r"^\s*\d+\s+\|\s?", "", code, flags=re.MULTILINE)
        # A lone method isn't a valid compilation unit; wrap it to parse with tree-sitter.
        wrapped = f"class _Wrapper {{\n{code}\n}}"
        if not _parser().is_language_supported("java"):
            continue
        tree = _parser().parse_source(wrapped, "java")
        if tree.root_node.has_error:
            continue
        for span in extract_function_spans("java", wrapped):
            short = span.qualname.split(".")[-1]
            if short == method_name:
                return span.code
    return None


def splice_java(source: str, suspect: PolyglotSuspect, new_method: str) -> Optional[str]:
    """Replace the suspect's lines with ``new_method``, matching its indentation."""
    lines = source.splitlines(keepends=True)
    original = lines[suspect.span.start - 1]
    indent = original[: len(original) - len(original.lstrip())]
    body = textwrap.indent(textwrap.dedent(new_method), indent, lambda line: bool(line.strip()))
    if not body.endswith("\n"):
        body += "\n"
    new_source = "".join(lines[: suspect.span.start - 1]) + body + "".join(lines[suspect.span.end:])
    tree = _parser().parse_source(new_source, "java")
    if tree.root_node.has_error:
        return None
    return new_source


def looks_like_cheating_java(new_method: str, original: str) -> Optional[str]:
    """Reject patches that hide errors instead of fixing them (Java analogue of the Python check)."""
    swallow = re.compile(r"catch\s*\([^)]*\)\s*\{\s*\}")
    if swallow.search(new_method) and not swallow.search(original):
        return "swallows exceptions"
    if "getStackTrace" in new_method and "getStackTrace" not in original:
        return "inspects its own stack trace"
    return None
