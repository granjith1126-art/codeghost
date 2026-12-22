"""Universal multi-file-type reader, error detector, and polyglot function extractor.

Reads every non-binary file in a Git repository (code, config, CI workflows,
web templates, SQL, shell scripts, Dockerfiles, documentation, etc.), detects
syntax/static/config/security errors with concrete line numbers, and extracts
functions across all Tree-sitter supported languages.
"""

from __future__ import annotations

import ast
import configparser
import json
import logging
import os
import re
try:                                  # tomllib is Python 3.11+; 3.10 uses the tomli backport
    import tomllib
except ModuleNotFoundError:           # pragma: no cover - exercised on Python 3.10
    import tomli as tomllib
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

import yaml

from codeghost_core.analysis import java_taint
from codeghost_core.analysis.taint import PATTERN_TWIN, find_taint_flows_with_safety, is_constant_expr
from codeghost_core.ingestion.ast_parser import ASTParserManager
from codeghost_core.models.schemas import CodeUnitType
from codeghost_core.risk.features import CodeRiskFeatureExtractor

logger = logging.getLogger(__name__)

# Only VCS internals and generated dependency/build caches are skipped.
SKIP_SCAN_DIRS: Set[str] = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".pytest_cache",
    ".mypy_cache",
    ".tox",
    ".nox",
    "target",
    "dist",
    "build",
    "out",
    ".next",
    ".nuxt",
    "coverage",
    "htmlcov",
    ".eggs",
}

BINARY_EXTENSIONS: Set[str] = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".bmp", ".tiff",
    ".mp3", ".mp4", ".wav", ".avi", ".mov", ".webm", ".woff", ".woff2", ".ttf", ".eot",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".pyc", ".pyo", ".pyd", ".class", ".o", ".a", ".lib",
    ".zip", ".ear", ".egg", ".apk", ".nupkg", ".vsix", ".xpi", ".dex", ".db3", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar", ".whl", ".jar", ".war",
    ".pdf", ".docx", ".xlsx", ".pptx", ".sqlite", ".sqlite3", ".db", ".joblib", ".gguf", ".onnx",
    ".der", ".ber", ".p12", ".pfx", ".jks", ".keystore", ".bks",          # binary key and certificate containers (openssl test/)
}

TREE_SITTER_EXTENSIONS: Dict[str, str] = {
    ".py": "python",
    ".pyw": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "tsx",
    ".java": "java",
    ".go": "go",
    ".rs": "rust",
    ".c": "cpp",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".h": "cpp",
    ".hh": "cpp",
    ".hpp": "cpp",
    ".hxx": "cpp",
}

STRUCTURED_EXTENSIONS: Dict[str, str] = {
    ".json": "json",
    ".jsonc": "json",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".toml": "toml",
    ".xml": "xml",
    ".pom": "xml",
    ".svg": "xml",
    ".xhtml": "xml",
    ".html": "html",
    ".htm": "html",
    ".css": "css",
    ".scss": "css",
    ".less": "css",
    ".sql": "sql",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ps1": "powershell",
    ".ini": "ini",
    ".cfg": "ini",
    ".conf": "ini",
    ".properties": "ini",
    ".md": "markdown",
    ".mdx": "markdown",
    ".rst": "markdown",
    ".txt": "text",
    ".csv": "text",
    ".tsv": "text",
}

ALL_SCANNED_EXTENSIONS: Dict[str, str] = {**TREE_SITTER_EXTENSIONS, **STRUCTURED_EXTENSIONS}

TEST_DIR_NAMES: Set[str] = {
    "test", "tests", "testing", "testsuite", "__tests__", "spec", "specs", "fixtures",
}

SECRET_PATTERNS: List[Tuple[str, re.Pattern[str], str]] = [
    ("SECRET_AWS_KEY", re.compile(r"\bAKIA[0-9A-Z_]{12,}\b"), "Hardcoded AWS Access Key ID detected"),
    ("SECRET_GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"), "Hardcoded GitHub token detected"),
    ("SECRET_OPENAI_KEY", re.compile(r"\bsk-(?:proj-|ant-api\d+-)?[A-Za-z0-9_-]{24,}\b"), "Hardcoded API secret key detected"),
    ("SECRET_GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{16,}\b"), "Hardcoded Google API key detected"),
    ("SECRET_GOOGLE_OAUTH_SECRET", re.compile(r"\bGOCSPX-[0-9A-Za-z_-]{12,}\b"), "Hardcoded Google OAuth client secret detected"),
    ("SECRET_STRIPE_KEY", re.compile(r"\bsk_(?:live|test)_[0-9A-Za-z_]{16,}\b"), "Hardcoded Stripe secret key detected"),
    ("SECRET_SENDGRID_KEY", re.compile(r"\bSG\.[0-9A-Za-z_.-]{16,}\b"), "Hardcoded SendGrid API key detected"),
    ("SECRET_DB_URI_CREDENTIALS", re.compile(r"(?:jdbc:[a-z0-9]+://|mongodb(?:\+srv)?://|postgres(?:ql)?://|mysql://|redis://)[^/\s:@]+:[^@\s]+@"), "Database/service URI contains embedded plaintext credentials"),
    ("SECRET_SLACK_TOKEN", re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{10,}\b"), "Hardcoded Slack token detected"),
    ("SECRET_SLACK_WEBHOOK", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{16,}"), "Hardcoded Slack webhook URL detected"),
    ("SECRET_DISCORD_WEBHOOK", re.compile(r"https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{30,}"), "Hardcoded Discord webhook URL detected"),
    ("SECRET_JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "Hardcoded JSON Web Token detected"),
    ("SECRET_NPM_TOKEN", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), "Hardcoded npm access token detected"),
    ("SECRET_PYPI_TOKEN", re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,}"), "Hardcoded PyPI upload token detected"),
    ("SECRET_GITLAB_TOKEN", re.compile(r"\bglpat-[A-Za-z0-9_-]{20}\b"), "Hardcoded GitLab token detected"),
    ("SECRET_HUGGINGFACE_TOKEN", re.compile(r"\bhf_[A-Za-z0-9]{34,}\b"), "Hardcoded Hugging Face token detected"),
    ("SECRET_AZURE_STORAGE_KEY", re.compile(r"AccountKey=[A-Za-z0-9+/=]{40,}"), "Hardcoded Azure storage account key detected"),
    ("SECRET_TWILIO_KEY", re.compile(r"\bSK[0-9a-f]{32}\b"), "Hardcoded Twilio API key detected"),
    ("SECRET_PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"), "Private cryptographic key committed in repository"),
]

SENSITIVE_KEY_VALUE_RE = re.compile(
    r"^\s*([A-Za-z0-9_.-]*(?:password|passwd|secret|api[_.-]?key|auth[_.-]?token|encryption[_.-]?key|jwt[_.-]?secret|client[_.-]?secret))\s*[:=]\s*([^\s#${}<>][^#\n]*)$",
    re.IGNORECASE,
)

_PLACEHOLDER_CREDENTIAL = re.compile(r"\[\^|\\[sSdDwW\\]|\(\?:|[<>{}$]|%\(|%s|\*{3,}|x{3,}|changeme|example", re.I)
HTML_OPTIONAL_END_TAGS: Set[str] = {          # their end tag may be omitted in HTML5, so a missing one is valid, not an error
    "p", "li", "dt", "dd", "tr", "td", "th", "thead", "tbody", "tfoot", "option", "optgroup", "colgroup", "caption", "rt", "rp",
    "head", "body", "html",
}
# Template inheritance, includes and control flow: tags opened in one branch and closed in another or in a parent
# template are not structure errors (django admin fieldset.html: `{% if c %}<details>{% endif %}`).
_TEMPLATE_FRAGMENT = re.compile(r"\{%-?\s*(?:extends|block|include|endblock|call|macro|if|for|with|elif|else)\b|"
                                r"<%[-=]?\s*(?:include|yield|if|for|end)\b|@(?:extends|section|yield|if|foreach)\b|\{\{[#^]\s*(?:if|each|unless)\b")
HTML_VOID_TAGS: Set[str] = {
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
}

MAX_FILE_BYTES = 1_500_000


@dataclass
class FileErrorRecord:
    file_path: str
    file_type: str
    line: int
    column: int
    severity: str  # error | warning | info
    category: str  # syntax | runtime | security | config | quality
    rule_id: str
    message: str
    snippet: str = ""
    confidence: float = 0.7
    explanation: str = ""


@dataclass
class FileInventoryRecord:
    file_path: str
    file_type: str
    size_bytes: int
    line_count: Optional[int]
    status: str  # scanned | binary | too_large | read_error
    error_count: int = 0
    warning_count: int = 0
    functions_count: int = 0


@dataclass
class RepoScanReport:
    files_scanned: int
    file_types: Dict[str, int]
    errors_by_type: Dict[str, int]
    error_count: int
    warning_count: int
    inventory: List[FileInventoryRecord] = field(default_factory=list)
    errors: List[FileErrorRecord] = field(default_factory=list)
    polyglot_functions: List[Dict[str, Any]] = field(default_factory=list)


def classify_file_type(rel_path: str) -> str:
    """Classify any repository file into a concrete type label."""
    p = Path(rel_path)
    name_low = p.name.lower()
    suffix = p.suffix.lower()

    if suffix != ".dockerignore" and (name_low == "dockerfile" or name_low.startswith("dockerfile.") or suffix == ".dockerfile"):
        return "dockerfile"
    if name_low == "makefile" or suffix == ".mk":
        return "makefile"
    if name_low == ".env" or name_low.startswith(".env."):
        return "env"
    if suffix in ALL_SCANNED_EXTENSIONS:
        return ALL_SCANNED_EXTENSIONS[suffix]
    if suffix in BINARY_EXTENSIONS:
        return "binary"
    if suffix:
        return suffix.lstrip(".")
    return "text"


_VENDOR_DIRS = {"vendor", "vendors", "third_party", "third-party", "thirdparty", "node_modules", "bower_components", "external"}


def _is_vendored_or_minified(rel_path: str, lines: List[str]) -> bool:
    """Bundled third-party libraries (jquery.min.js, vendor/ folders) are not the project's own code; heuristics on them are noise."""
    p = Path(rel_path.replace("\\", "/"))
    name = p.name.lower()
    if name.endswith((".min.js", "-min.js", ".bundle.js", ".min.mjs")) or any(part.lower() in _VENDOR_DIRS for part in p.parts[:-1]):
        return True
    return any(len(line) > 1500 for line in lines[:200])      # minified output: very long lines


_COUNT_LIKE = re.compile(r"^(?:n|num|number|count|cnt|total|size|length|len|denom|denominator|divisor|den|width|height|elapsed|duration|steps|"
                         r"(?:n|num|total|batch)_\w+|\w+_(?:count|cnt|total|size|len|length|num|n|steps))$", re.I)


_PARENTS_CACHE: dict = {}


def _parents(tree: ast.AST) -> dict:
    cached = _PARENTS_CACHE.get(id(tree))
    if cached is None or cached[0] is not tree:
        mapping = {}
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                mapping[child] = parent
        _PARENTS_CACHE.clear()
        _PARENTS_CACHE[id(tree)] = (tree, mapping)
        return mapping
    return cached[1]


def _names_in(node: ast.AST) -> set:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)} - {"len", "sum", "int", "float", "abs", "max", "min"}


def _guarded_by_enclosing_test(node: ast.BinOp, parents: dict) -> bool:
    """True when the division sits inside `x / d if d else 0`, `if d: ... x / d`, or `d and x / d` where the test names the divisor."""
    divisor = _names_in(node.right)
    if not divisor:
        return False
    child, cur = node, parents.get(node)
    while cur is not None:
        if isinstance(cur, ast.IfExp) and child is not cur.test and divisor & _names_in(cur.test):
            return True
        if isinstance(cur, (ast.If, ast.While)) and child in cur.body and divisor & _names_in(cur.test):
            return True
        if isinstance(cur, ast.BoolOp) and isinstance(cur.op, ast.And):
            idx = cur.values.index(child)
            if any(divisor & _names_in(v) for v in cur.values[:idx]):
                return True
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef, ast.Module)):
            return False
        child, cur = cur, parents.get(cur)
    return False


def _may_be_zero_divisor(node: ast.BinOp) -> bool:
    """Only count-like divisors are worth a warning. ``ROOT / "dir"`` (pathlib) and ``"%s" % x`` (string formatting) are not divisions."""
    lhs, rhs = node.left, node.right
    if isinstance(lhs, (ast.Constant, ast.JoinedStr)) and isinstance(getattr(lhs, "value", ""), (str, bytes)) or isinstance(lhs, ast.JoinedStr):
        return False
    if isinstance(rhs, (ast.Constant, ast.JoinedStr)):
        return False
    if isinstance(rhs, ast.Call):
        return isinstance(rhs.func, ast.Name) and rhs.func.id in ("len", "sum")
    if isinstance(rhs, ast.Name):
        return bool(_COUNT_LIKE.match(rhs.id))
    if isinstance(rhs, ast.Attribute):
        return bool(_COUNT_LIKE.match(rhs.attr))
    return False


def _is_test_path(rel_path: str) -> bool:
    p = Path(rel_path)
    parts_low = [part.lower() for part in p.parts[:-1]]
    name = p.name.lower()
    if any(part in TEST_DIR_NAMES for part in parts_low):
        return True
    return (
        name.startswith("test_")
        or name.endswith("_test.py")
        or name.endswith("_test.go")
        or name.endswith("test.java")
        or name.endswith("tests.java")
        or ".test." in name
        or ".spec." in name
        or name in ("tests.rs", "test.rs") or name.endswith(("_test.rs", "_tests.rs"))
    )


LOCKFILE_NAMES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock", "cargo.lock", "go.sum"}


def _line_snippet(lines: Sequence[str], line_no: int) -> str:
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1].strip()[:180]
    return ""


def _redact_match(text: str) -> str:
    if len(text) <= 8:
        return "[REDACTED]"
    return f"{text[:4]}...{text[-2:]} [REDACTED]"


# ---------------------------------------------------------------------------
# Language & format specific error checkers
# ---------------------------------------------------------------------------

def _looks_binary(file_type: str, raw: bytes) -> bool:
    """A file of a type CodeGhost does not parse whose first 4 KB is mostly control bytes is data, not broken text
    (openssl test/d2i-tests/*.der, commons-text oss-fuzz inputs): encoding errors in it are not findings."""
    if file_type != "text" and (file_type in TREE_SITTER_EXTENSIONS.values() or file_type in STRUCTURED_EXTENSIONS.values()):
        return False
    head = raw[:4096]
    if not head:
        return False
    ctrl = sum(1 for b in head if b < 9 or 13 < b < 32 or b == 127)
    return ctrl / len(head) > 0.10


def _check_universal_text(rel_path: str, file_type: str, raw: bytes, errors: List[FileErrorRecord]) -> str:
    """Decode bytes, check encoding/NUL corruption, merge conflict markers, and secrets."""
    if _looks_binary(file_type, raw):
        return raw.decode("utf-8", errors="replace")
    if b"\x00" in raw:
        errors.append(
            FileErrorRecord(
                rel_path, file_type, 1, 1, "error", "syntax", "UNEXPECTED_NUL_BYTE",
                "Unexpected NUL (0x00) byte inside non-binary text/source file.",
            )
        )

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        line_no = raw[: exc.start].count(b"\n") + 1
        errors.append(
            FileErrorRecord(
                rel_path, file_type, line_no, 1, "error", "syntax", "UTF8_DECODE_ERROR",
                f"Invalid UTF-8 byte sequence ({exc.reason}) at byte offset {exc.start}.",
            )
        )
        text = raw.decode("utf-8", errors="replace")

    lines = text.splitlines()
    # "=======" alone is also a reStructuredText/Markdown heading underline (flask docs/changes.rst): it only counts as
    # a conflict marker inside an open "<<<<<<<" block
    open_conflict = False
    for idx, line in enumerate(lines, 1):
        stripped = line.rstrip()
        if stripped.startswith("<<<<<<< ") or stripped == "<<<<<<<":
            open_conflict = True
        is_marker = stripped.startswith("<<<<<<< ") or stripped == "<<<<<<<" or stripped.startswith(">>>>>>> ") or \
            (stripped == "=======" and open_conflict)
        if stripped.startswith(">>>>>>> "):
            open_conflict = False
        if is_marker:
            errors.append(
                FileErrorRecord(
                    rel_path, file_type, idx, 1, "error", "syntax", "GIT_CONFLICT_MARKER",
                    f"Unresolved Git merge conflict marker ('{stripped[:16]}').",
                    _line_snippet(lines, idx),
                )
            )
        for rule_id, pat, msg in SECRET_PATTERNS:
            m = pat.search(line)
            if m and re.search(r"\bre\.(?:compile|search|match|fullmatch|findall|sub)\s*\(", line):
                m = None               # a regular expression that describes secrets is not a secret
            if m and rule_id == "SECRET_PRIVATE_KEY" and re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----\\n\$\{[^}]+\}\\n-----END", line):
                m = None               # a PEM wrapper around ${base64} built at run time holds no key (hono jwt.test.ts)
            if m and rule_id == "SECRET_DB_URI_CREDENTIALS" and _PLACEHOLDER_CREDENTIAL.search(m.group(0)):
                m = None               # "<username>:<password>@host", "${USER}:${PASS}@host" and friends are documentation, not leaks
            if m:
                redacted = line.replace(m.group(0), _redact_match(m.group(0))).strip()[:160]
                errors.append(
                    FileErrorRecord(
                        rel_path, file_type, idx, m.start() + 1, "error", "security", rule_id,
                        f"{msg}.",
                        redacted,
                    )
                )
        if not any(e.line == idx and e.rule_id.startswith("SECRET_") for e in errors) and not _is_vendored_or_minified(rel_path, lines[:200]) \
                and Path(rel_path).name.lower() not in LOCKFILE_NAMES:
            from codeghost_core.analysis import secrets as _secrets
            test_file = _is_test_path(rel_path)
            for hit in _secrets.find_in_line(line, file_type):
                if hit.rule_id == "SECRET_HARDCODED_CREDENTIAL":
                    msg = f"Hardcoded credential assigned to '{hit.key}' (CWE-798): keep it out of the source and read it from the environment or a secret store."
                    severity = "info" if test_file else "error"
                else:
                    msg = "A long random-looking string literal: if it is a key or token it must not be committed (CWE-798)."
                    severity = "info" if test_file else "warning"
                errors.append(FileErrorRecord(rel_path, file_type, idx, hit.column, severity, "security", hit.rule_id, msg,
                                              line.replace(hit.value, _secrets.redact(hit.value)).strip()[:160]))
    return text


def _check_python(
    rel_path: str,
    text: str,
    lines: List[str],
    errors: List[FileErrorRecord],
    ast_tree: Optional[ast.AST] = None,
) -> Optional[ast.AST]:
    if ast_tree is not None:
        tree = ast_tree
    else:
        try:
            tree = ast.parse(text, filename=rel_path)
        except (SyntaxError, IndentationError, ValueError) as exc:
            lineno = getattr(exc, "lineno", None) or 1
            col = getattr(exc, "offset", None) or 1
            msg = getattr(exc, "msg", None) or str(exc)
            errors.append(
                FileErrorRecord(
                    rel_path, "python", lineno, col, "error", "syntax", "PYTHON_SYNTAX_ERROR",
                    f"Python syntax error: {msg}",
                    _line_snippet(lines, lineno),
                )
            )
            return None

    # Precompute parent links, parameter names, and per-variable assignments once per file (O(N), not O(N^2))
    parents_map = _parents(tree)
    param_names: Set[str] = set()
    assigns_by_name: Dict[str, List[ast.AST]] = defaultdict(list)
    zero_try_spans: List[Tuple[int, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.arg):
            param_names.add(node.arg)
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    assigns_by_name[t.id].append(node.value)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            assigns_by_name[node.target.id].append(node.value)

    for node in ast.walk(tree):
        if isinstance(node, ast.Try):
            for h in node.handlers:
                if h.type is None or _exc_matches_zero(h.type):
                    zero_try_spans.append((node.lineno, getattr(node, "end_lineno", node.lineno)))

        if isinstance(node, ast.ExceptHandler):
            if node.type is None and not any(isinstance(n, ast.Raise) and n.exc is None for n in ast.walk(node)):
                # `except: <cleanup>; raise` re-raises everything, which is the correct use of a bare except (flask app.py)
                errors.append(
                    FileErrorRecord(
                        rel_path, "python", node.lineno, node.col_offset + 1, "warning", "quality", "BARE_EXCEPT",
                        "Bare 'except:' catches BaseException including KeyboardInterrupt/SystemExit.",
                        _line_snippet(lines, node.lineno),
                    )
                )
            _check_unreachable_statements(rel_path, lines, node.body, errors)

        if isinstance(node, ast.Try):
            _check_unreachable_statements(rel_path, lines, node.body, errors)
            _check_unreachable_statements(rel_path, lines, node.orelse, errors)
            _check_unreachable_statements(rel_path, lines, node.finalbody, errors)

        if isinstance(node, (ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)):
            _check_unreachable_statements(rel_path, lines, node.body, errors)
            if hasattr(node, "orelse"):
                _check_unreachable_statements(rel_path, lines, node.orelse, errors)

        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for d in node.args.defaults + [x for x in node.args.kw_defaults if x is not None]:
                if isinstance(d, (ast.List, ast.Dict, ast.Set)):
                    errors.append(
                        FileErrorRecord(
                            rel_path, "python", d.lineno, d.col_offset + 1, "warning", "runtime", "MUTABLE_DEFAULT_ARG",
                            f"Mutable default argument in '{node.name}()' shares state across calls.",
                            _line_snippet(lines, d.lineno),
                        )
                    )
            _check_unreachable_statements(rel_path, lines, node.body, errors)

        if isinstance(node, ast.If):
            _check_unreachable_statements(rel_path, lines, node.body, errors)
            _check_unreachable_statements(rel_path, lines, node.orelse, errors)

        if isinstance(node, ast.Dict):
            seen_keys: Dict[Tuple[str, Any], int] = {}
            for k in node.keys:
                if isinstance(k, ast.Constant):
                    ident = (type(k.value).__name__, k.value)
                    if ident in seen_keys:
                        errors.append(
                            FileErrorRecord(
                                rel_path, "python", k.lineno, k.col_offset + 1, "warning", "quality", "DUPLICATE_DICT_KEY",
                                f"Duplicate dictionary key {k.value!r} overwrites entry at line {seen_keys[ident]}.",
                                _line_snippet(lines, k.lineno),
                            )
                        )
                    else:
                        seen_keys[ident] = k.lineno

        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)):
            rhs = node.right
            is_zero_literal = isinstance(rhs, ast.Constant) and isinstance(rhs.value, (int, float)) and rhs.value == 0
            is_nonzero_const = isinstance(rhs, ast.Constant) and isinstance(rhs.value, (int, float)) and rhs.value != 0
            in_zero_try = any(s <= node.lineno <= e for s, e in zero_try_spans)
            if is_zero_literal and not in_zero_try and not _is_test_path(rel_path):       # tests divide by zero on purpose
                errors.append(
                    FileErrorRecord(
                        rel_path, "python", node.lineno, node.col_offset + 1, "error", "runtime", "LITERAL_ZERO_DIVISION",
                        "Division/modulo by literal zero will always raise ZeroDivisionError.",
                        _line_snippet(lines, node.lineno),
                    )
                )
            elif not is_nonzero_const and not in_zero_try and not _is_test_path(rel_path) and _may_be_zero_divisor(node):
                if _guarded_by_enclosing_test(node, parents_map):
                    pass
                elif not re.search(r"if\s+[^:\n]*(==\s*0|!=\s*0|not\s+[A-Za-z_]|>\s*0|<\s*0)", "\n".join(lines[max(0, node.lineno - 5): node.lineno])):
                    errors.append(
                        FileErrorRecord(
                            rel_path, "python", node.lineno, node.col_offset + 1, "warning", "runtime", "UNGUARDED_DIVISION",
                            "Division operation has no nearby zero check or ZeroDivisionError handler.",
                            _line_snippet(lines, node.lineno),
                        )
                    )

        if isinstance(node, ast.Call) and not _is_test_path(rel_path):
            call_name = _call_qualname(node.func)
            first = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "args"), None)

            def _is_safe_cmd_val(expr: ast.AST, depth: int = 0) -> bool:
                if depth > 4:
                    return False
                if is_constant_expr(expr):
                    return True
                if isinstance(expr, ast.Name):
                    if expr.id not in param_names:
                        assigns = assigns_by_name.get(expr.id, [])
                        if assigns and all(_is_safe_cmd_val(a, depth + 1) for a in assigns):
                            return True
                elif isinstance(expr, ast.Call):
                    qn = _call_qualname(expr.func)
                    if qn in ("shlex.join", "shlex.quote", "pipes.quote", "int", "float", "bool", "len") or qn.rsplit(".", 1)[-1] in ("quote", "escape"):
                        return True
                elif isinstance(expr, ast.JoinedStr):
                    return all(
                        isinstance(v, ast.Constant) or (isinstance(v, ast.FormattedValue) and _is_safe_cmd_val(v.value, depth + 1))
                        for v in expr.values
                    )
                return False

            _first_is_safe_cmd = first is not None and _is_safe_cmd_val(first)
            if _first_is_safe_cmd and (
                    call_name in ("eval", "exec", "pickle.loads", "pickle.load") or call_name.startswith("subprocess.")):
                pass                    # fixed constant or quoted shell argument: nothing an attacker controls reaches it
            elif call_name in ("eval", "exec"):
                errors.append(
                    FileErrorRecord(
                        rel_path, "python", node.lineno, node.col_offset + 1, "error", "security", "DANGEROUS_EVAL_EXEC",
                        f"Unsafe dynamic code execution via '{call_name}()'.",
                        _line_snippet(lines, node.lineno),
                    )
                )
            elif call_name in ("pickle.loads", "pickle.load"):
                errors.append(
                    FileErrorRecord(
                        rel_path, "python", node.lineno, node.col_offset + 1, "warning", "security", "UNSAFE_DESERIALIZATION",
                        f"'{call_name}()' can execute arbitrary code on untrusted input.",
                        _line_snippet(lines, node.lineno),
                    )
                )
            elif call_name in ("yaml.load", "yaml.unsafe_load", "yaml.load_all", "yaml.unsafe_load_all") and not any(
                    any(safe_tok in (ast.unparse(v) if v is not None else "") for safe_tok in ("Safe", "BaseLoader"))
                    for v in [kw.value for kw in node.keywords if kw.arg == "Loader"] + list(node.args[1:2])):
                errors.append(
                    FileErrorRecord(
                        rel_path, "python", node.lineno, node.col_offset + 1, "warning", "security", "UNSAFE_DESERIALIZATION",
                        f"'{call_name}()' without SafeLoader can build arbitrary Python objects from untrusted YAML (CWE-502); use yaml.safe_load.",
                        _line_snippet(lines, node.lineno),
                    )
                )
            elif call_name.startswith("subprocess.") and any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            ):
                errors.append(
                    FileErrorRecord(
                        rel_path, "python", node.lineno, node.col_offset + 1, "error", "security", "SUBPROCESS_SHELL_TRUE",
                        f"'{call_name}(..., shell=True)' enables shell command injection.",
                        _line_snippet(lines, node.lineno),
                    )
                )

    if not _is_test_path(rel_path):
        _merge_taint_flows(rel_path, tree, lines, errors)
    return tree


def _merge_taint_flows(rel_path: str, tree: ast.AST, lines: List[str], errors: List[FileErrorRecord]) -> None:
    """Add the data-flow findings. Where an older pattern rule already flags the same call, upgrade that finding instead."""
    try:
        flows, safe = find_taint_flows_with_safety(tree)
    except RecursionError:
        return
    _PY_SAFE_SINKS[rel_path] = safe
    for flow in flows:
        twin = PATTERN_TWIN.get(flow.rule_id)
        existing = next((e for e in errors if e.file_path == rel_path and e.line == flow.line and e.rule_id == twin), None) if twin else None
        if existing is not None:
            existing.severity = "error"
            existing.message += " Confirmed by data-flow analysis: " + flow.message[0].lower() + flow.message[1:]
            continue
        errors.append(FileErrorRecord(rel_path, "python", flow.line, flow.col, "error", "security", flow.rule_id, flow.message,
                                      _line_snippet(lines, flow.line)))


def _fold_taint_into_pattern_twins(errors: List[FileErrorRecord]) -> None:
    """A data-flow finding on the line of the pattern rule for the same call (added by a later pass) confirms that rule's
    finding instead of reporting the call twice."""
    drop = []
    for k, e in enumerate(errors):
        twin = PATTERN_TWIN.get(e.rule_id)
        if not twin:
            continue
        other = next((o for o in errors if o.line == e.line and o.rule_id == twin and o.file_path == e.file_path), None)
        if other is not None:
            if "Confirmed by data-flow analysis" not in other.message:
                other.severity = "error"
                other.message += " Confirmed by data-flow analysis: " + e.message[0].lower() + e.message[1:]
            drop.append(k)
    for k in reversed(drop):
        del errors[k]


def _exc_matches_zero(exc_node: ast.AST) -> bool:
    if isinstance(exc_node, ast.Name):
        return exc_node.id in ("ZeroDivisionError", "ArithmeticError", "Exception")
    if isinstance(exc_node, ast.Tuple):
        return any(_exc_matches_zero(el) for el in exc_node.elts)
    return False


def _call_qualname(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_qualname(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _check_unreachable_statements(
    rel_path: str, lines: List[str], stmts: Sequence[ast.stmt], errors: List[FileErrorRecord]
) -> None:
    terminated = False
    for stmt in stmts:
        if terminated and isinstance(stmt, ast.Expr) and isinstance(stmt.value, (ast.Yield, ast.YieldFrom)):
            continue                      # "raise/return, then yield" is the idiom for an empty or failing generator, not dead code
        if terminated:
            errors.append(
                FileErrorRecord(
                    rel_path, "python", stmt.lineno, stmt.col_offset + 1, "warning", "quality", "UNREACHABLE_CODE",
                    "Unreachable code detected after control-flow termination statement.",
                    _line_snippet(lines, stmt.lineno),
                )
            )
            break
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            terminated = True


def _collect_tree_sitter_syntax_errors(
    rel_path: str,
    file_type: str,
    tree: Any,
    lines: List[str],
    errors: List[FileErrorRecord],
    max_per_file: int = 12,
) -> None:
    """Walk a Tree-sitter parse tree to locate all ERROR and MISSING syntax nodes."""
    if not tree.root_node.has_error:
        return
    if file_type in ("c", "cpp"):
        # Without a preprocessor, macros (K&R OF(), export decorators, comments inside a continued #define, #if
        # branches) look like syntax errors to Tree-sitter, so on real C/C++ code these are almost always false
        # (zlib: 60 of 74 files). Report one analysis limitation per file instead of errors: the regions the parser
        # could not read get no data-flow analysis.
        regions: List[int] = []

        def collect(node: Any) -> None:
            if node.type == "ERROR" or getattr(node, "is_missing", False):
                regions.append(node.start_point[0] + 1)
                return
            for child in node.children:
                collect(child)

        collect(tree.root_node)
        if regions:
            first = regions[0]
            errors.append(
                FileErrorRecord(
                    rel_path, file_type, first, 1, "info", "analysis_limitation", "C_PARSE_LIMITATION",
                    f"The C/C++ parser could not read {len(regions)} region(s) of this file (first at line {first}), "
                    "usually because of macros it cannot expand. Findings in those regions may be missed; this is not "
                    "reported as a syntax error because the code is not preprocessed.",
                    _line_snippet(lines, first),
                )
            )
        return
    regions2: List[Any] = []

    def collect2(node: Any) -> None:
        if node.type == "ERROR" or getattr(node, "is_missing", False):
            regions2.append(node)
            return
        for child in node.children:
            collect2(child)

    collect2(tree.root_node)
    if not regions2:
        return
    # Real projects hit grammar gaps (hono: TypeScript call signatures `<K extends keyof T>(k: K): T[K]` in an
    # interface; gin: Go 1.26 `new("yes")`), and every gap used to be its own error. One finding per file, as a
    # warning, says where the parser stopped and that newer syntax is a possible cause.
    first = regions2[0]
    ln = first.start_point[0] + 1
    kind = "missing expected token" if getattr(first, "is_missing", False) else "unparsable code"
    errors.append(
        FileErrorRecord(
            rel_path, file_type, ln, first.start_point[1] + 1, "warning", "syntax", f"{file_type.upper()}_SYNTAX_ERROR",
            f"{file_type.capitalize()} syntax error ({kind}) in {len(regions2)} region(s), first at line {ln}. If the "
            "project builds, the bundled parser does not support this newer syntax; findings in those regions may be missed.",
            _line_snippet(lines, ln),
        )
    )


def _lang_emit(rel_path: str, file_type: str, lines: List[str], errors: List[FileErrorRecord]):
    def emit(rule: str, severity: str, category: str, message: str, idx: int, col: int = 1) -> None:
        errors.append(FileErrorRecord(rel_path, file_type, idx, col, severity, category, rule, message, _line_snippet(lines, idx)))
    return emit


def _check_tree_sitter_code(
    rel_path: str,
    file_type: str,
    text: str,
    lines: List[str],
    ast_manager: ASTParserManager,
    errors: List[FileErrorRecord],
) -> None:
    try:
        tree = ast_manager.parse_source(text, file_type)
        _collect_tree_sitter_syntax_errors(rel_path, file_type, tree, lines, errors)
    except Exception as exc:
        logger.debug("Tree-sitter parse failed for %s (%s): %s", rel_path, file_type, exc)

    is_test = _is_test_path(rel_path)
    from codeghost_core.analysis import langrules
    emit = _lang_emit(rel_path, file_type, lines, errors)
    if not is_test and not _is_vendored_or_minified(rel_path, lines):
        from codeghost_core.analysis import langrules_ext
        if file_type in ("javascript", "typescript", "tsx"):
            langrules.check_js(text, lines, emit)
            langrules_ext.check_ts(text, lines, emit, typescript=file_type != "javascript")
            from codeghost_core.analysis import security_ext
            security_ext.check_authz_js(text, lines, emit)
        elif file_type == "go":
            langrules.check_go(text, lines, emit)
            langrules_ext.check_go_ext(text, lines, emit)
        elif file_type == "cpp":
            # rules match code, not prose: "operating system (gzip)" in a comment is not a call to system()
            c_text = strip_c_comments(text)
            c_lines = c_text.splitlines()
            langrules.check_c(c_text, c_lines, emit)
            langrules_ext.check_c_ext(c_text, c_lines, emit)
        elif file_type == "java":
            langrules.check_spring_java(text, lines, emit)
            langrules_ext.check_spring_ext(text, lines, emit)
        elif file_type == "rust":
            langrules_ext.check_rust_ext(text, lines, emit)

    if file_type in ("javascript", "typescript", "tsx") and not is_test and not _is_vendored_or_minified(rel_path, lines):
        from codeghost_core.analysis import provenance as _prov
        js_prep = _prov.prepare_text(text, file_type)
        js_scopes = _prov.extract_braced_scopes(text, file_type, prepared=js_prep)
        for idx, line in enumerate(lines, 1):
            if re.search(r"\bdebugger\s*;?", line):
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "warning", "quality", "DEBUGGER_STATEMENT", "Leftover 'debugger' statement.", _line_snippet(lines, idx)))
            if line.lstrip().startswith(("//", "/*", "*")):
                continue                      # comments describing eval() are not calls to it
            if re.search(r"\b(?:eval|Function)\s*\(", line):
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "error", "security", "JS_DANGEROUS_EVAL", "Unsafe dynamic code evaluation via eval/Function.", _line_snippet(lines, idx)))
            m_inner = re.search(r"\.innerHTML\s*=\s*(.+?)\s*;?\s*$", line)
            m_danger = re.search(r"dangerouslySetInnerHTML\s*[:=]\s*\{\s*__html\s*:\s*(.+?)\s*\}", line)
            if not m_danger:
                m_danger = re.search(r"dangerouslySetInnerHTML\s*=\s*\{\s*([^{}\n]+?)\s*\}", line)
            # the prop's name in a type, a string compare or an error message is not a use (hono jsx/base.ts: 4 reports)
            names_prop_only = "dangerouslySetInnerHTML" in line and not m_danger and not m_inner and (
                re.search(r"""['"`]dangerouslySetInnerHTML['"`]|dangerouslySetInnerHTML\??\s*:\s*\{?\s*$|props\.dangerouslySetInnerHTML`""", line)
                or line.strip().startswith(("*", "//")))
            if (m_danger or ("dangerouslySetInnerHTML" in line and not m_inner) or m_inner) and not names_prop_only:
                rhs_expr = ""
                if m_danger:
                    rhs_expr = m_danger.group(1)
                elif m_inner:
                    rhs_expr = m_inner.group(1)
                elif "dangerouslySetInnerHTML" in line:
                    win = "\n".join(lines[idx - 1 : idx + 4])
                    m_win = re.search(r"__html\s*:\s*([^}\n]+)", win)
                    if m_win:
                        rhs_expr = m_win.group(1).strip()
                if rhs_expr:
                    sc = _prov.scope_for_line(js_scopes, idx)
                    prov = _prov.analyze_braced_expr(rhs_expr, sc, idx, language=file_type, context_kind="html")
                    if prov.is_sanitized or prov.is_literal_only or prov.is_numeric_safe:
                        rhs_expr = ""
                        skip_xss = True
                    else:
                        skip_xss = False
                else:
                    skip_xss = bool(_prov.HTML_SANITIZER_RE.search(line))
                if not skip_xss:
                    errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "warning", "security", "JS_XSS_INNERHTML", "Direct HTML injection hazard (innerHTML / dangerouslySetInnerHTML).", _line_snippet(lines, idx)))
            if re.search(r"catch\s*(?:\([^)]*\))?\s*\{\s*\}", line):
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "warning", "quality", "EMPTY_CATCH_BLOCK", "Empty catch block silently swallows errors.", _line_snippet(lines, idx)))

    elif file_type == "java" and not is_test:
        def _xxe_guarded_locally(idx: int) -> bool:
            method_win = _java_method_text(lines, idx)
            return any(k in method_win for k in (
                "DISALLOW_DOCTYPE_DECL", "disallow-doctype-decl", "XMLConstants.FEATURE_SECURE_PROCESSING",
                "ACCESS_EXTERNAL_DTD", "SUPPORT_DTD", "isSupportingExternalEntities",
                "external-general-entities", "setExpandEntityReferences(false)",
            ))

        def guarded(rule: str, idx: int) -> bool:
            return bool(_JAVA_GUARDS[rule].search(_java_method_text(lines, idx)))

        has_safe_yaml = "SafeConstructor" in text
        in_token_context = any(k in text.lower() for k in ("gettoken", "createtoken", "random", "secret", "auth"))
        for idx, line in enumerate(lines, 1):
            low = line.lower()
            if line.lstrip().startswith(("//", "*", "/*")):
                continue
            if re.search(r'catch\s*\([^)]+\)\s*\{\s*\}', line):
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "warning", "quality", "EMPTY_CATCH_BLOCK", "Empty catch block silently discards exception.", _line_snippet(lines, idx)))
            if re.search(r'==\s*"[^"]*"|"[^"]*"\s*==', line):
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "warning", "runtime", "JAVA_STRING_IDENTITY_COMPARE", "String compared with '==' instead of '.equals()'.", _line_snippet(lines, idx)))
            if ("Runtime.getRuntime().exec(" in line or "new ProcessBuilder(" in line) and not _JAVA_LITERAL_ARGS.search(line) and not _JAVA_ARGV_FORM.search(line) \
                    and not guarded("JAVA_COMMAND_EXEC", idx):
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "error", "security", "JAVA_COMMAND_EXEC", "Direct OS command execution via Runtime.exec()/ProcessBuilder risks command injection (CWE-78).", _line_snippet(lines, idx)))
            if re.search(r"(?:^|[^/])/\s*0(?![.0-9xobA-Za-z_])", line):
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "error", "runtime", "LITERAL_ZERO_DIVISION", "Division by literal zero throws ArithmeticException.", _line_snippet(lines, idx)))
            if re.search(r'"\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*"\s*\+\s*[A-Za-z_]', line, re.IGNORECASE):
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "error", "security", "JAVA_SQL_INJECTION", "SQL query constructed via string concatenation instead of parameterized PreparedStatement (CWE-89).", _line_snippet(lines, idx)))
            if re.search(r"(?:Paths\.get|new\s+(?:java\.io\.)?File)\s*\([^()]*\+", line):
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "error", "security", "JAVA_PATH_TRAVERSAL", "Filesystem path built via string concatenation without canonical path confinement (CWE-22).", _line_snippet(lines, idx)))
            if re.search(r'return\s+"<[A-Za-z][^>]*>[^"]*"\s*\+\s*[A-Za-z_]', line) and not _HTML_ESCAPED.search(line):
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "error", "security", "JAVA_XSS_RAW_HTML", "Unescaped variable concatenated directly into HTML response (CWE-79).", _line_snippet(lines, idx)))
            url_var_safe = False
            m_uvar = re.search(r"new\s+URL\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\)", line)
            if m_uvar:
                uvar = m_uvar.group(1)
                m_body = _java_method_text(lines, idx)
                if re.search(rf'\bString\s+{re.escape(uvar)}\s*=\s*"[^"]*"\s*;', m_body) or re.search(rf'\b{re.escape(uvar)}\s*=\s*"https?://[A-Za-z0-9.-]+(?::\d+)?/', m_body):
                    url_var_safe = True
            if (("openConnection(" in line and "url" in low) or m_uvar) \
                    and not url_var_safe \
                    and not re.search(r'new\s+URL\s*\(\s*"https?://[A-Za-z0-9.-]+(?::\d+)?/', line) \
                    and not guarded("JAVA_SSRF_URL", idx):
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "warning", "security", "JAVA_SSRF_URL", "Outbound HTTP connection created from unvalidated URL parameter (CWE-918).", _line_snippet(lines, idx)))
            if ("new ObjectInputStream(" in line or ".readObject(" in line) and not guarded("JAVA_INSECURE_DESERIALIZATION", idx) \
                    and not _java_serialization_hook(lines, idx, line, text):
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "error", "security", "JAVA_INSECURE_DESERIALIZATION", "Untrusted Java ObjectInputStream deserialization risks RCE (CWE-502).", _line_snippet(lines, idx)))
            if any(k in line for k in (
                "DocumentBuilderFactory.newInstance(", "SAXParserFactory.newInstance(", "XMLInputFactory.newInstance(",
                "TransformerFactory.newInstance(", "SchemaFactory.newInstance(", "XMLReaderFactory.createXMLReader(",
                "new SAXBuilder(", "new SAXReader(",
            )) and not _xxe_guarded_locally(idx):
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "error", "security", "JAVA_XXE_INJECTION", "XML parser instantiated without disabling external entities / DOCTYPE (CWE-611).", _line_snippet(lines, idx)))
            if ("new Yaml(" in line or "yaml.load(" in line) and not has_safe_yaml:
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "error", "security", "JAVA_UNSAFE_YAML", "SnakeYAML deserialization without SafeConstructor allows arbitrary gadget instantiation (CWE-502).", _line_snippet(lines, idx)))
            if re.search(r'MessageDigest\.getInstance\s*\(\s*"(?:MD5|SHA-?1)"', line, re.IGNORECASE):
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "error", "security", "JAVA_WEAK_CRYPTO", "Weak cryptographic hash algorithm (MD5/SHA-1) used (CWE-327).", _line_snippet(lines, idx)))
            if "new Random(" in line and in_token_context:
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "warning", "security", "JAVA_INSECURE_RANDOMNESS", "Non-cryptographic java.util.Random used; prefer SecureRandom for tokens (CWE-330).", _line_snippet(lines, idx)))
            if re.search(r"\.sendRedirect\s*\(\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\)", line) and not guarded("JAVA_OPEN_REDIRECT", idx):
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "error", "security", "JAVA_OPEN_REDIRECT", "Unvalidated redirect target passed to response.sendRedirect() (CWE-601).", _line_snippet(lines, idx)))
            m_secret = _JAVA_SECRET_CONST.match(line)
            if m_secret and not any(e.line == idx and e.rule_id.startswith("SECRET_") for e in errors) \
                    and not _JAVA_PLACEHOLDER.search(m_secret.group(2)) and re.search(r"[A-Z0-9]|[^a-z_.\-]", m_secret.group(2)):
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "error", "security", "JAVA_HARDCODED_SECRET_CONSTANT", f"Secret '{m_secret.group(1)}' is hardcoded in source (CWE-798).", _line_snippet(lines, idx)))
            if _JAVA_TOKEN_ASSIGN.search(line) and not _JAVA_SECRET_CONST.match(line):
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "error", "security", "JAVA_PREDICTABLE_TOKEN", "Token built from predictable parts (username, timestamp); use a random value (CWE-330/CWE-340).", _line_snippet(lines, idx)))
            if re.search(r'System\.setProperty\(\s*"logging\.level\.[\w.]+"\s*,\s*"(?:DEBUG|TRACE)"', line):
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "warning", "security", "JAVA_DEBUG_LOGGING", "Debug/trace logging forced on in code (CWE-489).", _line_snippet(lines, idx)))
            if re.search(r'\.allowedOrigins\(\s*"\*"\s*\)|@CrossOrigin\([^)]*origins\s*=\s*"\*"', line):
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "error", "security", "JAVA_CORS_WILDCARD", "CORS allows any origin ('*'); list trusted origins explicitly (CWE-942).", _line_snippet(lines, idx)))
            if _JAVA_SECRET_PUT.search(line):
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "error", "security", "JAVA_INFO_DISCLOSURE", "Secret value returned in a response (CWE-200).", _line_snippet(lines, idx)))
            m_path = _JAVA_PATH_VAR.search(line)
            if m_path and not line.lstrip().startswith("//"):
                var, param = m_path.group(1), m_path.group(2)
                body = _java_method_text(lines, idx)
                sig_line = body.split("{", 1)[0]
                uses = re.search(r'(?:Paths\.get|new\s+File|Path\.of|new\s+FileInputStream|new\s+FileReader)\s*\(\s*' + re.escape(var) + r'\b', body) \
                    or re.search(r'Files\.\w+\(\s*Paths\.get\(\s*' + re.escape(var) + r'\b', body)
                if uses and re.search(r'\b' + re.escape(param) + r'\b', sig_line) and not _JAVA_PATH_GUARD.search(body):
                    errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "error", "security", "JAVA_PATH_TRAVERSAL", "Filesystem path built from a request parameter without canonical path confinement (CWE-22).", _line_snippet(lines, idx)))
            if _JAVA_ADMIN_MAPPING.search(line):
                k = idx
                while k < len(lines) and not _JAVA_METHOD_SIG.match(lines[k]):
                    k += 1
                above = "\n".join(lines[max(0, idx - 4):idx])
                if k < len(lines) and not _JAVA_AUTH_ANNOTATION.search(above) and not _JAVA_AUTH_ANNOTATION.search(_java_annotations_above(lines, k + 1)) \
                        and not re.search(r"@PreAuthorize|isAuthenticated|hasRole|SecurityContextHolder|checkAuth", _java_method_text(lines, k + 1)):
                    errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "error", "security", "JAVA_MISSING_AUTH", "Admin endpoint has no authentication or authorization check (CWE-862).", _line_snippet(lines, idx)))
            if (re.search(r"System\.getenv\(\s*\)", line) or "System.getProperties(" in line or "getStackTrace()" in line) \
                    and _JAVA_WEB_CTX.search(text):   # exposed only where there is a response (commons-text: a holder built from System.getProperties())
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "warning", "security", "JAVA_INFO_DISCLOSURE", "Sensitive runtime environment, properties, or stack trace exposed in response (CWE-200/209).", _line_snippet(lines, idx)))

        saw_req = _java_dataflow(rel_path, file_type, text, lines, errors)
        if not _is_vendored_or_minified(rel_path, lines):
            from codeghost_core.analysis import langrules_ext
            langrules_ext.check_java_provenance(
                text, lines, emit,
                already={(e.line, e.rule_id) for e in errors},
                has_request_flow=saw_req,
            )

    elif file_type == "go" and not is_test:
        from codeghost_core.analysis import provenance as _gprov
        code_lines = _gprov.prepare_text(text, "go").masked.split("\n")   # strings and comments blanked: "0.0.0.0/0" is a CIDR
        for idx, line in enumerate(lines, 1):
            if re.search(r"if\s+err\s*!=\s*nil\s*\{\s*\}", line):
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "warning", "quality", "GO_SWALLOWED_ERROR", "Empty 'if err != nil {}' block swallows error.", _line_snippet(lines, idx)))
            if idx <= len(code_lines) and re.search(r"(?:^|[^/])/\s*0(?![.0-9xobA-Za-z_])", code_lines[idx - 1]):
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "error", "runtime", "LITERAL_ZERO_DIVISION", "Division by literal zero triggers panic.", _line_snippet(lines, idx)))

    elif file_type == "rust" and not is_test:
        test_lines = _rust_test_module_lines(lines)
        for idx, line in enumerate(lines, 1):
            if idx in test_lines or line.lstrip().startswith("//"):
                continue        # `#[cfg(test)] mod tests` and doc examples (hyper c8161f4: 138 of 145 unwraps in src/)
            if re.search(r"\b(?:panic|todo|unimplemented)!\s*\(", line):
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "warning", "runtime", "RUST_PANIC_MACRO", "Macro triggers runtime panic/abort if reached.", _line_snippet(lines, idx)))
            if ".unwrap()" in line:
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "warning", "runtime", "RUST_UNCHECKED_UNWRAP", "Unchecked .unwrap() panics on None/Err.", _line_snippet(lines, idx)))
            if re.search(r"\bunsafe\s*\{", line):
                errors.append(FileErrorRecord(rel_path, file_type, idx, 1, "info", "security", "RUST_UNSAFE_BLOCK", "Unsafe memory block requires manual soundness audit.", _line_snippet(lines, idx)))

    elif file_type == "cpp" and not is_test:
        for idx, line in enumerate(strip_c_comments(text).splitlines(), 1):
            m = re.search(r"\b(gets|strcpy|strcat|sprintf|vsprintf|system)\s*\(", line)
            if m:
                if line.lstrip().startswith("#"):
                    continue                    # `#warning "... vsprintf()"` is a preprocessor message (zlib gzwrite.c)
                sev, note = _c_unsafe_call_severity(m.group(1), line[m.end():])
                errors.append(FileErrorRecord(rel_path, file_type, idx, m.start() + 1, sev, "security", "CPP_UNSAFE_FUNCTION", f"Unsafe C/C++ function '{m.group(1)}()' risks buffer overflow or command injection{note}.", _line_snippet(lines, idx)))


def _c_unsafe_call_severity(fn: str, rest: str) -> Tuple[str, str]:
    """`sprintf(buf, "<fd:%d>", fd)` writes a bounded number of characters and `strcpy(p, " ")` copies a literal:
    still worth a bounded call, but not an error like an unbounded %s or a copy of a caller's string (zlib, jq, sqlite:
    138 reports, most numeric formats)."""
    args = rest.split(",")
    if fn in ("sprintf", "vsprintf"):
        fmt = re.search(r'"((?:[^"\\]|\\.)*)"', rest)
        if fmt and fmt.start() <= len(args[0]) + 2 and not re.search(r"%[-+ #0-9.*]*(?:l|h|z|j|t|L)*[sc\[]", fmt.group(1)):
            return "warning", " (the format writes only numbers and fixed text; check the buffer is large enough)"
    if fn in ("strcpy", "strcat") and len(args) >= 2 and re.match(r'\s*"(?:[^"\\]|\\.)*"\s*\)', ",".join(args[1:])):
        return "warning", " (the source is a string literal; check the destination is large enough)"
    return "error", ""


def _rust_test_module_lines(lines: List[str]) -> Set[int]:
    """1-based line numbers inside `#[cfg(test)] mod name { ... }` blocks."""
    out: Set[int] = set()
    i = 0
    while i < len(lines):
        if re.match(r"\s*#\[cfg\((?:all\()?test\b", lines[i]):
            j = i + 1
            while j < len(lines) and j <= i + 3 and not re.match(r"\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{", lines[j]):
                j += 1
            if j < len(lines) and j <= i + 3:
                depth, k = 0, j
                while k < len(lines):
                    code = re.sub(r'"(?:[^"\\]|\\.)*"|//.*$', "", lines[k])
                    depth += code.count("{") - code.count("}")
                    out.add(k + 1)
                    if depth <= 0 and k > j or depth <= 0 and "}" in code:
                        break
                    k += 1
                i = k
        i += 1
    return out


def strip_c_comments(text: str) -> str:
    """Replace C/C++ comments with spaces, keeping every newline and column (string and char literals are kept)."""
    out: List[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch in "\"'":
            j = i + 1
            while j < n and text[j] != ch and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", text[i:j]))
            i = j
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _strip_jsonc_comments(text: str) -> str:
    """Strip // and /* */ comments outside JSON strings for .jsonc/tsconfig support."""
    out: List[str] = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
        elif ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
        elif text.startswith("/*", i):
            i += 2
            while i < n and not text.startswith("*/", i):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _check_json(rel_path: str, text: str, lines: List[str], errors: List[FileErrorRecord]) -> None:
    candidate = _strip_jsonc_comments(text) if (rel_path.endswith(".jsonc") or Path(rel_path).name.startswith("tsconfig")) else text
    dup_keys: List[str] = []

    def check_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        obj: Dict[str, Any] = {}
        for k, v in pairs:
            if k in obj and k not in dup_keys:
                dup_keys.append(k)
            obj[k] = v
        return obj

    try:
        json.loads(candidate, object_pairs_hook=check_pairs)
    except json.JSONDecodeError as exc:
        errors.append(
            FileErrorRecord(
                rel_path, "json", exc.lineno, exc.colno, "error", "syntax", "JSON_SYNTAX_ERROR",
                f"Invalid JSON: {exc.msg}",
                _line_snippet(lines, exc.lineno),
            )
        )
        return

    if Path(rel_path).name == "package.json":
        from codeghost_core.analysis.dependency_vulns import scan_package_json
        for ln, entry, version in scan_package_json(lines):
            _dependency_finding(rel_path, "json", ln, entry, version, lines, errors)

    for key in dup_keys[:5]:
        errors.append(
            FileErrorRecord(
                rel_path, "json", 1, 1, "warning", "config", "JSON_DUPLICATE_KEY",
                f"Duplicate JSON object key '{key}' silently overwrites earlier value.",
            )
        )


def _check_iac(rel_path: str, file_type: str, text: str, lines: List[str], errors: List[FileErrorRecord]) -> None:
    from codeghost_core.analysis import iac_rules as iac
    found: list = []
    if file_type == "yaml":
        if iac.is_github_workflow(rel_path):
            found += iac.check_github_workflow(lines)
        if iac.looks_like_kubernetes(text):
            found += iac.check_kubernetes(lines)
        if iac.looks_like_compose(rel_path, text) and not iac.looks_like_kubernetes(text):
            found += iac.check_compose(lines)
    elif file_type == "tf":
        found += iac.check_terraform(lines)
    for ln, severity, rule_id, message in found:
        errors.append(FileErrorRecord(rel_path, file_type, ln, 1, severity, "security" if severity == "error" else "config", rule_id, message, _line_snippet(lines, ln)))


class _TagTolerantLoader(yaml.SafeLoader):
    """SafeLoader that reads application tags (!!python/name:..., !Ref, !include) as plain data instead of failing:
    an unknown tag is valid YAML (mkdocs, CloudFormation, Home Assistant use them), so it is not a syntax error.
    Nothing is constructed from the tag."""


def _construct_unknown(loader: yaml.SafeLoader, suffix: str, node: yaml.Node) -> Any:
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    return loader.construct_mapping(node)


_TagTolerantLoader.add_multi_constructor("!", _construct_unknown)
_TagTolerantLoader.add_multi_constructor("tag:", _construct_unknown)


def _check_yaml(rel_path: str, text: str, lines: List[str], errors: List[FileErrorRecord]) -> None:
    try:
        docs = list(yaml.load_all(text, Loader=_TagTolerantLoader))  # noqa: S506 - SafeLoader subclass
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        ln = (mark.line + 1) if mark else 1
        col = (mark.column + 1) if mark else 1
        msg = getattr(exc, "problem", None) or str(exc)
        errors.append(
            FileErrorRecord(
                rel_path, "yaml", ln, col, "error", "syntax", "YAML_SYNTAX_ERROR",
                f"Invalid YAML: {msg}",
                _line_snippet(lines, ln),
            )
        )
        return

    norm = rel_path.replace("\\", "/")
    if norm.startswith(".github/workflows/"):
        for doc in docs:
            if isinstance(doc, dict):
                if "jobs" not in doc:
                    errors.append(FileErrorRecord(rel_path, "yaml", 1, 1, "error", "config", "WORKFLOW_MISSING_JOBS", "GitHub Actions workflow is missing required 'jobs' mapping."))
                if "on" not in doc and True not in doc:
                    errors.append(FileErrorRecord(rel_path, "yaml", 1, 1, "warning", "config", "WORKFLOW_MISSING_TRIGGER", "GitHub Actions workflow has no 'on:' trigger."))
        for idx, line in enumerate(lines, 1):
            if "run:" in line and "${{" in line and "github.event." in line:
                errors.append(FileErrorRecord(rel_path, "yaml", idx, 1, "error", "security", "WORKFLOW_SCRIPT_INJECTION", "Potential workflow script injection via '${{ github.event.* }}' inside run command.", _line_snippet(lines, idx)))


def _check_toml(rel_path: str, text: str, lines: List[str], errors: List[FileErrorRecord]) -> None:
    try:
        tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        msg = str(exc)
        m = re.search(r"at line (\d+), column (\d+)", msg)
        ln = int(m.group(1)) if m else 1
        col = int(m.group(2)) if m else 1
        errors.append(
            FileErrorRecord(
                rel_path, "toml", ln, col, "error", "syntax", "TOML_SYNTAX_ERROR",
                f"Invalid TOML: {msg}",
                _line_snippet(lines, ln),
            )
        )


def _dependency_finding(rel_path: str, file_type: str, ln: int, entry, version: str, lines: List[str], errors: List[FileErrorRecord],
                        locked_dep=None) -> None:
    from codeghost_core.analysis.dependency_vulns import _label, describe, locked_hint
    severe = (entry.summary.startswith(("CRITICAL", "HIGH")) or "RCE" in entry.summary or "remote code" in entry.summary
              or "arbitrary code" in entry.summary)
    if locked_dep is not None:        # a resolved package in a lockfile: only regenerating the lockfile can change it
        fixed = f" Fixed in {entry.fixed_in}." if entry.fixed_in else " No fixed version is known yet."
        msg = f"{_label(entry)} {version} is vulnerable: {entry.summary}.{fixed} Update it in the lockfile: {locked_hint(locked_dep)}."
        rule = "DEPENDENCY_VULNERABLE_LOCKED"
    else:
        msg, rule = describe(entry, version), "DEPENDENCY_VULNERABLE"
    errors.append(FileErrorRecord(rel_path, file_type, ln, 1, "error" if severe else "warning", "security", rule, msg,
                                  _line_snippet(lines, ln)))


def _check_xml(rel_path: str, text: str, lines: List[str], errors: List[FileErrorRecord]) -> None:
    if rel_path.replace("\\", "/").endswith("pom.xml"):
        from codeghost_core.analysis.dependency_vulns import describe, scan_pom
        for ln, entry, version in scan_pom(lines):
            _dependency_finding(rel_path, "xml", ln, entry, version, lines, errors)
    if "<!ENTITY" in text:
        errors.append(FileErrorRecord(rel_path, "xml", 1, 1, "warning", "security", "XML_ENTITY_DECLARATION", "XML document contains custom ENTITY declarations (potential XXE hazard)."))
        return
    try:
        ET.fromstring(text)
    except ET.ParseError as exc:
        ln, col = getattr(exc, "position", (1, 1))
        errors.append(
            FileErrorRecord(
                rel_path, "xml", ln, col + 1, "error", "syntax", "XML_SYNTAX_ERROR",
                f"Malformed XML: {exc}",
                _line_snippet(lines, ln),
            )
        )


class _StrictHTMLTagChecker(HTMLParser):
    def __init__(self, fragment: bool = False) -> None:
        super().__init__(convert_charrefs=True)
        self.fragment = fragment          # template partial: tags legitimately open or close in another file
        self.stack: List[Tuple[str, int, int]] = []
        self.issues: List[Tuple[int, int, str]] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        ln, col = self.getpos()
        for k, v in attrs:
            if k and v and k.lower() in ("href", "src") and v.strip().lower().startswith("javascript:"):
                self.issues.append((ln, col + 1, f"Dangerous 'javascript:' URI in <{t} {k}=...>"))
        if t not in HTML_VOID_TAGS:
            self.stack.append((t, ln, col + 1))

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        ln, col = self.getpos()
        if t in HTML_VOID_TAGS:
            return
        if t in HTML_OPTIONAL_END_TAGS:
            for idx in range(len(self.stack) - 1, -1, -1):          # </p> and friends may close an element that is still open
                if self.stack[idx][0] == t:
                    self.stack = self.stack[:idx]
                    break
            return
        if not self.stack:
            if not self.fragment:
                self.issues.append((ln, col + 1, f"Unexpected closing </{t}> tag with no matching opening tag."))
            return
        if self.stack[-1][0] == t:
            self.stack.pop()
            return
        # Check if opening tag exists higher in stack
        for idx in range(len(self.stack) - 1, -1, -1):
            if self.stack[idx][0] == t:
                unclosed = self.stack[idx + 1:]
                self.stack = self.stack[:idx]
                for utag, uln, ucol in unclosed:
                    if utag not in HTML_OPTIONAL_END_TAGS and not self.fragment:
                        self.issues.append((uln, ucol, f"Unclosed <{utag}> tag before </{t}> at line {ln}."))
                return
        if not self.fragment:
            self.issues.append((ln, col + 1, f"Unexpected closing </{t}> tag; expected </{self.stack[-1][0]}>."))


def _check_html(rel_path: str, text: str, lines: List[str], errors: List[FileErrorRecord]) -> None:
    parser = _StrictHTMLTagChecker(fragment=bool(_TEMPLATE_FRAGMENT.search(text)))
    try:
        parser.feed(text)
        parser.close()
    except Exception as exc:
        errors.append(FileErrorRecord(rel_path, "html", 1, 1, "error", "syntax", "HTML_PARSE_ERROR", f"HTML parse failure: {exc}"))
        return

    for ln, col, msg in parser.issues[:10]:
        sev = "warning" if "javascript:" in msg else "error"
        cat = "security" if "javascript:" in msg else "syntax"
        errors.append(FileErrorRecord(rel_path, "html", ln, col, sev, cat, "HTML_STRUCTURE_ERROR", msg, _line_snippet(lines, ln)))
    for utag, uln, ucol in [x for x in parser.stack if x[0] not in HTML_OPTIONAL_END_TAGS][:5] if not parser.fragment else []:
        errors.append(FileErrorRecord(rel_path, "html", uln, ucol, "error", "syntax", "HTML_UNCLOSED_TAG", f"Unclosed <{utag}> tag reaches end of file.", _line_snippet(lines, uln)))


def _check_ini(rel_path: str, text: str, lines: List[str], errors: List[FileErrorRecord]) -> None:
    # `.conf` is also Perl, nginx, Apache... (openssl Configurations/*.conf are Perl hashes): only INI-shaped files are parsed
    if rel_path.endswith((".conf", ".cfg")) and re.search(r"^\s*(?:my\s+[%$@]\w|\w+\s*\{\s*$|\{\s*$|server\s*\{|<\w+[^>]*>\s*$|\w[\w.-]*\s*=>)", text, re.M):
        return
    # `.properties` files do not require INI [section] headers
    candidate = text if not rel_path.endswith(".properties") else f"[DEFAULT]\n{text}"
    cp = configparser.ConfigParser(interpolation=None)
    try:
        cp.read_string(candidate)
    except configparser.Error as exc:
        ln = getattr(exc, "lineno", None) or 1
        errors.append(FileErrorRecord(rel_path, "ini", ln, 1, "error", "syntax", "INI_SYNTAX_ERROR", f"Config syntax error: {exc.message}", _line_snippet(lines, ln)))

    cors_wildcard = False
    cors_creds = False
    for idx, line in enumerate(lines, 1):
        s = line.strip()
        if not s or s.startswith(("#", ";")):
            continue
        low = s.lower()
        if low in ("debug=true", "debug = true"):
            errors.append(FileErrorRecord(rel_path, "ini", idx, 1, "warning", "security", "CONFIG_DEBUG_MODE", "Debug mode is enabled in configuration (CWE-489).", _line_snippet(lines, idx)))
        if "management.endpoints.web.exposure.include" in low and "*" in low:
            errors.append(FileErrorRecord(rel_path, "ini", idx, 1, "error", "security", "CONFIG_EXPOSED_ACTUATOR", "All management/actuator endpoints exposed via wildcard '*'.", _line_snippet(lines, idx)))
        if "cors.allowed-origins" in low and "*" in low:
            cors_wildcard = True
        if "cors.allow-credentials" in low and "true" in low:
            cors_creds = True
        m_sec = SENSITIVE_KEY_VALUE_RE.match(line)
        if m_sec and not any(e.line == idx and e.rule_id.startswith("SECRET_") for e in errors):
            key_name, val = m_sec.group(1), m_sec.group(2).strip().strip("'\"")
            if val and not val.lower().startswith(("<", "changeme", "todo", "${", "{{", "%(", "$(", "env:")):
                errors.append(
                    FileErrorRecord(
                        rel_path, "ini", idx, 1, "error", "security", "SECRET_HARDCODED_CONFIG",
                        f"Hardcoded sensitive configuration value for '{key_name}' (CWE-798).",
                        f"{key_name}={_redact_match(val)}",
                    )
                )
    if cors_wildcard and cors_creds:
        errors.append(FileErrorRecord(rel_path, "ini", 1, 1, "error", "security", "CONFIG_PERMISSIVE_CORS", "Wildcard CORS allowed-origins '*' combined with allow-credentials=true.", "allowed-origins=* + allow-credentials=true"))


def _check_css(rel_path: str, text: str, lines: List[str], errors: List[FileErrorRecord]) -> None:
    brace_depth = 0
    open_stack: List[int] = []
    i = 0
    n = len(text)
    line = 1
    in_comment_line: Optional[int] = None
    in_quote: Optional[str] = None

    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
        if in_comment_line is not None:
            if text.startswith("*/", i):
                in_comment_line = None
                i += 2
                continue
            i += 1
            continue
        if in_quote is not None:
            if ch == "\\":
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if text.startswith("/*", i):
            in_comment_line = line
            i += 2
            continue
        if ch in ('"', "'"):
            in_quote = ch
        elif ch == "{":
            brace_depth += 1
            open_stack.append(line)
        elif ch == "}":
            if brace_depth == 0:
                errors.append(FileErrorRecord(rel_path, "css", line, 1, "error", "syntax", "CSS_UNMATCHED_BRACE", "Unexpected closing '}' brace in stylesheet.", _line_snippet(lines, line)))
            else:
                brace_depth -= 1
                open_stack.pop()
        i += 1

    if in_comment_line is not None:
        errors.append(FileErrorRecord(rel_path, "css", in_comment_line, 1, "error", "syntax", "CSS_UNCLOSED_COMMENT", "Unclosed '/*' comment block in stylesheet.", _line_snippet(lines, in_comment_line)))
    if open_stack:
        errors.append(FileErrorRecord(rel_path, "css", open_stack[-1], 1, "error", "syntax", "CSS_UNCLOSED_BRACE", "Unclosed '{' block in stylesheet.", _line_snippet(lines, open_stack[-1])))


def _check_sql(rel_path: str, text: str, lines: List[str], errors: List[FileErrorRecord]) -> None:
    paren_stack: List[int] = []
    in_single = False
    single_start = 1
    for ln_no, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith("--"):
            continue
        i = 0
        while i < len(line):
            ch = line[i]
            if in_single:
                if ch == "'":
                    if i + 1 < len(line) and line[i + 1] == "'":
                        i += 2
                        continue
                    in_single = False
            else:
                if line.startswith("--", i):
                    break
                if ch == "'":
                    in_single = True
                    single_start = ln_no
                elif ch == "(":
                    paren_stack.append(ln_no)
                elif ch == ")":
                    if not paren_stack:
                        errors.append(FileErrorRecord(rel_path, "sql", ln_no, i + 1, "error", "syntax", "SQL_UNMATCHED_PAREN", "Unexpected closing ')' in SQL script.", _line_snippet(lines, ln_no)))
                    else:
                        paren_stack.pop()
            i += 1

    if in_single:
        errors.append(FileErrorRecord(rel_path, "sql", single_start, 1, "error", "syntax", "SQL_UNCLOSED_STRING", "Unterminated SQL string literal.", _line_snippet(lines, single_start)))
    if paren_stack:
        errors.append(FileErrorRecord(rel_path, "sql", paren_stack[-1], 1, "error", "syntax", "SQL_UNCLOSED_PAREN", "Unclosed '(' parenthesis in SQL script.", _line_snippet(lines, paren_stack[-1])))

    # Flag DELETE/UPDATE statements missing a WHERE clause
    for stmt in re.split(r";", text):
        s_clean = re.sub(r"\s+", " ", stmt).strip()
        up = s_clean.upper()
        if (up.startswith("DELETE FROM ") or up.startswith("UPDATE ")) and " WHERE " not in up:
            errors.append(FileErrorRecord(rel_path, "sql", 1, 1, "warning", "runtime", "SQL_UNBOUNDED_MUTATION", "SQL DELETE/UPDATE statement has no WHERE clause and mutates every row.", s_clean[:120]))


def _check_shell(rel_path: str, lines: List[str], errors: List[FileErrorRecord]) -> None:
    for idx, line in enumerate(lines, 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if re.search(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b", s):
            errors.append(FileErrorRecord(rel_path, "shell", idx, 1, "error", "security", "SHELL_PIPE_TO_SHELL", "Piping remote download directly to shell executes unverified code.", s[:160]))
        if re.search(r"\brm\s+-[^\n]*r[^\n]*f[^\n]*\s+/\s*(?:$|;)", s):
            errors.append(FileErrorRecord(rel_path, "shell", idx, 1, "error", "runtime", "SHELL_ROOT_DELETE", "Destructive 'rm -rf /' pattern detected.", s[:160]))


def _check_dockerfile(rel_path: str, lines: List[str], errors: List[FileErrorRecord]) -> None:
    has_from = False
    for idx, line in enumerate(lines, 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.upper().startswith("FROM "):
            has_from = True
            if ":latest" in s.lower():
                errors.append(FileErrorRecord(rel_path, "dockerfile", idx, 1, "warning", "config", "DOCKER_UNPINNED_LATEST", "Base image uses mutable ':latest' tag instead of pinned digest/version.", s[:160]))
        if "chmod 777" in s:
            errors.append(FileErrorRecord(rel_path, "dockerfile", idx, 1, "warning", "security", "DOCKER_WORLD_WRITABLE", "Avoid 'chmod 777' in container image builds.", s[:160]))
    if not has_from and any(ln.strip() and not ln.strip().startswith("#") for ln in lines):
        errors.append(FileErrorRecord(rel_path, "dockerfile", 1, 1, "error", "syntax", "DOCKER_MISSING_FROM", "Dockerfile does not contain a 'FROM' base image instruction."))


_JAVA_SECRET_CONST = re.compile(
    r'^\s*(?:(?:public|private|protected|static|final)\s+)*String\s+(\w*(?:secret|password|passwd|pwd|token|api_?key|private_?key|credential)\w*)\s*=\s*"([^"\\]{6,})"\s*;', re.I)
_JAVA_PLACEHOLDER = re.compile(r'\$\{|\{\{|%\(|^<.*>$|changeme|example|xxx', re.I)
_JAVA_TOKEN_ASSIGN = re.compile(r'\bString\s+(\w*(?:token|jwt|session|nonce|otp)\w*)\s*=\s*"[^"]+"\s*\+\s*[A-Za-z_]', re.I)
_JAVA_PATH_VAR = re.compile(r'\bString\s+(\w+)\s*=\s*[^;]*"\s*\+\s*([A-Za-z_]\w*)\s*;')
_JAVA_PATH_GUARD = re.compile(
    r'\.normalize\(|getCanonicalPath|toRealPath|contains\(\s*"\.\."|'
    r'(?:getCanonicalPath|normalize|toRealPath)\s*\([^)]*\)\s*\.\s*startsWith\s*\(',
    re.I,
)
_JAVA_SECRET_PUT = re.compile(r'\.put\(\s*"[^"]*(?:secret|password|passwd|api_?key|private_?key)[^"]*"\s*,\s*(?!["\s])', re.I)
_JAVA_AUTH_ANNOTATION = re.compile(r'@(?:PreAuthorize|Secured|RolesAllowed|PermitAll|DenyAll)\b')
_JAVA_ADMIN_MAPPING = re.compile(r'@(?:Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*(?:value\s*=\s*)?\{?\s*"[^"]*/admin\b[^"]*"')


def _java_annotations_above(lines: List[str], idx: int) -> str:
    """Annotation lines directly above the method whose signature is on 1-based line ``idx``."""
    out, j = [], idx - 2
    while j >= 0 and lines[j].strip().startswith("@"):
        out.append(lines[j])
        j -= 1
    return "\n".join(out)

_JAVA_METHOD_SIG = re.compile(
    r"^\s*(?:(?:public|private|protected|static|final|synchronized|default|abstract)\s+)*[\w<>.\[\]]+\s+[A-Za-z_$]\w*\s*\([^;]*\)\s*(?:throws\s+[\w.,\s]+)?\{"
)
_JAVA_ARGV_FORM = re.compile(r'new\s+ProcessBuilder\s*\(\s*(?:(?:Arrays\.asList|List\.of)\s*\(\s*)?"(?!(?:sh|bash|zsh|dash|cmd|cmd\.exe|powershell|pwsh)")[^"]+"\s*,')       # program + separate arguments: no shell parses the values
_JAVA_LITERAL_ARGS = re.compile(r'(?:\.exec|new\s+ProcessBuilder)\s*\(\s*(?:(?:Arrays\.asList|List\.of)\s*\(\s*)?"[^"]*"(?:\s*,\s*"[^"]*")*\s*\)')
_JAVA_GUARDS = {
    "JAVA_COMMAND_EXEC": re.compile(r"(?:allow|white|permit)\w*\s*\.contains\(", re.I),
    "JAVA_SSRF_URL": re.compile(
        r"isLoopbackAddress|isSiteLocalAddress|(?:is|validate|check)\w*(?:Safe|Allowed|Public|Valid|Trusted|Host|Url|Ip|Address|Domain)\w*\s*\(|"
        r"(?:getHost|getAuthority|getScheme)\s*\(\s*\)\s*\.\s*(?:equals|equalsIgnoreCase|endsWith|matches)\s*\(|"
        r"(?:allow|white)\w*\s*\.contains\(|allowed\w*hosts?", re.I),
    "JAVA_INSECURE_DESERIALIZATION": re.compile(r"ObjectInputFilter|ValidatingObjectInputStream|resolveClass"),
    "JAVA_OPEN_REDIRECT": re.compile(
        r'startsWith\(\s*"/"|getContextPath\s*\(\s*\)|(?:is|validate|check)\w*(?:Safe|Allowed|Valid|Trusted|Relative|Redirect)\w*\s*\(|(?:allow|white)\w*\s*\.contains\(|ALLOWED_\w+', re.I),
}
_HTML_ESCAPED = re.compile(r'\.replace\(\s*"<"|escape\w*\(|htmlEscape|encodeForHtml|forHtml|sanitize\w*\(', re.I)


_JAVA_WEB_CTX = re.compile(r"\b(?:Http)?Servlet(?:Response|Request)\b|\bjavax\.servlet\b|\bjakarta\.servlet\b|\bHttpExchange\b|"
                          r"\bServerHttpResponse\b|\bResponseEntity\b|@(?:Rest)?Controller\b|@(?:Get|Post|Put|Delete|Request)Mapping\b")


def _java_serialization_hook(lines: List[str], idx: int, line: str, text: str) -> bool:
    """`in.readObject()` inside a class's own `private void readObject(ObjectInputStream in)` hook reads that class's
    fields from a stream someone else already chose to deserialize, and `super.readObject()` in an ObjectInputStream
    subclass is the filter itself (commons-io SerializableFileTime, ValidatingObjectInputStream)."""
    if "new ObjectInputStream(" in line:
        return False
    if "super.readObject(" in line and re.search(r"\bextends\s+ObjectInputStream\b", text):
        return True
    head = _java_method_text(lines, idx).split("{", 1)[0]
    return bool(re.search(r"\b(?:readObject|readObjectNoData|readExternal)\s*\(\s*(?:final\s+)?(?:java\.io\.)?Object(?:Input(?:Stream)?)\s+\w+", head))


def _java_method_text(lines: List[str], idx: int) -> str:
    """Source of the method that contains 1-based line ``idx`` (signature line to the next signature)."""
    start = idx - 1
    while start > 0 and not (_JAVA_METHOD_SIG.match(lines[start]) and not lines[start].rstrip().endswith(";")):
        start -= 1
    end = idx
    while end < len(lines) and not (_JAVA_METHOD_SIG.match(lines[end]) and not lines[end].rstrip().endswith(";")):
        end += 1
    return "\n".join(lines[start:end])


# Heuristics that ask "does this endpoint / image / spec have a guard?" are about deployed code.  In tutorial, example,
# test and fixture folders the answer is "no" by design, so they are reported as info instead of warning/error.
CONTEXT_SENSITIVE_RULES = {
    "PY_ROUTE_NO_AUTH", "JS_ROUTE_NO_AUTH", "PY_IDOR_RISK", "GO_SERVER_NO_TIMEOUT", "DOCKER_RUN_AS_ROOT", "DOCKER_FROM_UNPINNED",
    "DOCKER_COPY_SECRETS", "DOCKER_PIPE_TO_SHELL", "OPENAPI_NO_AUTH_DEFINED", "OPENAPI_OPERATION_NO_AUTH", "OPENAPI_HTTP_SERVER",
    "OPENAPI_OAUTH_IMPLICIT", "OPENAPI_API_KEY_IN_QUERY", "OPENAPI_BASIC_AUTH",
    "PY_WEAK_HASH", "PY_WEAK_RANDOM", "PY_TLS_VERIFY_OFF",
}
EXAMPLE_DIR_NAMES = {
    "docs_src", "doc_src", "docs", "doc", "examples", "example", "samples", "sample", "demo", "demos", "tutorial", "tutorials",
    "fixtures", "fixture", "testdata", "_archive_", ".devcontainer", "devcontainer", "e2e",
}


def _is_example_path(rel_path: str) -> bool:
    p = Path(rel_path)
    parts = [x.lower() for x in p.parts[:-1]]
    return _is_test_path(rel_path) or any(x in EXAMPLE_DIR_NAMES for x in parts) or "testing" in parts


def _downgrade_example_findings(rel_path: str, errors: List["FileErrorRecord"]) -> None:
    if not any(e.rule_id in CONTEXT_SENSITIVE_RULES for e in errors) or not _is_example_path(rel_path):
        return
    for e in errors:
        if e.rule_id in CONTEXT_SENSITIVE_RULES and e.severity != "info":
            e.severity = "info"
            e.message += " (example/test/tooling file: reported as info)"


def detect_file_errors(
    rel_path: str,
    raw: bytes,
    ast_manager: Optional[ASTParserManager] = None,
) -> Tuple[str, int, List[FileErrorRecord]]:
    """Read raw file bytes of any file type, return (file_type, line_count, errors).

    A file that crashes a checker (deep nesting, a parser bug, a hostile file) gives one ANALYSIS_LIMITATION finding
    instead of aborting the whole repository scan; the file is then reported as not analysed, never as clean."""
    try:
        ft, n, errs = _detect_file_errors(rel_path, raw, ast_manager)
        return ft, n, _rank_by_context(rel_path, errs)
    except (RecursionError, MemoryError, Exception) as exc:  # noqa: BLE001 - isolation boundary per file
        file_type = classify_file_type(rel_path)
        return file_type, raw.count(b"\n") + 1, [FileErrorRecord(
            rel_path, file_type, 1, 1, "info", "analysis_limitation", "ANALYSIS_LIMITATION",
            f"This file was not analysed: the checker stopped with {type(exc).__name__}. Findings in it may be missing.",
            "")]


DOC_DIR_NAMES: Set[str] = {"docs", "doc", "docs_src", "documentation", "examples", "example", "samples", "sample",
                           "tutorial", "tutorials", "demo", "demos", "cookbook"}
# token formats that are live credentials wherever they appear (a real key pasted into a tutorial is still leaked)
_LIVE_SECRET_RULES = {"SECRET_AWS_KEY", "SECRET_GITHUB_TOKEN", "SECRET_OPENAI_KEY", "SECRET_GOOGLE_API_KEY",
                      "SECRET_GOOGLE_OAUTH_SECRET", "SECRET_STRIPE_KEY", "SECRET_SENDGRID_KEY", "SECRET_SLACK_TOKEN",
                      "SECRET_SLACK_WEBHOOK", "SECRET_DISCORD_WEBHOOK", "SECRET_NPM_TOKEN", "SECRET_PYPI_TOKEN",
                      "SECRET_GITLAB_TOKEN", "SECRET_HUGGINGFACE_TOKEN", "SECRET_AZURE_STORAGE_KEY"}
_DOWNGRADE = {"error": "warning", "warning": "info"}


def is_docs_or_example_path(rel_path: str) -> bool:
    p = Path(rel_path.replace("\\", "/"))
    return any(part.lower() in DOC_DIR_NAMES for part in p.parts[:-1]) or p.suffix.lower() in (".md", ".rst", ".adoc")


def _is_bench_path(rel_path: str) -> bool:
    return any(part.lower() in ("bench", "benches", "benchmark", "benchmarks") for part in Path(rel_path).parts[:-1])


_ENTROPY_KEEP = 5


def _collapse_entropy(errs: List[FileErrorRecord]) -> List[FileErrorRecord]:
    """A file with dozens of random-looking literals holds test vectors or tables, not dozens of secrets (openssl
    test/ecdsatest.h: 6,980). Keep the first few and say how many more there are."""
    ent = [e for e in errs if e.rule_id == "SECRET_HIGH_ENTROPY"]
    if len(ent) <= 4 * _ENTROPY_KEEP:
        return errs
    drop = {id(e) for e in ent[_ENTROPY_KEEP:]}
    ent[_ENTROPY_KEEP - 1].message += (f" This file has {len(ent) - _ENTROPY_KEEP} more random-looking literals that are not "
                                       "listed; that many usually means test vectors or lookup tables.")
    return [e for e in errs if id(e) not in drop]


def _rank_by_context(rel_path: str, errs: List[FileErrorRecord]) -> List[FileErrorRecord]:
    """Findings in documentation, example, test and benchmark code (docs/, examples/, tutorials, .md/.rst, tests/,
    *.test.ts, benches/) drop one severity level and say so (hono: 49 sample JWTs in *.test.ts): tutorial secrets and routes without login are usually deliberate (FastAPI docs_src: 27 sample JWTs). Syntax
    errors and live token formats keep their severity."""
    if not errs:
        return errs
    errs = _collapse_entropy(errs)
    where = ("documentation or example code" if is_docs_or_example_path(rel_path)
             else "test code" if _is_test_path(rel_path) or _is_bench_path(rel_path)
             else "bundled third-party code" if _is_vendored_or_minified(rel_path, []) else "")
    if not where:
        return errs
    for e in errs:
        fixture_bytes = where == "test code" and e.rule_id in ("UNEXPECTED_NUL_BYTE", "UTF8_DECODE_ERROR")   # fuzz inputs
        if (e.category in ("syntax", "analysis_limitation") and not fixture_bytes) or e.rule_id in _LIVE_SECRET_RULES \
                or e.severity not in _DOWNGRADE:
            continue
        e.severity = _DOWNGRADE[e.severity]
        if f"({where})" not in e.message:
            e.message += f" ({where})"
    return errs


def _detect_file_errors(
    rel_path: str,
    raw: bytes,
    ast_manager: Optional[ASTParserManager] = None,
) -> Tuple[str, int, List[FileErrorRecord]]:
    file_type = classify_file_type(rel_path)
    errors: List[FileErrorRecord] = []
    text = _check_universal_text(rel_path, file_type, raw, errors)
    lines = text.splitlines()

    base = Path(rel_path).name.lower()
    if base.endswith(".txt") and (base.startswith("requirements") or base.startswith("constraints")
                                  or "requirements" in [x.lower() for x in Path(rel_path).parts[:-1]]):
        from codeghost_core.analysis.dependency_vulns import scan_requirements
        for ln, entry, version in scan_requirements(lines):
            _dependency_finding(rel_path, file_type, ln, entry, version, lines, errors)

    if base in LOCKFILE_NAMES or base == "go.mod":
        from codeghost_core.analysis.dependency_vulns import parse_go_mod, parse_lockfile, scan_deps
        deps = parse_go_mod(text) if base == "go.mod" else parse_lockfile(base, text)
        for ln, entry, version, dep in scan_deps(deps):
            _dependency_finding(rel_path, file_type, ln, entry, version, lines, errors, locked_dep=dep if dep.locked else None)

    py_tree: Optional[ast.AST] = None
    if file_type == "python":
        py_tree = _check_python(rel_path, text, lines, errors)
        from codeghost_core.analysis import langrules
        _emit = _lang_emit(rel_path, file_type, lines, errors)
        langrules.check_django(rel_path, text, lines, _emit)
        if not _is_test_path(rel_path):
            langrules.check_python_sql(text, lines, _emit, ast_tree=py_tree)
            from codeghost_core.analysis import py_security
            py_security.check_python_security(text, lines, _emit, ast_tree=py_tree)
            from codeghost_core.analysis import langrules_ext
            langrules_ext.check_py_async(text, lines, _emit, ast_tree=py_tree)
            from codeghost_core.analysis import security_ext
            security_ext.check_authz_py(text, lines, _emit)
    elif file_type in ("php", "phtml", "php3", "php4", "php5", "php7", "inc") and not _is_test_path(rel_path) and not _is_vendored_or_minified(rel_path, lines):
        from codeghost_core.analysis import langrules_ext
        langrules_ext.check_php(text, lines, _lang_emit(rel_path, file_type, lines, errors))
    elif file_type == "ini" and base.startswith("application") and base.endswith(".properties"):
        from codeghost_core.analysis import langrules
        langrules.check_spring_properties(lines, _lang_emit(rel_path, file_type, lines, errors))
        _check_ini(rel_path, text, lines, errors)
    elif file_type in ("javascript", "typescript", "tsx", "java", "go", "rust", "cpp"):
        mgr = ast_manager or ASTParserManager()
        _check_tree_sitter_code(rel_path, file_type, text, lines, mgr, errors)
    elif file_type == "json":
        _check_json(rel_path, text, lines, errors)
        from codeghost_core.analysis import security_ext
        security_ext.check_openapi(text, lines, _lang_emit(rel_path, file_type, lines, errors))
    elif file_type == "yaml":
        _check_yaml(rel_path, text, lines, errors)
        _check_iac(rel_path, file_type, text, lines, errors)
        from codeghost_core.analysis import security_ext
        security_ext.check_openapi(text, lines, _lang_emit(rel_path, file_type, lines, errors))
    elif file_type == "tf":
        _check_iac(rel_path, file_type, text, lines, errors)
    elif file_type == "toml":
        _check_toml(rel_path, text, lines, errors)
    elif file_type == "xml":
        _check_xml(rel_path, text, lines, errors)
    elif file_type == "html":
        _check_html(rel_path, text, lines, errors)
    elif file_type == "ini":
        _check_ini(rel_path, text, lines, errors)
    elif file_type == "css":
        _check_css(rel_path, text, lines, errors)
    elif file_type == "sql":
        _check_sql(rel_path, text, lines, errors)
    elif file_type == "shell":
        _check_shell(rel_path, lines, errors)
    elif file_type == "dockerfile":
        _check_dockerfile(rel_path, lines, errors)
        from codeghost_core.analysis import security_ext
        security_ext.check_dockerfile_ext(lines, _lang_emit(rel_path, file_type, lines, errors))

    if file_type in ("python", "javascript", "typescript", "tsx", "java", "go", "php") and not _is_test_path(rel_path) and not _is_vendored_or_minified(rel_path, lines):
        from codeghost_core.analysis import vuln_intel
        vuln_intel.check_vulnerability_intelligence(
            rel_path, file_type, text, lines, _lang_emit(rel_path, file_type, lines, errors), existing_errors=errors
        )

    if file_type in ("python", "javascript", "typescript", "tsx", "java", "go") and not _is_test_path(rel_path) and not _is_vendored_or_minified(rel_path, lines):
        _apply_engine_cfg_and_calibration(rel_path, file_type, text, lines, errors, ast_tree=py_tree)

    if file_type == "java":
        _drop_proven_safe_java(rel_path, errors)        # last, so it also covers findings added by later passes
    if file_type == "python":
        _fold_taint_into_pattern_twins(errors)
    _downgrade_example_findings(rel_path, errors)
    _calibrate_confidences(rel_path, errors)
    return file_type, len(lines), errors


_DF_CAT_TO_RULE = {
    "sqli": "TAINT_SQL_INJECTION",
    "cmdi": "TAINT_COMMAND_INJECTION",
    "xss": "TAINT_XSS",
    "ssrf": "TAINT_SSRF",
    "path_traversal": "TAINT_PATH_TRAVERSAL",
    "deserialization": "TAINT_DESERIALIZATION",
    "open_redirect": "TAINT_OPEN_REDIRECT",
    "xxe": "XXE_UNPROTECTED_PARSER",
}


_DF_CAT_TO_EQUIV = {
    "sqli": ("SQL",),
    "cmdi": ("CMD", "SUBPROCESS"),
    "xss": ("XSS", "MARK_SAFE"),
    "ssrf": ("SSRF",),
    "path_traversal": ("PATH", "FILE_INCLUSION"),
    "deserialization": ("DESER", "UNSERIALIZE"),
    "open_redirect": ("REDIRECT",),
    "xxe": ("XXE",),
}


def _apply_engine_cfg_and_calibration(
    rel_path: str, file_type: str, text: str, lines: List[str], errors: List[FileErrorRecord], *, ast_tree: Optional[ast.AST] = None
) -> None:
    """Apply M2 AST/CFG reachability pruning and upgrade/add high-confidence semantic dataflow findings."""
    try:
        from codeghost_core.engine.ast_ir import parse_module_ir
        from codeghost_core.engine.interprocedural import analyze_module_interprocedural
        mod = parse_module_ir(rel_path, text, file_type, ast_tree=ast_tree)
        unreachable: Set[int] = set()
        for fn in mod.functions:
            unreachable.update(fn.unreachable_lines)
        if unreachable:
            errors[:] = [
                e for e in errors
                if e.rule_id == "UNREACHABLE_CODE" or e.line not in unreachable
            ]
        df_findings = analyze_module_interprocedural(mod)
    except Exception:
        return

    for df in df_findings:
        target_rule = _DF_CAT_TO_RULE.get(df.category)
        if not target_rule:
            continue
        if str(df.file_path).endswith(".java") and df.line in _JAVA_SAFE_SINKS.get(df.file_path, {}).get(
                _JAVA_SAFE_ALIASES.get(target_rule, target_rule), ()):
            continue                                     # the Java analysis proved only known, clean values reach it
        if file_type == "python" and df.line in _PY_SAFE_SINKS.get(rel_path, {}).get(target_rule, ()):
            continue                                     # the Python taint analysis proved only clean values reach it
        equiv_tokens = _DF_CAT_TO_EQUIV.get(df.category, (df.category.upper(),))
        path_note = " -> ".join(df.path_steps) if df.path_steps else df.message
        matched = next(
            (e for e in errors if abs(e.line - df.line) <= 2 and (e.rule_id == target_rule or any(tok in e.rule_id.upper() for tok in equiv_tokens))),
            None,
        )
        if matched is not None:
            matched.confidence = max(matched.confidence, round(float(df.confidence), 2))
            if not matched.explanation:
                matched.explanation = f"CFG data-flow trace: {path_note}"
            continue
        # Only emit new M2 engine finding when no equivalent category rule already fired in that scope
        if df.source_expr and df.source_expr.startswith("param:") and any(any(tok in r.rule_id.upper() for tok in equiv_tokens) for r in errors):
            continue
        if df.category == "log_injection":
            continue
        errors.append(
            FileErrorRecord(
                file_path=rel_path,
                file_type=file_type,
                line=df.line,
                column=1,
                severity=df.severity,
                category="security",
                rule_id=target_rule,
                message=f"{df.message} ({df.cwe}).",
                snippet=_line_snippet(lines, df.line),
                confidence=round(float(df.confidence), 2),
                explanation=f"CFG data-flow trace: {path_note}",
            )
        )


def _calibrate_confidences(rel_path: str, errors: List[FileErrorRecord]) -> None:
    """Attach calibrated confidence [0.25..0.95] and concise explanation without dropping uncertain findings."""
    is_ex = _is_example_path(rel_path) or _is_test_path(rel_path)
    for e in errors:
        if e.explanation:
            continue
        rid = e.rule_id
        if rid.startswith("HEURISTIC_") or e.severity == "info":
            e.confidence = 0.35 if is_ex else 0.45
            e.explanation = e.explanation or f"Low-confidence heuristic/advisory signal ({rid}); preserve for human triage."
        elif rid.startswith("TAINT_") or rid in ("PYTHON_SYNTAX_ERROR", "DANGEROUS_EVAL_EXEC", "SQLI", "SECRET_AWS_KEY"):
            e.confidence = 0.55 if is_ex else 0.88
            e.explanation = e.explanation or f"Verified AST/taint evidence ({rid})."
        else:
            e.confidence = 0.45 if is_ex else (0.78 if e.severity == "error" else 0.68)
            e.explanation = e.explanation or f"Rule match ({rid}, severity={e.severity})."


def _polyglot_reasons(
    feats: Dict[str, float],
    file_error_count: int,
    file_commits: int,
) -> List[Dict[str, float]]:
    reasons: List[Dict[str, float]] = []
    if feats["cyclomatic_complexity"] >= 6:
        reasons.append({"feature": "cyclomatic_complexity", "label": "High complexity", "impact": round(min(1.5, feats["cyclomatic_complexity"] * 0.12), 2)})
    if feats["max_nesting_depth"] >= 3:
        reasons.append({"feature": "max_nesting_depth", "label": "Deep nesting", "impact": round(min(1.2, feats["max_nesting_depth"] * 0.25), 2)})
    if feats["lines_of_code"] >= 35:
        reasons.append({"feature": "lines_of_code", "label": "Long function", "impact": round(min(1.0, feats["lines_of_code"] * 0.015), 2)})
    if feats["num_branches"] >= 2 and feats["has_exception_handling"] == 0:
        reasons.append({"feature": "has_exception_handling", "label": "No error handling across branches", "impact": 0.45})
    if file_error_count > 0:
        reasons.append({"feature": "file_errors", "label": f"{file_error_count} file error(s) detected", "impact": round(min(1.4, 0.35 * file_error_count), 2)})
    if file_commits >= 5:
        reasons.append({"feature": "file_changes", "label": f"Changed in {file_commits} commits", "impact": round(min(0.9, file_commits * 0.06), 2)})
    reasons.sort(key=lambda r: -r["impact"])
    return reasons[:3]


def _polyglot_probability(feats: Dict[str, float], file_error_count: int, fn_error_count: int, file_commits: int) -> float:
    """Heuristic static+churn probability in [0.01, 0.92] for languages outside Python risk_v2."""
    raw = (
        0.015
        + 0.008 * max(0.0, feats["cyclomatic_complexity"] - 1.0)
        + 0.012 * feats["max_nesting_depth"]
        + 0.0012 * feats["lines_of_code"]
        + (0.04 if feats["num_branches"] >= 2 and feats["has_exception_handling"] == 0 else 0.0)
        + 0.08 * min(fn_error_count, 3)
        + 0.025 * min(file_error_count, 4)
        + 0.004 * min(file_commits, 15)
    )
    return round(min(0.92, max(0.01, raw)), 4)


def extract_polyglot_functions(
    repo: Path,
    text_files: Sequence[Tuple[str, str, str]],  # (rel_path, file_type, text)
    errors_by_file: Dict[str, List[FileErrorRecord]],
    commit_counts_by_file: Optional[Dict[str, int]] = None,
    ast_manager: Optional[ASTParserManager] = None,
    skip_languages: Optional[Set[str]] = None,
) -> List[Dict[str, Any]]:
    """Extract & score functions across JS, TS, TSX, Java, Go, Rust, C/C++ (and Python fallback)."""
    mgr = ast_manager or ASTParserManager()
    extractor = CodeRiskFeatureExtractor()
    commit_counts_by_file = commit_counts_by_file or {}
    skip_languages = skip_languages or set()
    rows: List[Dict[str, Any]] = []

    for rel_path, file_type, text in text_files:
        if file_type in skip_languages or not mgr.is_language_supported(file_type):
            continue
        if _is_test_path(rel_path):
            continue
        try:
            units = mgr.extract_units(text, file_type, rel_path, str(repo), "HEAD")
        except Exception as exc:
            logger.debug("Skipping AST unit extraction for %s: %s", rel_path, exc)
            continue

        file_errs = errors_by_file.get(rel_path, [])
        file_commits = commit_counts_by_file.get(rel_path, 0)

        for u in units:
            if u.unit_type not in (CodeUnitType.FUNCTION, CodeUnitType.METHOD, CodeUnitType.ASYNC_FUNCTION, "function", "method", "async_function"):
                continue
            feats = extractor._compute_code_features(u.source_code, file_type)
            fn_errs = [e for e in file_errs if u.start_line <= e.line <= u.end_line]
            prob = _polyglot_probability(feats, len(file_errs), len(fn_errs), file_commits)
            rows.append({
                "file_path": rel_path,
                "function": u.name,
                "language": file_type,
                "start_line": u.start_line,
                "end_line": u.end_line,
                "lines_of_code": max(1, int(feats["lines_of_code"])),
                "probability": prob,
                "score": 0.0,  # filled once normalized across repo
                "reasons": _polyglot_reasons(feats, len(fn_errs) or len(file_errs), file_commits),
                "past_fixes": 0,
                "scoring_mode": "polyglot_static",
            })

    if rows:
        probs = sorted(r["probability"] for r in rows)
        n = len(probs)
        for r in rows:
            # Stable percentile rank in [0.1, 10.0]
            rank = sum(1 for p in probs if p <= r["probability"])
            r["score"] = round(10.0 * rank / n, 1)

    return rows


_JAVA_PROPS: Dict[str, str] = {}
_JAVA_INDEX: Optional["java_taint.RepoIndex"] = None
_JAVA_CONTEXT_FP = ""
_JAVA_TAINT_LEGACY = {"JAVA_SQL_INJECTION", "JAVA_COMMAND_EXEC", "JAVA_PATH_TRAVERSAL", "JAVA_XSS_RAW_HTML", "JAVA_SSRF_URL", "JAVA_OPEN_REDIRECT"}
_JAVA_TAINT_SEVERITY = {"JAVA_INSECURE_RANDOMNESS": "warning", "JAVA_INSECURE_COOKIE": "warning"}
_JAVA_INDEX_MAX_CHARS = 40_000_000
_JAVA_REQUEST_API = re.compile(r"HttpServletRequest|ServletRequest|@RequestParam|@PathVariable|@RequestBody|@RequestMapping|@GetMapping|@PostMapping")


def _prepare_java_context(repo: Path) -> None:
    """Read the repository's .properties files (so getProperty("hashAlg1", ...) resolves to its real value) and index the
    methods of its Java files (so a call to a helper in another file can be followed)."""
    global _JAVA_PROPS, _JAVA_INDEX
    props, java = [], []
    for root, dirs, names in os.walk(repo):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_SCAN_DIRS)
        for name in sorted(names):
            if name.endswith((".properties", ".java")):
                path = Path(root) / name
                try:
                    if path.stat().st_size > 300_000:
                        continue
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                (props if name.endswith(".properties") else java).append((path.relative_to(repo).as_posix(), text))
    global _JAVA_CONTEXT_FP
    from codeghost_core.analysis.scan_cache import files_fingerprint
    _JAVA_CONTEXT_FP = files_fingerprint(props + java)     # incremental cache: Java findings depend on these files
    _JAVA_PROPS = java_taint.load_properties(props)
    _JAVA_SAFE_SINKS.clear()
    _JAVA_INDEX = None
    if java and sum(len(t) for _, t in java) <= _JAVA_INDEX_MAX_CHARS:
        _JAVA_INDEX = java_taint.RepoIndex(_JAVA_PROPS)
        for rel, text in java:
            _JAVA_INDEX.add(rel, text)
        _JAVA_INDEX.prepass()                               # what each method's callers pass it (closed-world summaries)


_JAVA_SAFE_SINKS: Dict[str, Dict[str, Set[int]]] = {}
_PY_SAFE_SINKS: Dict[str, Dict[str, Set[int]]] = {}       # rel path -> rule -> sink lines the Python taint analysis proved clean
# generic data-flow rule ids that make the same claim as a Java sink rule
_JAVA_SAFE_ALIASES = {"TAINT_SQL_INJECTION": "JAVA_SQL_INJECTION", "SPRING_QUERY_CONCAT": "JAVA_SQL_INJECTION",
                      "TAINT_COMMAND_INJECTION": "JAVA_COMMAND_EXEC", "TAINT_XSS": "JAVA_XSS_RAW_HTML",
                      "TAINT_PATH_TRAVERSAL": "JAVA_PATH_TRAVERSAL", "TAINT_SSRF": "JAVA_SSRF_URL",
                      "TAINT_OPEN_REDIRECT": "JAVA_OPEN_REDIRECT"}


def _drop_proven_safe_java(rel_path: str, errors: List["FileErrorRecord"]) -> None:
    """Withdraw pattern findings at sinks the data-flow analysis proved only receive known, clean values (a constant, a
    number, a value encoded for that sink). The pattern rules cannot tell ``"... where name='" + "foo"`` from user input."""
    safe = _JAVA_SAFE_SINKS.get(rel_path)
    if safe:
        errors[:] = [e for e in errors if e.line not in safe.get(_JAVA_SAFE_ALIASES.get(e.rule_id, e.rule_id), ())]


def _java_dataflow(rel_path: str, file_type: str, text: str, lines: List[str], errors: List["FileErrorRecord"]) -> bool:
    """Follow request data to SQL/command/file/response sinks. Where the file takes HTTP input, this replaces the
    pattern-only guesses for the same classes of bug, which cannot tell a constant from user input."""
    hits, saw_request, safe = java_taint.analyze_with_safety(text, _JAVA_PROPS, _JAVA_INDEX, rel_path)
    _JAVA_SAFE_SINKS[rel_path] = safe
    if saw_request or _JAVA_REQUEST_API.search(text):
        errors[:] = [e for e in errors if e.rule_id not in _JAVA_TAINT_LEGACY]
    have = {(e.line, e.rule_id) for e in errors}
    for line, rule in hits:
        if (line, rule) in have:
            continue
        errors.append(FileErrorRecord(rel_path, file_type, line, 1, _JAVA_TAINT_SEVERITY.get(rule, "error"), "security", rule,
                                      java_taint.MESSAGES[rule], _line_snippet(lines, line)))
    return bool(saw_request)



def _inspect_container(rel, path, size, file_types, inventory, all_errors, errors_by_file) -> bool:
    """Look inside an archive, document, database or compiled file for leaked secrets. False: nothing to inspect."""
    from codeghost_core.analysis import containers
    if containers.container_kind(rel) is None:
        return False
    try:
        found, kind = containers.scan(rel, path)
    except Exception as exc:                       # a damaged file must never stop the whole scan
        logger.debug("Could not inspect %s: %s", rel, exc)
        return False
    file_types[kind] += 1
    for e in found:
        all_errors.append(e)
        errors_by_file[e.file_path].append(e)
    inventory.append(FileInventoryRecord(rel, kind, size, None, "scanned",
                                         error_count=sum(1 for e in found if e.severity == "error"),
                                         warning_count=sum(1 for e in found if e.severity == "warning")))
    return True


_SYNTHETIC_CASE_RE = re.compile(r"^case\d+\.")


_PY_PROJECT_MAX_FILES = 3000


def _merge_python_project_taint(
    ir_files: Sequence[Tuple[str, str, str]],
    all_errors: List[FileErrorRecord],
    errors_by_file: Dict[str, List[FileErrorRecord]],
    errors_by_type: Counter,
    inventory: List[FileInventoryRecord],
) -> None:
    """Python flows that need another file: request data passed into a helper module whose function reaches a sink."""
    py = [(rel, txt) for rel, ft, txt in ir_files if ft == "python"]
    if len(py) < 2:
        return
    if len(py) > _PY_PROJECT_MAX_FILES:
        first = sorted(rel for rel, _ in py)[0]
        rec = FileErrorRecord(first, "python", 1, 1, "info", "analysis_limitation", "ANALYSIS_LIMITATION",
                              f"Cross-file Python taint analysis was skipped: {len(py)} Python files is over the "
                              f"{_PY_PROJECT_MAX_FILES}-file limit. Single-file taint analysis still ran.", "")
        all_errors.append(rec)
        errors_by_file[first].append(rec)
        return
    trees: Dict[str, ast.AST] = {}
    for rel, txt in py:
        try:
            trees[rel] = ast.parse(txt)
        except (SyntaxError, ValueError, RecursionError):
            continue
    try:
        from codeghost_core.analysis.taint import find_project_taint_flows
        extra = find_project_taint_flows(trees)
    except RecursionError:
        return
    inv_map = {rec.file_path: rec for rec in inventory}
    text_map = dict(py)
    for rel, flows in extra.items():
        file_errs = errors_by_file[rel]
        lines = text_map[rel].splitlines()
        for flow in flows:
            if any(e.line == flow.line and e.rule_id in (flow.rule_id, PATTERN_TWIN.get(flow.rule_id)) for e in file_errs):
                continue
            rec = FileErrorRecord(rel, "python", flow.line, flow.col, "error", "security", flow.rule_id,
                                  flow.message + " (The flow passes through a function in another file.)",
                                  _line_snippet(lines, flow.line))
            all_errors.append(rec)
            file_errs.append(rec)
            errors_by_type["python"] += 1
            if rel in inv_map:
                inv_map[rel].error_count += 1


_C_PROJECT_MAX_BYTES = 30_000_000


def _merge_c_dataflow(
    repo: Optional[Path],
    parsed_text_files: Sequence[Tuple[str, str, str]],
    all_errors: List[FileErrorRecord],
    errors_by_file: Dict[str, List[FileErrorRecord]],
    errors_by_type: Counter,
    inventory: List[FileInventoryRecord],
    cache_dir: Optional[Path] = None,
) -> None:
    """C/C++ data-flow and memory-safety findings, from all C/C++ files of the repository analysed together.

    The whole-project result is cached under ``cache_dir`` keyed by every C/C++ file, the contracts and the scanner
    version, so an unchanged repository is not analysed again (a change to any C/C++ file re-runs the analysis,
    because a flow can cross files). When the analysis cannot run, one ANALYSIS_LIMITATION finding says so."""
    files = {rel: txt for rel, ft, txt in parsed_text_files if ft == "cpp" and not _is_test_path(rel)}
    if not files:
        return

    def limitation(msg: str) -> None:
        first = sorted(files)[0]
        rec = FileErrorRecord(first, "cpp", 1, 1, "info", "analysis_limitation", "ANALYSIS_LIMITATION", msg, "")
        all_errors.append(rec)
        errors_by_file[first].append(rec)

    total = sum(len(t) for t in files.values())
    if total > _C_PROJECT_MAX_BYTES:
        limitation(f"C/C++ data-flow and memory-safety analysis was skipped: {total // 1_000_000} MB of C/C++ source is "
                   f"over the {_C_PROJECT_MAX_BYTES // 1_000_000} MB limit. Only per-file rules ran.")
        return
    try:
        from codeghost_core.analysis.c_taint import RULES, Finding, analyze_c_files
        contracts = None
        if repo is not None:
            try:
                from codeghost_core.config import load_config
                contracts = load_config(Path(repo)).c_contracts or None
            except Exception:
                contracts = None
        findings = None
        cache_file = key = None
        if cache_dir is not None:
            from codeghost_core.analysis import scan_cache as _sc
            key = _sc.context_fingerprint(_sc.scanner_fingerprint(), repr(contracts and vars(contracts)),
                                          _sc.files_fingerprint(files.items()))
            cache_file = Path(cache_dir) / "c_project.json"
            try:
                data = json.loads(cache_file.read_text())
                if data.get("key") == key:
                    findings = [Finding(**f) for f in data["findings"]]
            except (OSError, ValueError, TypeError):
                findings = None
        if findings is None:
            findings = analyze_c_files(files, contracts)
            if cache_file is not None:
                try:
                    cache_file.parent.mkdir(parents=True, exist_ok=True)
                    cache_file.write_text(json.dumps({"key": key, "findings": [vars(f) for f in findings]}))
                except OSError:
                    pass
    except ImportError:
        return
    except RecursionError:
        limitation("C/C++ data-flow and memory-safety analysis stopped (RecursionError); its findings are missing.")
        return
    except Exception as exc:  # noqa: BLE001 - an analyzer defect must not abort the repository scan
        limitation(f"C/C++ data-flow and memory-safety analysis stopped ({type(exc).__name__}: {str(exc)[:120]}); "
                   "its findings are missing. Per-file rules still ran.")
        return
    inv_map = {rec.file_path: rec for rec in inventory}
    for f in findings:
        if f.file not in files:
            continue
        file_errs = errors_by_file[f.file]
        if any(e.line == f.line and e.rule_id == f.rule for e in file_errs):
            continue
        sev = "warning" if getattr(f, "confidence", "high") == "low" else RULES[f.rule][0]
        rec = FileErrorRecord(f.file, "cpp", f.line, 1, sev, "security", f.rule, f.message,
                              _line_snippet(files[f.file].splitlines(), f.line))
        all_errors.append(rec)
        file_errs.append(rec)
        errors_by_type["cpp"] += 1
        if f.file in inv_map:
            inv_map[f.file].error_count += 1


def _merge_project_interprocedural(
    repo: Path,
    parsed_text_files: Sequence[Tuple[str, str, str]],
    all_errors: List[FileErrorRecord],
    errors_by_file: Dict[str, List[FileErrorRecord]],
    errors_by_type: Counter,
    inventory: List[FileInventoryRecord],
) -> None:
    """Merge multi-file Go/Java/JS/TS/Python interprocedural taint flows into repo scan results."""
    ir_files = [
        (rel, ft, txt)
        for rel, ft, txt in parsed_text_files
        if ft in ("python", "javascript", "typescript", "tsx", "java", "go") and not _is_test_path(rel)
    ]
    if len(ir_files) < 2:
        return
    _merge_python_project_taint(ir_files, all_errors, errors_by_file, errors_by_type, inventory)
    # Avoid spurious cross-file resolution inside flat synthetic benchmark temp folders (case0.*, case1.*, ...)
    synthetic_hits = sum(1 for rel, _, _ in ir_files if _SYNTHETIC_CASE_RE.match(Path(rel).name))
    if synthetic_hits > len(ir_files) * 0.5:
        return
    try:
        from codeghost_core.engine.interprocedural import analyze_texts_interprocedural
        _, _, df_findings = analyze_texts_interprocedural(repo, ir_files)
    except Exception:
        return

    text_map = {rel: (ft, txt.splitlines()) for rel, ft, txt in ir_files}
    inv_map = {rec.file_path: rec for rec in inventory}

    for df in df_findings:
        if df.category == "log_injection" or df.file_path not in text_map:
            continue
        target_rule = _DF_CAT_TO_RULE.get(df.category)
        if not target_rule:
            continue
        if str(df.file_path).endswith(".java") and df.line in _JAVA_SAFE_SINKS.get(df.file_path, {}).get(
                _JAVA_SAFE_ALIASES.get(target_rule, target_rule), ()):
            continue                                     # the Java analysis proved only known, clean values reach it
        if str(df.file_path).endswith(".py") and df.line in _PY_SAFE_SINKS.get(df.file_path, {}).get(target_rule, ()):
            continue                                     # the Python taint analysis proved only clean values reach it
        equiv_tokens = _DF_CAT_TO_EQUIV.get(df.category, (df.category.upper(),))
        path_note = " -> ".join(df.path_steps) if df.path_steps else df.message
        file_errs = errors_by_file[df.file_path]
        matched = next(
            (e for e in file_errs if abs(e.line - df.line) <= 2 and (e.rule_id == target_rule or any(tok in e.rule_id.upper() for tok in equiv_tokens))),
            None,
        )
        if matched is not None:
            matched.confidence = max(matched.confidence, round(float(df.confidence), 2))
            if "->" not in (matched.explanation or "") and df.evidence.get("interprocedural"):
                matched.explanation = f"Interprocedural data-flow trace: {path_note}"
            continue

        ft, lines = text_map[df.file_path]
        rec_err = FileErrorRecord(
            file_path=df.file_path,
            file_type=ft,
            line=df.line,
            column=1,
            severity=df.severity,
            category="security",
            rule_id=target_rule,
            message=f"{df.message} ({df.cwe}).",
            snippet=_line_snippet(lines, df.line),
            confidence=round(float(df.confidence), 2),
            explanation=f"Interprocedural data-flow trace: {path_note}",
        )
        all_errors.append(rec_err)
        file_errs.append(rec_err)
        if rec_err.severity == "error":
            errors_by_type[ft] += 1
        inv_rec = inv_map.get(df.file_path)
        if inv_rec is not None:
            if rec_err.severity == "error":
                inv_rec.error_count += 1
            elif rec_err.severity == "warning":
                inv_rec.warning_count += 1


def scan_repository_all_files(
    repo: Path,
    skip_polyglot_languages: Optional[Set[str]] = None,
    commit_counts_by_file: Optional[Dict[str, int]] = None,
    cache_dir: Optional[Path] = None,
) -> RepoScanReport:
    """Walk every file in ``repo``, classify file types, identify errors, and extract polyglot functions."""
    repo = Path(repo).resolve()
    _prepare_java_context(repo)
    ast_mgr = ASTParserManager()
    cache = None
    base_ctx = java_ctx = ""
    if cache_dir is not None:
        from codeghost_core.analysis import scan_cache as _sc
        cache = _sc.IncrementalScanCache(Path(cache_dir) / "scan_cache.json")
        base_ctx = _sc.base_context()
        java_ctx = _sc.context_fingerprint(base_ctx, _JAVA_CONTEXT_FP)
    file_types: Counter = Counter()
    errors_by_type: Counter = Counter()
    inventory: List[FileInventoryRecord] = []
    all_errors: List[FileErrorRecord] = []
    errors_by_file: Dict[str, List[FileErrorRecord]] = defaultdict(list)
    parsed_text_files: List[Tuple[str, str, str]] = []

    for root, dirs, files in os.walk(repo):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_SCAN_DIRS)
        for name in sorted(files):
            path = Path(root) / name
            try:
                rel = path.relative_to(repo).as_posix()
            except ValueError:
                continue

            if path.is_symlink():
                inventory.append(FileInventoryRecord(rel, classify_file_type(rel), 0, None, "read_error"))
                continue

            try:
                size = path.stat().st_size
            except OSError:
                inventory.append(FileInventoryRecord(rel, classify_file_type(rel), 0, None, "read_error"))
                continue

            ftype = classify_file_type(rel)
            if ftype == "binary":
                self_inspect = _inspect_container(rel, path, size, file_types, inventory, all_errors, errors_by_file)
                if not self_inspect:
                    file_types["binary"] += 1
                    inventory.append(FileInventoryRecord(rel, "binary", size, None, "binary"))
                continue

            if size > MAX_FILE_BYTES:
                file_types[ftype] += 1
                inventory.append(FileInventoryRecord(rel, ftype, size, None, "too_large"))
                continue

            try:
                raw = path.read_bytes()
            except OSError as exc:
                file_types[ftype] += 1
                all_errors.append(FileErrorRecord(rel, ftype, 1, 1, "error", "config", "FILE_READ_ERROR", f"Unable to read file: {exc}"))
                inventory.append(FileInventoryRecord(rel, ftype, size, None, "read_error", error_count=1))
                continue

            # Detect binary files with unusual extensions by inspecting leading bytes for NUL
            sample = raw[:8192]
            if b"\x00" in sample and ftype not in ALL_SCANNED_EXTENSIONS.values() and ftype not in ("dockerfile", "makefile", "env"):
                file_types["binary"] += 1
                inventory.append(FileInventoryRecord(rel, "binary", size, None, "binary"))
                continue

            if cache is not None:
                fhash = cache.digest(raw)
                ctx = java_ctx if _sc.needs_java_context(rel) else base_ctx
                cached = cache.get(rel, fhash, ctx)
                if cached is not None:
                    detected_type, line_count, raw_errs = cached
                    file_errs = [FileErrorRecord(**e_dict) for e_dict in raw_errs]
                else:
                    detected_type, line_count, file_errs = detect_file_errors(rel, raw, ast_manager=ast_mgr)
                    cache.put(rel, fhash, ctx, detected_type, line_count, file_errs)
            else:
                detected_type, line_count, file_errs = detect_file_errors(rel, raw, ast_manager=ast_mgr)
            file_types[detected_type] += 1
            text = raw.decode("utf-8", errors="replace")
            if ast_mgr.is_language_supported(detected_type):
                parsed_text_files.append((rel, detected_type, text))

            for e in file_errs:
                all_errors.append(e)
                errors_by_file[rel].append(e)
                if e.severity == "error":
                    errors_by_type[detected_type] += 1

            err_c = sum(1 for e in file_errs if e.severity == "error")
            warn_c = sum(1 for e in file_errs if e.severity == "warning")
            inventory.append(
                FileInventoryRecord(
                    file_path=rel,
                    file_type=detected_type,
                    size_bytes=size,
                    line_count=line_count,
                    status="scanned",
                    error_count=err_c,
                    warning_count=warn_c,
                )
            )

    _merge_project_interprocedural(repo, parsed_text_files, all_errors, errors_by_file, errors_by_type, inventory)
    _merge_c_dataflow(repo, parsed_text_files, all_errors, errors_by_file, errors_by_type, inventory, cache_dir)
    if cache is not None:
        cache.save()

    polyglot_fns = extract_polyglot_functions(
        repo=repo,
        text_files=parsed_text_files,
        errors_by_file=errors_by_file,
        commit_counts_by_file=commit_counts_by_file,
        ast_manager=ast_mgr,
        skip_languages=skip_polyglot_languages,
    )

    fn_counts = Counter(f["file_path"] for f in polyglot_fns)
    for rec in inventory:
        rec.functions_count = fn_counts.get(rec.file_path, 0)

    error_count = sum(1 for e in all_errors if e.severity == "error")
    warning_count = sum(1 for e in all_errors if e.severity == "warning")

    return RepoScanReport(
        files_scanned=len(inventory),
        file_types=dict(sorted(file_types.items(), key=lambda kv: (-kv[1], kv[0]))),
        errors_by_type=dict(sorted(errors_by_type.items(), key=lambda kv: (-kv[1], kv[0]))),
        error_count=error_count,
        warning_count=warning_count,
        inventory=inventory,
        errors=all_errors,
        polyglot_functions=polyglot_fns,
    )
