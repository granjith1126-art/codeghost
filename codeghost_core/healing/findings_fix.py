"""Fix statically detected errors (no failing test required).

``HealingLoop`` repairs *failing tests*. Most of what the universal scanner finds is not a failing test:
hardcoded secrets, weak crypto, ``==`` on strings, empty ``catch`` blocks, risky config. This module fixes
those, for any file type the scanner understands, and uses the same safety rule as the test loop: a patch is
kept only if a re-scan proves it helped and introduced nothing new.

Per finding, in order:

1. a deterministic rule (safe, exact rewrites such as ``"AKIA..."`` -> ``System.getenv("AWS_ACCESS_KEY_ID")``);
2. the built-in local model, if one is loaded, on a small window of lines around the finding.

Acceptance: the count of the target rule in that file goes down, and no rule's count goes up. A rejected
patch is rolled back. Nothing here calls an external API.
"""

from __future__ import annotations

import difflib
import ast
import hashlib
import os
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from contextvars import ContextVar
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from codeghost_core.analysis.universal_scanner import SECRET_PATTERNS, _is_test_path, classify_file_type, detect_file_errors as _detect
from codeghost_core.healing.yaml_use import is_yaml_load, needs_full_loader
from codeghost_core.ingestion.ast_parser import ASTParserManager

_MGR: Optional[ASTParserManager] = None


def detect_file_errors(rel: str, raw: bytes):
    """Scanner call with one shared tree-sitter manager (building parsers per call is slow)."""
    global _MGR
    if _MGR is None:
        _MGR = ASTParserManager()
    return _detect(rel, raw, _MGR)

IGNORE = shutil.ignore_patterns(".git", "node_modules", "target", ".venv", "venv", "__pycache__", "build", "dist")
SKIP_FILE_TYPES = {"markdown", "text", "binary"}


def _is_requirements(rel: str) -> bool:
    name = Path(rel).name.lower()
    return name.endswith(".txt") and name.startswith(("requirements", "constraints"))
MESSAGE_CONTEXT = re.compile(r"\b(throw\s+new|println|printf|log(?:ger)?\.|print\s*\(|console\.|raise\s)", re.I)
STRING_LITERAL = re.compile(r'"(?:[^"\\]|\\.)*"' + r"|'(?:[^'\\]|\\.)*'")

SECRET_ENV_NAMES = {
    "SECRET_AWS_KEY": "AWS_ACCESS_KEY_ID", "SECRET_GITHUB_TOKEN": "GITHUB_TOKEN", "SECRET_OPENAI_KEY": "API_SECRET_KEY",
    "SECRET_GOOGLE_API_KEY": "GOOGLE_API_KEY", "SECRET_GOOGLE_OAUTH_SECRET": "GOOGLE_OAUTH_CLIENT_SECRET",
    "SECRET_STRIPE_KEY": "STRIPE_SECRET_KEY", "SECRET_SENDGRID_KEY": "SENDGRID_API_KEY",
    "SECRET_SLACK_TOKEN": "SLACK_TOKEN", "SECRET_SLACK_WEBHOOK": "SLACK_WEBHOOK_URL", "SECRET_DISCORD_WEBHOOK": "DISCORD_WEBHOOK_URL",
    "SECRET_JWT": "JWT_TOKEN", "SECRET_NPM_TOKEN": "NPM_TOKEN", "SECRET_PYPI_TOKEN": "PYPI_TOKEN", "SECRET_GITLAB_TOKEN": "GITLAB_TOKEN",
    "SECRET_HUGGINGFACE_TOKEN": "HF_TOKEN", "SECRET_AZURE_STORAGE_KEY": "AZURE_STORAGE_KEY", "SECRET_TWILIO_KEY": "TWILIO_API_KEY",
}


@dataclass
class FindingAttempt:
    number: int
    file_path: str
    line: int
    rule_id: str
    source: str            # "rule:<name>" | "model:<name>" | "none"
    outcome: str           # accepted | still_failing | regression | compile_error | invalid_answer | rejected | breaks_tests | no_fix
    diff: str = ""
    confidence: float = 0.0     # a heuristic from 0 to 1, not a probability: see _confidence()
    explanation: str = ""       # one line: what was changed and what was checked
    candidates: int = 0         # model answers generated for this finding
    verified: int = 0           # how many of them passed every check


@dataclass
class FindingsFixResult:
    total: int = 0
    fixed: int = 0
    attempts: List[FindingAttempt] = field(default_factory=list)
    changed_files: Dict[str, str] = field(default_factory=dict)
    compile_checked: bool = False   # True when javac verified Java patches
    diff: str = ""

    @property
    def remaining(self) -> int:
        return self.total - self.fixed


def _undefined_names(source: str) -> set:
    """Names a Python module reads but never defines, imports or gets from builtins (a cheap pyflakes)."""
    import builtins
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return set()
    defined = set(dir(builtins)) | {"__file__", "__name__", "__doc__", "__path__", "__builtins__"}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            defined.add(node.name)
            if not isinstance(node, ast.ClassDef):
                a = node.args
                for arg in a.posonlyargs + a.args + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x]:
                    defined.add(arg.arg)
        elif isinstance(node, ast.Lambda):
            a = node.args
            for arg in a.posonlyargs + a.args + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x]:
                defined.add(arg.arg)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for al in node.names:
                defined.add((al.asname or al.name).split(".")[0])
                if al.name == "*":
                    return set()                      # star import: cannot know
        elif isinstance(node, ast.ExceptHandler) and node.name:
            defined.add(node.name)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            defined.add(node.id)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            defined.update(node.names)
        elif isinstance(node, ast.MatchAs) and node.name:
            defined.add(node.name)
    return {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id not in defined}


_DIVISION = re.compile(r"(//|/|%)\s*([\w.]+(?:\([^()]*\))?)")


def _keeps_division(old_line: str, new_text: str) -> bool:
    """A guard must wrap the division, not remove it: a division by the same divisor has to still be in the file.

    Compared on the syntax tree: the new text needs a division with the same operator whose divisor contains the old divisor, so
    `a / len(x)` may become `a / (len(x) if x else 1)`. Falls back to a text comparison when a line cannot be parsed alone."""
    m = _DIVISION.search(old_line)
    if not m:
        return True
    try:
        old_tree = ast.parse(old_line.strip()) if not old_line.strip().endswith(":") else None
        new_tree = ast.parse(new_text)
    except (SyntaxError, ValueError):
        old_tree = None
        new_tree = None
    if old_tree is not None and new_tree is not None:
        ops = (ast.Div, ast.FloorDiv, ast.Mod)
        old_divisors = [(type(n.op), ast.dump(n.right)) for n in ast.walk(old_tree) if isinstance(n, ast.BinOp) and isinstance(n.op, ops)]
        if old_divisors:
            for n in ast.walk(new_tree):
                if isinstance(n, ast.BinOp) and isinstance(n.op, ops):
                    inside = {ast.dump(x) for x in ast.walk(n.right)}
                    if any(isinstance(n.op, kind) and dump in inside for kind, dump in old_divisors):
                        return True
            return False
    squash = lambda t: re.sub(r"\s+", "", t)
    return squash(m.group(1) + m.group(2)) in squash(new_text)


def _unified(rel: str, old: str, new: str) -> str:
    return "".join(difflib.unified_diff(old.splitlines(keepends=True), new.splitlines(keepends=True),
                                        f"a/{rel}", f"b/{rel}"))


_ENV_OVERRIDE: ContextVar[Optional[str]] = ContextVar("codeghost_env_override", default=None)


def _env_pick(default: str) -> str:
    """The environment-variable name a human chose for a secret, else the one derived from the code."""
    return _ENV_OVERRIDE.get() or default


def env_name(text: str) -> str:
    """``dbPassword`` / ``db.password`` / ``API-KEY`` -> ``DB_PASSWORD`` / ``DB_PASSWORD`` / ``API_KEY``."""
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", text)
    return re.sub(r"[^A-Za-z0-9]+", "_", text).strip("_").upper() or "SECRET_VALUE"


# --------------------------------------------------------------------------- deterministic rules
Edit = Optional[List[str]]


def _render(file_type: str, parts: List[Tuple[str, str]], quote: str) -> Optional[str]:
    """Join literal/env parts into one expression for the language."""
    def lit(t: str) -> str:
        return f"{quote}{t}{quote}"

    def env(n: str) -> Optional[str]:
        return {"java": f'System.getenv("{n}")', "python": f'os.environ.get("{n}", "")',
                "javascript": f"process.env.{n}", "typescript": f"process.env.{n}", "tsx": f"process.env.{n}"}.get(file_type)

    out = []
    for kind, value in parts:
        if kind == "lit" and value:
            out.append(lit(value))
        elif kind == "env":
            e = env(value)
            if e is None:
                return None
            out.append(e)
    return " + ".join(out) if out else None


def _add_python_import(lines: List[str]) -> List[str]:
    """Add `import os` after the shebang, encoding line, module docstring and __future__ imports (never before them)."""
    if any(re.match(r"\s*import\s+os\b|\s*from\s+os\s+import", ln) for ln in lines):
        return lines
    at = 0
    while at < len(lines) and (lines[at].startswith("#!") or re.match(r"#.*coding[:=]", lines[at])):
        at += 1
    try:
        tree = ast.parse("\n".join(lines))
    except (SyntaxError, ValueError):
        tree = None
    if tree is not None and tree.body:
        first = tree.body[0]
        if isinstance(first, ast.Expr) and isinstance(getattr(first, "value", None), ast.Constant) and isinstance(first.value.value, str):
            at = max(at, first.end_lineno)
        for node in tree.body:
            if isinstance(node, ast.ImportFrom) and node.module == "__future__":
                at = max(at, node.end_lineno)
    return lines[:at] + ["import os"] + lines[at:]


def _fix_secret_in_code(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    if file_type not in ("java", "python", "javascript", "typescript", "tsx"):
        return None
    rule = f["rule_id"]
    pat = next((p for r, p, _ in SECRET_PATTERNS if r == rule), None)
    line = lines[i]
    if rule == "SECRET_HARDCODED_CREDENTIAL":
        return _fix_credential_literal(lines, i, file_type)
    if pat is None:
        return None
    for m in STRING_LITERAL.finditer(line):
        quote, content = m.group(0)[0], m.group(0)[1:-1]
        s = pat.search(content)
        if not s:
            continue
        if rule == "SECRET_DB_URI_CREDENTIALS" and MESSAGE_CONTEXT.search(line):
            masked = re.sub(r"(://)[^/\s:@]+:[^@\s]+@", r"\1", content)  # drop the credentials from the message
            new_lit = f"{quote}{masked}{quote}"
        else:
            if rule == "SECRET_DB_URI_CREDENTIALS":
                scheme = re.match(r"^(.*?://)", s.group(0)).group(1)
                parts = [("lit", content[:s.start()] + scheme), ("env", "DB_USER"), ("lit", ":"),
                         ("env", "DB_PASSWORD"), ("lit", "@" + content[s.end():])]
            else:
                var = re.search(r"(\w+)\s*=\s*$", line[:m.start()])
                name = _env_pick(env_name(var.group(1)) if var and len(content) == s.end() - s.start() else SECRET_ENV_NAMES.get(rule, "SECRET_VALUE"))
                parts = [("lit", content[:s.start()]), ("env", name), ("lit", content[s.end():])]
            new_lit = _render(file_type, parts, quote)
            if new_lit is None:
                return None
        out = lines[:i] + [line[:m.start()] + new_lit + line[m.end():]] + lines[i + 1:]
        return _add_python_import(out) if file_type == "python" else out
    return None


def _fix_credential_literal(lines: List[str], i: int, file_type: str) -> Edit:
    """``password = "x9Fk..."`` -> ``password = os.environ.get("PASSWORD", "")`` (name taken from the variable)."""
    from codeghost_core.analysis import secrets as sec
    line = lines[i]
    for m in sec.ASSIGN.finditer(line):
        key, val = m.group("key"), m.group("val")
        if not sec.KEY_NAME.search(key) or not sec.credential_value_ok(val):
            continue
        env = _render(file_type, [("env", _env_pick(env_name(key)))], m.group("q"))
        if env is None:
            return None
        start = m.start("q")
        out = lines[:i] + [line[:start] + env + line[m.end():]] + lines[i + 1:]
        return _add_python_import(out) if file_type == "python" else out
    return None


def _fix_secret_in_config(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    if file_type not in ("ini", "yaml", "toml", "shell", "dockerfile"):
        return None
    line = lines[i]
    m = re.match(r"^(\s*(?:export\s+)?)([A-Za-z0-9_.\-]+)(\s*[=:]\s*)(.*?)(\s*)$", line)
    if not m:
        return None
    key = m.group(2)
    return lines[:i] + [f"{m.group(1)}{key}{m.group(3)}${{{_env_pick(env_name(key))}}}{m.group(5)}"] + lines[i + 1:]


def _fix_weak_crypto(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    new = re.sub(r'(MessageDigest\.getInstance\s*\(\s*)"(?:MD5|SHA-?1)"', r'\1"SHA-256"', lines[i], flags=re.I)
    return lines[:i] + [new] + lines[i + 1:] if new != lines[i] else None


def _fix_string_compare(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    operand = r'[A-Za-z_][\w.]*(?:\([^()]*\))?'
    lit = r'"(?:[^"\\]|\\.)*"'
    line = lines[i]
    new = re.sub(rf'({operand})\s*(==|!=)\s*({lit})', lambda m: ("!" if m.group(2) == "!=" else "") + f"{m.group(3)}.equals({m.group(1)})", line)
    if new == line:
        new = re.sub(rf'({lit})\s*(==|!=)\s*({operand})', lambda m: ("!" if m.group(2) == "!=" else "") + f"{m.group(1)}.equals({m.group(3)})", line)
    return lines[:i] + [new] + lines[i + 1:] if new != line else None


def _fix_insecure_random(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    new = re.sub(r"new\s+(?:java\.util\.)?Random\(\s*\)", "new java.security.SecureRandom()", lines[i])      # SecureRandom is a Random
    new = re.sub(r"\b(?:java\.lang\.)?Math\.random\(\s*\)", "new java.security.SecureRandom().nextDouble()", new)
    return lines[:i] + [new] + lines[i + 1:] if new != lines[i] else None


def _fix_empty_catch(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    line = lines[i]
    if file_type == "java":
        new = re.sub(r"catch\s*\(([^)]*?)(\w+)\s*\)\s*\{\s*\}", r'catch (\1\2) { System.err.println("Error: " + \2); }', line)
    else:
        new = re.sub(r"catch\s*\((\w+)\)\s*\{\s*\}", r"catch (\1) { console.error(\1); }", line)
        if new == line:
            new = re.sub(r"catch\s*\{\s*\}", "catch (e) { console.error(e); }", line)
    return lines[:i] + [new] + lines[i + 1:] if new != line else None



# ---- Java / config security templates (each returns the full new line list, or None when the shape is unfamiliar)
def _indent_of(line: str) -> str:
    return line[: len(line) - len(line.lstrip())]


def _method_bounds(lines: List[str], i: int) -> Tuple[int, int]:
    sig = re.compile(r"^\s*(?:public|private|protected)\b[^=;]*\(")
    start = i
    while start > 0 and not (sig.match(lines[start]) and not lines[start].rstrip().endswith(";")):
        start -= 1
    end = i + 1
    while end < len(lines) and not (sig.match(lines[end]) and not lines[end].rstrip().endswith(";")):
        end += 1
    return start, end


def _find_in_method(lines: List[str], i: int, pattern: str):
    """First line of the enclosing method (up to and including line ``i`` first, then after it) matching ``pattern``."""
    lo, hi = _method_bounds(lines, i)
    order = list(range(i, lo - 1, -1)) + list(range(i + 1, hi))
    rx = re.compile(pattern)
    for j in order:
        m = rx.search(lines[j])
        if m:
            return j, m
    return None, None


def _add_java_import(lines: List[str], qualified: str) -> List[str]:
    stmt = f"import {qualified};"
    if any(ln.strip() == stmt for ln in lines):
        return lines
    last_import = max((k for k, ln in enumerate(lines) if ln.startswith("import ")), default=None)
    if last_import is not None:
        return lines[: last_import + 1] + [stmt] + lines[last_import + 1:]
    pkg = next((k for k, ln in enumerate(lines) if ln.startswith("package ")), None)
    return lines[: pkg + 1] + ["", stmt] + lines[pkg + 1:] if pkg is not None else [stmt] + lines


def _fix_unsafe_yaml(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    j, m = _find_in_method(lines, i, r"new\s+Yaml\s*\(\s*\)")
    if j is None:
        return None
    out = lines[:j] + [lines[j][: m.start()] + "new Yaml(new SafeConstructor())" + lines[j][m.end():]] + lines[j + 1:]
    return _add_java_import(out, "org.yaml.snakeyaml.constructor.SafeConstructor")


def _fix_xxe(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    line = lines[i]
    ind = _indent_of(line)
    m = re.match(r"^\s*(?:final\s+)?(DocumentBuilderFactory|SAXParserFactory)\s+(\w+)\s*=\s*\1\.newInstance\(\)\s*;\s*$", line.rstrip("\r"))
    if m:
        v = m.group(2)
        add = [f'{ind}{v}.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);',
               f"{ind}{v}.setFeature(javax.xml.XMLConstants.FEATURE_SECURE_PROCESSING, true);"]
        if m.group(1) == "DocumentBuilderFactory":
            add.append(f"{ind}{v}.setXIncludeAware(false);")
        return lines[: i + 1] + add + lines[i + 1:]
    m = re.match(r"^\s*(?:final\s+)?XMLInputFactory\s+(\w+)\s*=\s*XMLInputFactory\.newInstance\(\)\s*;\s*$", line.rstrip("\r"))
    if m:
        v = m.group(1)
        add = [f"{ind}{v}.setProperty(javax.xml.stream.XMLInputFactory.SUPPORT_DTD, false);",
               f'{ind}{v}.setProperty("javax.xml.stream.isSupportingExternalEntities", false);']
        return lines[: i + 1] + add + lines[i + 1:]
    return None


def _fix_deserialization(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    j, m = _find_in_method(lines, i, r"^\s*(?:final\s+)?(?:java\.io\.)?ObjectInputStream\s+(\w+)\s*=\s*new\s+(?:java\.io\.)?ObjectInputStream\(.*\)\s*;\s*$")
    if j is None:
        return None
    v = m.group(1)
    add = [f"{_indent_of(lines[j])}{v}.setObjectInputFilter(java.io.ObjectInputFilter.Config.createFilter("
           '"java.lang.String;java.lang.Integer;java.lang.Long;java.lang.Double;java.lang.Boolean;!*"));']
    return lines[: j + 1] + add + lines[j + 1:]


def _fix_open_redirect(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    m = re.search(r"\.sendRedirect\s*\(\s*(\w+)\s*\)", lines[i])
    if not m or not lines[i].strip().endswith(";"):
        return None
    v, ind = m.group(1), _indent_of(lines[i])
    guard = [f'{ind}if ({v} == null || !{v}.startsWith("/") || {v}.startsWith("//") || {v}.contains("\\\\")) {{',
             f'{ind}    throw new IllegalArgumentException("Invalid redirect target");',
             f"{ind}}}"]
    return lines[:i] + guard + lines[i:]


def _fix_command_exec(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    m = re.search(r"(?:\.exec|new\s+ProcessBuilder)\s*\(\s*([A-Za-z_]\w*)\s*\)", lines[i])
    if not m:
        return None
    v, ind = m.group(1), _indent_of(lines[i])
    lo, _ = _method_bounds(lines, i)
    if not re.search(rf"\bString\s+{re.escape(v)}\b", "\n".join(lines[lo: i + 1])):
        return None          # only a plain String argument can be checked against an allowlist
    guard = [f'{ind}final java.util.Set<String> allowedCommands = java.util.Set.of("date", "whoami", "pwd");',
             f"{ind}if (!allowedCommands.contains({v})) {{",
             f'{ind}    throw new IllegalArgumentException("Command not allowed");',
             f"{ind}}}"]
    return lines[:i] + guard + lines[i:]


def _fix_ssrf(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    j, m = _find_in_method(lines, i, r"^\s*(?:final\s+)?(?:java\.net\.)?URL\s+(\w+)\s*=\s*new\s+(?:java\.net\.)?URL\(\s*\w+\s*\)\s*;\s*$")
    if j is None:
        return None
    v, ind = m.group(1), _indent_of(lines[j])
    lo, hi = _method_bounds(lines, i)
    if not re.search(rf"\b{re.escape(v)}\s*\.\s*(?:openConnection|openStream|getContent)\s*\(", "\n".join(lines[j + 1: hi])):
        return None     # the URL is never opened here (e.g. only resolved to a string): a guard would only add a DNS lookup
    guard = [f"{ind}try {{",
             f"{ind}    java.net.InetAddress ssrfAddress = java.net.InetAddress.getByName({v}.getHost());",
             f'{ind}    boolean ssrfWebUrl = "http".equals({v}.getProtocol()) || "https".equals({v}.getProtocol());',
             f"{ind}    if (!ssrfWebUrl || ssrfAddress.isAnyLocalAddress() || ssrfAddress.isLoopbackAddress()",
             f"{ind}            || ssrfAddress.isLinkLocalAddress() || ssrfAddress.isSiteLocalAddress()) {{",
             f'{ind}        throw new IllegalArgumentException("URL not allowed");',
             f"{ind}    }}",
             f"{ind}}} catch (java.net.UnknownHostException ssrfError) {{",
             f'{ind}    throw new IllegalArgumentException("URL not allowed", ssrfError);',
             f"{ind}}}"]
    return lines[: j + 1] + guard + lines[j + 1:]


_HTML_ESCAPE_EXPR = ('String.valueOf({v}).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")'
                     '.replace("\\"", "&quot;").replace("\'", "&#x27;")')


def _fix_xss(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    line = lines[i]
    new = re.sub(r'(")(\s*\+\s*)([A-Za-z_]\w*)(\s*(?:\+|;))',
                 lambda m: m.group(1) + m.group(2) + _HTML_ESCAPE_EXPR.format(v=m.group(3)) + m.group(4), line, count=1)
    return lines[:i] + [new] + lines[i + 1:] if new != line else None


def _fix_info_disclosure(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    stmt = lines[i].strip()
    if not (stmt.endswith(";") and re.match(r"^[\w.]+\(", stmt) and stmt.count("(") == stmt.count(")")):
        return None          # not a self-contained statement: leave it to the model
    return lines[:i] + lines[i + 1:]


def _fix_debug_mode(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    new = re.sub(r"(?i)^(\s*debug\s*=\s*)true", r"\1false", lines[i])
    if new == lines[i] and file_type == "python":
        new = re.sub(r"(\.run\s*\([^)]*\bdebug\s*=\s*)True\b", r"\1False", lines[i])          # app.run(..., debug=True)
    return lines[:i] + [new] + lines[i + 1:] if new != lines[i] else None


def _fix_exposed_actuator(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    new = re.sub(r"(management\.endpoints\.web\.exposure\.include\s*=\s*).*", r"\1health,info", lines[i])
    return lines[:i] + [new] + lines[i + 1:] if new != lines[i] else None


def _fix_permissive_cors(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    for j, ln in enumerate(lines):          # the finding is reported at line 1; the wildcard is wherever it is set
        m = re.match(r"^(\s*(?:spring\.web\.cors|management\.endpoints\.web\.cors)\.allowed-origins\s*[=:]\s*)\*\s*$", ln.rstrip("\r"))
        if m:
            return lines[:j] + [m.group(1) + "${CORS_ALLOWED_ORIGINS:http://localhost:3000}"] + lines[j + 1:]
    return None


def _looks_like_credential(value: str) -> bool:
    """Long enough and random enough to be a key or password, not a label, delimiter or format token."""
    import math
    if len(value) < 8 or re.fullmatch(r"[@%#$<>{}\[\]_\-.:|]*[A-Za-z]+[@%#$<>{}\[\]_\-.:|]*", value):
        return False
    freq = {c: value.count(c) for c in set(value)}
    entropy = -sum(n / len(value) * math.log2(n / len(value)) for n in freq.values())
    return entropy >= 3.0


def _fix_secret_constant(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    m = re.match(r'^(\s*(?:(?:public|private|protected|static|final)\s+)*String\s+(\w+)\s*=\s*)"([^"\\]*)"(\s*;.*)$', lines[i].rstrip("\r"))
    if not m or not _looks_like_credential(m.group(3)):
        return None          # a delimiter or label such as "@@commit@@": moving it to the environment would only break the code
    return lines[:i] + [f'{m.group(1)}System.getenv("{env_name(m.group(2))}"){m.group(4)}'] + lines[i + 1:]


def _fix_predictable_token(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    m = re.match(r'^(\s*String\s+\w+\s*=\s*)"[^"]+"\s*\+[^;]*;(.*)$', lines[i].rstrip("\r"))
    if not m:
        return None
    return lines[:i] + [f"{m.group(1)}java.util.UUID.randomUUID().toString();{m.group(2)}"] + lines[i + 1:]


def _fix_debug_logging(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    new = re.sub(r'("logging\.level\.[\w.]+"\s*,\s*")(?:DEBUG|TRACE)(")', r"\1INFO\2", lines[i])
    return lines[:i] + [new] + lines[i + 1:] if new != lines[i] else None


def _fix_insecure_cookie(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    """response.addCookie(c);  ->  c.setSecure(true); before it (a cookie built inline cannot be fixed this way)."""
    m = re.match(r"(\s*)(?:[\w.]+\.)?addCookie\(\s*([A-Za-z_]\w*)\s*\)\s*;", lines[i])
    if not m:
        return None
    return lines[:i] + [f"{m.group(1)}{m.group(2)}.setSecure(true);"] + lines[i:]


def _fix_cors_wildcard(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    line = lines[i]
    new = re.sub(r'\.allowedOrigins\(\s*"\*"\s*\)',
                 '.allowedOrigins(java.util.Optional.ofNullable(System.getenv("CORS_ALLOWED_ORIGINS")).orElse("http://localhost:3000").split(","))', line)
    if new == line:
        new = re.sub(r'(origins\s*=\s*)"\*"', r'\1"http://localhost:3000"', line)
    return lines[:i] + [new] + lines[i + 1:] if new != line else None


def _fix_path_traversal_var(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    m = re.match(r"^(\s*)String\s+(\w+)\s*=\s*[^;]*;\s*(?://.*)?$", lines[i].rstrip("\r"))
    if not m:
        return None          # same-line Paths.get(a + b): leave it to the model
    ind, var = m.group(1), m.group(2)
    guard = [f"{ind}if (!java.nio.file.Paths.get({var}).normalize().toString().equals(java.nio.file.Paths.get({var}).toString())) {{",
             f'{ind}    throw new IllegalArgumentException("Invalid path");', f"{ind}}}"]
    return lines[: i + 1] + guard + lines[i + 1:]


def _fix_dependency(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    m = re.search(r"Upgrade to (\S+?)\.(?:\s|$)", f["message"])
    if not m:
        return None
    new_version, line = m.group(1), lines[i]
    if f["file_path"].replace("\\", "/").endswith("go.mod"):
        new = re.sub(r"(\sv)\d[^\s/]*", lambda g: g.group(1) + new_version.lstrip("v"), line, count=1)
    elif f["file_path"].replace("\\", "/").endswith("package.json"):
        new = re.sub(r'(:\s*"[\^~=v]*)\d+\.\d+\.\d+[^"]*(")', lambda g: g.group(1) + new_version + g.group(2), line, count=1)
    elif f["file_path"].lower().endswith(".txt"):
        new = re.sub(r"(===?\s*)[0-9][^\s;#,]*", lambda g: g.group(1) + new_version, line, count=1)
    else:
        new = re.sub(r"(<version>)\s*[^<$][^<]*(</version>)", lambda g: g.group(1) + new_version + g.group(2), line, count=1)
    return lines[:i] + [new] + lines[i + 1:] if new != line else None


def _fix_js_eval(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    """``eval(expr)`` -> ``JSON.parse(expr)``: same result for data (numbers, arrays, objects), and code is no longer executed."""
    line = lines[i]
    if re.search(r"\bnew\s+Function\b|\bFunction\s*\(", line) or not re.search(r"(?<![\w.])eval\s*\(", line):
        return None
    lit = re.search(r"(?<![\w.])eval\s*\(\s*([\"'`])(.*?)\1\s*\)", line)
    if lit and not re.match(r"\s*(?:[\[{\"'\-0-9]|true\b|false\b|null\b)", lit.group(2)):
        return None          # a string literal that is code (eval("require('x')")), not data: JSON.parse would break it
    new = re.sub(r"(?<![\w.])eval\s*\(", "JSON.parse(", line, count=1)
    return lines[:i] + [new] + lines[i + 1:]


def _fix_js_innerhtml(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    """``el.innerHTML = value`` -> ``el.textContent = value`` unless the value is markup we would break."""
    line = lines[i]
    m = re.search(r"\.innerHTML(\s*)=(?!=)(.*)$", line)
    if not m or re.search(r"<[A-Za-z/!]|&[a-z#0-9]+;", m.group(2)):
        return None
    return lines[:i] + [line[:m.start()] + ".textContent" + m.group(1) + "=" + m.group(2)] + lines[i + 1:]


def _fix_bare_except(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    new = re.sub(r"^(\s*)except\s*:", r"\1except Exception:", lines[i], count=1)
    return lines[:i] + [new] + lines[i + 1:] if new != lines[i] else None


def _fix_duplicate_dict_key(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    """Python keeps the LAST value of a repeated key, so drop the earlier entry: behaviour stays exactly the same."""
    m = re.search(r"overwrites entry at line (\d+)", f.get("message", ""))
    if not m:
        return None
    j = int(m.group(1)) - 1
    if not (0 <= j < i) or not lines[j].rstrip().endswith(","):
        return None
    entry = lines[j]
    if entry.count("(") != entry.count(")") or entry.count("[") != entry.count("]") or entry.count("{") != entry.count("}"):
        return None                       # the value spans several lines: leave it to the model
    return lines[:j] + lines[j + 1:]


# ---- SQL injection (Java/JDBC): turn string concatenation into a PreparedStatement
def _split_concat(expr: str) -> Optional[List[str]]:
    """Split a Java expression at its top-level ``+`` signs; None when quotes or brackets do not balance."""
    parts, cur, depth, in_str, k = [], "", 0, False, 0
    while k < len(expr):
        c = expr[k]
        if in_str:
            cur += c
            if c == "\\" and k + 1 < len(expr):
                cur += expr[k + 1]
                k += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str, cur = True, cur + c
        elif c in "([{":
            depth, cur = depth + 1, cur + c
        elif c in ")]}":
            depth, cur = depth - 1, cur + c
        elif c == "+" and depth == 0:
            parts.append(cur.strip())
            cur = ""
        else:
            cur += c
        k += 1
    parts.append(cur.strip())
    return parts if not in_str and depth == 0 and all(parts) else None


_SQL_IDENT_CONTEXT = re.compile(r"(?:\bFROM|\bJOIN|\bINTO|\bUPDATE|\bTABLE|\bORDER\s+BY|\bGROUP\s+BY|\bLIMIT|\bOFFSET)\s*$", re.I)


def _parameterize(expr: str) -> Optional[Tuple[str, List[str]]]:
    """``"... = '" + a + "' AND y = " + b`` -> (``... = ? AND y = ?``, [a, b]). None when a value cannot safely become a parameter."""
    toks = _split_concat(expr)
    if not toks:
        return None
    items = [("lit", t[1:-1]) if len(t) >= 2 and t[0] == t[-1] == '"' else ("var", t) for t in toks]
    out, params = "", []
    for k, (kind, val) in enumerate(items):
        if kind == "lit":
            out += val
            continue
        nxt = items[k + 1][1] if k + 1 < len(items) and items[k + 1][0] == "lit" else ""
        quoted_before, quoted_after = out.endswith("'"), nxt.startswith("'")
        if quoted_before != quoted_after:
            return None                                  # one-sided quote: not a plain quoted value
        if quoted_before:
            out = out[:-1]
            items[k + 1] = ("lit", nxt[1:])
            nxt = nxt[1:]
        if out.rstrip().endswith("%") or nxt.lstrip().startswith("%") or _SQL_IDENT_CONTEXT.search(out):
            return None                                  # LIKE patterns and table/column names are not simple values
        out += "?"
        params.append(val)
    return (out, params) if params and re.match(r"\s*(SELECT|INSERT|UPDATE|DELETE)\b", out, re.I) else None


def _matching_paren(text: str, open_idx: int) -> int:
    depth, in_str, k = 0, False, open_idx
    while k < len(text):
        c = text[k]
        if in_str:
            if c == "\\":
                k += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return k
        k += 1
    return -1


def _statement_start_is_safe(lines: List[str], j: int) -> bool:
    """True when new statements can be inserted before line ``j`` without changing what an unbraced if/else/loop controls."""
    prev = next((lines[k].strip() for k in range(j - 1, -1, -1) if lines[k].strip()), "")
    return not (prev.endswith(")") or prev == "else" or prev.endswith("->") or lines[j].lstrip().startswith(("try (", "for (", "while (", "if (", "}")) \
                or prev.endswith(("&&", "||", "+", ",", "=")))


def _fix_sql_injection(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    lines = [ln.rstrip("\r") for ln in lines]
    line = lines[i]
    lit = re.search(r'"\s*(?:SELECT|INSERT|UPDATE|DELETE)\b', line, re.I)
    if not lit:
        return None
    start = lit.start()
    lo, hi = _method_bounds(lines, i)
    ps = "psCg" if any(re.search(r"\bps\b", ln) for ln in lines[lo:hi]) else "ps"
    call = re.search(r"(?:(\w+)\s*\.\s*createStatement\(\)|\b\w+)\s*\.\s*(execute\w*)\s*\(\s*$", line[:start])
    if call:                                              # query built inside the call: stmt.executeQuery("..." + x)
        open_idx = line.rindex("(", 0, start)
        close = _matching_paren(line, open_idx)
        param = _parameterize(line[start:close]) if close > 0 else None
        conn = call.group(1) or next((c.group(1) for ln in lines[lo:hi] if (c := re.search(r"(\w+)\s*\.\s*createStatement\(", ln))), None)
        if not param or not conn or not _statement_start_is_safe(lines, i):
            return None
        template, params = param
        new_line = line[:call.start()] + f"{ps}.{call.group(2)}()" + line[close + 1:]
        ind = _indent_of(line)
        insert = [f'{ind}PreparedStatement {ps} = {conn}.prepareStatement("{template}");'] + \
                 [f"{ind}{ps}.setObject({n}, {v});" for n, v in enumerate(params, 1)]
        return _add_java_import(lines[:i] + insert + [new_line] + lines[i + 1:], "java.sql.PreparedStatement")

    m = re.match(r"^(\s*)(?:final\s+)?String\s+(\w+)\s*=\s*", line)          # query kept in a variable
    if not m or not line.rstrip().endswith(";") or start != m.end():
        return None
    qvar = m.group(2)
    param = _parameterize(line[start:line.rstrip().rindex(";")])
    if not param:
        return None
    template, params = param
    use_rx = re.compile(rf"\b(\w+)\s*\.\s*(execute\w*)\(\s*{re.escape(qvar)}\s*\)")
    j = next((k for k in range(i + 1, hi) if use_rx.search(lines[k])), None)
    conn = next((c.group(1) for ln in lines[lo:hi] if (c := re.search(r"(\w+)\s*\.\s*createStatement\(", ln))), None)
    if j is None or not conn or not _statement_start_is_safe(lines, j) or sum(use_rx.search(ln) is not None for ln in lines[i + 1:hi]) != 1:
        return None
    u = use_rx.search(lines[j])
    new_use = lines[j][:u.start()] + f"{ps}.{u.group(2)}()" + lines[j][u.end():]
    ind = _indent_of(lines[j])
    insert = [f"{ind}PreparedStatement {ps} = {conn}.prepareStatement({qvar});"] + \
             [f"{ind}{ps}.setObject({n}, {v});" for n, v in enumerate(params, 1)]
    out = lines[:i] + [line[:start] + f'"{template}";'] + lines[i + 1:j] + insert + [new_use] + lines[j + 1:]
    return _add_java_import(out, "java.sql.PreparedStatement")


# ---- GitHub Actions: pin a moving branch to the latest release commit
_TAG_CACHE: Dict[str, Optional[Tuple[str, str]]] = {}


def _latest_release(repo: str) -> Optional[Tuple[str, str]]:
    """(tag, commit sha) of the newest stable release tag of ``owner/repo`` on GitHub, or None (offline, no releases)."""
    if repo in _TAG_CACHE:
        return _TAG_CACHE[repo]
    result = None
    try:
        out = subprocess.run(["git", "-c", "credential.helper=", "ls-remote", "--tags", f"https://github.com/{repo}.git"],
                             capture_output=True, text=True, timeout=30, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"}).stdout
        tags: Dict[str, str] = {}
        for ln in out.splitlines():
            sha, _, ref = ln.partition("\t")
            name = ref.removeprefix("refs/tags/")
            peeled = name.endswith("^{}")
            name = name.removesuffix("^{}")
            if re.fullmatch(r"v?\d+(?:\.\d+){0,2}", name):
                if peeled or name not in tags:
                    tags[name] = sha                         # the peeled line is the commit an annotated tag points at
        if tags:
            best = max(tags, key=lambda t: tuple(int(x) for x in t.lstrip("v").split(".")) + (0,) * (3 - len(t.lstrip("v").split("."))))
            result = (best, tags[best])
    except (subprocess.SubprocessError, OSError, ValueError):
        result = None
    _TAG_CACHE[repo] = result
    return result


def _fix_gha_unpinned(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    m = re.search(r"(uses\s*:\s*)([\w.-]+/[\w.-]+)((?:/[\w./-]+)?)@(main|master|latest|dev|develop|HEAD)\b", lines[i])
    if not m:
        return None
    release = _latest_release(m.group(2))
    if not release:
        return None
    tag, sha = release
    new = lines[i][:m.start()] + f"{m.group(1)}{m.group(2)}{m.group(3)}@{sha} # {tag}" + lines[i][m.end():]
    return lines[:i] + [new] + lines[i + 1:]


def _flip(pattern: str, repl: str):
    """Rule that rewrites one setting on the flagged line (e.g. ``privileged: true`` -> ``privileged: false``)."""
    def fix(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
        new = re.sub(pattern, repl, lines[i], count=1)
        return lines[:i] + [new] + lines[i + 1:] if new != lines[i] else None
    return fix


IAC_FLIPS: Dict[str, Callable] = {
    "K8S_PRIVILEGED": _flip(r"(privileged\s*:\s*)true", r"\1false"),
    "K8S_PRIVILEGE_ESCALATION": _flip(r"(allowPrivilegeEscalation\s*:\s*)true", r"\1false"),
    "K8S_HOST_NAMESPACE": _flip(r"(host(?:Network|PID|IPC)\s*:\s*)true", r"\1false"),
    "K8S_RUNS_AS_ROOT": _flip(r"(runAsNonRoot\s*:\s*)false", r"\1true"),
    "COMPOSE_PRIVILEGED": _flip(r"(privileged\s*:\s*)true", r"\1false"),
    "GHA_PERMISSIONS_WRITE_ALL": _flip(r"(permissions\s*:\s*)write-all", r"\1read-all"),
    "TF_PUBLIC_BUCKET": _flip(r'(acl\s*=\s*)"public-read(?:-write)?"', r'\1"private"'),
    "TF_PUBLIC_DATABASE": _flip(r"(publicly_accessible\s*=\s*)true", r"\1false"),
    "TF_UNENCRYPTED_STORAGE": _flip(r"((?:storage_)?encrypted\s*=\s*)false", r"\1true"),
    "TF_HARDCODED_CREDENTIAL": _flip(r'((?:access_key|secret_key|password|token)\s*=\s*)"[^"]*"', r"\1var.REPLACE_WITH_SECRET"),
}


# findings that are reported but need a human decision, so no automatic patch and no model guess
MANUAL_RULES = {
    "SECRET_IN_ARCHIVE",
    "SECRET_HIGH_ENTROPY",            # cannot know it is a secret and not, say, a cache key: a human decides
    "SECRET_IN_HISTORY",              # already pushed: rotate the secret, then rewrite history (git filter-repo)
    "DEPENDENCY_VULNERABLE_LOCKED",   # the lockfile has to be regenerated by the package manager
    "JAVA_MISSING_AUTH", "DEPENDENCY_VULNERABLE",
    "JAVA_WEAK_CIPHER",              # a new cipher needs a new key, mode and IV: a design change, not an edit
    "JAVA_LDAP_INJECTION", "JAVA_XPATH_INJECTION", "JAVA_TRUST_BOUNDARY",   # need validation that only the author can specify
    "SECRET_PRIVATE_KEY",            # delete the file from history and rotate the key: not an edit
    "UNREACHABLE_CODE",              # deleting dead code is a judgement (a `yield` after a `raise` makes a generator on purpose); 7 of 7 model patches were wrong
    "LITERAL_ZERO_DIVISION",         # a literal `1 / 0` is nearly always a deliberate test of the error path; 2 of 2 model patches were wrong

    # deployment/CI settings where a wrong guess is worse than a reported finding
    "GHA_PWN_REQUEST", "GHA_SCRIPT_INJECTION", "GHA_CURL_PIPE_SHELL",
    "K8S_UNPINNED_IMAGE", "K8S_HOSTPATH_VOLUME", "COMPOSE_HOST_NETWORK", "COMPOSE_DOCKER_SOCKET", "TF_OPEN_TO_WORLD",
}


# fixed by a rule or not at all: the model would only guess (a version tag, a commit), so it is never asked
RULE_ONLY = {"GHA_UNPINNED_ACTION"}
from codeghost_core.healing import langfix as _langfix
from codeghost_core.healing.patch_review import review_python_patch


RULES: Dict[str, Callable[[List[str], int, dict, str], Edit]] = {
    "DUPLICATE_DICT_KEY": _fix_duplicate_dict_key,
    "JAVA_WEAK_CRYPTO": _fix_weak_crypto,
    "JAVA_STRING_IDENTITY_COMPARE": _fix_string_compare,
    "JAVA_INSECURE_RANDOMNESS": _fix_insecure_random,
    "EMPTY_CATCH_BLOCK": _fix_empty_catch,
    "JAVA_UNSAFE_YAML": _fix_unsafe_yaml,
    "JAVA_XXE_INJECTION": _fix_xxe,
    "JAVA_INSECURE_DESERIALIZATION": _fix_deserialization,
    "JAVA_OPEN_REDIRECT": _fix_open_redirect,
    "JAVA_COMMAND_EXEC": _fix_command_exec,
    "JAVA_SSRF_URL": _fix_ssrf,
    "JAVA_XSS_RAW_HTML": _fix_xss,
    "JAVA_PATH_TRAVERSAL": _fix_path_traversal_var,
    "JAVA_INFO_DISCLOSURE": _fix_info_disclosure,
    "CONFIG_DEBUG_MODE": _fix_debug_mode,
    "CONFIG_EXPOSED_ACTUATOR": _fix_exposed_actuator,
    "CONFIG_PERMISSIVE_CORS": _fix_permissive_cors,
    "JAVA_HARDCODED_SECRET_CONSTANT": _fix_secret_constant,
    "JAVA_PREDICTABLE_TOKEN": _fix_predictable_token,
    "JAVA_DEBUG_LOGGING": _fix_debug_logging,
    "JAVA_CORS_WILDCARD": _fix_cors_wildcard,
    "JAVA_INSECURE_COOKIE": _fix_insecure_cookie,
    "DEPENDENCY_VULNERABLE": _fix_dependency,
    "JS_DANGEROUS_EVAL": _fix_js_eval,
    "JS_XSS_INNERHTML": _fix_js_innerhtml,
    "BARE_EXCEPT": _fix_bare_except,
    "JAVA_SQL_INJECTION": _fix_sql_injection,
    "GHA_UNPINNED_ACTION": _fix_gha_unpinned,
    **IAC_FLIPS,
    **_langfix.RULES,
}
MANUAL_RULES |= _langfix.MANUAL


def _rule_edit(lines: List[str], i: int, f: dict, file_type: str) -> Tuple[Optional[str], Edit]:
    rule = f["rule_id"]
    if rule in RULES:
        return rule.lower(), RULES[rule](lines, i, f, file_type)
    if rule.startswith("SECRET_"):
        edit = _fix_secret_in_code(lines, i, f, file_type)
        if edit is None:
            edit = _fix_secret_in_config(lines, i, f, file_type)
        return "secret_to_env", edit
    return None, None


# --------------------------------------------------------------------------- model fallback
MAX_MODEL_WINDOW_CHARS = 4000

# What a correct fix looks like, per rule. A small model does far better with a concrete recipe than with the bare finding.
FIX_HINTS = {
    "UNGUARDED_DIVISION": "Guard the divisor so a zero cannot raise ZeroDivisionError, for example `x / d if d else 0` or an `if d == 0:` early return. Do not change the result when the divisor is not zero.",
    "SECRET_AWS_KEY": "Read the value from an environment variable instead of writing it in the code.",
    "SECRET_HARDCODED_CREDENTIAL": "Read the value from an environment variable named after the variable.",
    "SECRET_DB_URI_CREDENTIALS": "Build the URI from environment variables instead of embedding the user and password.",
    "JAVA_SQL_INJECTION": "Use a PreparedStatement with ? placeholders and set the values with setString/setInt/setObject. Never join values into the SQL text.",
    "SUBPROCESS_SHELL_TRUE": "Pass the command as a list of arguments and drop shell=True, so user input is never parsed by a shell.",
    "JAVA_COMMAND_EXEC": "Pass the command and its arguments as separate strings (ProcessBuilder) and never build one shell string from user input.",
    "JAVA_PATH_TRAVERSAL": "Normalize the path and check it stays inside the intended base folder before opening it.",
    "BARE_EXCEPT": "Catch `Exception` (or the specific error) instead of a bare except, and do not hide the error.",
    "EMPTY_CATCH_BLOCK": "Handle the error: log it or re-throw it instead of leaving the catch block empty.",
    "MUTABLE_DEFAULT_ARG": "Use `None` as the default and create the list/dict inside the function body.",
    "LITERAL_ZERO_DIVISION": "Remove the division by a literal zero: it always raises. Return the value the surrounding code actually needs.",
    "DUPLICATE_DICT_KEY": "Remove the repeated key so each key appears once, keeping the value the code intends.",
    "DANGEROUS_EVAL_EXEC": "If eval() only reads a literal (number, list, dict, string), use ast.literal_eval and add `import ast`. Never run user text as code.",
    "UNSAFE_DESERIALIZATION": "Replace pickle/marshal/yaml.load of untrusted data with a safe format (json.loads, yaml.safe_load) and add the import it needs.",
    "RUST_UNCHECKED_UNWRAP": "Replace `.unwrap()` with `?` or an explicit match / unwrap_or so a failure is handled.",
    "GO_SWALLOWED_ERROR": "Check the returned error and handle or return it instead of discarding it with `_`.",
    "JAVA_XSS_RAW_HTML": "Escape the user value before it is written into HTML.",
}
FIX_HINTS.update(_langfix.HINTS)
FIX_HINTS.update({
    "TAINT_COMMAND_INJECTION": "Never put the input in a shell string. Use subprocess with a list of arguments and no shell, or validate it against an allow-list, or quote it with shlex.quote.",
    "TAINT_CODE_INJECTION": "Never eval/exec user input. Parse data with json.loads or ast.literal_eval, or look the value up in a dict of allowed choices.",
    "TAINT_SQL_INJECTION": "Pass the values as parameters (`cursor.execute(sql, (value,))`) with placeholders in the SQL text; never format them into the string.",
    "TAINT_PATH_TRAVERSAL": "Take only the file name with os.path.basename, join it to a fixed folder, resolve it, and check it is still inside that folder.",
    "TAINT_SSRF": "Check the URL's scheme and host against an allow-list before requesting it.",
    "TAINT_OPEN_REDIRECT": "Redirect only to relative paths on this site or to hosts on an allow-list.",
    "TAINT_DESERIALIZATION": "Do not deserialize untrusted data with pickle/yaml.load; use json.loads or yaml.safe_load.",
    "TAINT_TEMPLATE_INJECTION": "Render a fixed template file and pass the input as a variable instead of building the template from it.",
    "TAINT_XSS": "Escape the value with html.escape (or let the template engine autoescape) before putting it in HTML.",
    "JAVA_WEAK_CRYPTO": "Use a strong algorithm (AES-GCM, SHA-256 or better) instead of DES/MD5/SHA-1.",
    "JAVA_INSECURE_RANDOMNESS": "Use SecureRandom instead of java.util.Random for anything security related.",
    "JAVA_UNSAFE_YAML": "Use a SafeConstructor so YAML cannot instantiate arbitrary classes.",
    "JAVA_XXE_INJECTION": "Disable DTDs and external entities on the XML parser.",
    "JAVA_INSECURE_DESERIALIZATION": "Do not deserialize untrusted data; use a look-ahead filter or a data-only format.",
    "JAVA_OPEN_REDIRECT": "Only redirect to relative paths or an allow-list of hosts.",
    "JAVA_SSRF_URL": "Validate the URL against an allow-list of hosts before connecting.",
    "JAVA_STRING_IDENTITY_COMPARE": "Compare strings with equals(), not ==.",
    "JAVA_DEBUG_LOGGING": "Do not log secrets or request bodies; log an id instead.",
    "JAVA_INFO_DISCLOSURE": "Do not send stack traces or internal messages back to the client.",
    "JAVA_CORS_WILDCARD": "Allow only the specific origins that need access instead of *.",
    "JAVA_HARDCODED_SECRET_CONSTANT": "Read the secret from the environment or a secret store.",
    "JAVA_PREDICTABLE_TOKEN": "Generate tokens with SecureRandom, never from the time or a counter.",
    "JS_DANGEROUS_EVAL": "Parse data with JSON.parse instead of eval.",
    "JS_XSS_INNERHTML": "Use textContent so the value is never parsed as HTML.",
    "CONFIG_DEBUG_MODE": "Turn debug mode off for anything that is deployed.",
    "CONFIG_EXPOSED_ACTUATOR": "Expose only the health endpoint of the actuator.",
    "CONFIG_PERMISSIVE_CORS": "Allow only the specific origins that need access.",
    "K8S_PRIVILEGED": "Run the container unprivileged.",
    "K8S_RUNS_AS_ROOT": "Run the container as a non-root user.",
    "K8S_PRIVILEGE_ESCALATION": "Set allowPrivilegeEscalation to false.",
    "K8S_HOST_NAMESPACE": "Do not share the host network, PID or IPC namespace.",
    "COMPOSE_PRIVILEGED": "Remove privileged mode from the service.",
    "TF_PUBLIC_BUCKET": "Make the bucket private.",
    "TF_PUBLIC_DATABASE": "Do not make the database publicly accessible.",
    "TF_UNENCRYPTED_STORAGE": "Turn on encryption at rest.",
    "TF_HARDCODED_CREDENTIAL": "Take the credential from a variable or a secret store.",
    "GHA_PERMISSIONS_WRITE_ALL": "Grant the workflow only the permissions it needs.",
    "GHA_UNPINNED_ACTION": "Pin the action to a full commit SHA of its latest release.",
    "DEPENDENCY_VULNERABLE": "Upgrade to the first release that fixes the vulnerability.",
})
RETRY_TEMPERATURES = (0.1, 0.5, 0.8)


def _changed_lines(diff: str) -> int:
    return sum(1 for ln in diff.split("\n") if ln[:1] in "+-" and not ln.startswith(("+++", "---")))


def _confidence(source: str, generated: int, votes: int, compiled: bool) -> float:
    """A rough 0-1 guide to which fixes to read first. Rules are deterministic (0.95). For the model it starts at 0.4 and grows
    with how many independent answers agreed on the same patch; a javac-checked Java patch gets a little more. Never above 0.9."""
    if source.startswith("rule:"):
        return 0.95
    base = 0.4 + 0.45 * (votes / max(1, generated))
    return round(min(0.9, base + (0.05 if compiled else 0.0)), 2)


def _explain(f: dict, source: str, diff: str, compiled: bool) -> str:
    what = FIX_HINTS.get(f["rule_id"]) or f.get("message", "").split(". ")[0].rstrip(".")
    who = "built-in rule" if source.startswith("rule:") else f"local model ({source.split(':', 1)[-1]})"
    checks = "the finding is gone, no new finding appeared" + (", and it compiles with javac" if compiled else "")
    return f"{what.rstrip('.')}. Fixed by a {who}; changed {_changed_lines(diff)} line(s). Checked: {checks}."


def _edit_span(source: str, line: int, rule_id: str) -> Optional[Tuple[int, int]]:
    """(first, last) 1-based lines a fix for the finding on ``line`` may change: its statement, and for UNREACHABLE_CODE the rest
    of the block it sits in. ``None`` when the file does not parse (no locality check is possible)."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return None
    best = None
    for node in ast.walk(tree):
        if isinstance(node, ast.stmt) and node.lineno <= line <= getattr(node, "end_lineno", node.lineno):
            if best is None or (node.end_lineno - node.lineno) < (best.end_lineno - best.lineno):
                best = node
    if best is None:
        return None
    first, last = best.lineno, best.end_lineno
    if rule_id == "UNREACHABLE_CODE":
        for parent in ast.walk(tree):
            for field in ("body", "orelse", "finalbody"):
                block = getattr(parent, field, None)
                if isinstance(block, list) and best in block:
                    last = max(last, block[-1].end_lineno)
    return first, last


def stays_local(old_lines: List[str], new_lines: List[str], line: int, rule_id: str) -> bool:
    """A model's patch may rewrite the statement it was asked about (and, for dead code, the dead block) and add imports.
    Removing or changing any other original line (a neighbouring assignment, a `raise`, a test's set-up) is how a patch makes
    the finding vanish by breaking the code, so it is refused."""
    old_lines, new_lines = list(old_lines), list(new_lines)
    for seq in (old_lines, new_lines):
        while seq and not seq[-1].strip():
            seq.pop()                                                     # a trimmed or added blank end of file is not an edit
    span = _edit_span("\n".join(old_lines), line, rule_id)
    if span is None:
        return True
    import difflib
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        first, last = i1 + 1, max(i2, i1 + 1)                          # original lines i1+1..i2 (an insertion sits between lines)
        inside = span[0] <= first and last <= span[1] + (1 if tag == "insert" else 0)
        if inside:
            continue
        added = new_lines[j1:j2]
        if all(not o.strip() for o in old_lines[i1:i2]) and all(not a.strip() for a in added):
            continue                                                      # blank lines (a trimmed end of file) carry no code
        if tag == "insert" and all(re.match(r"\s*(?:import|from)\s+\S+", a) or not a.strip() for a in added):
            continue                                                      # a new import elsewhere in the file is legitimate
        return False
    return True


_INTENT_MARKER = re.compile(r"pragma:\s*no\s*cover|type:\s*ignore\[|#\s*noqa|nosec|intentional|deliberate|on purpose|expected to (?:fail|raise)", re.I)


def abstain_reason(rel: str, lines: List[str], i: int, f: dict) -> Optional[str]:
    """Why the model is not even asked about this finding (None = it may be asked).

    Found by reading 13 model patches: 11 of them were attempts to "fix" code that was not a bug, such as a test that raises on
    purpose. A model cannot tell, and a patch that makes such a finding vanish is wrong by construction. So the model stays out when
    the author marked the line as intentional, or when the code is a test, where wrong-looking code is often the point."""
    near = "\n".join(lines[max(0, i - 1):i + 2])
    if _INTENT_MARKER.search(near):
        return "the author marked this code as intentional"
    if _is_test_path(rel) and not f["rule_id"].startswith(("SECRET_", "DEPENDENCY_")):
        return "test code is often wrong on purpose; a person should decide"
    return None


def _enclosing_lines(source: str, line: int, cap: int = 60) -> Optional[Tuple[int, int]]:
    """(first, last) 1-based lines of the innermost function around ``line``, or None when it is longer than ``cap``."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return None
    best = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.lineno <= line <= node.end_lineno:
            if best is None or node.end_lineno - node.lineno < best.end_lineno - best.lineno:
                best = node
    if best is None or best.end_lineno - best.lineno + 1 > cap:
        return None
    return best.lineno, best.end_lineno


def _ask_with_source(model, question: str, around: Optional[Callable], **settings) -> str:
    """Ask the model, with the source and test results around the finding in front of the question when there are any. It may ask to
    see functions or tests from the list it is given; everything else in its answer is the answer."""
    from codeghost_core.healing.material import MAX_QUESTIONS, asked_for, assemble, offer_text
    asked: List[str] = []
    may_ask = True
    while around is not None:
        related = around(asked)
        offers = related.offers if may_ask and len(asked) < MAX_QUESTIONS else {}
        if not related.pieces and not offers:
            break
        prompt = assemble("A scanner found a flaw in this repository.", related.pieces, (offer_text(offers) + "\n\n" if offers else "") + question)
        answer = model.generate(prompt.text, **settings)
        if "```" in answer or not offers or "SHOW:" not in answer:
            return answer
        wanted = asked_for(answer, offers)
        if wanted:
            asked.append(wanted)
        else:
            may_ask = False                                           # not on the list: once more, without the list
    return model.generate(question, **settings)


def _model_edit_statement(model, lines: List[str], i: int, f: dict, feedback: List[str], attempt: int,
                          around: Optional[Callable] = None) -> Tuple[Edit, Optional[str]]:
    """Python: show the model the whole function and ask it to replace ONLY the flagged statement. The splice is limited to that
    statement's own lines, so a patch cannot reach a neighbouring assignment by construction."""
    span = _edit_span("\n".join(lines), f["line"], f["rule_id"])
    if span is None:
        return None, "invalid_answer"
    first, last = span
    stmt = lines[first - 1:last]
    ctx = _enclosing_lines("\n".join(lines), f["line"])
    context = "\n".join(lines[ctx[0] - 1:ctx[1]]) if ctx else "\n".join(lines[max(0, first - 6):last + 5])
    prompt = (
        f"Finding: {f['rule_id']} - {f['message']}\n\n"
        f"Surrounding code, for context only. Other lines use the names it defines, so do not remove or rename anything:\n"
        f"```python\n{context}\n```\n\n"
        f"The flagged statement (lines {first}-{last}):\n```python\n" + "\n".join(stmt) + "\n```\n\n"
        + (f"How to fix it: {FIX_HINTS[f['rule_id']]}\n\n" if f["rule_id"] in FIX_HINTS else "")
        + "Reply with ONLY the replacement for the flagged statement, in one fenced code block. Do not repeat any other line. "
        "Keep its indentation and keep the behaviour the same except for the flaw. Do not add type annotations, rename anything or change "
        "other lines. If it needs a standard-library import, put the `import` line first in the block."
    )
    if feedback:
        prompt += "\n\nEarlier attempts did not work:\n" + "\n".join(feedback[-2:])
    try:
        answer = _ask_with_source(model, prompt, around, max_tokens=300, temperature=RETRY_TEMPERATURES[min(attempt, len(RETRY_TEMPERATURES) - 1)])
    except Exception:
        return None, "model_error"
    m = re.search(r"```[a-zA-Z]*\n(.*?)```", answer, re.S)
    if not m:
        return None, "invalid_answer"
    block = m.group(1).rstrip("\n").split("\n")
    imports = [ln.strip() for ln in block if re.match(r"(?:import|from)\s+[\w.]+(?:\s+import\s+[\w., ]+|(?:\s+as\s+\w+)?)\s*$", ln.strip())]
    body = [ln for ln in block if ln.strip() not in imports]
    while body and not body[0].strip():
        body.pop(0)                                                       # blank lines left where the import was
    whole_reply = bool(ctx and body and any(re.match(r"\s*(?:async\s+)?def\s+", ln) for ln in body[:3]))
    if not whole_reply and body and stmt and body[0][:len(body[0]) - len(body[0].lstrip())] != stmt[0][:len(stmt[0]) - len(stmt[0].lstrip())]:
        import textwrap                                                   # the model lost or changed the indentation: put the block at the statement's
        want = stmt[0][:len(stmt[0]) - len(stmt[0].lstrip())]
        body = [(want + ln) if ln.strip() else ln for ln in textwrap.dedent("\n".join(body)).split("\n")]
    if whole_reply:
        whole = lines[:ctx[0] - 1] + body + lines[ctx[1]:]                 # the model returned the whole function: take it, the boundary check judges it
        for imp in imports:
            if imp not in [ln.strip() for ln in whole]:
                whole = _insert_python_import(whole, imp)
        return whole, None
    before, after = lines[:first - 1], lines[last:]
    k = max((n for n in range(min(6, len(before), len(body) - 1), 0, -1) if body[:n] == before[len(before) - n:]), default=0)
    body = body[k:]                                                      # the model echoed lines that precede the statement: drop the echo
    k = max((n for n in range(min(6, len(after), len(body) - 1), 0, -1) if body[len(body) - n:] == after[:n]), default=0)
    body = body[:len(body) - k] if k else body                          # ...or lines that follow it
    if not body or body == stmt or len(body) > 3 * len(stmt) + 4:
        feedback.append("Your reply must contain only the replacement for the flagged statement, nothing else.")
        return None, "invalid_answer"
    new_lines = lines[:first - 1] + body + lines[last:]
    for imp in imports:
        if imp not in [ln.strip() for ln in new_lines]:
            new_lines = _insert_python_import(new_lines, imp)
    return new_lines, None


def _insert_python_import(lines: List[str], statement: str) -> List[str]:
    """Insert one import statement after the shebang, encoding line, docstring and __future__ imports."""
    at = 0
    while at < len(lines) and (lines[at].startswith("#!") or re.match(r"#.*coding[:=]", lines[at])):
        at += 1
    try:
        tree = ast.parse("\n".join(lines))
    except (SyntaxError, ValueError):
        tree = None
    if tree is not None and tree.body:
        first = tree.body[0]
        if isinstance(first, ast.Expr) and isinstance(getattr(first, "value", None), ast.Constant) and isinstance(first.value.value, str):
            at = max(at, first.end_lineno)
        for node in tree.body:
            if isinstance(node, ast.ImportFrom) and node.module == "__future__":
                at = max(at, node.end_lineno)
    return lines[:at] + [statement] + lines[at:]


def _model_edit(model, lines: List[str], i: int, f: dict, file_type: str, feedback: List[str], attempt: int = 0, strict: bool = True,
                around: Optional[Callable] = None) -> Tuple[Edit, Optional[str]]:
    """Ask the local model to rewrite a few lines around the finding. Returns (new_lines, invalid_reason)."""
    if strict and file_type == "python":
        return _model_edit_statement(model, lines, i, f, feedback, attempt, around)
    lo, hi = max(0, i - 2), min(len(lines), i + 3)
    window = "\n".join(lines[lo:hi])
    if len(window) > MAX_MODEL_WINDOW_CHARS:      # minified bundles / generated one-line files do not fit the model's context
        return None, "too_large"
    prompt = (
        f"File type: {file_type}\nFinding: {f['rule_id']} - {f['message']}\nLine {i + 1} is the flagged line.\n\n"
        f"Code (lines {lo + 1}-{hi}):\n```\n{window}\n```\n\n"
        + (f"How to fix it: {FIX_HINTS[f['rule_id']]}\n\n" if f["rule_id"] in FIX_HINTS else "")
        + "Rewrite exactly these lines so the finding is fixed with the smallest correct change. Keep the same "
        "indentation and behaviour otherwise. Reply with only the corrected lines in one fenced code block."
    )
    if feedback:
        prompt += "\n\nEarlier attempts did not work:\n" + "\n".join(feedback[-2:])
    try:
        answer = _ask_with_source(model, prompt, around, max_tokens=400, temperature=RETRY_TEMPERATURES[min(attempt, len(RETRY_TEMPERATURES) - 1)])
    except Exception:                               # one unusable prompt must never abort the whole heal run
        return None, "model_error"
    m = re.search(r"```[a-zA-Z]*\n(.*?)```", answer, re.S)
    if not m:
        return None, "invalid_answer"
    new_window = m.group(1).rstrip("\n").split("\n")
    if not new_window or new_window == lines[lo:hi] or len(new_window) > 3 * (hi - lo) + 4:
        return None, "invalid_answer"
    return lines[:lo] + new_window + lines[hi:], None



# --------------------------------------------------------------------------- javac compile gate
_JAVAC_ERROR = re.compile(r".*?\.java:\d+: error: (.*)")


class JavaCompileGate:
    """Rejects Java patches that add compile errors.

    Dependencies are usually not on the classpath here, so absolute error counts are meaningless. Instead the
    *same file* is compiled before and after the patch and only errors that are new (message + missing symbol)
    count against the patch. This catches undefined variables, missing imports and unreported exceptions.
    """

    def __init__(self, work_root: Path, timeout: int = 90):
        self.work_root = Path(work_root)
        self.timeout = timeout
        self.ran = False
        self._cache: Dict[str, Optional[Counter]] = {}

    @staticmethod
    def available() -> bool:
        return shutil.which("javac") is not None

    def errors(self, rel: str, text: str) -> Optional[Counter]:
        key = hashlib.sha1((rel + "\0" + text).encode("utf-8")).hexdigest()
        if key not in self._cache:
            self._cache[key] = self._compile(rel, text)
        return self._cache[key]

    def _compile(self, rel: str, text: str) -> Optional[Counter]:
        pkg = re.search(r"^\s*package\s+([\w.]+)\s*;", text, re.M)
        depth = len(pkg.group(1).split(".")) if pkg else 0
        src = self.work_root / rel
        src_root = src.parents[depth] if depth < len(src.parents) else src.parent
        try:
            with tempfile.TemporaryDirectory(prefix="codeghost_javac_") as tmp:
                target = Path(tmp) / "src" / (pkg.group(1).replace(".", "/") if pkg else "") / src.name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(text.encode("utf-8"))
                out = Path(tmp) / "out"
                out.mkdir()
                proc = subprocess.run(
                    ["javac", "-proc:none", "-implicit:none", "-Xmaxerrs", "500", "-encoding", "UTF-8", "-d", str(out),
                     "-sourcepath", f"{Path(tmp) / 'src'}{os.pathsep}{src_root}", str(target)],
                    capture_output=True, text=True, timeout=self.timeout)
        except (OSError, subprocess.SubprocessError):
            return None
        self.ran = True
        found: Counter = Counter()
        lines = proc.stderr.splitlines()
        for n, ln in enumerate(lines):
            m = _JAVAC_ERROR.match(ln)
            if not m:
                continue
            symbol = ""
            for nxt in lines[n + 1: n + 6]:
                if _JAVAC_ERROR.match(nxt):
                    break
                if nxt.strip().startswith("symbol:"):
                    symbol = nxt.strip()
                    break
            found[(m.group(1), symbol)] += 1
        return found

    def introduces_errors(self, rel: str, before: str, after: str) -> bool:
        base, new = self.errors(rel, before), self.errors(rel, after)
        if base is None or new is None:
            return False          # javac unusable here: do not block the patch
        missing = [m.group(1) for msg, _ in base for m in [re.match(r"package ([\w.]+) does not exist", msg)] if m]

        def under_missing(pkg: str) -> bool:
            return any(pkg == name or pkg.startswith(name + ".") for name in missing)

        def benign(key: Tuple[str, str]) -> bool:
            """An error caused only by a library that is already absent from the classpath (e.g. a new import from it)."""
            msg, symbol = key
            gone = re.match(r"package ([\w.]+) does not exist", msg)
            if gone:
                return under_missing(gone.group(1))
            wanted = re.match(r"symbol:\s+class\s+(\w+)", symbol)
            if msg == "cannot find symbol" and wanted:
                return any(imp.group(2) == wanted.group(1) and under_missing(imp.group(1))
                           for imp in re.finditer(r"^import\s+(?:static\s+)?([\w.]+)\.(\w+)\s*;", after, re.M))
            return False

        return any(count > base.get(key, 0) and not benign(key) for key, count in new.items())


def _match_eol(old: List[str], new: List[str]) -> List[str]:
    """New lines inherit the file's CRLF line endings, so inserted code does not create mixed endings."""
    body = old[:-1]
    if not body or sum(ln.endswith("\r") for ln in body) * 2 <= len(body):
        return new
    known = set(old)
    return [ln if (ln in known or k == len(new) - 1 or ln.endswith("\r")) else ln + "\r" for k, ln in enumerate(new)]


# --------------------------------------------------------------------------- fixes that wait for a human
@dataclass
class Proposal:
    """A fix CodeGhost can suggest but will only apply after a person says yes."""
    file_path: str
    line: int
    rule_id: str
    message: str
    snippet: str = ""
    outcome: str = "no_fix"          # accepted = a verified edit exists; anything else = no edit could be verified
    diff: str = ""
    new_text: Optional[str] = None
    source: str = "none"
    confidence: float = 0.0
    explanation: str = ""
    guidance: str = ""               # what only a person can do (rotate a key, regenerate a lockfile...)
    asks_name: bool = False          # a secret moved to the environment: the person may choose the variable name

    @property
    def has_edit(self) -> bool:
        return self.new_text is not None

    def to_dict(self) -> dict:
        return {"file_path": self.file_path, "line": self.line, "rule_id": self.rule_id, "message": self.message,
                "snippet": self.snippet, "outcome": self.outcome, "diff": self.diff, "source": self.source,
                "confidence": self.confidence, "explanation": self.explanation, "guidance": self.guidance,
                "asks_name": self.asks_name, "has_edit": self.has_edit}


GUIDANCE = {
    "SECRET_IN_ARCHIVE": "The secret is inside a packed file, so it cannot be edited in place. Rotate it, remove it from the sources, and rebuild the file.",
    "SECRET_IN_HISTORY": "The secret is already in git history. Rotate it first, then remove it from history (git filter-repo) if the repository is shared.",
    "SECRET_PRIVATE_KEY": "Treat the key as leaked: generate a new key pair, replace it everywhere it is used, and delete this file from history.",
    "SECRET_HIGH_ENTROPY": "Only you know whether this string is a secret or, say, a cache key. If it is a secret, move it to the environment and rotate it.",
    "DEPENDENCY_VULNERABLE": "Upgrade the dependency to a fixed version and run your tests. A major-version upgrade can break the app (--allow-major-upgrades).",
    "DEPENDENCY_VULNERABLE_LOCKED": "Regenerate the lockfile with your package manager after upgrading the dependency.",
    "JAVA_WEAK_CIPHER": "A stronger cipher needs a new key, mode and IV and a migration of existing data, so it is a design decision. Use AES-GCM with a random IV.",
    "JAVA_LDAP_INJECTION": "Validate or escape the input with an allow-list that fits your directory schema, or use a parameterised LDAP query.",
    "JAVA_XPATH_INJECTION": "Use a parameterised XPath (XPathVariableResolver) or validate the input against an allow-list.",
    "JAVA_TRUST_BOUNDARY": "Validate the value before it is stored in the session. Only you know what valid means here.",
    "JAVA_MISSING_AUTH": "Decide which roles may call this endpoint and add the check.",
    "TF_OPEN_TO_WORLD": "Restrict the CIDR range to the addresses that really need access.",
    "UNREACHABLE_CODE": "Dead code is sometimes deliberate (a `yield` after `raise` makes a function an async generator). Decide whether to delete it, or keep it and add a comment.",
    "LITERAL_ZERO_DIVISION": "A division by a literal zero always raises. If a test expects the error it is intentional; otherwise replace it with the value the code needs.",
}


def guidance_for(rule_id: str) -> str:
    if rule_id in GUIDANCE:
        return GUIDANCE[rule_id]
    if rule_id.startswith("SECRET_"):
        return "Move the secret to an environment variable or secret store, and rotate it because it has been committed."
    if rule_id.startswith(("GHA_", "K8S_", "COMPOSE_")):
        return "A deployment setting where a wrong guess is worse than the finding: review the setting and change it by hand."
    return "No safe automatic edit exists for this finding: review it and change the code by hand."



# --------------------------------------------------------------------------- driver
def _through_symlink(root: Path, rel: str) -> bool:
    cur = root
    for part in Path(rel).parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


class FindingsFixer:
    def __init__(self, model=None, max_model_tries: int = 2, max_findings: int = 200, compile_check: bool = True,
                 candidates: int = 3,
                 on_progress: Optional[Callable[[int, int], None]] = None,
                 reviewer: Optional[Callable] = None, strict: bool = True, show_source: bool = False, trials=None):
        """``show_source``: the model also reads callers, called functions and related tests. ``trials`` (``test_gate.PatchTrials``): every
        patch of the model that passes the other checks also has to pass the project's tests before one is chosen; it runs them."""
        self.show_source = show_source
        self.trials = trials
        self._material = None
        self.strict = strict                     # False reproduces the behaviour measured in reports/validation/model-comparison.md ("legacy")
        self.reviewer = reviewer                 # (rel, file_type, before, after, finding) -> object with .verdict, .reasons; may veto a verified fix
        self.review_log: List[dict] = []
        self.rejections: List[dict] = []       # patches the built-in reviewer refused, with the criterion that failed
        self.on_progress = on_progress          # called with (attempts so far, patches accepted so far)
        self.compile_check = compile_check
        self._gate: Optional[JavaCompileGate] = None
        self.model = model
        self.candidates = max(1, candidates)            # model answers to compare per finding
        self.max_model_tries = max_model_tries
        self.max_findings = max_findings

    def learn_conventions(self, repo: Path) -> None:
        """How this repository passes SQL parameters and whether it needs the full YAML loader: the edits have to fit."""
        from codeghost_core.healing.sql_params import detect_repo_paramstyle
        self._sql_style = detect_repo_paramstyle(repo)
        self._python_yaml = needs_full_loader(repo)

    def fix(self, repo: Path, findings: Optional[List[dict]] = None) -> FindingsFixResult:
        """Fix findings in a throwaway copy of ``repo``. ``findings`` limits which files are visited."""
        repo = Path(repo).resolve()
        result = FindingsFixResult()
        files = sorted({f["file_path"] for f in findings}) if findings is not None else None
        with tempfile.TemporaryDirectory(prefix="codeghost_fix_") as tmp:
            work = Path(tmp) / repo.name
            shutil.copytree(repo, work, symlinks=True, ignore=IGNORE)   # keep links as links: a dangling one must not abort the run
            self._gate = JavaCompileGate(work) if self.compile_check and JavaCompileGate.available() else None
            self.learn_conventions(work)
            if self.show_source and self.model is not None:
                from codeghost_core.healing.material import Material
                self._material = Material(work)
            if files is None:
                files = [p.relative_to(work).as_posix() for p in work.rglob("*") if p.is_file()]
            # The cap protects against a slow model; rules alone are cheap, so they may work through far more findings.
            limit = self.max_findings if self.model is not None else max(self.max_findings, 5000)
            for rel in files:
                if len(result.attempts) >= limit:
                    break
                self._fix_file(work, repo, rel, result)
            self._material = None                                # its files are about to be deleted
            result.compile_checked = bool(self._gate and self._gate.ran)
        result.diff = "".join(_unified(rel, (repo / rel).read_bytes().decode("utf-8", errors="replace"), new)
                              for rel, new in sorted(result.changed_files.items()))
        return result

    # one file: fix findings bottom-to-top, re-scanning after every accepted patch
    def _fix_file(self, work: Path, repo: Path, rel: str, result: FindingsFixResult) -> None:
        path = work / rel
        if _through_symlink(work, rel):                 # never edit (or read) a file through a link: it may point outside the repo
            return
        if not path.is_file() or (classify_file_type(rel) in SKIP_FILE_TYPES and not _is_requirements(rel)):
            return
        original = path.read_bytes()
        try:
            text = original.decode("utf-8")
        except UnicodeDecodeError:
            return
        _, _, base = detect_file_errors(rel, original)
        todo = [f for f in (e.__dict__ for e in base) if f["severity"] in ("error", "warning")]
        if not todo:
            return
        result.total += len(todo)
        tried: set = set()
        file_type = classify_file_type(rel)
        for _ in range(len(todo) + 5):
            errs = [e.__dict__ for e in detect_file_errors(rel, text.encode("utf-8"))[2]
                    if e.severity in ("error", "warning")]
            candidates = sorted((e for e in errs if (e["rule_id"], e["snippet"]) not in tried),
                                key=lambda e: -e["line"])
            if not candidates:
                break
            f = candidates[0]
            attempt = self._try(rel, text, f, file_type, errs, len(result.attempts) + 1)
            result.attempts.append(attempt[0])
            if attempt[0].outcome == "accepted":
                text = attempt[1]
            else:
                tried.add((f["rule_id"], f["snippet"]))      # accepted fixes may leave identical-looking twins to fix
            if self.on_progress:
                self.on_progress(len(result.attempts), sum(a.outcome == "accepted" for a in result.attempts))
        if text != original.decode("utf-8"):
            result.changed_files[rel] = text
            # one patch can clear several findings (e.g. both lines of a YAML load), so count findings, not patches
            left = sum(1 for e in detect_file_errors(rel, text.encode("utf-8"))[2] if e.severity in ("error", "warning"))
            result.fixed += max(0, len(todo) - left)

    # ----- fixes that need a person: propose, ask, apply only on "yes"
    def propose(self, rel: str, text: str, f: dict, file_type: str, errs: List[dict], env: Optional[str] = None) -> Proposal:
        """Build (never apply) a verified edit for one finding, even one that is normally left to a human."""
        token = _ENV_OVERRIDE.set(env) if env else None
        try:
            attempt, new_text = self._try(rel, text, f, file_type, errs, 0, allow_manual=True)
        finally:
            if token is not None:
                _ENV_OVERRIDE.reset(token)
        ok = attempt.outcome == "accepted" and new_text != text
        return Proposal(rel, f["line"], f["rule_id"], f["message"], f.get("snippet", ""),
                        "accepted" if ok else attempt.outcome, attempt.diff if ok else "", new_text if ok else None,
                        attempt.source, attempt.confidence if ok else 0.0, attempt.explanation if ok else "",
                        guidance_for(f["rule_id"]), asks_name=ok and f["rule_id"].startswith("SECRET_"))

    def interactive(self, work: Path, changed: Dict[str, str], files: List[str],
                    ask: Callable[[Proposal], Tuple[str, Optional[str]]]) -> List[FindingAttempt]:
        """Walk the findings that are still open and let ``ask`` decide each one.

        ``ask(proposal)`` returns ``("yes"|"no"|"quit", None)`` or ``("env", "NAME")`` to rebuild a secret fix with
        another variable name. Accepted edits are written into ``work`` and ``changed``; nothing else is touched.
        """
        work = Path(work)
        self._gate = JavaCompileGate(work) if self.compile_check and JavaCompileGate.available() else None
        attempts: List[FindingAttempt] = []
        for rel in files:
            path = work / rel
            if not path.is_file() or (classify_file_type(rel) in SKIP_FILE_TYPES and not _is_requirements(rel)):
                continue
            try:
                text = changed.get(rel) or path.read_bytes().decode("utf-8")
            except UnicodeDecodeError:
                continue
            file_type = classify_file_type(rel)
            tried: set = set()
            for _ in range(200):
                errs = [e.__dict__ for e in detect_file_errors(rel, text.encode("utf-8"))[2] if e.severity in ("error", "warning")]
                pending = sorted((e for e in errs if (e["rule_id"], e["snippet"]) not in tried), key=lambda e: -e["line"])
                if not pending:
                    break
                f = pending[0]
                prop = self.propose(rel, text, f, file_type, errs)
                while True:
                    decision, arg = ask(prop)
                    if decision == "env" and arg and prop.asks_name:
                        prop = self.propose(rel, text, f, file_type, errs, env=arg)
                        continue
                    break
                if decision == "quit":
                    return attempts
                tried.add((f["rule_id"], f["snippet"]))
                if decision == "yes" and prop.has_edit:
                    text = prop.new_text
                    changed[rel] = text
                    path.write_bytes(text.encode("utf-8"))
                    attempts.append(FindingAttempt(len(attempts) + 1, rel, f["line"], f["rule_id"], "approved:" + prop.source,
                                                   "accepted", prop.diff, prop.confidence, prop.explanation))
                else:
                    attempts.append(FindingAttempt(len(attempts) + 1, rel, f["line"], f["rule_id"], prop.source,
                                                   "declined" if decision == "no" else prop.outcome))
        return attempts


    def _around(self, rel: str, lines: List[str], i: int) -> Optional[Callable]:
        """A function that returns the source and test results the model may read for this finding, or None when there are none."""
        if self._material is None and self.trials is None:
            return None
        from codeghost_core.healing.material import Piece, Related
        results = self.trials.results() if self.trials is not None else ""
        # accepted fixes below this line do not move it, and the graph describes the file as it was
        func = self._material.function_at(rel, i + 1) if self._material is not None else None

        def around(asked: List[str], wide: bool) -> Related:
            related = self._material.related(func, asked=asked, wide=wide) if func is not None else Related()
            if results:
                related.pieces.append(Piece("the project's tests, before any change", results, 1_200))
            return related
        return around if func is not None or results else None

    def _tests_reject(self, rel: str, before: str, after: str) -> Tuple[str, Optional[str]]:
        """(outcome, why) when the project's tests, or the rules about getting around them, turn down a patch of the model."""
        from codeghost_core.healing.patch_guard import protected, refuse_code
        why = protected(rel)
        if why:
            return "rejected", f"a patch of the model may not change {rel}: {why}"
        if classify_file_type(rel) in ("python", "java"):
            hidden = refuse_code(before, after, classify_file_type(rel))
            if hidden and hidden.startswith(("ends the process", "looks at who", "recognises the test", "swallows")):
                return "rejected", hidden
        broken = self.trials.broken_by(rel, before, after)
        if broken and broken[0]:
            return "breaks_tests", f"it breaks {', '.join(broken[0][:3])}. {broken[1]}".strip()
        return "accepted", None

    def _try(self, rel: str, text: str, f: dict, file_type: str, before: List[dict], number: int, allow_manual: bool = False):
        lines = text.split("\n")
        i = f["line"] - 1
        counts = Counter(e["rule_id"] for e in before)
        proposals: List[Tuple[str, Edit, Optional[str]]] = []
        if getattr(self, "_sql_style", None) and "_sql_paramstyle" not in f:
            f = {**f, "_sql_paramstyle": self._sql_style}
        name, edit = _rule_edit(lines, i, f, file_type)
        if edit is not None:
            proposals.append((f"rule:{name}", _match_eol(lines, edit), None))
        feedback: List[str] = []
        tries = self.max_model_tries if self.model is not None else 0
        fixture_secret = f["rule_id"].startswith("SECRET_") and _is_test_path(rel) and not allow_manual       # fake keys in tests are data, not leaks
        if fixture_secret:
            proposals.clear()
        abstain = abstain_reason(rel, lines, i, f) if (self.strict and not allow_manual) else None
        if not allow_manual and getattr(self, "_python_yaml", None) and 0 <= i < len(lines) and is_yaml_load(f["rule_id"], lines[i]):
            proposals.clear()                    # safe_load would refuse the YAML this repository writes itself
            abstain = f"the repository uses Python-specific YAML ({self._python_yaml})"
        manual = {"UNREACHABLE_CODE", "LITERAL_ZERO_DIVISION"} if not self.strict else set()
        if (f["rule_id"] in MANUAL_RULES and f["rule_id"] not in manual and not allow_manual) or f["rule_id"] in RULE_ONLY or fixture_secret or abstain:
            tries = 0          # needs a human decision; never let the model guess (unless the human asked for a proposal)
        last_outcome, last_source = "no_fix", "none"

        def evaluate(source: str, new_lines: List[str]):
            new_text = "\n".join(new_lines)
            if f["rule_id"] == "UNGUARDED_DIVISION" and not _keeps_division(lines[i], new_text):
                return "invalid_answer", None, _unified(rel, text, new_text)      # "fixing" a division by deleting it is not a fix
            if file_type == "python":
                try:
                    ast.parse(new_text)
                except (SyntaxError, ValueError):
                    return "invalid_answer", None, _unified(rel, text, new_text)      # a fix must never break the file
                if source.startswith("model:") and not stays_local(lines, new_lines, f["line"], f["rule_id"]):
                    return "invalid_answer", None, _unified(rel, text, new_text)      # ...nor delete or change code the finding is not about
                if _undefined_names(new_text) - _undefined_names(text):
                    return "invalid_answer", None, _unified(rel, text, new_text)      # ...or use a name it never imported
                if self.strict and source.startswith("model:"):
                    why = review_python_patch(text, new_text)                       # independent review of the model's patch
                    if why:
                        self.rejections.append({"file_path": rel, "line": f["line"], "rule_id": f["rule_id"], "reasons": why})
                        return "rejected", None, _unified(rel, text, new_text)
            after = Counter(e.rule_id for e in detect_file_errors(rel, new_text.encode("utf-8"))[2]
                            if e.severity in ("error", "warning"))
            worse = [r for r in after if after[r] > counts.get(r, 0)]
            if after[f["rule_id"]] < counts[f["rule_id"]] and not worse:
                if file_type == "java" and self._gate is not None and self._gate.introduces_errors(rel, text, new_text):
                    return "compile_error", None, _unified(rel, text, new_text)
                if self.reviewer is not None:
                    verdict = self.reviewer(rel, file_type, text, new_text, f)
                    self.review_log.append({"file_path": rel, "line": f["line"], "rule_id": f["rule_id"], "verdict": verdict.verdict,
                                            "reasons": list(verdict.reasons), "diff": _unified(rel, text, new_text)})
                    if verdict.verdict != "approve":
                        return "rejected", None, _unified(rel, text, new_text)
                return "accepted", new_text, _unified(rel, text, new_text)
            return ("regression" if worse else "still_failing"), None, _unified(rel, text, new_text)

        compiled = file_type == "java" and self._gate is not None
        for source, new_lines, _ in proposals:
            outcome, new_text, diff = evaluate(source, new_lines)
            if outcome == "accepted":
                return FindingAttempt(number, rel, f["line"], f["rule_id"], source, outcome, diff,
                                      _confidence(source, 1, 1, compiled), _explain(f, source, diff, compiled), 0, 1), new_text
            last_outcome, last_source = outcome, source
        # The model: ask several times (different temperatures), keep only answers that pass every check, then take the
        # answer most of them agree on; on a tie the smallest change. Two identical verified answers end the search early.
        budget = max(self.candidates, tries) if tries else 0
        verified: List[Tuple[str, str, str]] = []             # (patched text, diff, source)
        generated = 0
        around = self._around(rel, lines, i) if budget else None
        for attempt in range(budget):
            new_lines, invalid = _model_edit(self.model, lines, i, f, file_type, feedback, attempt, self.strict,
                                             partial(around, wide=attempt > 0) if around else None)        # the first question stays short: see healing/loop.py
            source = f"model:{getattr(self.model, 'name', 'local')}"
            if invalid:
                if last_outcome in ("no_fix", "invalid_answer") or invalid in ("too_large", "model_error"):
                    last_outcome, last_source = invalid, source          # keep a more informative earlier failure
                if invalid in ("too_large", "model_error"):
                    break
                generated += 1
                continue
            generated += 1
            outcome, new_text, diff = evaluate(source, _match_eol(lines, new_lines))
            if outcome == "accepted" and self.trials is not None:
                outcome, why = self._tests_reject(rel, text, new_text)
                if why:
                    self.rejections.append({"file_path": rel, "line": f["line"], "rule_id": f["rule_id"], "reasons": [why], "diff": diff})
                    feedback.append(f"Patch:\n{diff}\nResult: {why}")
                    last_outcome, last_source = outcome, source
                    continue
            if outcome == "accepted":
                verified.append((new_text, diff, source))
                if self.candidates == 1 or [v[0] for v in verified].count(new_text) >= 2:
                    break
                continue
            feedback.append(f"Patch:\n{diff}\nResult: {outcome}")
            last_outcome, last_source = outcome, source
        if verified:
            votes: Counter = Counter(v[0] for v in verified)
            best = min(verified, key=lambda v: (-votes[v[0]], _changed_lines(v[1])))
            return FindingAttempt(number, rel, f["line"], f["rule_id"], best[2], "accepted", best[1],
                                  _confidence(best[2], generated, votes[best[0]], compiled),
                                  _explain(f, best[2], best[1], compiled), generated, len(verified)), best[0]
        if (f["rule_id"] in MANUAL_RULES or f["rule_id"] in RULE_ONLY or fixture_secret or abstain) and last_outcome == "no_fix":
            last_outcome = "manual_review"
        return FindingAttempt(number, rel, f["line"], f["rule_id"], last_source, last_outcome, candidates=generated), text
