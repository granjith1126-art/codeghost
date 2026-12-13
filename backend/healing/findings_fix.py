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
import re
import shutil
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from backend.analysis.universal_scanner import SECRET_PATTERNS, classify_file_type, detect_file_errors as _detect
from backend.ingestion.ast_parser import ASTParserManager

_MGR: Optional[ASTParserManager] = None


def detect_file_errors(rel: str, raw: bytes):
    """Scanner call with one shared tree-sitter manager (building parsers per call is slow)."""
    global _MGR
    if _MGR is None:
        _MGR = ASTParserManager()
    return _detect(rel, raw, _MGR)

IGNORE = shutil.ignore_patterns(".git", "node_modules", "target", ".venv", "venv", "__pycache__", "build", "dist")
SKIP_FILE_TYPES = {"markdown", "text", "binary"}
MESSAGE_CONTEXT = re.compile(r"\b(throw\s+new|println|printf|log(?:ger)?\.|print\s*\(|console\.|raise\s)", re.I)
STRING_LITERAL = re.compile(r'"(?:[^"\\]|\\.)*"' + r"|'(?:[^'\\]|\\.)*'")

SECRET_ENV_NAMES = {
    "SECRET_AWS_KEY": "AWS_ACCESS_KEY_ID", "SECRET_GITHUB_TOKEN": "GITHUB_TOKEN", "SECRET_OPENAI_KEY": "API_SECRET_KEY",
    "SECRET_GOOGLE_API_KEY": "GOOGLE_API_KEY", "SECRET_GOOGLE_OAUTH_SECRET": "GOOGLE_OAUTH_CLIENT_SECRET",
    "SECRET_STRIPE_KEY": "STRIPE_SECRET_KEY", "SECRET_SENDGRID_KEY": "SENDGRID_API_KEY",
}


@dataclass
class FindingAttempt:
    number: int
    file_path: str
    line: int
    rule_id: str
    source: str            # "rule:<name>" | "model:<name>" | "none"
    outcome: str           # accepted | still_failing | regression | invalid_answer | no_fix
    diff: str = ""


@dataclass
class FindingsFixResult:
    total: int = 0
    fixed: int = 0
    attempts: List[FindingAttempt] = field(default_factory=list)
    changed_files: Dict[str, str] = field(default_factory=dict)
    diff: str = ""

    @property
    def remaining(self) -> int:
        return self.total - self.fixed


def _unified(rel: str, old: str, new: str) -> str:
    return "".join(difflib.unified_diff(old.splitlines(keepends=True), new.splitlines(keepends=True),
                                        f"a/{rel}", f"b/{rel}"))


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
    if any(re.match(r"\s*import\s+os\b|\s*from\s+os\s+import", ln) for ln in lines):
        return lines
    at = 0
    for i, ln in enumerate(lines[:30]):
        if ln.startswith("from __future__"):
            at = i + 1
    return lines[:at] + ["import os"] + lines[at:]


def _fix_secret_in_code(lines: List[str], i: int, f: dict, file_type: str) -> Edit:
    if file_type not in ("java", "python", "javascript", "typescript", "tsx"):
        return None
    rule = f["rule_id"]
    pat = next((p for r, p, _ in SECRET_PATTERNS if r == rule), None)
    line = lines[i]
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
                name = env_name(var.group(1)) if var and len(content) == s.end() - s.start() else SECRET_ENV_NAMES.get(rule, "SECRET_VALUE")
                parts = [("lit", content[:s.start()]), ("env", name), ("lit", content[s.end():])]
            new_lit = _render(file_type, parts, quote)
            if new_lit is None:
                return None
        out = lines[:i] + [line[:m.start()] + new_lit + line[m.end():]] + lines[i + 1:]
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
    return lines[:i] + [f"{m.group(1)}{key}{m.group(3)}${{{env_name(key)}}}{m.group(5)}"] + lines[i + 1:]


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
    new = lines[i].replace("new Random()", "new java.security.SecureRandom()")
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


RULES: Dict[str, Callable[[List[str], int, dict, str], Edit]] = {
    "JAVA_WEAK_CRYPTO": _fix_weak_crypto,
    "JAVA_STRING_IDENTITY_COMPARE": _fix_string_compare,
    "JAVA_INSECURE_RANDOMNESS": _fix_insecure_random,
    "EMPTY_CATCH_BLOCK": _fix_empty_catch,
}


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
def _model_edit(model, lines: List[str], i: int, f: dict, file_type: str, feedback: List[str]) -> Tuple[Edit, Optional[str]]:
    """Ask the local model to rewrite a few lines around the finding. Returns (new_lines, invalid_reason)."""
    lo, hi = max(0, i - 2), min(len(lines), i + 3)
    window = "\n".join(lines[lo:hi])
    prompt = (
        f"File type: {file_type}\nFinding: {f['rule_id']} - {f['message']}\nLine {i + 1} is the flagged line.\n\n"
        f"Code (lines {lo + 1}-{hi}):\n```\n{window}\n```\n\n"
        "Rewrite exactly these lines so the finding is fixed with the smallest correct change. Keep the same "
        "indentation and behaviour otherwise. Reply with only the corrected lines in one fenced code block."
    )
    if feedback:
        prompt += "\n\nEarlier attempts did not work:\n" + "\n".join(feedback[-2:])
    answer = model.generate(prompt, max_tokens=400)
    m = re.search(r"```[a-zA-Z]*\n(.*?)```", answer, re.S)
    if not m:
        return None, "invalid_answer"
    new_window = m.group(1).rstrip("\n").split("\n")
    if not new_window or new_window == lines[lo:hi] or len(new_window) > 3 * (hi - lo) + 4:
        return None, "invalid_answer"
    return lines[:lo] + new_window + lines[hi:], None


# --------------------------------------------------------------------------- driver
class FindingsFixer:
    def __init__(self, model=None, max_model_tries: int = 2, max_findings: int = 200):
        self.model = model
        self.max_model_tries = max_model_tries
        self.max_findings = max_findings

    def fix(self, repo: Path, findings: Optional[List[dict]] = None) -> FindingsFixResult:
        """Fix findings in a throwaway copy of ``repo``. ``findings`` limits which files are visited."""
        repo = Path(repo).resolve()
        result = FindingsFixResult()
        files = sorted({f["file_path"] for f in findings}) if findings is not None else None
        with tempfile.TemporaryDirectory(prefix="codeghost_fix_") as tmp:
            work = Path(tmp) / repo.name
            shutil.copytree(repo, work, ignore=IGNORE)
            if files is None:
                files = [p.relative_to(work).as_posix() for p in work.rglob("*") if p.is_file()]
            for rel in files:
                if len(result.attempts) >= self.max_findings:
                    break
                self._fix_file(work, repo, rel, result)
        result.diff = "".join(_unified(rel, (repo / rel).read_text(encoding="utf-8", errors="replace"), new)
                              for rel, new in sorted(result.changed_files.items()))
        return result

    # one file: fix findings bottom-to-top, re-scanning after every accepted patch
    def _fix_file(self, work: Path, repo: Path, rel: str, result: FindingsFixResult) -> None:
        path = work / rel
        if not path.is_file() or classify_file_type(rel) in SKIP_FILE_TYPES:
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
            tried.add((f["rule_id"], f["snippet"]))
            attempt = self._try(rel, text, f, file_type, errs, len(result.attempts) + 1)
            result.attempts.append(attempt[0])
            if attempt[0].outcome == "accepted":
                text = attempt[1]
                result.fixed += 1
        if text != original.decode("utf-8"):
            result.changed_files[rel] = text

    def _try(self, rel: str, text: str, f: dict, file_type: str, before: List[dict], number: int):
        lines = text.split("\n")
        i = f["line"] - 1
        counts = Counter(e["rule_id"] for e in before)
        proposals: List[Tuple[str, Edit, Optional[str]]] = []
        name, edit = _rule_edit(lines, i, f, file_type)
        if edit is not None:
            proposals.append((f"rule:{name}", edit, None))
        feedback: List[str] = []
        tries = self.max_model_tries if self.model is not None else 0
        last_outcome, last_source = "no_fix", "none"

        def evaluate(source: str, new_lines: List[str]):
            new_text = "\n".join(new_lines)
            after = Counter(e.rule_id for e in detect_file_errors(rel, new_text.encode("utf-8"))[2]
                            if e.severity in ("error", "warning"))
            worse = [r for r in after if after[r] > counts.get(r, 0)]
            if after[f["rule_id"]] < counts[f["rule_id"]] and not worse:
                return "accepted", new_text, _unified(rel, text, new_text)
            return ("regression" if worse else "still_failing"), None, _unified(rel, text, new_text)

        for source, new_lines, _ in proposals:
            outcome, new_text, diff = evaluate(source, new_lines)
            if outcome == "accepted":
                return FindingAttempt(number, rel, f["line"], f["rule_id"], source, outcome, diff), new_text
            last_outcome, last_source = outcome, source
        for _ in range(tries):
            new_lines, invalid = _model_edit(self.model, lines, i, f, file_type, feedback)
            source = f"model:{getattr(self.model, 'name', 'local')}"
            if invalid:
                last_outcome, last_source = invalid, source
                continue
            outcome, new_text, diff = evaluate(source, new_lines)
            if outcome == "accepted":
                return FindingAttempt(number, rel, f["line"], f["rule_id"], source, outcome, diff), new_text
            feedback.append(f"Patch:\n{diff}\nResult: {outcome}")
            last_outcome, last_source = outcome, source
        return FindingAttempt(number, rel, f["line"], f["rule_id"], last_source, last_outcome), text
