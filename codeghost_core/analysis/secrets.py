"""Secret detection beyond fixed key formats: entropy and variable-name context, plus a scan of git history.

Two rules come from here (the provider-specific formats such as AWS or GitHub keys live in universal_scanner.SECRET_PATTERNS):

* ``SECRET_HARDCODED_CREDENTIAL``  a variable or key whose *name* says secret/password/token/api key, assigned a quoted literal
  that looks random enough to be real. Fixed automatically by reading the value from the environment.
* ``SECRET_HIGH_ENTROPY``  a long random-looking literal with no telling name (hashes, ids and checksums are filtered out).
  Reported for a human: CodeGhost cannot know it is not, say, a cache key.
* ``SECRET_IN_HISTORY``  a secret that was committed at some point (``--history``), even if it was deleted afterwards.
"""

from __future__ import annotations

import hashlib
import math
import re
import subprocess
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

from codeghost_core.gitsafe import NO_DRIVERS, git_env

KEY_NAME = re.compile(
    r"(?:secret|passw(?:or)?d|passwd|pwd|passphrase|token|api[_\-.]?key|apikey|auth[_\-.]?key|access[_\-.]?key|private[_\-.]?key|"
    r"client[_\-.]?secret|credential|signing[_\-.]?key|encryption[_\-.]?key|bearer|salt)", re.I)
# names that mention a secret word but hold something else (a url, a header name, a type...)
NOT_A_SECRET_NAME = re.compile(
    r"(?:_|\b)(?:url|uri|path|dir|file|name|type|field|header|endpoint|expir\w*|ttl|length|len|prefix|suffix|label|placeholder|"
    r"hint|regex|pattern|format|param|key_id|id|count|size|timeout|algorithm|alg|scheme|mode|style|class|selector|"
    r"message|msg|error|help|text|title|description|desc|env|var|variable)$", re.I)
ASSIGN = re.compile(r"""(?P<key>[A-Za-z_][\w.\-]*)(?P<kq>["']?)\s*(?::=|=>|=|:)\s*(?P<q>["'])(?P<val>[^"'\\\n]{6,300})(?P=q)""")
LITERAL = re.compile(r"""(?P<q>["'])(?P<val>[A-Za-z0-9+/=_\-]{20,200})(?P=q)""")

PLACEHOLDER = re.compile(
    r"(?:^\s*$|<[^>]*>|\$\{|\{\{|%\(|%s|\{\}|\*{3,}|x{4,}|\.{3}|your[_\- ]|change[_\- ]?me|replace|example|sample|dummy|fake|"
    r"placeholder|todo|fixme|insert|enter[_\- ]|my[_\- ]?(?:secret|pass|token|key)|test(?:ing)?[_\- ]?(?:secret|pass|token|key)?$|"
    r"^(?:password|passwd|secret|token|apikey|api_key|none|null|true|false|undefined|default|admin|root|user|username|string)$)", re.I)
CODE_LOOKUP = re.compile(r"(?:environ|getenv|process\.env|os\.getenv|config\.|settings\.|secrets?\.|vault|ssm|keyring|input\(|prompt)", re.I)
HASH_CONTEXT = re.compile(r"(?:checksum|integrity|sha\d*|md5|hash|digest|etag|uuid|guid|commit|rev(?:ision)?|nonce|fingerprint|"
                          r"version|build|image|ami-|sourcemap|data:image|base64,|class|import|require|from)", re.I)
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
HEX = re.compile(r"^[0-9a-fA-F]+$")
IDENT = re.compile(r"^[A-Za-z]+(?:[_\-.][A-Za-z]+)*$")        # words, snake_case, kebab-case: identifiers, not secrets

SKIP_TYPES = {"markdown", "md", "rst", "text", "txt", "csv", "tsv", "binary", "html", "css", "svg", "ini", "env", "xml", "java"}
LOCK_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock", "cargo.lock", "go.sum",
              "composer.lock", "gemfile.lock", "npm-shrinkwrap.json", "uv.lock"}


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def _classes(s: str) -> int:
    return sum(bool(re.search(p, s)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))


PASSWORD_HASH = re.compile(r"^\$(?:2[abxy]|argon2\w*|pbkdf2[\w-]*|[156]|scrypt)\$")      # a hash of a password is not the password


def credential_value_ok(value: str) -> bool:
    """Does this literal, assigned to a secret-sounding name, look like a real secret rather than a word or a placeholder?"""
    if PASSWORD_HASH.match(value):
        return False
    if len(value) < 8 or " " in value.strip() or PLACEHOLDER.search(value) or UUID.match(value):
        return False
    if value.startswith(("http://", "https://", "/", "./", "../", "~")) and "@" not in value:
        return False
    if IDENT.match(value) or re.match(r"^[A-Z0-9_]+$", value) and "_" in value:
        return False                               # PASSWORD_FIELD, token_type, ...
    if re.match(r"^[a-z]+(?:[A-Z][a-z]+)+$", value):
        return False                               # camelCase word
    if re.match(r"^\^?\[[^\]]+\][+*?{]", value):
        return False                               # a regular expression for tokens, e.g. '[A-Za-z0-9._~+/-]+=*' (hono bearer-auth)
    return shannon_entropy(value) >= 2.8 and _classes(value) >= 2


def generic_value_ok(value: str) -> bool:
    """A long random-looking literal (base64 / hex / url-safe base64), with ids and hashes filtered out."""
    n = len(value)
    if n < 20 or UUID.match(value) or PLACEHOLDER.search(value) or value.count("/") > 2 or value.startswith(("/", ".")):
        return False
    if IDENT.match(value):
        return False
    parts = [x for x in re.split(r"[-_/.]", value) if x]
    if len(parts) >= 3 and sum(x.isalpha() and x.islower() for x in parts) / len(parts) >= 0.5:
        return False                               # branch names, slugs, paths: words joined by separators
    ent = shannon_entropy(value)
    if HEX.match(value):
        # 32/40/64-char hex are almost always hashes or commit ids; only odd lengths are worth a human look
        return n not in (32, 40, 56, 64, 96, 128) and n >= 32 and ent >= 3.7
    return ent >= 4.4 and _classes(value) >= 3 and sum(c.isdigit() for c in value) >= 2


@dataclass(frozen=True)
class SecretHit:
    rule_id: str
    column: int
    key: str
    value: str


def find_in_line(line: str, file_type: str = "text", is_test: bool = False) -> List[SecretHit]:
    """Entropy / name-context secrets on one line (provider formats are handled elsewhere)."""
    if file_type in SKIP_TYPES and file_type != "java":
        return []
    stripped = line.strip()
    if stripped.startswith(("#", "//", "/*", "*", "--")) and not re.search(r"[=:]\s*[\"']", stripped):
        return []
    if re.search(r"\bre\.(?:compile|search|match|fullmatch|findall|sub)\s*\(", line):
        return []
    hits: List[SecretHit] = []
    taken: List[Tuple[int, int]] = []
    if file_type != "java":                       # the Java checker has its own, tuned secret-constant rule
        for m in ASSIGN.finditer(line):
            key, val = m.group("key"), m.group("val")
            if not KEY_NAME.search(key) or NOT_A_SECRET_NAME.search(key) and not re.search(r"(?:secret|password|passwd|token)$", key, re.I):
                continue
            if CODE_LOOKUP.search(line[m.end():m.end() + 1]) or not credential_value_ok(val):
                continue
            hits.append(SecretHit("SECRET_HARDCODED_CREDENTIAL", m.start("val") + 1, key, val))
            taken.append((m.start("val"), m.end("val")))
    if not HASH_CONTEXT.search(line):
        for m in LITERAL.finditer(line):
            if any(a <= m.start("val") < b for a, b in taken):
                continue
            if m.start() > 0 and line[m.start() - 1] in "\"'`" or line[m.start() - 2:m.start()] == "W/":
                continue                           # a quote inside another string: an ETag or serialized data, not a key
            if generic_value_ok(m.group("val")):
                hits.append(SecretHit("SECRET_HIGH_ENTROPY", m.start("val") + 1, "", m.group("val")))
    return hits


def redact(value: str) -> str:
    return value[:3] + "…" + f"({len(value)} chars)" if len(value) > 8 else "…"


def looks_secret(value: str, key: str = "") -> bool:
    """Used by the fixer to pick the right literal on a flagged line."""
    return credential_value_ok(value) if key and KEY_NAME.search(key) else generic_value_ok(value)


# ----------------------------------------------------------------------------------------------------------- git history
@dataclass
class HistoryHit:
    rule_id: str           # the provider rule (SECRET_AWS_KEY ...) or SECRET_HARDCODED_CREDENTIAL
    path: str
    line: int
    commit: str
    date: str
    still_present: bool
    redacted: str
    fingerprint: str


def _git(repo: Path, *args: str) -> subprocess.Popen:
    return subprocess.Popen(["git", "-c", "core.quotepath=off", *args], cwd=repo, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            env=git_env(repo))


def _added_lines(repo: Path, max_commits: int) -> Iterator[Tuple[str, str, str, int, str]]:
    """(commit, date, path, line number in that commit's file, line) for every line that was ever added."""
    proc = _git(repo, "log", "--all", "--no-merges", f"--max-count={max_commits}", "-p", "-U0", "--no-color", *NO_DRIVERS,
                "--diff-filter=AM", "--format=@@COMMIT %H %cI")
    commit = date = path = ""
    new_line = 0
    assert proc.stdout is not None
    for raw in proc.stdout:
        line = raw.decode("utf-8", errors="replace").rstrip("\n")
        if line.startswith("@@COMMIT "):
            _, commit, date = line.split(" ", 2)
        elif line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else ""
        elif line.startswith("@@ "):
            m = re.search(r"\+(\d+)", line)
            new_line = int(m.group(1)) if m else 0
        elif line.startswith("+") and not line.startswith("+++") and path:
            yield commit, date, path, new_line, line[1:]
            new_line += 1
    proc.wait()


def scan_history(repo: Path, max_commits: int = 5000, max_hits: int = 200) -> List[HistoryHit]:
    """Every secret that was committed on any branch, found or not in the current tree. Needs the full history (--full-history)."""
    from codeghost_core.analysis.universal_scanner import SECRET_PATTERNS, _is_test_path, _is_vendored_or_minified, classify_file_type
    repo = Path(repo)
    if not (repo / ".git").exists():
        return []
    head = subprocess.run(["git", "ls-files"], cwd=repo, capture_output=True, text=True, errors="replace", env=git_env(repo)).stdout.split("\n")
    head_files = {p for p in head if p}
    current: Dict[str, str] = {}

    def present(path: str, needle: str) -> bool:
        if path not in head_files:
            return False
        if path not in current:
            try:
                current[path] = (repo / path).read_text(encoding="utf-8", errors="replace")
            except OSError:
                current[path] = ""
        return needle in current[path]

    seen: Dict[str, HistoryHit] = {}
    for commit, date, path, lineno, line in _added_lines(repo, max_commits):
        name = Path(path).name.lower()
        if name in LOCK_NAMES or len(line) > 1500 or _is_vendored_or_minified(path, [line]) or classify_file_type(path) == "binary":
            continue
        found: List[Tuple[str, str]] = []
        for rule, pat, _ in SECRET_PATTERNS:
            m = pat.search(line)
            if m and not re.search(r"\bre\.(?:compile|search|match|fullmatch|findall|sub)\s*\(", line):
                if rule == "SECRET_DB_URI_CREDENTIALS" and re.search(r"[<>{}$]|changeme|example", m.group(0), re.I):
                    continue
                found.append((rule, m.group(0)))
        for hit in find_in_line(line, classify_file_type(path), _is_test_path(path)):
            if hit.rule_id == "SECRET_HARDCODED_CREDENTIAL":          # high-entropy-without-name stays a human call: too noisy for history
                found.append((hit.rule_id, hit.value))
        for rule, secret in found:
            fp = hashlib.sha256(f"{rule}:{secret}".encode()).hexdigest()[:16]
            if fp in seen:
                continue
            seen[fp] = HistoryHit(rule, path, lineno, commit, date, present(path, secret), redact(secret), fp)
            if len(seen) >= max_hits:
                return list(seen.values())
    return list(seen.values())
