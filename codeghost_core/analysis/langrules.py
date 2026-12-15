"""Language and framework specific rules: JavaScript/TypeScript (Node, Express), Go, C/C++, Django, Spring.

Each ``check_*`` function appends ``FileErrorRecord``s through ``emit``. The deterministic fixes live in
``codeghost_core/healing/langfix.py``; a rule without one still goes to the local model.
"""

from __future__ import annotations

import re
from typing import Callable, List

Emit = Callable[..., None]      # emit(rule_id, severity, category, message, line_no, column=1)

COMMENT = ("//", "/*", "*", "#", "--")
SQL_WORDS = re.compile(r"\b(?:select|insert\s+into|update|delete\s+from|drop|create|alter|where)\b", re.I)
TOKEN_CONTEXT = re.compile(r"token|secret|passw|session|nonce|csrf|salt|otp|reset|apikey|api_key|auth|uuid|random_?id|invite|verification", re.I)
NODE_FILE = re.compile(r"\brequire\s*\(|\bfrom\s+['\"](?:node:|express|fs|path|crypto|child_process|http|https|os)\b|\bprocess\.(?:env|argv)\b|\bexpress\s*\(")
REQ_INPUT = r"req(?:uest)?\.(?:params|query|body|headers|cookies)"


def _code(line: str) -> bool:
    return not line.lstrip().startswith(COMMENT[:3])


# --------------------------------------------------------------------------------------------------------------- JS / TS
def check_js(text: str, lines: List[str], emit: Emit) -> None:
    node = bool(NODE_FILE.search(text))
    uses_child = "child_process" in text
    for idx, line in enumerate(lines, 1):
        if not _code(line):
            continue
        if re.search(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*(?:=|\]\s*=)\s*['\"]0['\"]", line):
            emit("JS_INSECURE_TLS", "error", "security", "TLS certificate verification is switched off, so the connection can be intercepted (CWE-295).", idx)
        if re.search(r"createHash\(\s*['\"](?:md5|sha1)['\"]", line, re.I):
            emit("JS_WEAK_CRYPTO", "warning", "security", "MD5/SHA-1 is broken for security uses such as passwords, signatures and tokens (CWE-327).", idx)
        if node and "Math.random()" in line:
            around = "\n".join(lines[max(0, idx - 4):idx + 2])
            if TOKEN_CONTEXT.search(around):
                emit("JS_INSECURE_RANDOM", "warning", "security", "Math.random() is predictable; use crypto.randomBytes() for tokens, ids and secrets (CWE-338).", idx)
        if uses_child and re.search(r"\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|(?:'[^']*'|\"[^\"]*\")\s*\+|[A-Za-z_]\w*\s*[,)])", line):
            emit("JS_COMMAND_INJECTION", "error", "security", "A shell command is built from a variable; shell metacharacters in it run as commands (CWE-78).", idx)
        if re.search(r"\.(?:query|execute|all|get|run|raw)\s*\(\s*(?:`[^`]*\$\{|(?:'[^']*'|\"[^\"]*\")\s*\+)", line) and SQL_WORDS.search(line):
            emit("JS_SQL_INJECTION", "error", "security", "SQL is built by inserting values into the string; use query parameters (CWE-89).", idx)
        if re.search(r"(?:readFile|readFileSync|createReadStream|sendFile|download|writeFile|writeFileSync|unlink|readdir)\s*\([^;]*" + REQ_INPUT, line) \
                and not re.search(r"basename|normalize|startsWith|realpath|\broot\s*:", "\n".join(lines[max(0, idx - 4):idx + 1])):
            emit("JS_PATH_TRAVERSAL", "error", "security", "A file path is built from request input, so '../' can reach any file (CWE-22).", idx)
        if re.search(r"\.redirect\s*\(\s*" + REQ_INPUT + r"[\w.\[\]'\"]*\s*\)", line):
            emit("JS_OPEN_REDIRECT", "error", "security", "The redirect target comes straight from the request (CWE-601).", idx)
        if re.search(r"\bhttpOnly\s*:\s*false\b|\bsecure\s*:\s*false\b", line):
            emit("EXPRESS_INSECURE_COOKIE", "warning", "security", "Cookie is sent without the httpOnly/secure flag (CWE-1004/614).", idx)
        if re.search(r"\bcors\s*\(\s*\)|\borigin\s*:\s*['\"]\*['\"]|Access-Control-Allow-Origin['\"]\s*,\s*['\"]\*['\"]", line) and re.search(r"cors|origin|Access-Control", line):
            emit("EXPRESS_CORS_WILDCARD", "warning", "security", "Any website may call this API from a browser (CORS '*').", idx)
        if re.search(r"algorithms?\s*:\s*\[?\s*['\"]none['\"]", line, re.I):
            emit("JS_JWT_NONE_ALG", "error", "security", "JWT algorithm 'none' accepts unsigned tokens (CWE-347).", idx)
        if re.search(r"\bres\.(?:send|write|end)\s*\(\s*(?:`[^`]*\$\{[^}]*" + REQ_INPUT + r"|['\"][^'\"]*<[^'\"]*['\"]\s*\+\s*" + REQ_INPUT + ")", line):
            emit("JS_REFLECTED_XSS", "error", "security", "Request input is written into the HTML response unescaped (CWE-79).", idx)


# --------------------------------------------------------------------------------------------------------------------- Go
def check_go(text: str, lines: List[str], emit: Emit) -> None:
    for idx, line in enumerate(lines, 1):
        if not _code(line):
            continue
        if re.search(r"InsecureSkipVerify\s*:\s*true", line):
            emit("GO_INSECURE_TLS", "error", "security", "TLS certificate verification is switched off (CWE-295).", idx)
        if re.search(r"\b(?:md5|sha1)\.(?:New|Sum)\s*\(", line):
            emit("GO_WEAK_CRYPTO", "warning", "security", "MD5/SHA-1 is broken for security uses (CWE-327).", idx)
        m = re.search(r"\.(?:Query|QueryRow|Exec|QueryContext|QueryRowContext|ExecContext)\s*\((.*)$", line)
        if m and SQL_WORDS.search(line) and (re.search(r"fmt\.Sprintf\s*\(", m.group(1)) or re.search(r"\"\s*\+\s*[A-Za-z_]", m.group(1))):
            emit("GO_SQL_INJECTION", "error", "security", "SQL is built by formatting values into the string; use placeholders (CWE-89).", idx)
        if re.search(r"exec\.Command(?:Context)?\s*\(\s*(?:ctx\s*,\s*)?\"(?:sh|bash|/bin/sh|/bin/bash|cmd|cmd\.exe|powershell)\"\s*,\s*\"(?:-c|/c|-Command)\"\s*,\s*(?!\"[^\"]*\"\s*\))", line):
            emit("GO_COMMAND_INJECTION", "error", "security", "A shell command line is assembled from variables (CWE-78).", idx)
        if re.search(r"\btemplate\.(?:HTML|JS|URL)\s*\(\s*[A-Za-z_]", line):
            emit("GO_UNESCAPED_HTML", "warning", "security", "template.HTML() on a variable turns off escaping, which allows XSS (CWE-79).", idx)


# ----------------------------------------------------------------------------------------------------------------- C / C++
def check_c(text: str, lines: List[str], emit: Emit) -> None:
    for idx, line in enumerate(lines, 1):
        if not _code(line):
            continue
        if re.search(r"\b(?:printf)\s*\(\s*[A-Za-z_]\w*\s*\)|\bfprintf\s*\(\s*\w+\s*,\s*[A-Za-z_]\w*\s*\)|\bsyslog\s*\(\s*\w+\s*,\s*[A-Za-z_]\w*\s*\)", line):
            emit("C_FORMAT_STRING", "error", "security", "A variable is used as the printf format string; '%n' or '%s' in it corrupts memory (CWE-134).", idx)
        if re.search(r"\b(?:scanf|fscanf|sscanf)\s*\([^;]*\"[^\"]*%s", line):
            emit("C_UNBOUNDED_SCANF", "error", "security", "scanf('%s') has no width limit and overflows the buffer (CWE-120).", idx)


# --------------------------------------------------------------------------------------------------------- Python frameworks
def is_django_settings(rel_path: str, text: str) -> bool:
    name = rel_path.replace("\\", "/").rsplit("/", 1)[-1]
    return (name.startswith("settings") or "/settings/" in rel_path.replace("\\", "/")) and bool(
        re.search(r"INSTALLED_APPS|ALLOWED_HOSTS|SECRET_KEY|MIDDLEWARE", text))


def check_django(rel_path: str, text: str, lines: List[str], emit: Emit) -> None:
    settings = is_django_settings(rel_path, text)
    for idx, line in enumerate(lines, 1):
        if not _code(line):
            continue
        if settings:
            if re.match(r"^DEBUG\s*=\s*True\b", line):
                emit("DJANGO_DEBUG_TRUE", "error", "security", "DEBUG = True shows source code, settings and SQL to any visitor who triggers an error (CWE-489).", idx)
            if re.match(r"^ALLOWED_HOSTS\s*=\s*\[\s*['\"]\*['\"]\s*\]", line):
                emit("DJANGO_ALLOWED_HOSTS_WILDCARD", "warning", "security", "ALLOWED_HOSTS accepts every Host header, which allows host-header attacks.", idx)
            if re.match(r"^(?:SESSION_COOKIE_SECURE|CSRF_COOKIE_SECURE|SESSION_COOKIE_HTTPONLY|CSRF_COOKIE_HTTPONLY)\s*=\s*False\b", line):
                emit("DJANGO_INSECURE_COOKIE", "warning", "security", "A session/CSRF cookie flag is switched off (CWE-614/1004).", idx)
        if re.match(r"\s*@csrf_exempt\b", line):
            emit("DJANGO_CSRF_EXEMPT", "warning", "security", "CSRF protection is switched off for this view (CWE-352).", idx)
        if re.search(r"\bmark_safe\s*\(\s*[A-Za-z_][\w.]*\s*\)", line) and "import" not in line:
            emit("DJANGO_MARK_SAFE", "warning", "security", "mark_safe() on a variable skips HTML escaping, which allows XSS (CWE-79).", idx)


def check_python_sql(text: str, lines: List[str], emit: Emit) -> None:
    sql_vars: set = set()
    for idx, line in enumerate(lines, 1):
        if not _code(line):
            continue
        m = re.search(r"\.(?:execute|executemany|raw|extra)\s*\(\s*(?:f(?:\"(?:[^\"\\]|\\.)*\{|'(?:[^'\\]|\\.)*\{)|(?:\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*')\s*(?:%\s*[\w(\[]|\.format\s*\(|\+\s*\w))", line)
        if m and SQL_WORDS.search(line):
            emit("PY_SQL_FORMAT", "warning", "security", "SQL is built by formatting values into the string; use query parameters (CWE-89).", idx)
            continue
        built = re.match(r"\s*(\w+)\s*=\s*(?:f(?:\"(?:[^\"\\]|\\.)*\{|'(?:[^'\\]|\\.)*\{)|(?:\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*')\s*(?:%\s*[\w(\[]|\.format\s*\(|\+\s*\w))", line)
        if built and SQL_WORDS.search(line):
            sql_vars.add(built.group(1))
        elif sql_vars:
            use = re.search(r"\.(?:execute|executemany)\s*\(\s*(\w+)\s*[,)]", line)
            if use and use.group(1) in sql_vars:
                emit("PY_SQL_FORMAT", "warning", "security", "SQL is built by formatting values into the string, then executed; use query parameters (CWE-89).", idx)


# --------------------------------------------------------------------------------------------------------------------- Spring
def check_spring_java(text: str, lines: List[str], emit: Emit) -> None:
    for idx, line in enumerate(lines, 1):
        if not _code(line):
            continue
        if re.search(r"\.csrf\(\s*\)\s*\.disable\(\)|\.csrf\(\s*\w+\s*->\s*\w+\.disable\(\)\s*\)|\.csrf\(\s*AbstractHttpConfigurer::disable\s*\)", line):
            emit("SPRING_CSRF_DISABLED", "warning", "security", "CSRF protection is switched off. That is fine for a stateless token API, not for pages that use cookies (CWE-352).", idx)
        if re.search(r"\.anyRequest\(\)\s*\.permitAll\(\)", line):
            emit("SPRING_PERMIT_ALL", "error", "security", "Every request is allowed without authentication (CWE-862).", idx)


def check_spring_properties(lines: List[str], emit: Emit) -> None:
    for idx, line in enumerate(lines, 1):
        s = line.strip()
        if s.startswith(("#", "!")):
            continue
        if re.match(r"spring\.h2\.console\.enabled\s*[=:]\s*true\b", s):
            emit("SPRING_H2_CONSOLE", "error", "security", "The H2 database console is exposed over HTTP; it allows remote code execution (CWE-489).", idx)
        if re.match(r"server\.error\.include-(?:stacktrace|message|exception|binding-errors)\s*[=:]\s*(?:always|on_param)\b", s, re.I):
            emit("SPRING_STACKTRACE_EXPOSED", "warning", "security", "Error responses include internal details (stack trace, messages) (CWE-209).", idx)
        if re.match(r"management\.endpoint\.health\.show-(?:details|components)\s*[=:]\s*always\b", s, re.I):
            emit("SPRING_HEALTH_DETAILS", "warning", "security", "The health endpoint shows internal component details to everyone (CWE-200).", idx)
