"""More language-aware rules: PHP, Go (goroutines, servers), C (memory lifetime), Rust (unsafe, shell, TLS), TypeScript (type escapes),
Python async code and Spring Boot extras.

These are pattern-and-structure checks, not full compilers: PHP, Go, C and Rust lines are matched with regular expressions plus a little
block tracking (brace depth); Python async checks use the real ``ast``. Each rule says in its message what it is looking at, and the
tests in ``tests/test_langrules_ext.py`` hold a positive and a negative example for every one. The same ``emit`` callback as
``langrules.py`` is used, and deterministic fixes are in ``backend/healing/langfix_ext.py``.
"""

from __future__ import annotations

import ast
import re
from typing import Callable, Dict, List, Optional, Set

from backend.analysis.langrules import SQL_WORDS, TOKEN_CONTEXT, _code

Emit = Callable[..., None]

SUPER = r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b"
SUPER_ITEM = r"\$_(?:GET|POST|REQUEST|COOKIE)\[[^\]]+\]"


def _strip_line_comment(line: str, markers=("//", "#")) -> str:
    s = line.lstrip()
    return "" if s.startswith(markers) or s.startswith(("/*", "*")) else line


# ------------------------------------------------------------------------------------------------------------------- PHP
def check_php(text: str, lines: List[str], emit: Emit) -> None:
    for idx, raw in enumerate(lines, 1):
        line = _strip_line_comment(raw)
        if not line.strip():
            continue
        tainted = re.search(SUPER, line)
        window = "\n".join(lines[max(0, idx - 3):idx])
        if SQL_WORDS.search(line) and re.search(r"(?:mysql_query|mysqli_query|pg_query|->query|->exec|->prepare|sqlsrv_query)\s*\(|\$(?:sql|query|q)\s*[.]?=", line) \
                and (re.search(r"[\"'][^\"']*\$\w+|[\"']\s*\.\s*\$|\.\s*\$_|\{\$", line) or tainted) and "bind_param" not in line and "bindParam" not in line:
            emit("PHP_SQL_INJECTION", "error", "security", "SQL is built by putting a PHP variable into the string; use prepared statements with bound parameters (CWE-89).", idx)
        if re.search(r"\b(?:echo|print)\b|<\?=", line) and re.search(SUPER_ITEM, line) \
                and not re.search(r"htmlspecialchars|htmlentities|intval|\(int\)|esc_html|strip_tags|urlencode|json_encode", line):
            emit("PHP_XSS", "error", "security", "Request input is written into the page without escaping (CWE-79).", idx)
        m = re.search(r"\b(system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(", line)
        if m and re.search(r"\$\w+", line[m.end():]) and "escapeshellarg" not in line and "escapeshellcmd" not in line:
            emit("PHP_COMMAND_INJECTION", "error", "security", "A shell command is built from a variable; shell metacharacters in it run as commands (CWE-78).", idx)
        if re.search(r"\b(?:include|require)(?:_once)?\b[^;]*\$(?:_(?:GET|POST|REQUEST|COOKIE)|\w+)", line) and re.search(r"\b(?:include|require)(?:_once)?\b[^;]*(?:" + SUPER + r"|\$\w+\s*[.;)])", line):
            emit("PHP_FILE_INCLUSION", "error", "security", "A file to include comes from a variable; if it comes from the request, any file or remote code can be loaded (CWE-98).", idx)
        if re.search(r"\beval\s*\(", line) or re.search(r"\bassert\s*\(\s*\$", line) or re.search(r"preg_replace\s*\(\s*['\"][^'\"]*/e['\"]", line):
            emit("PHP_EVAL", "error", "security", "Code is built and run from a string (CWE-95).", idx)
        if re.search(r"\bunserialize\s*\(", line) and "allowed_classes" not in line:
            emit("PHP_UNSERIALIZE", "error", "security", "unserialize() can create any class on untrusted data (object injection, CWE-502); pass ['allowed_classes' => false] or use JSON.", idx)
        if re.search(r"\b(?:md5|sha1)\s*\(", line) and re.search(r"pass|pwd", line, re.I):
            emit("PHP_WEAK_PASSWORD_HASH", "warning", "security", "MD5/SHA-1 is not a password hash; use password_hash() and password_verify() (CWE-916).", idx)
        if re.search(r"\b(?:rand|mt_rand|uniqid|lcg_value|mt_srand|srand)\s*\(", line) and TOKEN_CONTEXT.search(line + "\n" + window):
            emit("PHP_WEAK_RANDOM", "warning", "security", "rand()/mt_rand()/uniqid() are predictable; use random_int() or random_bytes() for tokens (CWE-338).", idx)
        if re.search(r"ini_set\s*\(\s*['\"]display_errors['\"]\s*,\s*(?:1|true|['\"](?:1|on|true)['\"])", line, re.I):
            emit("PHP_DISPLAY_ERRORS", "warning", "security", "Errors are shown to visitors, which leaks paths and queries (CWE-209).", idx)
        if re.search(r"\bextract\s*\(\s*" + SUPER, line):
            emit("PHP_EXTRACT_REQUEST", "error", "security", "extract() on request data lets a visitor overwrite any variable (CWE-621).", idx)
        if re.search(r"(?:md5|sha1|hash)\s*\([^;]*\)\s*==(?!=)|[^=!]==(?!=)\s*(?:md5|sha1|hash)\s*\(", line):
            emit("PHP_LOOSE_HASH_COMPARE", "warning", "security", "'==' compares hashes loosely; strings such as '0e123' compare equal ('magic hashes'). Use hash_equals() or '===' (CWE-697).", idx)
        if re.search(r"\bmove_uploaded_file\s*\(", line) and not re.search(r"basename|pathinfo|uniqid|random_bytes|md5\(|sha1\(|hash\(", "\n".join(lines[max(0, idx - 6):idx + 2])):
            emit("PHP_UNSAFE_UPLOAD", "warning", "security", "An uploaded file is stored without checking its name or type, so a script can be uploaded (CWE-434).", idx)
        if re.search(r"\b(?:file_get_contents|fopen|curl_setopt|curl_init|readfile|file)\s*\(\s*(?:" + SUPER_ITEM + r"|\$\w+\s*[,)])", line) and tainted:
            emit("PHP_SSRF_OR_PATH", "error", "security", "A file or URL is opened straight from request input (path traversal or server-side request forgery, CWE-22/918).", idx)
        if re.search(r"header\s*\(\s*['\"]Location:\s*['\"]?\s*\.?\s*(?:" + SUPER_ITEM + r"|\$\w+)", line, re.I) and tainted:
            emit("PHP_OPEN_REDIRECT", "error", "security", "The redirect target comes straight from the request (CWE-601).", idx)


# ------------------------------------------------------------------------------------------------------------------- Go
def check_go_ext(text: str, lines: List[str], emit: Emit) -> None:
    n = len(lines)
    for idx, raw in enumerate(lines, 1):
        line = raw
        if not _code(line):
            continue
        m = re.match(r"^(\s*)for\s+(?:(\w+)\s*,\s*)?(\w+)\s*:=\s*range\b", line)
        if m:
            names = {x for x in (m.group(2), m.group(3)) if x and x != "_"}
            depth = line.count("{") - line.count("}")
            j = idx
            while j < n and depth > 0 and j < idx + 60:
                body = lines[j]
                if re.search(r"\bgo\s+func\s*\(\s*\)\s*\{", body):
                    end, d2 = j, body.count("{") - body.count("}")
                    while end + 1 < n and d2 > 0 and end < j + 40:
                        end += 1
                        d2 += lines[end].count("{") - lines[end].count("}")
                    inner = "\n".join(lines[j + 1:end + 1])
                    shadow = "\n".join(lines[idx:j])
                    used = [v for v in names if re.search(r"\b" + re.escape(v) + r"\b", inner)
                            and not re.search(r"\b" + re.escape(v) + r"\s*:=\s*" + re.escape(v) + r"\b", shadow)]
                    if used:
                        emit("GO_LOOP_VAR_CAPTURE", "warning", "concurrency",
                             f"The goroutine uses loop variable {', '.join(sorted(used))}; before Go 1.22 all goroutines share one copy, so they see the last value (data race).", j + 1)
                    break
                depth += body.count("{") - body.count("}")
                j += 1
        if re.search(r"\bhttp\.ListenAndServe(?:TLS)?\s*\(", line):
            emit("GO_SERVER_NO_TIMEOUT", "warning", "security", "http.ListenAndServe has no read/write timeouts, so slow clients can hold connections forever (slowloris, CWE-400); use an http.Server with ReadHeaderTimeout.", idx)
        if re.search(r"\bhttp\.Server\s*\{", line):
            block = "\n".join(lines[idx - 1:idx + 12])
            if not re.search(r"ReadHeaderTimeout|ReadTimeout", block):
                emit("GO_SERVER_NO_TIMEOUT", "warning", "security", "This http.Server sets no ReadHeaderTimeout/ReadTimeout (slowloris, CWE-400).", idx)
        if re.search(r"\b\w+\s*,\s*_\s*:?=\s*(?:http\.(?:Get|Post|Head|NewRequest)|os\.(?:Open|Create|ReadFile)|sql\.Open|net\.Dial|json\.Marshal)\s*\(", line):
            emit("GO_IGNORED_ERROR", "warning", "reliability", "The error from this call is thrown away with '_'; the value can be nil and cause a panic or silent data loss.", idx)
        if re.search(r"\brand\.(?:Intn?|Int63|Int31|Read|Uint32|Uint64|Float64)\s*\(", line) and re.search(r'"math/rand"', text) and TOKEN_CONTEXT.search(
                "\n".join(lines[max(0, idx - 4):idx + 1])):
            emit("GO_WEAK_RANDOM", "warning", "security", "math/rand is predictable; use crypto/rand for tokens, passwords and ids (CWE-338).", idx)


# --------------------------------------------------------------------------------------------------------------------- C
def _function_spans(lines: List[str]) -> List[range]:
    """Line index ranges of top-level function bodies (brace depth 0 -> 1 -> 0)."""
    spans, depth, start = [], 0, None
    for i, line in enumerate(lines):
        s = re.sub(r"//.*|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])'", "", line)
        for ch in s:
            if ch == "{":
                if depth == 0:
                    start = i
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0 and start is not None:
                    spans.append(range(start, i + 1))
                    start = None
                depth = max(depth, 0)
    return spans


def check_c_ext(text: str, lines: List[str], emit: Emit) -> None:
    pointers = set(re.findall(r"\b(?:char|void|int|long|short|unsigned\s+char|uint8_t|uint32_t|size_t)\s*\*\s*(\w+)", text))
    arrays = set(re.findall(r"\b\w+\s+(\w+)\s*\[\s*\w*\s*\]", text))
    for idx, line in enumerate(lines, 1):
        if not _code(line):
            continue
        if re.search(r"\b(?:system|popen)\s*\(\s*(?!\")[A-Za-z_]", line) or re.search(r"\b(?:system|popen)\s*\(\s*\"[^\"]*\"\s*\+|\bsystem\s*\(\s*(?:cmd|command|buf|buffer)\b", line):
            emit("C_COMMAND_INJECTION", "error", "security", "A shell command is passed as a variable; shell metacharacters in it run as commands (CWE-78).", idx)
        m = re.search(r"\b(memcpy|memmove|memset|strncpy|strncat|snprintf|fgets|read|recv)\s*\(([^;]*)\bsizeof\s*\(\s*(\w+)\s*\)", line)
        if m and m.group(3) in pointers and m.group(3) not in arrays:
            emit("C_SIZEOF_POINTER", "warning", "security", f"sizeof({m.group(3)}) is the size of a pointer (4 or 8 bytes), not of the buffer it points to (CWE-467).", idx)
        m = re.search(r"\bmalloc\s*\(\s*([A-Za-z_][\w.>-]*)\s*\*\s*([^;]+?)\s*\)\s*;", line)
        if m and not re.search(r"SIZE_MAX|__builtin_mul_overflow|calloc|checked", "\n".join(lines[max(0, idx - 4):idx])):
            emit("C_ALLOC_OVERFLOW", "warning", "security", "The size of this allocation is a multiplication that can overflow and allocate too little (CWE-190); calloc(count, size) checks it.", idx)
    for span in _function_spans(lines):
        body = list(span)
        for k in body:
            m = re.match(r"^\s*(?:[A-Za-z_][\w\s\*]*?[\s\*])?(\w+)\s*=\s*(?:\([^)]*\)\s*)?(?:malloc|calloc|realloc)\s*\(", lines[k])
            if m and _code(lines[k]):
                v = m.group(1)
                after = "\n".join(lines[k + 1:k + 5])
                if not re.search(r"(?:if|assert|while)\s*\(\s*!?\s*" + re.escape(v) + r"\b|" + re.escape(v) + r"\s*(?:==|!=)\s*(?:NULL|0|nullptr)|(?:NULL|nullptr)\s*(?:==|!=)\s*" + re.escape(v) + r"|\b(?:xmalloc|CHECK|ASSERT)", after) \
                        and re.search(r"\*\s*" + re.escape(v) + r"\b|\b" + re.escape(v) + r"\s*(?:->|\[)|(?:memcpy|memset|strcpy|strncpy|snprintf|sprintf|fread|fgets)\s*\(\s*" + re.escape(v) + r"\b", after):
                    emit("C_UNCHECKED_ALLOC", "warning", "reliability", f"The result of this allocation is used without checking for NULL ({v}); on failure the program crashes (CWE-476).", k + 1)
        freed: Dict[str, int] = {}
        for k in body:
            line = re.sub(r"//.*", "", lines[k])
            if not _code(lines[k]):
                continue
            for v, at in list(freed.items()):
                if re.search(r"\b" + re.escape(v) + r"\s*=(?!=)", line):
                    freed.pop(v, None)
                    continue
                if re.search(r"\bfree\s*\(\s*" + re.escape(v) + r"\s*\)", line):
                    emit("C_DOUBLE_FREE", "error", "security", f"{v} was already freed on line {at + 1} and is freed again (CWE-415).", k + 1)
                    freed.pop(v, None)
                    continue
                if re.search(r"\b" + re.escape(v) + r"\s*(?:->|\[)|\*\s*" + re.escape(v) + r"\b|\(\s*" + re.escape(v) + r"\s*[,)]|,\s*" + re.escape(v) + r"\s*[,)]", line):
                    emit("C_USE_AFTER_FREE", "error", "security", f"{v} is used after it was freed on line {at + 1} (CWE-416).", k + 1)
                    freed.pop(v, None)
            m = re.search(r"\bfree\s*\(\s*(\w+)\s*\)\s*;", line)
            if m and not re.search(r"\b(?:return|break|continue|goto)\b", line):
                # a free inside an if/else branch that ends the path is not followed by this check
                nxt = "\n".join(lines[k + 1:k + 3])
                if re.search(r"^\s*(?:return|break|continue|goto)\b", nxt.strip()):
                    continue
                freed[m.group(1)] = k


# ------------------------------------------------------------------------------------------------------------------ Rust
def check_rust_ext(text: str, lines: List[str], emit: Emit) -> None:
    for idx, line in enumerate(lines, 1):
        if not _code(line):
            continue
        if re.search(r"\bstatic\s+mut\b", line):
            emit("RUST_STATIC_MUT", "error", "concurrency", "A 'static mut' global is shared by all threads with no locking; reading or writing it is undefined behaviour under a data race. Use a Mutex/atomic.", idx)
        if re.search(r"\bmem::(?:uninitialized|zeroed)\b|MaybeUninit::uninit\(\)\.assume_init", line):
            emit("RUST_UNINIT_MEMORY", "error", "security", "A value is created from uninitialised or zeroed memory; for most types this is undefined behaviour.", idx)
        if re.search(r"\b(?:mem::)?transmute\s*(?:::<|\()", line):
            emit("RUST_TRANSMUTE", "warning", "security", "transmute reinterprets bits and bypasses the type system; most uses have a safe alternative (from_le_bytes, as, From).", idx)
        if re.search(r"\b(?:from_raw_parts(?:_mut)?|from_utf8_unchecked|get_unchecked(?:_mut)?|from_raw|set_len|offset|add)\s*\(", line) and re.search(r"unsafe|from_raw_parts|unchecked", line):
            emit("RUST_UNCHECKED_ACCESS", "warning", "security", "Unchecked access: nothing verifies the length, index or UTF-8 validity, so a wrong value reads or writes outside the data.", idx)
        if re.search(r"danger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)", line):
            emit("RUST_INSECURE_TLS", "error", "security", "TLS certificate checks are switched off (CWE-295).", idx)
        if re.search(r"Command::new\s*\(\s*\"(?:sh|bash|cmd|cmd\.exe|powershell)\"", line) and re.search(r"\"-c\"|\"/c\"|\"-Command\"", "\n".join(lines[idx - 1:idx + 3])) \
                and re.search(r"format!|\+\s*&?\w|&\w+\s*\)", "\n".join(lines[idx - 1:idx + 4])):
            emit("RUST_COMMAND_INJECTION", "error", "security", "A shell command line is assembled from variables (CWE-78); pass the program and its arguments separately.", idx)
        if re.search(r"\b(?:query|execute|query_as|query_one|prepare)\s*\(\s*&?format!\s*\(", line) or (re.search(r"format!\s*\(\s*\"[^\"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b", line, re.I) and re.search(r"\{\}|\{:", line)):
            emit("RUST_SQL_FORMAT", "error", "security", "SQL is built with format!(); use bound parameters (CWE-89).", idx)


# ------------------------------------------------------------------------------------------------------------------ TS / JS
def check_ts(text: str, lines: List[str], emit: Emit, typescript: bool) -> None:
    for idx, line in enumerate(lines, 1):
        if not _code(line) and "@ts-" not in line:
            continue
        if re.search(r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*(?!['\"`])", line) and not re.search(r"sanitize|DOMPurify|purify", line, re.I):
            emit("REACT_DANGEROUS_HTML", "warning", "security", "dangerouslySetInnerHTML is given a non-constant string; sanitise it (DOMPurify) or render it as text (CWE-79).", idx)
        if re.search(r"\beval\s*\(|\bnew\s+Function\s*\(|set(?:Timeout|Interval)\s*\(\s*['\"`]", line):
            emit("JS_EVAL", "error", "security", "Code is built and run from a string (CWE-95).", idx)
        if re.search(r"\bdocument\.write(?:ln)?\s*\(", line):
            emit("JS_DOCUMENT_WRITE", "warning", "security", "document.write() inserts raw HTML and blocks parsing; use DOM methods.", idx)
        if not typescript:
            continue
        if re.search(r"@ts-(?:ignore|nocheck)\b", line):
            emit("TS_TYPE_CHECK_OFF", "warning", "quality", "The type checker is switched off here, hiding real errors; fix the type or use @ts-expect-error with a reason.", idx)
        if re.search(r"\bas\s+any\b|<any>\s*\w", line):
            emit("TS_ANY_CAST", "info", "quality", "'as any' turns type checking off for this value.", idx)
        if re.search(r"JSON\.parse\s*\([^)]*\)\s+as\s+(?!const\b)\w", line):
            emit("TS_UNVALIDATED_JSON", "warning", "reliability", "JSON.parse(...) as T only claims the type; nothing checks it at run time. Validate with zod/io-ts or a type guard.", idx)
        if re.search(r"[\w\)\]]!\s*\.\s*\w|\b(?:getElementById|querySelector|find|get)\s*\([^)]*\)\s*!\s*[;.\)]", line):
            emit("TS_NON_NULL_ASSERTION", "info", "reliability", "'!' tells the compiler a value is never null without checking it; if it is, this throws.", idx)


# ---------------------------------------------------------------------------------------------------------- Python async
BLOCKING_CALLS = {
    ("time", "sleep"): "time.sleep() blocks the whole event loop; use 'await asyncio.sleep()'.",
    ("requests", "get"): "requests is blocking; use an async client (httpx.AsyncClient, aiohttp).",
    ("requests", "post"): "requests is blocking; use an async client (httpx.AsyncClient, aiohttp).",
    ("requests", "put"): "requests is blocking; use an async client (httpx.AsyncClient, aiohttp).",
    ("requests", "delete"): "requests is blocking; use an async client (httpx.AsyncClient, aiohttp).",
    ("requests", "request"): "requests is blocking; use an async client (httpx.AsyncClient, aiohttp).",
    ("urllib.request", "urlopen"): "urlopen is blocking; use an async client.",
    ("subprocess", "run"): "subprocess.run blocks the event loop; use asyncio.create_subprocess_exec.",
    ("subprocess", "call"): "subprocess.call blocks the event loop; use asyncio.create_subprocess_exec.",
    ("subprocess", "check_output"): "subprocess.check_output blocks the event loop; use asyncio.create_subprocess_exec.",
}


def _dotted(node: ast.AST) -> Optional[str]:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def check_py_async(text: str, lines: List[str], emit: Emit) -> None:
    if "async " not in text and "asyncio" not in text:
        return
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return
    async_names: Set[str] = {n.name for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef)}
    sync_names: Set[str] = {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    coroutine_only = async_names - sync_names

    def walk(node: ast.AST, in_async: bool) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.AsyncFunctionDef):
                walk(child, True)
                continue
            if isinstance(child, (ast.FunctionDef, ast.Lambda, ast.ClassDef)):
                walk(child, False)
                continue
            if in_async and isinstance(child, ast.Call):
                name = _dotted(child.func)
                if name:
                    mod, _, fn = name.rpartition(".")
                    if (mod, fn) in BLOCKING_CALLS:
                        emit("PY_BLOCKING_IN_ASYNC", "warning", "concurrency", BLOCKING_CALLS[(mod, fn)], child.lineno, child.col_offset + 1)
            if isinstance(child, ast.Expr) and isinstance(child.value, ast.Call):
                call = child.value
                name = _dotted(call.func) or ""
                last = name.rpartition(".")[2]
                if name in ("asyncio.create_task", "asyncio.ensure_future") or (last in ("create_task", "ensure_future") and name.startswith(("loop.", "self.loop."))):
                    emit("PY_TASK_NOT_KEPT", "warning", "concurrency", "The task is created and dropped: Python may garbage-collect it before it finishes, and its exceptions are lost. Keep a reference (a set) and add a done-callback.", child.lineno, child.col_offset + 1)
                elif name == "asyncio.sleep" or (isinstance(call.func, ast.Name) and call.func.id in coroutine_only) \
                        or (isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name) and call.func.value.id == "self" and call.func.attr in coroutine_only):
                    emit("PY_MISSING_AWAIT", "error", "concurrency", f"{name or 'This call'} returns a coroutine that is never awaited, so it does not run.", child.lineno, child.col_offset + 1)
            walk(child, in_async)

    walk(tree, False)


# ------------------------------------------------------------------------------------------------------------ Spring extras
def check_spring_ext(text: str, lines: List[str], emit: Emit) -> None:
    if "springframework" not in text and "@RestController" not in text and "@Controller" not in text and "javax.persistence" not in text and "jakarta.persistence" not in text:
        return
    for idx, line in enumerate(lines, 1):
        if not _code(line):
            continue
        if re.search(r"@Query\s*\(\s*(?:value\s*=\s*)?\"[^\"]*\"\s*\+|(?:createQuery|createNativeQuery|nativeQuery|prepareStatement)\s*\(\s*\"[^\"]*\"\s*\+", line) and SQL_WORDS.search(line):
            emit("SPRING_QUERY_CONCAT", "error", "security", "A JPQL/SQL query is built by joining strings; use named parameters (:name) and setParameter (CWE-89).", idx)
        if re.search(r"@RequestBody\b(?!\s*@Valid)(?![^)]*@Valid)", line) and "@Valid" not in line and "@Validated" not in text:
            emit("SPRING_NO_VALIDATION", "info", "security", "The request body is bound without @Valid, so field constraints are not checked.", idx)
        if re.search(r"@RequestMapping\s*\(\s*(?:value\s*=\s*)?\"[^\"]*\"\s*\)", line) and "method" not in line:
            emit("SPRING_ANY_HTTP_METHOD", "info", "security", "@RequestMapping without 'method' answers every HTTP verb (including GET for state changes, which skips CSRF protection); use @GetMapping/@PostMapping.", idx)
