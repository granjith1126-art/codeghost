"""Deterministic fixes for the rules in codeghost_core/analysis/langrules_ext.py. Same interface as langfix.py."""

from __future__ import annotations

import re
from typing import Callable, Dict, List, Optional

from codeghost_core.healing.langfix import (
    Edit, _ensure_python_import, _flip, match_paren, split_args,
)

SUPER_ITEM = r"\$_(?:GET|POST|REQUEST|COOKIE)\[[^\]]+\]"


def _replace(lines: List[str], i: int, new: str) -> Edit:
    return lines[:i] + [new] + lines[i + 1:] if new != lines[i] else None


def _fix_php_xss(lines, i, f, ft) -> Edit:
    line = lines[i]
    out, pos = [], 0
    for m in re.finditer(SUPER_ITEM, line):
        before = line[:m.start()]
        if re.search(r"htmlspecialchars\s*\(\s*$|htmlentities\s*\(\s*$", before):
            continue
        out.append(line[pos:m.start()])
        out.append(f"htmlspecialchars({m.group(0)}, ENT_QUOTES, 'UTF-8')")
        pos = m.end()
    out.append(line[pos:])
    return _replace(lines, i, "".join(out))


def _fix_php_unserialize(lines, i, f, ft) -> Edit:
    line = lines[i]
    m = re.search(r"\bunserialize\s*\(", line)
    if not m:
        return None
    close = match_paren(line, m.end() - 1)
    if close < 0 or len(split_args(line[m.end():close])) != 1:
        return None
    new = line[:close] + ", ['allowed_classes' => false]" + line[close:]
    return _replace(lines, i, new)


def _fix_php_random(lines, i, f, ft) -> Edit:
    line = lines[i]
    m = re.search(r"\b(?:mt_rand|rand)\s*\(", line)
    if not m:
        return None
    close = match_paren(line, m.end() - 1)
    if close < 0:
        return None
    args = split_args(line[m.end():close])
    if len(args) == 2:
        new = line[:m.start()] + "random_int(" + ", ".join(args) + ")" + line[close + 1:]
    elif not args:
        new = line[:m.start()] + "random_int(0, 2147483647)" + line[close + 1:]
    else:
        return None
    return _replace(lines, i, new)


def _fix_php_command(lines, i, f, ft) -> Edit:
    line = lines[i]
    if re.search(r"\"[^\"]*\$\w+[^\"]*\"", line) and not re.search(r"\.\s*\$", line):
        return None
    new = re.sub(r"\.\s*(\$\w+(?:\[[^\]]+\])*)", lambda m: ". escapeshellarg(" + m.group(1) + ")", line)
    new = re.sub(r"\.\s*(" + SUPER_ITEM + ")", lambda m: ". escapeshellarg(" + m.group(1) + ")", new) if new == line else new
    return _replace(lines, i, new)


def _fix_go_loop_var(lines, i, f, ft) -> Edit:
    m = re.search(r"uses loop variable ([\w, ]+?);", f.get("message", ""))
    if not m or not re.search(r"\bgo\s+func\s*\(\s*\)\s*\{", lines[i]):
        return None
    names = [n.strip() for n in m.group(1).split(",") if n.strip()]
    indent = re.match(r"\s*", lines[i]).group(0)
    return lines[:i] + [f"{indent}{n} := {n}" for n in names] + lines[i:]


def _fix_c_calloc(lines, i, f, ft) -> Edit:
    line = lines[i]
    m = re.search(r"(?<![\w.>])malloc\s*\(", line)        # libc malloc only, not a struct's ->malloc / .malloc pointer
    if not m:
        return None
    close = match_paren(line, m.end() - 1)
    if close < 0:
        return None
    inner = line[m.end():close]
    parts, depth, cur = [], 0, ""
    for ch in inner:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "*" and depth == 0:
            parts.append(cur.strip()); cur = ""
        else:
            cur += ch
    parts.append(cur.strip())
    if len(parts) != 2 or not all(parts) or any(re.search(r"[+\-/<>]", p) and not p.startswith("sizeof") for p in parts):
        return None
    return _replace(lines, i, line[:m.start()] + f"calloc({parts[0]}, {parts[1]})" + line[close + 1:])


def _fix_py_sleep(lines, i, f, ft) -> Edit:
    new = re.sub(r"(?<!await )\btime\.sleep\s*\(", "await asyncio.sleep(", lines[i], count=1)
    if new == lines[i]:
        return None
    return _ensure_python_import(lines[:i] + [new] + lines[i + 1:], "asyncio", "import asyncio")


def _fix_py_await(lines, i, f, ft) -> Edit:
    col = max(int(f.get("column", 1)) - 1, 0)
    line = lines[i]
    if line[col:col + 6] == "await ":
        return None
    if not re.match(r"\s*$", line[:col]):
        return None
    return _replace(lines, i, line[:col] + "await " + line[col:])


def _fix_yaml_load(lines, i, f, ft) -> Edit:
    """yaml.load(x) / yaml.load(x, Loader=yaml.Loader) / yaml.unsafe_load(x) -> yaml.safe_load(x). Other lines (pickle) are left to the model."""
    line = lines[i]
    m = re.search(r"\byaml\.(load|unsafe_load|load_all|unsafe_load_all)\s*\(", line)
    if not m:
        return None
    close = match_paren(line, m.end() - 1)
    if close < 0:
        return None
    args = [a.strip() for a in split_args(line[m.end():close])]
    args = [a for a in args if not re.match(r"Loader\s*=", a)]
    if len(args) > 1 and not re.match(r"\w+\s*=", args[1]):
        args = args[:1]                                     # a positional Loader
    if len(args) != 1 or not args[0]:
        return None
    name = "safe_load_all" if m.group(1).endswith("_all") else "safe_load"
    return _replace(lines, i, line[:m.start()] + f"yaml.{name}({args[0]})" + line[close + 1:])


RULES: Dict[str, Callable] = {
    "UNSAFE_DESERIALIZATION": _fix_yaml_load,
    "PHP_XSS": _fix_php_xss,
    "PHP_UNSERIALIZE": _fix_php_unserialize,
    "PHP_WEAK_RANDOM": _fix_php_random,
    "PHP_DISPLAY_ERRORS": _flip(r"(display_errors['\"]\s*,\s*)(?:1|true|['\"](?:1|on|true)['\"])", r"\g<1>0", re.I),
    "PHP_LOOSE_HASH_COMPARE": _flip(r"(?<![=!<>])==(?!=)", "==="),
    "PHP_COMMAND_INJECTION": _fix_php_command,
    "GO_LOOP_VAR_CAPTURE": _fix_go_loop_var,
    "C_ALLOC_OVERFLOW": _fix_c_calloc,
    "RUST_INSECURE_TLS": _flip(r"(danger_accept_invalid_(?:certs|hostnames)\s*\(\s*)true", r"\1false"),
    "PY_BLOCKING_IN_ASYNC": _fix_py_sleep,
    "PY_MISSING_AWAIT": _fix_py_await,
}

# need a person's decision: the fix changes behaviour or design
MANUAL = {
    "PHP_SQL_INJECTION", "PHP_FILE_INCLUSION", "PHP_EVAL", "PHP_WEAK_PASSWORD_HASH", "PHP_EXTRACT_REQUEST", "PHP_UNSAFE_UPLOAD",
    "PHP_SSRF_OR_PATH", "PHP_OPEN_REDIRECT",
    "GO_SERVER_NO_TIMEOUT", "GO_IGNORED_ERROR", "GO_WEAK_RANDOM",
    "C_COMMAND_INJECTION", "C_SIZEOF_POINTER", "C_UNCHECKED_ALLOC", "C_USE_AFTER_FREE", "C_DOUBLE_FREE",
    "RUST_STATIC_MUT", "RUST_UNINIT_MEMORY", "RUST_TRANSMUTE", "RUST_UNCHECKED_ACCESS", "RUST_COMMAND_INJECTION", "RUST_SQL_FORMAT",
    "TS_TYPE_CHECK_OFF", "TS_ANY_CAST", "TS_UNVALIDATED_JSON", "TS_NON_NULL_ASSERTION", "JS_DOCUMENT_WRITE",
    "PY_TASK_NOT_KEPT", "PY_WEAK_HASH", "PY_WEAK_RANDOM", "PY_TLS_VERIFY_OFF", "CONFIG_PERMISSIVE_CORS", "SPRING_QUERY_CONCAT", "SPRING_NO_VALIDATION", "SPRING_ANY_HTTP_METHOD",
}

HINTS = {
    "PY_WEAK_HASH": "Use hashlib.sha256 for integrity checks; for passwords use bcrypt, argon2 or hashlib.scrypt with a salt (existing hashes need a re-hash when users next log in). If the hash is only a cache key, pass usedforsecurity=False.",
    "PY_WEAK_RANDOM": "Use the secrets module: secrets.token_hex(16), secrets.token_urlsafe(), secrets.choice(alphabet).",
    "PY_TLS_VERIFY_OFF": "Remove verify=False. If the server uses a private CA, pass verify='/path/to/ca.pem' (or set REQUESTS_CA_BUNDLE) instead of turning checking off.",
    "CONFIG_PERMISSIVE_CORS": "List the origins that need access (origins=['https://app.example.com']); a wildcard with credentials is refused by browsers and risky without them.",
    "PHP_SQL_INJECTION": "Use a prepared statement: $stmt = $pdo->prepare('... WHERE id = ?'); $stmt->execute([$id]); (or mysqli bind_param). Never put variables in the SQL text.",
    "PHP_FILE_INCLUSION": "Do not include a path taken from a variable. Map a fixed list of allowed names to files: $pages = ['home' => 'home.php']; include $pages[$p] ?? 'home.php';",
    "PHP_EVAL": "Remove eval()/assert(string). Use a real function, a lookup table or a parser for the data you were evaluating.",
    "PHP_WEAK_PASSWORD_HASH": "Store password_hash($password, PASSWORD_DEFAULT) and check with password_verify(); existing hashes need a re-hash when users next log in.",
    "PHP_EXTRACT_REQUEST": "Read the fields you expect one by one ($name = $_POST['name'] ?? '') instead of extract().",
    "PHP_UNSAFE_UPLOAD": "Check the real type (finfo), allow only listed extensions, store under a random name outside the web root, and never keep the client's file name.",
    "PHP_SSRF_OR_PATH": "Allow-list the host or file names; for paths use basename() and realpath() inside a fixed directory.",
    "PHP_OPEN_REDIRECT": "Redirect only to a fixed list of paths, or check that the target starts with a single '/' and not '//'.",
    "GO_SERVER_NO_TIMEOUT": "Use srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second} and call srv.ListenAndServe().",
    "GO_IGNORED_ERROR": "Keep the error (resp, err := ...), check err != nil and return or handle it before using the value.",
    "GO_WEAK_RANDOM": "Use crypto/rand: rand.Read(buf) or rand.Int(rand.Reader, big.NewInt(n)).",
    "C_COMMAND_INJECTION": "Do not pass a built string to system()/popen(). Use execv/posix_spawn with an argument array, and validate the input against an allow-list.",
    "C_SIZEOF_POINTER": "Pass the real buffer size (a length parameter or a constant), not sizeof of a pointer.",
    "C_UNCHECKED_ALLOC": "Check the result: if (p == NULL) { handle the error and return; } before using it.",
    "C_USE_AFTER_FREE": "Set the pointer to NULL right after free() and do not use it afterwards; check which path still needs the data.",
    "C_DOUBLE_FREE": "Free once. Set the pointer to NULL after free() so a second free(NULL) is harmless.",
    "RUST_STATIC_MUT": "Replace 'static mut' with a Mutex/RwLock in a OnceLock, or an atomic type.",
    "RUST_UNINIT_MEMORY": "Use MaybeUninit and write every field before assume_init, or build the value with Default::default().",
    "RUST_TRANSMUTE": "Use from_le_bytes/to_bits/as/From, or a #[repr(transparent)] wrapper, instead of transmute.",
    "RUST_UNCHECKED_ACCESS": "Use the checked version (get, from_utf8, split_at) or prove the bound in a '// SAFETY:' comment and a debug_assert.",
    "RUST_COMMAND_INJECTION": "Use Command::new(program).arg(a).arg(b) with no shell, and validate the input.",
    "RUST_SQL_FORMAT": "Use bound parameters (query(\"... WHERE id = $1\").bind(id)).",
    "TS_TYPE_CHECK_OFF": "Fix the type error, or use // @ts-expect-error with a short reason so it fails loudly when the problem is gone.",
    "TS_ANY_CAST": "Give the value its real type, or use 'unknown' and narrow it.",
    "TS_UNVALIDATED_JSON": "Parse into unknown and validate with zod/valibot or a type guard before using it.",
    "TS_NON_NULL_ASSERTION": "Check for null (if (!el) return;) or use optional chaining and handle the missing case.",
    "JS_DOCUMENT_WRITE": "Create elements with document.createElement and append them.",
    "PY_TASK_NOT_KEPT": "Keep the task: tasks = set(); t = asyncio.create_task(coro()); tasks.add(t); t.add_done_callback(tasks.discard).",
    "SPRING_QUERY_CONCAT": "Use named parameters: @Query(\"... WHERE name = :name\") with @Param(\"name\"), or query.setParameter(\"name\", value).",
    "SPRING_NO_VALIDATION": "Add @Valid before @RequestBody and constraints (@NotNull, @Size) on the fields.",
    "SPRING_ANY_HTTP_METHOD": "Use @GetMapping, @PostMapping, ... so each handler accepts only the verb it is written for.",
}
