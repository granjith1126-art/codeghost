"""Pre-registered mappings for the external benchmarks. Written BEFORE CodeGhost was run on either dataset and not edited afterwards;
a change after the first run would be recorded as a new version in reports/validation/external-benchmark.md.

Ground truth comes from the dataset authors, not from CodeGhost's author:
  * OWASP Benchmark v1.2 (Java): expectedresults-1.2.csv labels each of 2,740 test files vulnerable or not (and the CWE).
  * Semgrep rule tests: `ruleid: <id>` marks the line below as a true positive, `ok: <id>` as a line that must not be reported.
"""
import re

from benchmarks.false_negatives.classes import CLASSES

# OWASP category -> accepted rule ids (any severity). Classes are reused from the self-authored benchmark; the three categories it
# has no class for get their own rule set, taken from the rule list before the run.
OWASP_CATEGORY = {
    "cmdi": CLASSES["command_injection"],
    "crypto": CLASSES["weak_hash"],
    "hash": CLASSES["weak_hash"],
    "ldapi": {"JAVA_LDAP_INJECTION"},
    "pathtraver": CLASSES["path_traversal"],
    "securecookie": CLASSES["insecure_cookie"],
    "sqli": CLASSES["sql_injection"],
    "trustbound": {"JAVA_TRUST_BOUNDARY"},
    "weakrand": CLASSES["weak_random"],
    "xpathi": {"JAVA_XPATH_INJECTION"},
    "xss": CLASSES["xss"],
}

# Semgrep rule id (last dotted part) -> CodeGhost class, first match wins. Anything that matches nothing is "no CodeGhost rule class".
SEMGREP_CLASS = [
    ("hardcoded_secret", r"hardcoded|hard-coded|secret|password|api-key|credentials"),
    ("jwt_none", r"jwt-none|none-alg|jwt.*none"),
    ("sql_injection", r"(?<!no)sql|query-string|string-formatted-query"),
    ("code_injection", r"eval|exec-injection|vm-injection|compilescript|groovy|code-injection"),
    ("command_injection", r"system-call|os-system|subprocess|spawn-process|shell|command-injection|child-process|exec-command"),
    ("deserialization", r"deserializ|pickle|yaml-load|pyyaml|unserialize|marshal|shelve"),
    ("xss", r"xss|raw-html|innerhtml|unescaped|html-string|direct-response-write|explicit-unescape|insecure-template|var-in-script|printed-request|echoed-request|autoescape|mark-safe|make-response-with-unknown|jquery-insecure"),
    ("path_traversal", r"path-traversal|traversal|path-join"),
    ("ssrf", r"ssrf|tainted-url-host"),
    ("open_redirect", r"redirect"),
    ("weak_hash", r"md5|sha1|insecure-hash|weak-hash|weak-crypto|insecure-cipher|rc4|blowfish|\bdes\b|des-"),
    ("weak_random", r"random|weak-rand"),
    ("tls_verification_off", r"cert|trust-manager|reject-unauthorized|verify-false|disable.*verif"),
    ("xxe", r"xxe|xml-external|external-entit"),
    ("debug_enabled", r"debug"),
    ("cors_wildcard", r"cors"),
    ("insecure_cookie", r"cookie"),
    ("mutable_default", r"mutable"),
    ("bare_except", r"bare-except|empty-catch|swallow"),
    ("unsafe_memory", r"strcpy|sprintf|gets|sscanf|strcat|memcpy|strncpy"),
]
LANG_EXT = {"python": (".py",), "javascript": (".js", ".jsx"), "typescript": (".ts", ".tsx"), "java": (".java",),
            "go": (".go",), "php": (".php",), "c": (".c", ".h")}
# a finding counts for a labelled line when it is reported on that line or the next two (a statement can span lines)
WINDOW = (0, 2)


# Mapping v2 (made after the first run, from reading the list of mapped Semgrep rule ids and what each rule means, not from which ones
# CodeGhost missed): rules the regex above pulled into a class they do not belong to. They are treated as "no CodeGhost rule class".
# The first-run numbers are kept in reports/validation/external-semgrep-v1.json.
SEMGREP_EXCLUDE = {
    "query-string", "flask-cache-query-string", "attr-mutable-initializer", "hashids-with-flask-secret", "hashids-with-django-secret",
    "ldap-bind-without-password", "use-none-for-password-default", "hardcoded-conditional", "avoid_hardcoded_config_TESTING",
    "avoid_hardcoded_config_ENV", "avoid_hardcoded_config_DEBUG", "hardcoded-tmp-path", "md5-used-as-password", "unvalidated-password",
    "password-empty-string", "jwt-python-exposed-credentials", "hardcoded-eq-true-or-false",
    "shelljs-exec-injection", "python-reverse-shell", "java-reverse-shell", "unchecked-subprocess-call", "subprocess-list-passed-as-string",
    "python-debugger-found", "javascript-debugger", "laravel-active-debug-code", "pprof-debug-exposure",
    "pyramid-authtkt-cookie-samesite", "pyramid-set-cookie-samesite-unsafe-value", "pyramid-set-cookie-samesite-unsafe-default",
    "go-session-cookie-samesitenone", "session-cookie-samesitenone", "express-cookie-session-default-name", "express-cookie-session-no-domain",
    "express-cookie-session-no-path", "express-cookie-session-no-expires", "laravel-cookie-same-site", "laravel-cookie-null-domain",
    "laravel-cookie-long-timeout", "django-compat-2_0-assert-redirects-helper", "md5-loose-equality", "tls-with-insecure-cipher",
    "random-fd-exhaustion",
}


def semgrep_class(rule_id: str):
    if rule_id in SEMGREP_EXCLUDE:
        return None
    for cls, pattern in SEMGREP_CLASS:
        if re.search(pattern, rule_id):
            return cls
    return None


# ------------------------------------------------------------------------------------------------ held-out partition
# Registered BEFORE any rule is written for the detection upgrade. Rules are written only from the dev partition's failure
# analysis and from general vulnerability knowledge; the held-out partition is scored once at the end. A Semgrep rule id is
# held out when sha256("<lang>/<id>") % 10 < 3, unless its name appeared in an earlier miss/hit listing (those are dev).
import hashlib

SEEN_BEFORE = {
    "spring-sqli", "hardcoded-jwt-secret", "turbine-sqli", "default-mutable-dict", "default-mutable-list", "string-formatted-query",
    "jdbc-sqli", "dangerous-groovy-shell", "express-insecure-template-usage", "wp-ssrf-audit", "dangerous-spawn-process",
    "insecure-trust-manager", "unescaped-template-extension", "incorrect-use-sscanf-fn", "tainted-url-host", "subprocess-injection",
    "formatted-sql-string", "permissive-cors", "direct-response-write", "express-open-redirect", "dangerous-system-call-tainted-env-args",
    "jdbc-sql-formatted-string", "tainted-sql-from-http-request", "eval-detected", "redirect-to-request-uri", "aiopg-sqli",
    "avoid-pyyaml-load", "avoid-sqlalchemy-text", "dangerous-subprocess-use", "eval-injection", "exec-injection", "os-system-injection",
    "path-traversal-open", "sql-injection-db-cursor-execute", "sql-injection-using-raw", "sqlalchemy-execute-raw-query", "ssrf-requests",
}


def partition(lang: str, rule_id: str) -> str:
    if rule_id in SEEN_BEFORE:
        return "dev"
    return "heldout" if int(hashlib.sha256(f"{lang}/{rule_id}".encode()).hexdigest(), 16) % 10 < 3 else "dev"
