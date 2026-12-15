"""Pre-registered mapping for the second independent test set: CodeQL's query tests (github/codeql, security directories of
javascript, python, java and go).

Written BEFORE any CodeGhost rule was added in the detection-intelligence sprint, and before this dataset was scanned. This
dataset must not be used to tune rules; it is run once, after rule development, and reported separately from the Semgrep set.

Labels come from CodeQL's authors:
  * a line carrying an inline expectation ``$ Alert`` (not ``$ MISSING: Alert`` and not ``$ SPURIOUS: Alert``) is a positive;
  * ``NOT OK`` and ``BAD`` comments mark positives;
  * ``OK`` and ``GOOD`` comments mark negatives (when the line has no Alert expectation).
A comment that stands alone on its line labels the next non-comment line; a trailing comment labels its own line.
The class of a site is decided by the CWE number in the test directory name, never by what CodeGhost reports.
"""
import re

LANG_DIR = {"javascript": "javascript/ql/test/query-tests/Security", "python": "python/ql/test/query-tests/Security",
            "java": "java/ql/test/query-tests/security", "go": "go/ql/test/query-tests/Security"}
LANG_EXT = {"javascript": (".js", ".jsx", ".ts", ".tsx"), "python": (".py",), "java": (".java",), "go": (".go",)}

CWE_CLASS = {
    89: "sql_injection", 564: "sql_injection",
    79: "xss", 80: "xss",
    78: "command_injection", 77: "command_injection",
    94: "code_injection", 95: "code_injection",
    22: "path_traversal", 23: "path_traversal", 36: "path_traversal", 73: "path_traversal",
    601: "open_redirect",
    918: "ssrf",
    502: "deserialization",
    327: "weak_hash", 328: "weak_hash", 916: "weak_hash",
    338: "weak_random",
    295: "tls_verification_off", 297: "tls_verification_off",
    611: "xxe", 776: "xxe",
    798: "hardcoded_secret", 259: "hardcoded_secret", 321: "hardcoded_secret",
    1004: "insecure_cookie", 614: "insecure_cookie",
    346: "cors_wildcard", 942: "cors_wildcard",
    347: "jwt_none",
}
WINDOW = (0, 2)       # same convention as the Semgrep set: the finding must be on the labelled line or the next two
CWE_RE = re.compile(r"CWE-0*(\d+)")


def cwe_class(path_parts):
    for part in path_parts:
        m = CWE_RE.match(part)
        if m:
            return CWE_CLASS.get(int(m.group(1))), int(m.group(1))
    return None, None


ALERT_RE = re.compile(r"\$\s*(?P<body>[^\n]*)")
POS_COMMENT = re.compile(r"(?://|#|/\*)\s*(?:NOT OK|BAD)\b")
NEG_COMMENT = re.compile(r"(?://|#|/\*)\s*(?:OK|GOOD|SAFE)\b")


def label(line: str):
    """'pos', 'neg', 'skip' or None for one source line."""
    m = ALERT_RE.search(line)
    if m and re.search(r"(?://|#)", line[: m.start() + 1]):
        body = m.group("body")
        if re.search(r"(?:MISSING|SPURIOUS)\s*:\s*[^$]*Alert", body):
            return "skip"
        if re.search(r"\bAlert\b", body):
            return "pos"
    if POS_COMMENT.search(line):
        return "pos"
    if NEG_COMMENT.search(line):
        return "neg"
    return None
