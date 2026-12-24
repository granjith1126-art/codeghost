"""Data-flow (taint) analysis for Java: does a value from an HTTP request reach a dangerous call?

A small abstract interpreter, not a regular expression:

* the source is tokenised and parsed into statements (blocks, if, switch, loops, try);
* every value carries a set of "kinds" it is still dangerous for (SQL, command, HTML, path, ...). A request value is
  dangerous for all of them; an HTML encoder removes only the HTML kind, ``Integer.parseInt`` removes all;
* a constant value is tracked where one is known, so that branches which cannot run (``if (7 * 18 + num > 200)``, a
  ``switch`` on a constant) are skipped;
* lists and maps are tracked element by element (``list.remove(0)``, ``map.get("k")``);
* methods are followed inside the file and, when a name has a single definition, across the repository's Java files;
* sinks are reported with the rule ids the fixer already knows (JAVA_SQL_INJECTION, JAVA_COMMAND_EXEC, ...), plus the
  weak-algorithm checks that need a resolved value (``MessageDigest.getInstance(props.getProperty("hashAlg", ...))``).

It knows nothing about any benchmark's file names or helper classes; see evaluation/owasp_benchmark.py for how it scores.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import reduce
from typing import Dict, Iterable, List, Optional, Set, Tuple

TOKEN = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])+\'|[A-Za-z_$][\w$]*|\d[\w.]*|\S', re.S)

# kinds of danger a value can still carry (bit mask)
SQL, CMD, XSS, PATH, LDAP, XPATH, TRUST, SSRF, REDIR = 1, 2, 4, 8, 16, 32, 64, 128, 256
ALL = 511
# "Unknown" twins of the kinds above (kind << 9): the value comes from somewhere the analysis cannot see (a parameter
# with no caller in the repository, a field, the result of a library call). An unknown value is never reported on its
# own; it only stops a sink from being *proven safe*, which is what lets a pattern finding be withdrawn (see safe_sinks).
UNK_SHIFT = 9
UNK = ALL << UNK_SHIFT
RULE_KIND = {"JAVA_SQL_INJECTION": SQL, "JAVA_COMMAND_EXEC": CMD, "JAVA_XSS_RAW_HTML": XSS, "JAVA_PATH_TRAVERSAL": PATH,
             "JAVA_LDAP_INJECTION": LDAP, "JAVA_XPATH_INJECTION": XPATH, "JAVA_TRUST_BOUNDARY": TRUST,
             "JAVA_SSRF_URL": SSRF, "JAVA_OPEN_REDIRECT": REDIR}
# library calls whose result depends only on the receiver and the arguments (no new outside data)
PURE_CALLS = {"toString", "trim", "strip", "split", "substring", "subSequence", "toLowerCase", "toUpperCase", "replace",
              "replaceAll", "replaceFirst", "concat", "format", "valueOf", "join", "charAt", "getBytes", "intern", "append",
              "insert", "reverse", "toCharArray", "repeat", "stripLeading", "stripTrailing", "copyValueOf", "asList", "of",
              "toArray", "iterator", "next", "hasNext", "keySet", "values", "entrySet", "getKey", "getValue", "clone",
              "decode", "encode", "getName",
              # element access: the element carries the container's taint (an unknown container is already unknown)
              "get", "remove", "elementAt", "firstElement", "lastElement", "poll", "peek", "pop", "getFirst", "getLast",
              "removeFirst", "removeLast", "pollFirst", "pollLast", "element", "getOrDefault", "subList", "stream"}
JAVA_KEYWORD_VALUES = {"null", "true", "false", "this", "super", "class", "void"}

SOURCE_METHODS = {"getParameter", "getParameterValues", "getParameterMap", "getParameterNames", "getHeader", "getHeaders",
                  "getHeaderNames", "getQueryString", "getCookies", "getRequestURI", "getRequestURL", "getPathInfo",
                  "getPathTranslated", "getInputStream", "getReader", "getPart", "getParts", "getRemoteHost"}
REQUEST_NAMES = {"request", "req", "httpRequest", "servletRequest", "httpServletRequest"}
SPRING_SOURCE_ANNOTATIONS = ("RequestParam", "PathVariable", "RequestBody", "RequestHeader", "CookieValue", "ModelAttribute")

# methods whose result is no longer dangerous for the given kinds (everything else passes taint on)
CLEARS: List[Tuple["re.Pattern[str]", int]] = [
    (re.compile(r"^(?:encodeForHTML\w*|encodeForJavaScript|encodeForCSS|encodeForXML\w*|escapeHtml\w*|escapeXml\w*|htmlEscape\w*|escapeJavaScript|"
                r"escapeEcmaScript)$"), XSS),
    (re.compile(r"^(?:encodeForSQL|escapeSql)$"), SQL),
    (re.compile(r"^encodeForOS$"), CMD),
    (re.compile(r"^encodeForLDAP$|^encodeForDN$"), LDAP),
    (re.compile(r"^encodeForXPath$"), XPATH),
    (re.compile(r"^encodeForURL$"), XSS | PATH),
    (re.compile(r"^(?:getName|FilenameUtils\.getName)$"), PATH),
    (re.compile(r"^(?:isSafeUrl|validateUrl|validateHost|isAllowedHost|isValidHost|isValidUrl|checkUrl|isValidRedirect|isLoopbackAddress|isSiteLocalAddress)$"), SSRF | REDIR),
    (re.compile(r"^(?:parseInt|parseLong|parseDouble|parseFloat|parseBoolean|parseShort|parseByte|hashCode|length|size|equals|equalsIgnoreCase|"
                r"contains|isEmpty|indexOf|lastIndexOf|startsWith|endsWith|matches|compareTo|containsKey|containsValue|isPresent|ordinal|"
                r"intValue|longValue|doubleValue|booleanValue|getClass)$"), ALL),
]
NUMERIC_CLASSES = {"Integer", "Long", "Double", "Float", "Short", "Byte", "Boolean", "Character"}
MUTATORS = {"add", "addAll", "put", "putAll", "append", "insert", "push", "offer", "addElement", "addFirst", "addLast",
            "set", "putIfAbsent", "write", "print", "println", "setProperty"}
SQL_SINKS = {"executeQuery", "executeUpdate", "execute", "executeLargeUpdate", "prepareStatement", "prepareCall", "addBatch",
             "query", "queryForObject", "queryForList", "queryForMap", "queryForRowSet", "queryForInt", "queryForLong",
             "update", "batchUpdate", "createQuery", "createNativeQuery", "createSQLQuery", "nativeQuery"}
WRITER_SINKS = {"println", "print", "printf", "write", "format", "append"}
FILE_CTORS = {"File", "FileInputStream", "FileOutputStream", "FileReader", "FileWriter", "RandomAccessFile"}
WEAK_HASH = {"MD2", "MD4", "MD5", "SHA1", "SHA-1", "SHA"}
WEAK_CIPHER = {"DES", "DESEDE", "TRIPLEDES", "3DES", "RC2", "RC4", "ARCFOUR", "RC5"}
SENSITIVE_CONTEXT = re.compile(r"cookie|token|session|password|secret|nonce|salt|otp|rememberme|csrf|apikey|api_key|auth", re.I)

MESSAGES = {
    "JAVA_SQL_INJECTION": "User-controlled data reaches a SQL statement without parameterisation (CWE-89).",
    "JAVA_COMMAND_EXEC": "User-controlled data reaches an operating-system command (CWE-78).",
    "JAVA_PATH_TRAVERSAL": "User-controlled data reaches a file path without confinement to a base folder (CWE-22).",
    "JAVA_XSS_RAW_HTML": "User-controlled data is written to the HTTP response without encoding (CWE-79).",
    "JAVA_LDAP_INJECTION": "User-controlled data reaches an LDAP search filter (CWE-90).",
    "JAVA_XPATH_INJECTION": "User-controlled data reaches an XPath expression (CWE-643).",
    "JAVA_TRUST_BOUNDARY": "User-controlled data is stored in the session without validation (CWE-501).",
    "JAVA_SSRF_URL": "User-controlled URL flows to an outbound HTTP/network request without host allowlist validation (CWE-918).",
    "JAVA_OPEN_REDIRECT": "User-controlled target flows to response.sendRedirect() without relative/allowlist validation (CWE-601).",
    "JAVA_INSECURE_COOKIE": "Cookie is sent without the Secure flag (CWE-614).",
    "JAVA_INSECURE_RANDOMNESS": "Non-cryptographic random number generator used in a security-sensitive context; use SecureRandom (CWE-330).",
    "JAVA_WEAK_CRYPTO": "Weak cryptographic hash algorithm (MD5/SHA-1) used (CWE-327).",
    "JAVA_WEAK_CIPHER": "Weak cipher or mode (DES, 3DES, RC2/RC4, ECB) used (CWE-327).",
}


CLASS_DECL = re.compile(r"\b(?:class|interface|enum)\s+(\w+)(?:\s*<[^{>]*>)?(?:\s+extends\s+([\w.<>, ]+?))?(?:\s+implements\s+([\w.<>, ]+?))?\s*\{")


def declared_classes(text: str) -> List[Tuple[str, List[str]]]:
    out = []
    for m in CLASS_DECL.finditer(text):
        bases = []
        for grp in (m.group(2), m.group(3)):
            for b in (grp or "").split(","):
                b = re.sub(r"<.*", "", b).strip().split(".")[-1]
                if b:
                    bases.append(b)
        out.append((m.group(1), bases))
    return out


def _or(values: Iterable[int]) -> int:
    return reduce(lambda a, b: a | b, values, 0)


@dataclass
class Method:
    name: str
    params: List[str]
    param_types: List[str]
    body: List[Tuple[str, int]]            # tokens with line numbers, without the outer braces
    _ast: Optional[list] = None


@dataclass
class State:
    taint: Dict[str, int] = field(default_factory=dict)
    consts: Dict[str, object] = field(default_factory=dict)
    lists: Dict[str, List[int]] = field(default_factory=dict)
    maps: Dict[str, Dict[object, int]] = field(default_factory=dict)
    writers: Set[str] = field(default_factory=set)
    sessions: Set[str] = field(default_factory=set)
    reqs: Set[str] = field(default_factory=set)
    cookies: Dict[str, bool] = field(default_factory=dict)     # cookie variable -> Secure flag set
    types: Dict[str, str] = field(default_factory=dict)        # variable -> declared class name
    known: Set[str] = field(default_factory=set)               # parameters, locals and constant fields seen in this method

    def copy(self) -> "State":
        return State(dict(self.taint), dict(self.consts), {k: list(v) for k, v in self.lists.items()},
                     {k: dict(v) for k, v in self.maps.items()}, set(self.writers), set(self.sessions), set(self.reqs),
                     dict(self.cookies), dict(self.types), set(self.known))

    def tainted(self, name: str) -> int:
        if name in self.lists:
            return _or(self.lists[name])
        if name in self.maps:
            return _or(self.maps[name].values())
        if name in self.taint:
            return self.taint[name]
        if name in self.known or name in JAVA_KEYWORD_VALUES or name[:1].isupper():
            return 0                                           # a clean local, a keyword, or a class name (Integer.MAX_VALUE)
        return UNK                                             # a field or anything else this method does not define

    def merge(self, others: List["State"]) -> "State":
        """State after paths that may each have run: taint is the union, constants survive only when all agree."""
        out = self.copy()
        for o in others:
            for k, v in o.taint.items():
                out.taint[k] = out.taint.get(k, 0) | v
            out.writers |= o.writers
            out.sessions |= o.sessions
            out.reqs |= o.reqs
            out.known |= o.known
            for k, v in o.types.items():
                out.types.setdefault(k, v)
            out.consts = {k: v for k, v in out.consts.items() if k in o.consts and o.consts[k] == v}
            for k, v in o.lists.items():
                cur = out.lists.get(k)
                if cur is None:
                    out.lists[k] = list(v)
                else:
                    out.lists[k] = [a | b for a, b in zip(cur, v)] + (v[len(cur):] if len(v) > len(cur) else cur[len(v):])
            for k, v in o.maps.items():
                cur = out.maps.setdefault(k, {})
                for key, t in v.items():
                    cur[key] = cur.get(key, 0) | t
            for k, v in o.cookies.items():
                out.cookies[k] = (out.cookies[k] and v) if k in out.cookies else v
        return out


# ----------------------------------------------------------------------------------------------------- tokens / parsing
def tokenize(src: str) -> List[Tuple[str, int]]:
    out: List[Tuple[str, int]] = []
    line = 1
    pos = 0
    for m in TOKEN.finditer(src):
        line += src.count("\n", pos, m.start())
        pos = m.start()
        t = m.group(0)
        if not t.startswith(("//", "/*")):
            out.append((t, line))
    return out


def _match(ts: List[Tuple[str, int]], i: int, open_: str, close: str) -> int:
    """Index of the token that closes the bracket at ts[i]; len(ts) when unbalanced."""
    depth = 0
    for j in range(i, len(ts)):
        if ts[j][0] == open_:
            depth += 1
        elif ts[j][0] == close:
            depth -= 1
            if depth == 0:
                return j
    return len(ts)


def _split_args(ts: List[Tuple[str, int]]) -> List[List[Tuple[str, int]]]:
    out, cur, depth = [], [], 0
    for tok in ts:
        t = tok[0]
        if t in "([{":
            depth += 1
        elif t in ")]}":
            depth -= 1
        if t == "," and depth == 0:
            out.append(cur)
            cur = []
        else:
            cur.append(tok)
    if cur or out:
        out.append(cur)
    return out


def find_methods(ts: List[Tuple[str, int]]) -> List[Method]:
    methods: List[Method] = []
    i = 0
    while i < len(ts):
        t = ts[i][0]
        if re.match(r"[A-Za-z_$]", t) and i + 1 < len(ts) and ts[i + 1][0] == "(" and t not in ("if", "for", "while", "switch", "catch",
                                                                                            "synchronized", "return", "new", "throw"):
            close = _match(ts, i + 1, "(", ")")
            j = close + 1
            if j < len(ts) and ts[j][0] == "throws":
                while j < len(ts) and ts[j][0] != "{" and ts[j][0] != ";":
                    j += 1
            if j < len(ts) and ts[j][0] == "{" and (i == 0 or ts[i - 1][0] not in (".", "new", "=", "(", ",")):
                end = _match(ts, j, "{", "}")
                params, types = [], []
                for arg in _split_args(ts[i + 2:close]):
                    idents = [a[0] for a in arg if re.match(r"[A-Za-z_$]", a[0])]
                    if idents:
                        params.append(idents[-1])
                        types.append(" ".join(a[0] for a in arg[:-1]))
                methods.append(Method(t, params, types, ts[j + 1:end]))
                i = end + 1
                continue
        i += 1
    return methods


# statements: ("simple", toks) ("if", cond, then, else) ("loop", header, body) ("foreach", var, iter_toks, body)
#             ("switch", expr, [(labels, stmts)]) ("try", res, body, [catch bodies], finally) ("block", stmts)
def parse_block(ts: List[Tuple[str, int]]) -> list:
    stmts, i = [], 0
    while i < len(ts):
        s, i = _parse_stmt(ts, i)
        if s:
            stmts.append(s)
    return stmts


def _simple_end(ts, i) -> int:
    depth = 0
    for j in range(i, len(ts)):
        t = ts[j][0]
        if t in "([{":
            depth += 1
        elif t in ")]}":
            depth -= 1
        elif t == ";" and depth <= 0:
            return j
    return len(ts)


def _parse_stmt(ts, i):
    if i >= len(ts):
        return None, i
    t = ts[i][0]
    if t == ";":
        return None, i + 1
    if t == "{":
        end = _match(ts, i, "{", "}")
        return ("block", parse_block(ts[i + 1:end])), end + 1
    if t in ("if", "while", "for", "switch", "synchronized") and i + 1 < len(ts) and ts[i + 1][0] == "(":
        close = _match(ts, i + 1, "(", ")")
        head = ts[i + 2:close]
        if t == "switch":
            end = _match(ts, close + 1, "{", "}")
            return ("switch", head, _parse_cases(ts[close + 2:end])), end + 1
        body, j = _parse_stmt(ts, close + 1)
        if t == "if":
            els = None
            if j < len(ts) and ts[j][0] == "else":
                els, j = _parse_stmt(ts, j + 1)
            return ("if", head, body, els), j
        if t == "synchronized":
            return body, j
        if t == "for":
            depth, colon = 0, None
            for k, tok in enumerate(head):
                if tok[0] in "([{":
                    depth += 1
                elif tok[0] in ")]}":
                    depth -= 1
                elif tok[0] == ":" and depth == 0:
                    colon = k
            if colon is not None:
                names = [a[0] for a in head[:colon] if re.match(r"[A-Za-z_$]", a[0])]
                return ("foreach", names[-1] if names else "", head[colon + 1:], body), j
        return ("loop", head, body), j
    if t == "do":
        body, j = _parse_stmt(ts, i + 1)
        if j < len(ts) and ts[j][0] == "while":
            close = _match(ts, j + 1, "(", ")")
            return ("loop", ts[j + 2:close], body), close + 2
        return ("loop", [], body), j
    if t == "try":
        j = i + 1
        res = []
        if j < len(ts) and ts[j][0] == "(":
            close = _match(ts, j, "(", ")")
            res = ts[j + 1:close]
            j = close + 1
        body, j = _parse_stmt(ts, j)
        catches, fin = [], None
        while j < len(ts) and ts[j][0] == "catch":
            close = _match(ts, j + 1, "(", ")")
            c, j = _parse_stmt(ts, close + 1)
            catches.append(c)
        if j < len(ts) and ts[j][0] == "finally":
            fin, j = _parse_stmt(ts, j + 1)
        return ("try", res, body, catches, fin), j
    if t in ("class", "interface", "enum") or (t in ("static", "final", "abstract", "private", "public") and any(
            x[0] in ("class", "interface", "enum") for x in ts[i:i + 4])):
        k = i
        while k < len(ts) and ts[k][0] != "{":
            k += 1
        return None, _match(ts, k, "{", "}") + 1 if k < len(ts) else len(ts)
    end = _simple_end(ts, i)
    return ("simple", ts[i:end]), end + 1


def _parse_cases(ts) -> list:
    cases, i = [], 0
    while i < len(ts):
        labels = []
        while i < len(ts) and ts[i][0] in ("case", "default"):
            if ts[i][0] == "default":
                labels.append(None)
                i += 2
            else:
                j = i + 1
                depth = 0
                while j < len(ts) and not (ts[j][0] == ":" and depth == 0):
                    depth += ts[j][0] in "([" and 1 or (ts[j][0] in ")]" and -1 or 0)
                    j += 1
                labels.append(ts[i + 1:j])
                i = j + 1
        body_start = i
        depth = 0
        while i < len(ts) and not (depth == 0 and ts[i][0] in ("case", "default") and (ts[i][0] == "case" or (i + 1 < len(ts) and ts[i + 1][0] == ":"))):
            if ts[i][0] == "{":
                depth += 1
            elif ts[i][0] == "}":
                depth -= 1
            i += 1
        cases.append((labels, parse_block(ts[body_start:i])))
        if i == body_start and not labels:
            i += 1
    return cases


# --------------------------------------------------------------------------------------------------- constant evaluation
class _Unknown(Exception):
    pass


def const_eval(ts: List[Tuple[str, int]], consts: Dict[str, object], props: Dict[str, str]):
    """Value of a side-effect-free expression made of literals and known constants, or None when it is not constant."""
    toks = [t[0] for t in ts]
    pos = [0]

    def peek():
        return toks[pos[0]] if pos[0] < len(toks) else None

    def take():
        pos[0] += 1
        return toks[pos[0] - 1]

    def ternary():
        c = oror()
        if peek() == "?":
            take()
            a = ternary()
            if take() != ":":
                raise _Unknown
            b = ternary()
            if not isinstance(c, bool):
                raise _Unknown
            return a if c else b
        return c

    def oror():
        v = andand()
        while peek() == "||":
            take()
            w = andand()
            v = bool(v) or bool(w)
        return v

    def andand():
        v = eq()
        while peek() == "&&":
            take()
            w = eq()
            v = bool(v) and bool(w)
        return v

    def eq():
        v = rel()
        while peek() in ("==", "!="):
            op = take()
            w = rel()
            v = (v == w) if op == "==" else (v != w)
        return v

    def rel():
        v = add()
        while peek() in ("<", ">", "<=", ">="):
            op = take()
            w = add()
            if not (isinstance(v, int) and isinstance(w, int)):
                raise _Unknown
            v = {"<": v < w, ">": v > w, "<=": v <= w, ">=": v >= w}[op]
        return v

    def add():
        v = mul()
        while peek() in ("+", "-"):
            op = take()
            w = mul()
            if op == "+" and (isinstance(v, str) or isinstance(w, str)):
                v = _s(v) + _s(w)
            elif isinstance(v, int) and isinstance(w, int) and not isinstance(v, bool):
                v = v + w if op == "+" else v - w
            else:
                raise _Unknown
        return v

    def mul():
        v = unary()
        while peek() in ("*", "/", "%"):
            op = take()
            w = unary()
            if not (isinstance(v, int) and isinstance(w, int)):
                raise _Unknown
            if op == "*":
                v = v * w
            elif w == 0:
                raise _Unknown
            else:
                q = abs(v) // abs(w) * (1 if (v >= 0) == (w >= 0) else -1)
                v = q if op == "/" else v - q * w
        return v

    def unary():
        t = peek()
        if t == "!":
            take()
            return not unary()
        if t == "-":
            take()
            return -unary()
        return postfix()

    def postfix():
        v = primary()
        while peek() == ".":
            take()
            name = take()
            args = call_args() if peek() == "(" else None
            if name == "charAt" and isinstance(v, str) and args and isinstance(args[0], int) and 0 <= args[0] < len(v):
                v = v[args[0]]
            elif name == "length" and isinstance(v, str):
                v = len(v)
            elif name == "equals" and args and v is not None:
                v = v == args[0]
            elif name in ("toString", "trim", "intern") and isinstance(v, str):
                pass
            elif name == "toUpperCase" and isinstance(v, str):
                v = v.upper()
            elif name == "toLowerCase" and isinstance(v, str):
                v = v.lower()
            elif name == "concat" and isinstance(v, str) and args and isinstance(args[0], str):
                v = v + args[0]
            else:
                raise _Unknown
        return v

    def call_args():
        take()
        out = []
        if peek() == ")":
            take()
            return out
        while True:
            out.append(ternary())
            t = take()
            if t == ")":
                return out
            if t != ",":
                raise _Unknown

    def primary():
        t = take()
        if t == "(":
            # a cast such as (int) or (char)
            if peek() in ("int", "char", "long", "short", "byte", "String") and toks[pos[0] + 1:pos[0] + 2] == [")"]:
                take()
                take()
                return unary()
            v = ternary()
            if take() != ")":
                raise _Unknown
            return v
        if t == "true":
            return True
        if t == "false":
            return False
        if t.startswith('"'):
            return bytes(t[1:-1], "utf-8").decode("unicode_escape") if "\\" in t else t[1:-1]
        if t.startswith("'"):
            return bytes(t[1:-1], "utf-8").decode("unicode_escape") if "\\" in t else t[1:-1]
        if re.fullmatch(r"\d+[lL]?", t):
            return int(t.rstrip("lL"))
        if re.match(r"[A-Za-z_$]", t):
            if t in ("this",):
                raise _Unknown
            if peek() == ".":
                # qualified getProperty("key", "default") / System.getProperty(...)
                save = pos[0]
                chain = []
                while peek() == ".":
                    take()
                    chain.append(take())
                if chain and chain[-1] == "getProperty" and peek() == "(":
                    args = call_args()
                    if args and isinstance(args[0], str):
                        if args[0] in props:
                            return props[args[0]]
                        if len(args) > 1 and isinstance(args[1], str):
                            return args[1]
                    raise _Unknown
                pos[0] = save
            if peek() == "(":
                raise _Unknown
            if t in consts:
                return consts[t]
        raise _Unknown

    try:
        v = ternary()
        return v if pos[0] == len(toks) else None
    except (_Unknown, IndexError, ValueError, UnicodeDecodeError):
        return None


def _s(v) -> str:
    return "true" if v is True else "false" if v is False else str(v)


# ---------------------------------------------------------------------------------------------------------- analysis
def _clear_mask(name: str) -> int:
    for rx, mask in CLEARS:
        if rx.match(name):
            return mask
    return 0


class RepoIndex:
    """Method definitions of all Java files of a repository, so a call to a helper in another file can be followed
    when its name has one definition (or a few) with the right number of parameters."""

    def __init__(self, props: Optional[Dict[str, str]] = None):
        self.props = props or {}
        self.texts: Dict[str, str] = {}
        self.names: Dict[str, List[str]] = {}
        self.classes: Dict[str, List[str]] = {}
        self.subtypes: Dict[str, List[str]] = {}
        self._analyzers: Dict[str, "Analyzer"] = {}
        self.depth = 0
        self.summaries: Dict[Tuple, List[int]] = {}     # method -> union of the argument taint its callers pass
        self.collecting = False
        self.prepassed = False

    def prepass(self) -> None:
        """Run every entry point of every file once to learn what each method's callers pass it (see Analyzer.collect).
        A method that is called somewhere is then analysed with that, instead of with unknown parameters."""
        called = called_names(self.texts.values())
        self.collecting = True
        try:
            for path in list(self.texts):
                try:
                    self.analyzer(path).collect(called)
                except Exception:                        # noqa: BLE001 - one odd file must not end the scan; the scan of that
                    continue                             # file fails the same way and then reports ANALYSIS_LIMITATION
        finally:
            self.collecting = False
        self.prepassed = True

    def add(self, path: str, text: str) -> None:
        self.texts[path] = text
        for m in find_methods(tokenize(text)):
            self.names.setdefault(m.name, []).append(path)
        for name, bases in declared_classes(text):
            self.classes.setdefault(name, []).append(path)
            for b in bases:
                self.subtypes.setdefault(b, []).append(path)

    def analyzer(self, path: str) -> "Analyzer":
        if path not in self._analyzers:
            self._analyzers[path] = Analyzer(self.texts[path], self.props, self, path)
        return self._analyzers[path]

    def candidates(self, type_name: str, name: str, argc: int, exclude: Optional[str]) -> List[Tuple["Analyzer", Method]]:
        """Methods called ``name`` with ``argc`` parameters in the classes named ``type_name`` and in the classes that extend or
        implement it."""
        paths = list(dict.fromkeys(self.classes.get(type_name, []) + self.subtypes.get(type_name, [])))
        out = []
        for path in paths:
            if path == exclude:
                continue
            an = self.analyzer(path)
            out += [(an, m) for m in an.by_name.get(name, ()) if len(m.params) == argc]
        return out if len(out) <= 6 else []


def called_names(texts: Iterable[str]) -> Dict[str, int]:
    """How many times each name is called (call-like uses minus definitions) across the given sources."""
    uses: Dict[str, int] = {}
    for text in texts:
        ts = tokenize(text)
        for i in range(len(ts) - 1):
            if ts[i + 1][0] == "(" and re.match(r"[A-Za-z_$]", ts[i][0]):
                uses[ts[i][0]] = uses.get(ts[i][0], 0) + 1
        for m in find_methods(ts):
            uses[m.name] = uses.get(m.name, 0) - 1
    return uses


def _method_key(path: Optional[str], m: "Method") -> Tuple:
    return (path, m.name, len(m.params), m.body[0][1] if m.body else 0)


class Analyzer:
    def __init__(self, text: str, props: Optional[Dict[str, str]] = None, index: Optional[RepoIndex] = None, path: Optional[str] = None):
        self.text = text
        self.low = text.lower()
        self.props = props or {}
        self.index = index
        self.path = path
        self.tokens = tokenize(text)
        self.methods = find_methods(self.tokens)
        self.by_name: Dict[str, List[Method]] = {}
        for m in self.methods:
            self.by_name.setdefault(m.name, []).append(m)
        self.found: Dict[Tuple[int, str], bool] = {}
        self.memo: Dict[Tuple, int] = {}
        self.stack: List[Tuple] = []
        self.quiet = 0                           # >0 while analysing a callee for another file: its sinks belong to its own scan
        self.saw_request_source = False
        self.sensitive = bool(SENSITIVE_CONTEXT.search(text))
        self.local_classes = {c for c, _ in declared_classes(text)}
        self.field_types: Dict[str, str] = {}
        for fm in re.finditer(
            r"^\s*(?:@[\w.]+(?:\([^)]*\))?\s*)*(?:(?:public|private|protected|final|static)\s+)+([A-Z]\w*)(?:<[^>;\n]+>)?\s+([a-zA-Z_$][\w$]*)\s*(?:=|;)",
            text,
            re.M,
        ):
            self.field_types.setdefault(fm.group(2), fm.group(1))
        self.ctx: List[dict] = []                # break/continue collectors of the enclosing loops and switches
        self.kind_eval: Dict[Tuple[int, int], int] = {}   # (line, kind) -> union of the taint reaching a sink there
        self.recording = False
        self.local_summaries: Dict[Tuple, List[int]] = {}
        self.local_collecting = False
        self.const_fields: Dict[str, object] = {}
        for fm in re.finditer(r"\bstatic\s+final\s+(?:String|int|long|boolean|char|double|float|short|byte)\s+([A-Za-z_$][\w$]*)\s*=\s*"
                              r"(\"(?:\\.|[^\"\\\n])*\"|-?\d+[lLfFdD]?|true|false|'[^']*')\s*;", text):
            lit = fm.group(2)
            self.const_fields[fm.group(1)] = lit[1:-1] if lit.startswith('"') else lit

    # ---- public
    def run(self) -> List[Tuple[int, str]]:
        if self.index is None or not self.index.prepassed:
            self.collect(called_names([self.text]))
        self.memo.clear()
        self.found.clear()
        self.kind_eval.clear()
        self.recording = True
        try:
            for m in self.methods:
                self.call(m, self.entry_taint(m), top=True)
        finally:
            self.recording = False
        return sorted(self.found)

    def _summaries(self) -> Dict[Tuple, List[int]]:
        return self.index.summaries if self.index is not None and self.index.prepassed or (self.index is not None and self.index.collecting) \
            else self.local_summaries

    def _collecting(self) -> bool:
        return self.local_collecting or (self.index is not None and self.index.collecting)

    def entry_taint(self, m: "Method") -> List[int]:
        """Parameters of a method analysed on its own: what its callers pass, when it has callers; unknown otherwise."""
        got = self._summaries().get(_method_key(self.path, m))
        return list(got) if got is not None else [UNK] * len(m.params)

    def collect(self, called: Dict[str, int]) -> None:
        """Walk the entry points (no parameters, or never called) so that every call reached records its argument taint."""
        self.local_collecting = self.index is None or not self.index.collecting
        try:
            for m in self.methods:
                if not m.params or called.get(m.name, 0) <= 0:
                    self.call(m, [UNK] * len(m.params), top=True)
        finally:
            self.local_collecting = False
            self.memo.clear()
            self.found.clear()

    def safe_sinks(self) -> Dict[str, Set[int]]:
        """rule id -> lines where every value reaching that kind of sink is known and clean (a constant, a sanitised or a
        numeric value). A pattern finding on such a line is a false positive."""
        out: Dict[str, Set[int]] = {}
        for rule, kind in RULE_KIND.items():
            lines = {ln for (ln, k), mask in self.kind_eval.items() if k == kind}
            bad = {ln for (ln, k), mask in self.kind_eval.items() if k == kind and mask & (kind | kind << UNK_SHIFT)}
            out[rule] = lines - bad
        return out

    def emit(self, line: int, rule: str) -> None:
        if not self.quiet:
            self.found[(line, rule)] = True

    # ---- methods
    def call(self, m: Method, arg_taint: List[int], top: bool = False) -> int:
        if not top and self._collecting():
            summ = self._summaries()
            k = _method_key(self.path, m)
            prev = summ.get(k)
            cur = list(arg_taint) + [0] * (len(m.params) - len(arg_taint))
            summ[k] = cur[:len(m.params)] if prev is None else [a | b for a, b in zip(prev, cur)]
        key = (id(m), tuple(arg_taint), top, self.quiet > 0)
        if key in self.memo:
            return self.memo[key]
        if key in self.stack or len(self.stack) > 6:
            return _or(arg_taint)
        self.stack.append(key)
        saved_ctx, self.ctx = self.ctx, []
        st = State()
        st.types.update(self.field_types)
        st.known.update(self.const_fields)
        st.known.update(m.params)
        for fname, val in self.const_fields.items():
            st.consts.setdefault(fname, val)
        for name, typ, mask in zip(m.params, m.param_types, list(arg_taint) + [0] * len(m.params)):
            if "ServletRequest" in typ:
                st.reqs.add(name)
            if any(a in typ for a in SPRING_SOURCE_ANNOTATIONS):
                mask = ALL
                self.saw_request_source = True
            if mask:
                st.taint[name] = mask
        if m._ast is None:
            m._ast = parse_block(m.body)
        ret = [0]
        self.walk(m._ast, st, ret)
        self.ctx = saved_ctx
        self.stack.pop()
        self.memo[key] = ret[0]
        return ret[0]

    def walk(self, stmts: list, st: State, ret: List[int]) -> Optional[str]:
        """Run the statements; returns how the path ended ('return', 'break', 'continue') or None."""
        for s in stmts:
            end = self.exec(s, st, ret)
            if end:
                return end
        return None

    @staticmethod
    def _become(st: State, other: State) -> None:
        st.__dict__.update(other.__dict__)

    def exec(self, s, st: State, ret: List[int]) -> Optional[str]:
        if s is None:                                    # an empty statement, such as the body of  while (it.next() != null);
            return None
        kind = s[0]
        if kind == "simple":
            return self.simple(s[1], st, ret)
        if kind == "block":
            return self.walk(s[1], st, ret)
        if kind == "if":
            cond = const_eval(s[1], st.consts, self.props)
            if cond is True:
                return self.exec(s[2], st, ret) if s[2] else None
            if cond is False:
                return self.exec(s[3], st, ret) if s[3] else None
            self.expr_effects(s[1], st)
            a, b = st.copy(), st.copy()
            ea = self.exec(s[2], a, ret) if s[2] else None
            eb = self.exec(s[3], b, ret) if s[3] else None
            live = [x for x, e in ((a, ea), (b, eb)) if e is None]
            if not live:
                self._become(st, a.merge([b]))
                return ea
            self._become(st, live[0].merge(live[1:]))
            return None
        if kind in ("loop", "foreach"):
            body = s[3] if kind == "foreach" else s[2]
            st.consts.clear()
            if kind == "foreach":
                mask = self.expr_taint(s[2], st)
                st.known.add(s[1])
                if mask:
                    st.taint[s[1]] = mask
                else:
                    st.taint.pop(s[1], None)
            else:
                self.simple(s[1], st, ret, header=True)
            frame = {"states": []}
            self.ctx.append(frame)
            for _ in range(2):                                        # twice: a value assigned late is used early next time
                body_state = st.copy()
                self.exec(body, body_state, ret)
                self._become(st, st.merge([body_state] + frame["states"]))
                st.consts.clear()
            self.ctx.pop()
            return None
        if kind == "switch":
            return self.switch(s, st, ret)
        if kind == "try":
            _, res, body, catches, fin = s
            if res:
                self.simple(res, st, ret, header=True)
            t = st.copy()
            et = self.exec(body, t, ret)
            outs = [t]
            for c in catches:
                cs = st.merge([t])
                self.exec(c, cs, ret)
                outs.append(cs)
            self._become(st, outs[0].merge(outs[1:]))
            if fin:
                self.exec(fin, st, ret)
            return et if not catches else None
        return None

    def switch(self, s, st: State, ret) -> Optional[str]:
        sel = const_eval(s[1], st.consts, self.props)
        cases = s[2]
        if sel is not None:
            start, default = None, None
            for idx, (labels, _) in enumerate(cases):
                for lab in labels:
                    if lab is None:
                        default = idx
                    elif const_eval(lab, st.consts, self.props) == sel:
                        start = idx
                        break
                if start is not None:
                    break
            if start is None:
                start = default
            if start is None:
                return None
            for _, body in cases[start:]:
                end = self.walk(body, st, ret)
                if end == "break":
                    return None
                if end:
                    return end
            return None
        frame = {"states": []}
        self.ctx.append(frame)
        outs = []
        for idx in range(len(cases)):
            cs = st.copy()
            for _, body in cases[idx:]:
                if self.walk(body, cs, ret):
                    break
            outs.append(cs)
        self.ctx.pop()
        self._become(st, st.merge(outs + frame["states"]))
        return None

    # ---- simple statements
    def simple(self, ts: List[Tuple[str, int]], st: State, ret: List[int], header: bool = False) -> Optional[str]:
        if not ts:
            return None
        head = ts[0][0]
        if head in ("break", "continue"):
            if self.ctx:
                self.ctx[-1]["states"].append(st.copy())
            return head
        if head == "return":
            self.check_sinks(ts[1:], st)
            ret[0] |= self.expr_taint(ts[1:], st)
            return "return"
        if head == "throw":
            return "return"
        if head == "assert":
            return None
        for part in (_split_args(ts) if header else [ts]):
            for sub in self._split_semis(part):
                self.assign(sub, st)
        return None

    @staticmethod
    def _split_semis(ts):
        out, cur = [], []
        for t in ts:
            if t[0] == ";":
                out.append(cur)
                cur = []
            else:
                cur.append(t)
        out.append(cur)
        return [c for c in out if c]

    def assign(self, ts: List[Tuple[str, int]], st: State) -> None:
        self.check_sinks(ts, st)
        eq, depth = None, 0
        for k, tok in enumerate(ts):
            t = tok[0]
            if t in "([{":
                depth += 1
            elif t in ")]}":
                depth -= 1
            elif depth == 0 and t in ("=", "+=", "-=", "*=", "/=", "|=", "&=", "^=", "%=") and k > 0:
                prev = ts[k - 1][0]
                nxt = ts[k + 1][0] if k + 1 < len(ts) else ""
                if t == "=" and (prev in ("!", "=") or nxt == "="):
                    break                                # a comparison (== or !=), not an assignment
                eq = k
                break
        if eq is None:
            if any(t[0] == "(" for t in ts) and ts[0][0] not in ("super", "this"):
                self.expr_taint(ts, st)               # a call statement: follow it so sinks inside the callee see the arguments
            self.expr_effects(ts, st)
            return
        lhs, op, rhs = ts[:eq], ts[eq][0], ts[eq + 1:]
        if op == "=":                                # the tokenizer splits  x += v  into  x + = v : keep the compound meaning
            cut = eq
            while cut > 1 and ts[cut - 1][0] in ("+", "-", "*", "/", "%", "&", "|", "^", "<", ">"):
                cut -= 1
            if cut < eq:
                lhs, op = ts[:cut], "".join(a[0] for a in ts[cut:eq]) + "="
        idents = [a[0] for a in lhs if re.match(r"[A-Za-z_$]", a[0])]
        if not idents:
            return
        c_array_decl = len(lhs) >= 4 and lhs[-1][0] == "]" and lhs[-2][0] == "[" and re.match(r"[A-Za-z_$]", lhs[-3][0])
        if c_array_decl:                             # the C-style declaration  String names[] = v
            lhs = lhs[:-2]
        indexed = lhs[-1][0] == "]"                  # arr[i] = v  (but not the declaration  String[] arr = v)
        var = idents[0] if indexed else lhs[-1][0] if re.match(r"[A-Za-z_$]", lhs[-1][0]) else idents[-1]
        mask = self.expr_taint(rhs, st)
        rtxt = [a[0] for a in rhs]
        field_store = len(lhs) >= 3 and lhs[-2][0] == "." and all(
            (tok[0] == ".") == (k % 2 == 1) for k, tok in enumerate(lhs))         # obj.f = v / a.b.f = v, not  a.b.Type x = v
        if field_store and re.match(r"[A-Za-z_$]", lhs[0][0]) and lhs[0][0] != "this" and mask:
            st.taint[lhs[0][0]] = st.taint.get(lhs[0][0], 0) | mask   # obj.field = v: the object now carries v
        if op == "=" and not indexed:
            st.known.add(var)
            st.lists.pop(var, None)
            st.maps.pop(var, None)
            new = self._new_type(rhs)
            if new in ("ArrayList", "LinkedList", "Vector", "CopyOnWriteArrayList", "Stack"):
                st.lists[var] = []
            elif new in ("HashMap", "Hashtable", "LinkedHashMap", "TreeMap", "ConcurrentHashMap", "Properties"):
                st.maps[var] = {}
            if mask:
                st.taint[var] = mask
            else:
                st.taint.pop(var, None)
            val = const_eval(rhs, st.consts, self.props)
            if val is not None:
                st.consts[var] = val
            else:
                st.consts.pop(var, None)
            if "getWriter" in rtxt or "getOutputStream" in rtxt:
                st.writers.add(var)
            if "getSession" in rtxt:
                st.sessions.add(var)
            if new == "Cookie":
                st.cookies[var] = False
            declared = lhs[-2][0] if len(lhs) >= 2 and re.match(r"[A-Za-z_$]", lhs[-2][0]) else None
            if declared and declared not in ("var",):
                st.types[var] = declared
            elif new:
                st.types[var] = new
        else:
            if mask:
                st.taint[var] = st.taint.get(var, 0) | mask
            if op != "=":
                st.consts.pop(var, None)
        self.expr_effects(rhs, st)

    @staticmethod
    def _new_type(rhs) -> Optional[str]:
        if rhs and rhs[0][0] == "new":
            j, last = 1, None
            while j < len(rhs) and (re.match(r"[A-Za-z_$]", rhs[j][0]) or rhs[j][0] == "."):
                if rhs[j][0] != ".":
                    last = rhs[j][0]
                j += 1
            return last
        return None

    def expr_effects(self, ts: List[Tuple[str, int]], st: State) -> None:
        """Calls that change a variable: list.add, map.put, sb.append, cookie.setSecure."""
        for i in range(len(ts)):
            t = ts[i][0]
            if re.match(r"[A-Za-z_$]", t) and i + 3 < len(ts) and ts[i + 1][0] == "." and ts[i + 3][0] == "(" and (i == 0 or ts[i - 1][0] != "."):
                close = _match(ts, i + 3, "(", ")")
                self.apply_call(t, ts[i + 2][0], _split_args(ts[i + 4:close]), st)

    def apply_call(self, var: str, name: str, args, st: State) -> None:
        taints = [self.expr_taint(a, st) for a in args]
        if name == "setSecure" and var in st.cookies and args:
            st.cookies[var] = const_eval(args[0], st.consts, self.props) is not False
            return
        if var in st.lists:
            lst = st.lists[var]
            if name == "add" and len(args) == 1:
                lst.append(taints[0])
            elif name == "add" and len(args) == 2:
                idx = const_eval(args[0], st.consts, self.props)
                lst.insert(idx if isinstance(idx, int) and 0 <= idx <= len(lst) else len(lst), taints[1])
            elif name == "addAll":
                lst.append(_or(taints))
            elif name == "remove" and args:
                idx = const_eval(args[0], st.consts, self.props)
                if isinstance(idx, int) and not isinstance(idx, bool) and 0 <= idx < len(lst):
                    lst.pop(idx)
            elif name == "set" and len(args) == 2:
                idx = const_eval(args[0], st.consts, self.props)
                if isinstance(idx, int) and 0 <= idx < len(lst):
                    lst[idx] = taints[1]
            elif name == "clear":
                lst.clear()
            return
        if var in st.maps:
            mp = st.maps[var]
            if name in ("put", "putIfAbsent", "setProperty") and len(args) == 2:
                key = const_eval(args[0], st.consts, self.props)
                mp[key if key is not None else "*"] = taints[1]
            elif name == "putAll":
                mp["*"] = _or(taints)
            elif name in ("load", "loadFromXML"):
                mp["*"] = mp.get("*", 0) | _or(taints) | UNK     # read from a stream: unknown content
            elif name == "remove" and args:
                mp.pop(const_eval(args[0], st.consts, self.props), None)
            elif name == "clear":
                mp.clear()
            return
        if name in MUTATORS and _or(taints):
            st.taint[var] = st.taint.get(var, 0) | _or(taints)

    # ---- taint of expressions
    def expr_taint(self, ts: List[Tuple[str, int]], st: State) -> int:
        if not ts:
            return 0
        q = self._top_level(ts, "?")
        if q is not None:
            depth, colon, nested = 0, None, 0
            for k in range(q + 1, len(ts)):
                t = ts[k][0]
                if t in "([{":
                    depth += 1
                elif t in ")]}":
                    depth -= 1
                elif depth == 0 and t == "?":
                    nested += 1
                elif depth == 0 and t == ":":
                    if nested == 0:
                        colon = k
                        break
                    nested -= 1
            if colon is not None:
                cond = const_eval(ts[:q], st.consts, self.props)
                a, b = ts[q + 1:colon], ts[colon + 1:]
                if cond is True:
                    return self.expr_taint(a, st)
                if cond is False:
                    return self.expr_taint(b, st)
                return self.expr_taint(a, st) | self.expr_taint(b, st)
        result, i = 0, 0
        while i < len(ts):
            mask, i = self.primary(ts, i, st)
            result |= mask
        return result

    @staticmethod
    def _top_level(ts, sym) -> Optional[int]:
        depth = 0
        for k, tok in enumerate(ts):
            t = tok[0]
            if t in "([{":
                depth += 1
            elif t in ")]}":
                depth -= 1
            elif depth == 0 and t == sym and not (k > 0 and ts[k - 1][0] == "<") and not (k + 1 < len(ts) and ts[k + 1][0] in (">", ",")):
                return k
        return None

    def primary(self, ts, i: int, st: State) -> Tuple[int, int]:
        t = ts[i][0]
        n = len(ts)
        if t == "(":
            close = _match(ts, i, "(", ")")
            inner = ts[i + 1:close]
            if len(inner) >= 4 and inner[0][0] == "new" and inner[-1][0] == ")" and _match(inner, 2, "(", ")") == len(inner) - 1 \
                    and inner[1][0][:1].isupper():
                return self.postfix(ts, close + 1, st, self.expr_taint(inner, st), inner[1][0], inner[1][0])
            return self.postfix(ts, close + 1, st, self.expr_taint(inner, st), None, "")
        if t == "new":
            j = i + 1
            new_type = None
            while j < n and (re.match(r"[A-Za-z_$]", ts[j][0]) or ts[j][0] in (".", "<", ">", "?", ",", "&")):
                if new_type is None and re.match(r"[A-Za-z_$]", ts[j][0]) and (j + 1 >= n or ts[j + 1][0] != "."):
                    new_type = ts[j][0]                       # (new Helper()).sink(x): the class whose method is called
                j += 1
            mask = 0
            if j < n and ts[j][0] == "(":
                close = _match(ts, j, "(", ")")
                mask = _or(self.expr_taint(a, st) for a in _split_args(ts[j + 1:close]))
                j = close + 1
                if j < n and ts[j][0] == "{":
                    j = _match(ts, j, "{", "}") + 1
                elif new_type and new_type[:1].isupper():
                    return self.postfix(ts, j, st, mask, new_type, new_type)
            elif j < n and ts[j][0] == "[":
                while j < n and ts[j][0] == "[":
                    j = _match(ts, j, "[", "]") + 1
                if j < n and ts[j][0] == "{":
                    close = _match(ts, j, "{", "}")
                    mask = self.expr_taint(ts[j + 1:close], st)
                    j = close + 1
            return self.postfix(ts, j, st, mask, None, "")
        if t == "{":
            close = _match(ts, i, "{", "}")
            return self.expr_taint(ts[i + 1:close], st), close + 1
        if re.match(r"[A-Za-z_$]", t):
            if i + 1 < n and ts[i + 1][0] == "(":
                close = _match(ts, i + 1, "(", ")")
                mask = self.invoke(None, t, _split_args(ts[i + 2:close]), st, 0, "")
                return self.postfix(ts, close + 1, st, mask, None, "")
            return self.postfix(ts, i + 1, st, st.tainted(t), t, t)
        return 0, i + 1

    def postfix(self, ts, i: int, st: State, mask: int, root: Optional[str], last: str) -> Tuple[int, int]:
        """Follow ``.name``, ``.call(args)`` and ``[index]`` after a primary."""
        n = len(ts)
        first = root
        while i < n:
            t = ts[i][0]
            if t == "." and i + 1 < n and re.match(r"[A-Za-z_$]", ts[i + 1][0]):
                name = ts[i + 1][0]
                if i + 2 < n and ts[i + 2][0] == "(":
                    close = _match(ts, i + 2, "(", ")")
                    mask = self.invoke(first, name, _split_args(ts[i + 3:close]), st, mask, last, qualified=True)
                    first, last, i = None, name, close + 1
                else:
                    if first == "this":
                        mask = st.tainted(name)                    # this.field
                    elif first and first[:1].isupper() and first not in st.known and first not in st.taint and not name.isupper():
                        mask |= UNK                                # Other.staticField: set somewhere else
                    last, first, i = name, None, i + 2
            elif t == "[":
                i = _match(ts, i, "[", "]") + 1
            else:
                break
        return mask, i

    def invoke(self, receiver: Optional[str], name: str, args, st: State, recv_taint: int, recv_name: str, qualified: bool = False) -> int:
        """Danger kinds of the value a method call returns."""
        arg_taint = [self.expr_taint(a, st) for a in args]
        if qualified and name in SOURCE_METHODS and (receiver in REQUEST_NAMES or receiver in st.reqs or recv_name in REQUEST_NAMES
                                                      or recv_name in st.reqs):
            self.saw_request_source = True
            return ALL
        if qualified and recv_name in NUMERIC_CLASSES and name in ("valueOf", "parseInt", "parseLong", "parseDouble", "toString", "parseBoolean"):
            return 0
        if receiver in st.lists and name in ("get", "remove", "getFirst", "getLast", "pop", "peek", "poll", "elementAt"):
            lst = st.lists[receiver]
            idx = const_eval(args[0], st.consts, self.props) if args else None
            if name == "get" and isinstance(idx, int) and 0 <= idx < len(lst):
                return lst[idx]
            if name in ("getFirst", "peek", "poll") and lst:
                return lst[0]
            return _or(lst)
        if receiver in st.maps and name in ("get", "getProperty", "remove", "getOrDefault"):
            mp = st.maps[receiver]
            key = const_eval(args[0], st.consts, self.props) if args else None
            if key is not None:
                if key in mp:
                    return mp[key]
                if "*" in mp:
                    return mp["*"]
                return arg_taint[1] if name == "getOrDefault" and len(args) > 1 else 0
            return _or(mp.values())
        rtype = st.types.get(receiver) if receiver else None
        if receiver and not rtype and receiver[:1].isupper():
            rtype = receiver                                  # static call: Utils.helper(x)
        skip_local = qualified and receiver is not None and (receiver in ("response", "out", "writer", "session", "statement", "connection")
                                                           or (rtype is not None and rtype not in self.local_classes))
        if name in self.by_name and not skip_local:
            cands = [m for m in self.by_name[name] if len(m.params) == len(args)]
            if cands:
                return _or(self.call(m, arg_taint) for m in cands)
        if self.index is not None and rtype and name not in SOURCE_METHODS and self.index.depth < 4:
            cands = self.index.candidates(rtype, name, len(args), self.path)
            if cands:
                self.index.depth += 1
                try:
                    out = 0
                    for an, m in cands:
                        an.quiet += 1
                        try:
                            got = an.call(m, arg_taint)
                        finally:
                            an.quiet -= 1
                        if (got & ALL) and not (_or(arg_taint) & ALL):
                            self.saw_request_source = True          # a helper in another file reads the request
                        out |= got
                    return out
                finally:
                    self.index.depth -= 1
        clear = _clear_mask(name)
        unknown = 0 if (name in PURE_CALLS or clear or (rtype in ("String", "StringBuilder", "StringBuffer"))) else UNK
        return (recv_taint | _or(arg_taint) | unknown) & ~(clear | clear << UNK_SHIFT)

    # ---- sinks
    def check_sinks(self, ts: List[Tuple[str, int]], st: State) -> None:
        n = len(ts)
        low = self.low
        for i, (t, line) in enumerate(ts):
            if not re.match(r"[A-Za-z_$]", t) or i + 1 >= n or ts[i + 1][0] != "(":
                continue
            prev = ts[i - 1][0] if i else ""
            close = _match(ts, i + 1, "(", ")")
            args = _split_args(ts[i + 2:close])
            is_ctor = self._is_new(ts, i)
            recv = self._receiver(ts, i) if prev == "." else ""
            chain = self._chain_text(ts, i) if prev == "." else ""

            def danger(kind: int, idx: Optional[int] = None) -> bool:
                if idx is None:
                    mask = _or(self.expr_taint(a, st) for a in args)
                elif idx < len(args):
                    mask = self.expr_taint(args[idx], st)
                else:
                    return False
                if self.recording and not self.quiet:
                    self.kind_eval[(line, kind)] = self.kind_eval.get((line, kind), 0) | mask
                return bool(mask & kind)

            if t in SQL_SINKS and not is_ctor and prev == "." and ("sql" in low or "jdbc" in low or "hibernate" in low or "entitymanager" in low):
                if danger(SQL, None if t == "batchUpdate" else 0):
                    self.emit(line, "JAVA_SQL_INJECTION")
            elif (t == "exec" and prev == "." and danger(CMD)) or (t == "ProcessBuilder" and is_ctor and danger(CMD)) or \
                    (t == "command" and prev == "." and "processbuilder" in low and danger(CMD)):
                self.emit(line, "JAVA_COMMAND_EXEC")
            elif t in WRITER_SINKS and prev == "." and ("getWriter" in chain or "getOutputStream" in chain or recv in st.writers) and danger(XSS):
                self.emit(line, "JAVA_XSS_RAW_HTML")
            elif (is_ctor and t in FILE_CTORS and danger(PATH)) or (prev == "." and ((recv == "Paths" and t == "get") or (recv == "Path" and t == "of")
                                                                                 or recv == "Files") and danger(PATH)):
                if "getcanonicalpath" not in low or not re.search(r"getCanonicalPath\s*\(\s*\)\s*\.\s*startsWith", self.text):
                    self.emit(line, "JAVA_PATH_TRAVERSAL")
            elif ((is_ctor and t in ("URL", "HttpGet", "HttpPost", "HttpPut")) or (prev == "." and t in ("create", "newBuilder", "connect", "getForObject", "getForEntity", "postForObject", "exchange"))) and (
                ("url" in chain.lower() or recv in ("URI", "HttpRequest", "Jsoup", "restTemplate", "webClient") or t in ("URL", "HttpGet", "HttpPost", "HttpPut")) and danger(SSRF)
            ):
                arg0_txt = " ".join(tok[0] for tok in (args[0] if args else ()))
                is_fixed_ssrf = bool(re.match(r'^"https?://[A-Za-z0-9.-]+(?::\d+)?/', arg0_txt))
                if not is_fixed_ssrf and not re.search(
                    r"isLoopbackAddress|isSiteLocalAddress|ALLOWED_HOSTS|allowedHosts|isSafeUrl|validateUrl|isValidHost|isAllowedHost|\.getHost\s*\(\s*\)\s*\.equals",
                    self.text,
                ):
                    self.emit(line, "JAVA_SSRF_URL")
            elif prev == "." and t in ("openConnection", "openStream") and recv and (st.tainted(recv) & SSRF):
                if not re.search(
                    r"isLoopbackAddress|isSiteLocalAddress|ALLOWED_HOSTS|allowedHosts|isSafeUrl|validateUrl|isValidHost|isAllowedHost|\.getHost\s*\(\s*\)\s*\.equals",
                    self.text,
                ):
                    self.emit(line, "JAVA_SSRF_URL")
            elif prev == "." and t == "sendRedirect" and danger(REDIR, 0):
                arg0_txt = " ".join(tok[0] for tok in (args[0] if args else ()))
                is_rel_redir = bool(
                    re.match(r'^"/[A-Za-z0-9_.\-]+', arg0_txt)
                    or ("getContextPath" in arg0_txt and '"/' in arg0_txt)
                )
                if not is_rel_redir and not re.search(r'startsWith\(\s*"/"|isValidRedirect|isSafeRedirect|ALLOWED_HOSTS|allowlist', self.text):
                    self.emit(line, "JAVA_OPEN_REDIRECT")
            elif t == "search" and prev == "." and ("ldap" in low or "dircontext" in low) and (danger(LDAP, 0) or danger(LDAP, 1)):
                self.emit(line, "JAVA_LDAP_INJECTION")
            elif t in ("evaluate", "compile", "selectNodes", "selectSingleNode") and prev == "." and "xpath" in low and danger(XPATH, 0):
                self.emit(line, "JAVA_XPATH_INJECTION")
            elif t in ("setAttribute", "putValue") and prev == "." and ("getSession" in chain or recv in st.sessions) and danger(TRUST):
                self.emit(line, "JAVA_TRUST_BOUNDARY")
            elif t == "addCookie" and prev == ".":
                arg = args[0] if args else []
                names = [a[0] for a in arg if re.match(r"[A-Za-z_$]", a[0])]
                if len(arg) == 1 and names and names[0] in st.cookies:
                    if not st.cookies[names[0]]:
                        self.emit(line, "JAVA_INSECURE_COOKIE")
                elif any(a[0] == "new" for a in arg):
                    self.emit(line, "JAVA_INSECURE_COOKIE")
            elif t == "random" and prev == "." and recv == "Math" and self.sensitive:
                self.emit(line, "JAVA_INSECURE_RANDOMNESS")
            elif t == "Random" and is_ctor and self.sensitive:
                self.emit(line, "JAVA_INSECURE_RANDOMNESS")
            elif t == "getInstance" and prev == "." and recv in ("MessageDigest", "Cipher") and args:
                alg = const_eval(args[0], st.consts, self.props)
                if isinstance(alg, str):
                    if recv == "MessageDigest" and alg.strip().upper() in WEAK_HASH:
                        self.emit(line, "JAVA_WEAK_CRYPTO")
                    elif recv == "Cipher" and self._weak_cipher(alg):
                        self.emit(line, "JAVA_WEAK_CIPHER")

    @staticmethod
    def _weak_cipher(alg: str) -> bool:
        parts = alg.strip().upper().split("/")
        if parts[0] in WEAK_CIPHER:
            return True
        if len(parts) >= 2 and parts[1] == "ECB":
            return True
        return len(parts) == 1 and parts[0] == "AES"                  # no mode given: the JDK default is ECB

    @staticmethod
    def _is_new(ts, i: int) -> bool:
        j = i - 1
        while j >= 1 and ts[j][0] == "." and re.match(r"[A-Za-z_$]", ts[j - 1][0]):
            j -= 2
        return j >= 0 and ts[j][0] == "new"

    @staticmethod
    def _receiver(ts, i: int) -> str:
        """The identifier directly before ``.name(``: ``Paths`` in ``Paths.get(``, ``statement`` in ``statement.executeQuery(``."""
        if i >= 2 and ts[i - 1][0] == ".":
            if re.match(r"[A-Za-z_$]", ts[i - 2][0]):
                return ts[i - 2][0]
            if ts[i - 2][0] == ")":
                depth = 0
                for j in range(i - 2, -1, -1):
                    if ts[j][0] == ")":
                        depth += 1
                    elif ts[j][0] == "(":
                        depth -= 1
                        if depth == 0:
                            return ts[j - 1][0] if j else ""
        return ""

    @staticmethod
    def _chain_text(ts, i: int) -> str:
        """Names of the calls made on the same expression before ``ts[i]``, e.g. ``response getWriter`` for response.getWriter().println(."""
        out, j, depth = [], i - 1, 0
        while j >= 0:
            t = ts[j][0]
            if t == ")":
                depth += 1
            elif t == "(":
                depth -= 1
            elif depth == 0 and t != "." and not re.match(r"[A-Za-z_$]", t):
                break
            if re.match(r"[A-Za-z_$]", t):
                out.append(t)
            j -= 1
        return " ".join(out)


def load_properties(files: Iterable[Tuple[str, str]]) -> Dict[str, str]:
    """key=value pairs of every .properties file (later files win); used to resolve ``props.getProperty("hashAlg1", ...)``."""
    props: Dict[str, str] = {}
    for _, text in files:
        for line in text.splitlines():
            line = line.strip()
            if not line or line[0] in "#!" or "=" not in line:
                continue
            k, v = line.split("=", 1)
            props[k.strip()] = v.strip()
    return props


def analyze(text: str, props: Optional[Dict[str, str]] = None, index: Optional[RepoIndex] = None,
            path: Optional[str] = None) -> Tuple[List[Tuple[int, str]], bool]:
    """([(line, rule_id)], saw_request_source). Never raises: a parse problem simply yields no findings."""
    hits, saw, _ = analyze_with_safety(text, props, index, path)
    return hits, saw


def analyze_with_safety(text: str, props: Optional[Dict[str, str]] = None, index: Optional[RepoIndex] = None,
                        path: Optional[str] = None) -> Tuple[List[Tuple[int, str]], bool, Dict[str, Set[int]]]:
    """Like ``analyze``, plus the sink lines proven safe per rule (see Analyzer.safe_sinks)."""
    try:
        same = index is not None and path in index.texts and index.texts[path] == text       # a fix may have changed the file since indexing
        a = index.analyzer(path) if same else Analyzer(text, props, index, path)
        return a.run(), a.saw_request_source, a.safe_sinks()
    except RecursionError:
        return [], False, {}
