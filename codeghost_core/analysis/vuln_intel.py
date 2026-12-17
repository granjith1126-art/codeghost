"""Milestone 4: Complete multi-language vulnerability intelligence checks.

Supplements ``py_security.py``, ``langrules.py``, ``langrules_ext.py``, and ``taint.py``
with context-sensitive, false-positive-guarded rules across:
- Injection: NoSQLi, LDAP, XPath, SSTI / SpEL / OGNL.
- Web: CSRF disablement, dynamic CORS origin reflection, HTTP request smuggling cues, Open Redirect.
- Auth / Authz: Unverified JWT decode (JS/Java/Go), weak password hashes, heuristic IDOR/missing authz.
- Config / Crypto / XXE / ReDoS / TOCTOU / Log Injection.
"""

from __future__ import annotations

import re
from typing import Callable, Iterable, List, Optional, Sequence, Set, Tuple

from codeghost_core.analysis.provenance import REQUEST_INPUT_RE, prepare_text

Emit = Callable[..., None]

# ---------------------------------------------------------------------------
# Compiled detection & FP-guard patterns
# ---------------------------------------------------------------------------

_NOSQL_CALL_RE = re.compile(
    r"""\b(?:\w+\.)?(?:find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|deleteOne|aggregate)\s*\(""",
)
_NOSQL_DANGEROUS_OP_RE = re.compile(r"""['"]\$(?:where|function|accumulator)['"]|\$where\s*:|\bJSON\.parse\s*\(\s*(?:req|request)\b""")
_NOSQL_SAFE_GUARD_RE = re.compile(r"\b(?:sanitizeFilter|mongoSanitize|String\s*\(|typeof\s+\w+\s*===?\s*['\"]string['\"])\b")

_LDAP_CALL_RE = re.compile(
    r"""\b(?:ldap\w*\.(?:search_s|search|search_ext|search_st)|ctx\.search|dirContext\.search|client\.search)\s*\(([^;\n]{0,220})"""
)
_LDAP_ESCAPE_RE = re.compile(r"\b(?:escape_filter_chars|escape_dn_chars|FilterEncoder|LdapEncoder|escapeLDAPSearchFilter)\b")

_XPATH_CALL_RE = re.compile(
    r"""\b(?:etree\.XPath|xpath\.(?:compile|evaluate|select)|XPathExpression\b|document\.evaluate)\s*\(([^;\n]{0,220})"""
)

_SSTI_RE = re.compile(
    r"""\b(?:jinja2\.Template|Template|mako\.template\.Template|ejs\.render|pug\.render|pug\.compile|handlebars\.compile|parseExpression|Ognl\.getValue|Velocity\.evaluate)\s*\(([^;\n]{0,220})"""
)

_CSRF_EXEMPT_RE = re.compile(r"^\s*@csrf_exempt\b", re.M)
_CSRF_SPRING_DISABLE_RE = re.compile(r"\.csrf\s*\(\s*\)\s*\.disable\s*\(|csrf\s*\(\s*\w+\s*->\s*\w+\.disable\s*\(\s*\)|AbstractHttpConfigurer::disable")
_CORS_ORIGIN_REFLECT_RE = re.compile(
    r"""Access-Control-Allow-Origin['"]\s*[,:=]\s*(?:req\.(?:headers\.?|header|get)\s*\(?['"]?origin|request\.(?:headers\.?|META|getHeader|get)\s*\(?['"]?(?:Origin|HTTP_ORIGIN))""",
    re.I,
)
_CORS_ALLOWLIST_RE = re.compile(r"\b(?:ALLOWED_ORIGINS|allowedOrigins|whitelist|allowlist|origins\.includes)\b", re.I)

_HTTP_SMUGGLE_RE = re.compile(r"\binsecureHTTPParser\s*:\s*true\b")

_OPEN_REDIRECT_RE = re.compile(
    r"""\b(?:res\.redirect|response\.sendRedirect|http\.Redirect|flask\.redirect|redirect)\s*\(([^)\n]{1,180})\)"""
)
_REDIRECT_SAFE_RE = re.compile(r"""\b(?:url_for|is_safe_url|url_has_allowed_host_and_scheme|startsWith\s*\(\s*['"]/['"]|ALLOWED_HOSTS|ALLOWLIST)\b|\.test\s*\([^)]+\)\s*\?""")

_JWT_JS_DECODE_RE = re.compile(r"\b(?:jwt|jsonwebtoken)\.decode\s*\(")
_JWT_JAVA_UNSIGNED_RE = re.compile(r"\.parseClaimsJwt\s*\(")
_JWT_GO_UNVERIFIED_RE = re.compile(r"\bjwt\.ParseUnverified\s*\(")

_WEAK_PW_HASH_RE = re.compile(
    r"""\b(?:md5|sha1|sha256|MessageDigest\.getInstance\s*\(\s*['"](?:MD5|SHA-1|SHA-256)['"]|crypto\.createHash\s*\(\s*['"](?:md5|sha1|sha256)['"]\s*\))\b""",
    re.I,
)
_PW_CONTEXT_RE = re.compile(r"\b(?:passw\w*|passwd|pwd|secret|credential)\b", re.I)
_PW_STRONG_HASHER_RE = re.compile(r"\b(?:bcrypt|argon2|scrypt|pbkdf2|PasswordEncoder|BCryptPasswordEncoder|generate_password_hash)\b", re.I)

_INSECURE_COOKIE_JS_RE = re.compile(
    r"""(?:res\.cookie\s*\([^;]{0,220}|express[-_]?session\s*\([^;]{0,260})(?:httpOnly\s*:\s*false|secure\s*:\s*false)""",
    re.S,
)
_INSECURE_COOKIE_GO_RE = re.compile(
    r"""http\.Cookie\s*\{[^}]{0,220}(?:HttpOnly\s*:\s*false|Secure\s*:\s*false)""",
    re.S,
)

_WEAK_CRYPTO_RE = re.compile(
    r"""\bCipher\.getInstance\s*\(\s*['"](?:AES|AES/ECB[^'"]*|DES[^'"]*|RC4|ARCFOUR|Blowfish)['"]|CryptoJS\.mode\.ECB|\bMODE_ECB\b|\bDES\.new\s*\(|\bARC4\.new\s*\(""",
)
_TLS_OFF_MULTI_RE = re.compile(
    r"""\brejectUnauthorized\s*:\s*false\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]0['"]|\bInsecureSkipVerify\s*:\s*true\b"""
)

_XXE_JAVA_FACTORY_RE = re.compile(
    r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|SchemaFactory|TransformerFactory)\.new(?:Instance|Factory)\s*\("
)
_XXE_JAVA_SINK_RE = re.compile(
    r"\b(?:\w+\.(?:newDocumentBuilder|newSAXParser|createXMLStreamReader|createXMLEventReader)|XMLReaderFactory\.createXMLReader|new\s+(?:SAXBuilder|SAXReader)\s*\()"
)
_XXE_JAVA_SAFE_RE = re.compile(
    r"disallow-doctype-decl|FEATURE_SECURE_PROCESSING|ACCESS_EXTERNAL_DTD|IS_SUPPORTING_EXTERNAL_ENTITIES|SUPPORT_DTD\s*,\s*false|external-general-entities"
)
_XXE_PY_NODE_RE = re.compile(r"\bXMLParser\s*\([^)]*resolve_entities\s*=\s*True|\bparseXml\s*\([^)]*noent\s*:\s*true")
_XXE_PY_STDLIB_RE = re.compile(
    r"\b(?:ET|ElementTree|minidom|pulldom|sax|lxml\.etree|etree)\.(?:parse|fromstring|parseString|XMLParser|iterparse)\s*\(([^;\n]{1,180})"
)
_SSRF_MULTI_RE = re.compile(
    r"""\b(?:fetch|axios\.(?:get|post|put|request)|got|http\.(?:Get|Post|NewRequest|get)|https\.get|new\s+URL|restTemplate\.(?:getForObject|getForEntity|exchange))\s*\(([^;\n]{1,200})"""
)
_SSRF_SAFE_RE = re.compile(r"\b(?:ALLOWED_HOSTS|ALLOWED_DOMAINS|allowedHosts|allowlist|whitelist|urlparse|new\s+URL\([^)]+\)\.host)\b")
_PATH_MULTI_RE = re.compile(
    r"""\b(?:fs\.(?:readFile|readFileSync|createReadStream|writeFileSync)|res\.(?:sendFile|download)|os\.(?:Open|ReadFile|Create)|ioutil\.ReadFile|Files\.(?:readAllBytes|readString|newInputStream)|new\s+FileInputStream)\s*\(([^;\n]{1,200})"""
)
_PATH_SAFE_RE = re.compile(r"\b(?:path\.basename|filepath\.Base|HasPrefix|startsWith|is_relative_to|commonpath|FilenameUtils\.getName|ALLOWED_FILES)\b")

_REDOS_NESTED_QUANT_RE = re.compile(
    r"""(?:re\.compile|new\s+RegExp|Pattern\.compile|regexp\.Compile)\s*\(\s*r?['"`][^'"`\n]*\([^)]*[+*][^)]*\)[+*?]"""
)

_TOCTOU_MKTEMP_RE = re.compile(r"\btempfile\.mktemp\s*\(")
_TOCTOU_EXISTS_RE = re.compile(r"\bos\.path\.exists\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*\)")

_LOG_SINK_RE = re.compile(r"\b(?:logger\.\w+|logging\.\w+|console\.(?:log|info|warn|error)|log\.(?:Printf|Println|Info|Warn|Error))\s*\(([^;\n]{1,220})\)")
_LOG_SANITIZER_RE = re.compile(r"""re\.sub|\\r|\\n|sanitizeLog|replaceAll\s*\(\s*['"][\r\n]+['"]""")

_IDOR_ROUTE_RE = re.compile(r"""@(?:app|router)\.(?:get|put|patch|delete)\s*\(\s*['"][^'"]*\{(?:id|user_id|account_id|order_id)\}|app\.(?:get|put|patch|delete)\s*\(\s*['"][^'"]*:(?:id|userId|accountId)""")
_AUTH_HINT_RE = re.compile(r"\b(?:Depends|login_required|current_user|session\.user|req\.user|PreAuthorize|authenticate|requireAuth)\b")

_DYNAMIC_EXPR_RE = re.compile(r"""\+|%s|\{[^}]+\}|\$\{""")
_PURE_STR_ARG_RE = re.compile(r"""^\s*(?:['"][^'"${}%]*['"]\s*,\s*)*['"][^'"${}%]*['"]\s*\)?\s*$""")


def check_vulnerability_intelligence(
    rel_path: str,
    file_type: str,
    text: str,
    lines: List[str],
    emit: Emit,
    *,
    existing_errors: Sequence = (),
) -> None:
    """Run context-sensitive Milestone 4 vulnerability rules without duplicating existing lines."""
    already = {(getattr(e, "rule_id", ""), getattr(e, "line", 0)) for e in existing_errors}

    def send(rule: str, severity: str, category: str, message: str, line: int) -> None:
        if (rule, line) not in already:
            already.add((rule, line))
            emit(rule, severity, category, message, line)

    prep = prepare_text(text, file_type)
    code = prep.code

    def _ln(offset: int) -> int:
        return prep.line_of(offset)

    # 1. NoSQL Injection
    for m in _NOSQL_DANGEROUS_OP_RE.finditer(code):
        if not _NOSQL_SAFE_GUARD_RE.search(code):
            send("NOSQL_INJECTION", "error", "security",
                 "Dangerous NoSQL query operator ($where/$function) or unvalidated JSON body passed to Mongo query (CWE-943).",
                 _ln(m.start()))
    if file_type in ("javascript", "typescript", "tsx") and not _NOSQL_SAFE_GUARD_RE.search(code):
        for m in _NOSQL_CALL_RE.finditer(code):
            ln = _ln(m.start())
            win = lines[ln - 1] if 1 <= ln <= len(lines) else ""
            if re.search(r"\.(?:find|findOne|findOneAnd\w+|deleteOne|updateOne)\s*\(\s*req\.(?:body|query|params)\s*\)", win):
                send("NOSQL_INJECTION", "error", "security",
                     "Express request object passed directly into NoSQL query filter without schema/type validation (CWE-943).",
                     ln)

    # 2. LDAP & XPath Injection
    if not _LDAP_ESCAPE_RE.search(code):
        for m in _LDAP_CALL_RE.finditer(code):
            args = m.group(1)
            if _DYNAMIC_EXPR_RE.search(args) and not _PURE_STR_ARG_RE.match(args):
                send("LDAP_INJECTION", "error", "security",
                     "Dynamic string construction inside LDAP search filter without LDAP escaping enables LDAP injection (CWE-90).",
                     _ln(m.start()))

    for m in _XPATH_CALL_RE.finditer(code):
        args = m.group(1)
        if _DYNAMIC_EXPR_RE.search(args) and not _PURE_STR_ARG_RE.match(args):
            send("XPATH_INJECTION", "error", "security",
                 "Dynamic XPath query constructed by string concatenation/formatting (CWE-643).",
                 _ln(m.start()))

    # 3. SSTI / Expression Language Injection (SpEL / OGNL / Jinja / EJS / Pug)
    for m in _SSTI_RE.finditer(code):
        args = m.group(1).strip()
        if _PURE_STR_ARG_RE.match(args):
            continue
        if REQUEST_INPUT_RE.search(code) or _DYNAMIC_EXPR_RE.search(args) or re.match(r"^[A-Za-z_]\w*$", args.split(",")[0].strip()):
            ln = _ln(m.start())
            if re.match(r"^['\"][^'\"]+['\"]$", args.split(",")[0].strip()):
                continue
            send("SSTI_EL_INJECTION", "error", "security",
                 "Dynamic template or expression-language evaluation on non-constant input enables Server-Side Template / EL Injection (CWE-1336/917).",
                 ln)

    # 4. CSRF disablement
    if file_type == "python":
        for m in _CSRF_EXEMPT_RE.finditer(code):
            ln = _ln(m.start())
            window = "\n".join(lines[ln - 1:min(len(lines), ln + 8)])
            if "POST" in window or "PUT" in window or "DELETE" in window or "request.POST" in window:
                send("CSRF_PROTECTION_DISABLED", "warning", "security",
                     "@csrf_exempt disables CSRF verification on a state-changing view (CWE-352).",
                     ln)
    elif file_type == "java":
        for m in _CSRF_SPRING_DISABLE_RE.finditer(code):
            send("CSRF_PROTECTION_DISABLED", "warning", "security",
                 "Spring Security CSRF protection is explicitly disabled (CWE-352).",
                 _ln(m.start()))

    # 5. CORS dynamic Origin reflection
    for m in _CORS_ORIGIN_REFLECT_RE.finditer(code):
        if not _CORS_ALLOWLIST_RE.search(code):
            send("CORS_ORIGIN_REFLECTION", "error", "security",
                 "Access-Control-Allow-Origin reflects the incoming Origin header without allowlist validation (CWE-942).",
                 _ln(m.start()))

    # 6. HTTP Request Smuggling & Open Redirect
    for m in _HTTP_SMUGGLE_RE.finditer(code):
        send("HTTP_REQUEST_SMUGGLING", "warning", "security",
             "insecureHTTPParser: true accepts malformed HTTP framing vulnerable to request smuggling (CWE-444).",
             _ln(m.start()))

    if not _REDIRECT_SAFE_RE.search(code):
        for m in _OPEN_REDIRECT_RE.finditer(code):
            arg = m.group(1).strip()
            if _PURE_STR_ARG_RE.match(arg) or re.match(r"^['\"][^'\"]+['\"]$", arg):
                continue
            if REQUEST_INPUT_RE.search(arg) or (REQUEST_INPUT_RE.search(code) and "+" in arg):
                ln = _ln(m.start())
                if ("JS_OPEN_REDIRECT", ln) not in already:
                    send("TAINT_OPEN_REDIRECT", "warning", "security",
                         "HTTP redirect target derives from request input without URL/host allowlist validation (CWE-601).",
                         ln)

    # 7. JWT verification bypasses (JS, Java, Go)
    if file_type in ("javascript", "typescript", "tsx"):
        for m in _JWT_JS_DECODE_RE.finditer(code):
            if "jwt.verify" not in code and "jsonwebtoken.verify" not in code:
                send("JWT_UNVERIFIED_DECODE", "error", "security",
                     "jsonwebtoken.decode() parses JWT payload without verifying its cryptographic signature; use jwt.verify() (CWE-347).",
                     _ln(m.start()))
    elif file_type == "java":
        for m in _JWT_JAVA_UNSIGNED_RE.finditer(code):
            send("JWT_UNVERIFIED_DECODE", "error", "security",
                 "JJWT parseClaimsJwt() accepts unsigned JWTs instead of parseClaimsJws()/parseSignedClaims() (CWE-347).",
                 _ln(m.start()))
    elif file_type == "go":
        for m in _JWT_GO_UNVERIFIED_RE.finditer(code):
            send("JWT_UNVERIFIED_DECODE", "warning", "security",
                 "jwt.ParseUnverified() skips signature verification (CWE-347).",
                 _ln(m.start()))

    # 8. Insecure Password Storage & Weak Crypto / TLS
    if not _PW_STRONG_HASHER_RE.search(code):
        for m in _WEAK_PW_HASH_RE.finditer(code):
            ln = _ln(m.start())
            win = "\n".join(lines[max(0, ln - 3):min(len(lines), ln + 3)])
            if _PW_CONTEXT_RE.search(win):
                send("INSECURE_PASSWORD_HASH", "error", "security",
                     "Fast general-purpose hash used in password/credential context; use argon2, bcrypt, or scrypt (CWE-916).",
                     ln)

    for m in _WEAK_CRYPTO_RE.finditer(code):
        send("WEAK_CRYPTO_CIPHER", "warning", "security",
             "Deprecated cipher or insecure ECB block mode detected (CWE-327). Use AES-GCM or ChaCha20-Poly1305.",
             _ln(m.start()))

    for m in _TLS_OFF_MULTI_RE.finditer(code):
        ln = _ln(m.start())
        if not any((r, ln) in already for r in ("GO_INSECURE_TLS", "PY_TLS_VERIFY_OFF", "JS_TLS_OFF", "TS_TLS_OFF")):
            send("TLS_VERIFICATION_DISABLED", "warning", "security",
                 "TLS certificate verification disabled, permitting MITM attacks (CWE-295).",
                 ln)

    # 9. Insecure Cookies (JS, Go)
    if file_type in ("javascript", "typescript", "tsx"):
        for m in _INSECURE_COOKIE_JS_RE.finditer(code):
            send("INSECURE_COOKIE_FLAGS", "warning", "security",
                 "HTTP cookie configured with httpOnly: false or secure: false (CWE-614/1004).",
                 _ln(m.start()))
    elif file_type == "go":
        for m in _INSECURE_COOKIE_GO_RE.finditer(code):
            send("INSECURE_COOKIE_FLAGS", "warning", "security",
                 "Go http.Cookie configured with HttpOnly: false or Secure: false (CWE-614/1004).",
                 _ln(m.start()))

    # 10. XXE, SSRF, Path Traversal, ReDoS, TOCTOU, Log Injection, Heuristic IDOR
    if file_type == "java" and not _XXE_JAVA_SAFE_RE.search(code):
        for pat in (_XXE_JAVA_FACTORY_RE, _XXE_JAVA_SINK_RE):
            for m in pat.finditer(code):
                ln = _ln(m.start())
                if not any((r, ln) in already for r in ("JAVA_XXE_INJECTION",)):
                    send("XXE_UNPROTECTED_PARSER", "error", "security",
                         "Java XML parser instantiated/used without disabling DOCTYPE and external entities (CWE-611).",
                         ln)
    elif file_type == "python" and "defusedxml" not in code and "resolve_entities=False" not in code:
        for m in _XXE_PY_STDLIB_RE.finditer(code):
            arg = m.group(1).strip()
            if not _PURE_STR_ARG_RE.match(arg) and (REQUEST_INPUT_RE.search(code) or re.match(r"^[A-Za-z_]\w*", arg)):
                send("XXE_UNPROTECTED_PARSER", "warning", "security",
                     "XML parser parses dynamic input without defusedxml or resolve_entities=False (CWE-611).",
                     _ln(m.start()))
    elif file_type in ("javascript", "typescript", "tsx"):
        for m in re.finditer(r"\blibxmljs\.(?:parseXml|parseXmlString)\s*\(([^;\n]{1,180})", code):
            if "noent: false" not in m.group(1):
                send("XXE_UNPROTECTED_PARSER", "error", "security",
                     "libxmljs XML parser called without disabling external entities (noent: false) (CWE-611).",
                     _ln(m.start()))

    for m in _XXE_PY_NODE_RE.finditer(code):
        send("XXE_UNPROTECTED_PARSER", "error", "security",
             "XML parser explicitly enables external entity resolution (CWE-611).",
             _ln(m.start()))

    # 10b. Multi-language SSRF & Path Traversal when provenance shows request/untrusted URL or file path
    if file_type in ("javascript", "typescript", "tsx", "go", "java") and not _SSRF_SAFE_RE.search(code):
        for m in _SSRF_MULTI_RE.finditer(code):
            arg = m.group(1).strip()
            if _PURE_STR_ARG_RE.match(arg) or re.match(r"""^['"][^'"${}]+['"]""", arg):
                continue
            if REQUEST_INPUT_RE.search(arg) or (REQUEST_INPUT_RE.search(code) and re.search(r"\+|`|\$\{|fmt\.Sprintf", arg)):
                ln = _ln(m.start())
                if not any((r, ln) in already for r in ("TAINT_SSRF", "JAVA_SSRF_URL")):
                    send("TAINT_SSRF", "warning", "security",
                         "Outbound HTTP request uses a dynamically built/request-derived URL without an explicit host allowlist (CWE-918).",
                         ln)

    if file_type in ("javascript", "typescript", "tsx", "go", "java") and not _PATH_SAFE_RE.search(code):
        for m in _PATH_MULTI_RE.finditer(code):
            arg = m.group(1).strip()
            if _PURE_STR_ARG_RE.match(arg) or re.match(r"""^['"][^'"${}]+['"]""", arg):
                continue
            if REQUEST_INPUT_RE.search(arg) or (REQUEST_INPUT_RE.search(code) and re.search(r"\b(?:join|Join|concat)\b|\+|\$\{", code)):
                ln = _ln(m.start())
                if not any((r, ln) in already for r in ("JS_PATH_TRAVERSAL", "JAVA_PATH_TRAVERSAL", "TAINT_PATH_TRAVERSAL")):
                    send("TAINT_PATH_TRAVERSAL", "warning", "security",
                         "Filesystem path derives from request input without basename or canonical prefix containment check (CWE-22).",
                         ln)

    for m in _REDOS_NESTED_QUANT_RE.finditer(code):
        send("REDOS_CATASTROPHIC_BACKTRACKING", "warning", "security",
             "Regular expression contains nested quantifiers vulnerable to ReDoS (CWE-1333).",
             _ln(m.start()))

    if file_type == "python":
        for m in _TOCTOU_MKTEMP_RE.finditer(code):
            send("TOCTOU_RACE_CONDITION", "warning", "security",
                 "tempfile.mktemp() creates a predictable race window between name generation and open (CWE-362); use NamedTemporaryFile or mkstemp.",
                 _ln(m.start()))
        for m in _TOCTOU_EXISTS_RE.finditer(code):
            ln = _ln(m.start())
            var = m.group(1)
            win = "\n".join(lines[ln:min(len(lines), ln + 5)])
            if re.search(rf"\b(?:open|os\.remove|os\.unlink)\s*\(\s*{re.escape(var)}\b", win) and "O_CREAT" not in win:
                send("TOCTOU_RACE_CONDITION", "info", "security",
                     f"Check-then-use on '{var}' between os.path.exists() and file operation may race (CWE-362).",
                     ln)

    if not _LOG_SANITIZER_RE.search(code):
        for m in _LOG_SINK_RE.finditer(code):
            arg = m.group(1)
            if REQUEST_INPUT_RE.search(arg):
                send("LOG_INJECTION", "info", "security",
                     "Unsanitized HTTP request input written directly to logs; strip CR/LF characters to prevent log forging (CWE-117).",
                     _ln(m.start()))

    if not _AUTH_HINT_RE.search(code):
        for m in _IDOR_ROUTE_RE.finditer(code):
            ln = _ln(m.start())
            win = "\n".join(lines[ln - 1:min(len(lines), ln + 10)])
            if re.search(r"\b(?:WHERE|findById|objects\.get|SELECT|DELETE|UPDATE|get_object_or_404)\b", win, re.I):
                send("HEURISTIC_IDOR_MISSING_AUTHZ", "info", "security",
                     "Object-ID route handler performs direct data access without visible authentication/ownership guard (heuristic CWE-639/862).",
                     ln)
