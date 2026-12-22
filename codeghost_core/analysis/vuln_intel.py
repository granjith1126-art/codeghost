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

from codeghost_core.analysis.provenance import (
    REQUEST_INPUT_RE,
    analyze_braced_expr,
    extract_braced_scopes,
    find_calls,
    is_safe_fixed_redirect,
    is_safe_fixed_ssrf_url,
    prepare_text,
    scope_for_line,
)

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
_REDIRECT_SAFE_RE = re.compile(
    r"""\b(?:url_for|is_safe_url|url_has_allowed_host_and_scheme|startsWith\s*\(\s*['"]/['"]|"""
    r"""isSafeRedirect|validateRedirect|isValidRedirect|getContextPath\s*\(\s*\)|ALLOWED_HOSTS|ALLOWED_REDIRECTS|ALLOWLIST)\b|"""
    r"""\.test\s*\([^)]+\)\s*\?|!\s*\w+\.startsWith\s*\(\s*['"]//['"]|\.pathname\b"""
)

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
    r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|SchemaFactory|TransformerFactory|SAXTransformerFactory)\.(?:newInstance|newFactory|newDefaultInstance)\s*\("
)
_XXE_JAVA_SINK_RE = re.compile(
    r"\b(?:\w+\.(?:newDocumentBuilder|newSAXParser|createXMLStreamReader|createXMLEventReader|newTransformer|newValidator)|"
    r"XMLReaderFactory\.createXMLReader|JAXBContext\.newInstance\b[^;]{0,80}\.createUnmarshaller|"
    r"new\s+(?:SAXBuilder|SAXReader|Jaxb2Marshaller)\s*\()"
)
_XXE_JAVA_SAFE_RE = re.compile(
    r"disallow-doctype-decl|DISALLOW_DOCTYPE_DECL|FEATURE_SECURE_PROCESSING|ACCESS_EXTERNAL_DTD|"
    r"IS_SUPPORTING_EXTERNAL_ENTITIES|SUPPORT_DTD\s*,\s*false|external-general-entities\s*,\s*false|"
    r"external-parameter-entities\s*,\s*false|setExpandEntityReferences\s*\(\s*false\s*\)|"
    r"setSupportDtd\s*\(\s*false\s*\)|setProcessExternalEntities\s*\(\s*false\s*\)|"
    r"DEFAULT_PARSER_SAFE"
)
_XXE_PY_NODE_RE = re.compile(r"\bXMLParser\s*\([^)]*resolve_entities\s*=\s*True|\bparseXml(?:String)?\s*\([^)]{0,180}noent\s*:\s*true", re.S)
_XXE_PY_STDLIB_RE = re.compile(
    r"\b(?:ET|ElementTree|cElementTree|minidom|pulldom|sax|lxml\.etree|etree|xmltodict)\.(?:parse|fromstring|parseString|XML|XMLParser|iterparse|make_parser)\s*\(([^;\n]{0,180})"
)
_XXE_LIBXML_IMPORT_RE = re.compile(
    r"""\b(?:const|let|var)\s+(\w+)\s*=\s*require\s*\(\s*['"]libxmljs2?['"]\s*\)|import\s+(?:\*\s+as\s+)?(\w+)\s+from\s+['"]libxmljs2?['"]"""
)
_XXE_PHP_RE = re.compile(
    r"\b(?:simplexml_load_string|simplexml_load_file)\s*\(([^;]{1,220})|\$\w+\s*->\s*(?:loadXML|load|XML|open)\s*\(([^;]{1,220})"
)
_XXE_GO_RE = re.compile(r"\bXMLParseNoEnt\b|\blibxml2\.(?:Parse|ParseString|ParseReader)\s*\(")
_SSRF_MULTI_RE = re.compile(
    r"""\b(?:fetch|axios\.(?:get|post|put|delete|request)|got(?:\.(?:get|post))?|http\.(?:Get|Post|Head|NewRequest|NewRequestWithContext|get|request)|https\.(?:get|request)|new\s+URL|restTemplate\.(?:getForObject|getForEntity|postForObject|exchange)|webClient\.\w+|Jsoup\.connect|HttpRequest\.newBuilder|URI\.create)\s*\(([^;\n]{1,220})"""
)
_SSRF_SAFE_RE = re.compile(
    r"\b(?:ALLOWED_HOSTS|ALLOWED_DOMAINS|allowedHosts|allowedDomains|allowlist|whitelist|urlparse|isSafeUrl|validateUrl|"
    r"validateHost|isAllowedHost|isValidHost|isValidUrl|checkHost|isLoopbackAddress|isSiteLocalAddress|IsPrivate|IsLoopback|"
    r"new\s+URL\([^)]+\)\.host)\b|\.(?:getHost|hostname|host)\b\s*(?:\(\s*\))?\s*(?:\.equals|===|==)"
)
_PATH_MULTI_RE = re.compile(
    r"""\b(?:fs\.(?:promises\.)?(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|createWriteStream|unlink|readdir)|res\.(?:sendFile|download)|os\.(?:Open|OpenFile|ReadFile|WriteFile|Create|Remove)|ioutil\.(?:ReadFile|WriteFile)|http\.ServeFile|Files\.(?:readAllBytes|readString|write|newInputStream|newBufferedReader|copy|move)|new\s+(?:FileInputStream|FileOutputStream|FileReader|FileWriter)|Paths\.get|Path\.of)\s*\(([^;\n]{1,220})"""
)
_PATH_SAFE_RE = re.compile(
    r"\b(?:path\.basename|filepath\.Base|filepath\.Rel|is_relative_to|commonpath|FilenameUtils\.getName|ALLOWED_FILES)\b|"
    r"(?:getCanonicalPath|toRealPath|\.resolve\([^)]*\)|\.normalize\(\)|filepath\.Clean\([^)]*\))\s*\.\s*startsWith\b|"
    r"strings\.HasPrefix\s*\([^,]+clean[^,]*,|strings\.HasPrefix\s*\([^,]+,\s*(?:[^,\n]*(?:PathSeparator|[/\\][\"']))"
)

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
    has_nosql_sink = bool(_NOSQL_CALL_RE.search(code) or re.search(r"\b(?:mongoose|mongodb|MongoClient|collection\s*\(|db\.\w+\.(?:find|insert|update|delete))\b", code, re.I))
    for m in _NOSQL_DANGEROUS_OP_RE.finditer(code):
        if "JSON.parse" in m.group(0) and not has_nosql_sink:
            continue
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
        # GroovyShell / ScriptEngine dynamic code evaluation (CWE-94/95)
        for m in re.finditer(r"\b(?:GroovyShell\s*\([^)]*\)\s*\.\s*(?:evaluate|parse)|(?:shell|groovy\w*)\.(?:evaluate|parse)|Eval\.me|engine\.eval)\s*\(([^;\n]{1,200})", code):
            args = m.group(1).strip()
            ident = re.match(r"^([A-Za-z_]\w*)\s*\)", args)
            if ident and _java_var_is_only_literal(code, ident.group(1)):
                continue                                   # the script is a hard-coded string constant
            if not _PURE_STR_ARG_RE.match(args) and not re.match(r'^"[^"]*"$', args):
                send("DANGEROUS_EVAL_EXEC", "error", "security",
                     "Dynamic Groovy / ScriptEngine evaluation executes untrusted code (CWE-94/95).",
                     _ln(m.start()))
        # Empty X509TrustManager or always-true HostnameVerifier (CWE-295)
        for m in re.finditer(r"\bpublic\s+void\s+check(?:Client|Server)Trusted\s*\([^)]*\)\s*(?:throws[^{]*)?\{\s*\}", code):
            send("TLS_VERIFICATION_DISABLED", "error", "security",
                 "X509TrustManager implements an empty certificate check, trusting all TLS certificates (CWE-295).",
                 _ln(m.start()))
        for m in re.finditer(r"\bNoopHostnameVerifier\.INSTANCE\b|\bpublic\s+boolean\s+verify\s*\([^)]*\)\s*\{\s*return\s+true\s*;\s*\}", code):
            send("TLS_VERIFICATION_DISABLED", "error", "security",
                 "HostnameVerifier accepts every certificate hostname unconditionally (CWE-295).",
                 _ln(m.start()))
        # Servlet/Filter/Spring CORS wildcard or addAllowedOrigin("*")
        for m in re.finditer(r"""\.(?:setHeader|addHeader)\s*\(\s*["']Access-Control-Allow-Origin["']\s*,\s*["']\*["']\s*\)|\.addAllowedOrigin\s*\(\s*["']\*["']\s*\)""", code, re.I):
            ln_c = _ln(m.start())
            if ("JAVA_CORS_WILDCARD", ln_c) not in already:
                send("JAVA_CORS_WILDCARD", "warning", "security",
                     "HTTP CORS header Access-Control-Allow-Origin allows wildcard '*' (CWE-942).",
                     ln_c)
        # PrintWriter / Servlet / Spring ResponseEntity HTML concatenation XSS
        for m in re.finditer(r"""\b(?:getWriter\(\)\.(?:write|println|print|printf|format)|writer\.(?:write|println|print)|ResponseEntity\.ok)\s*\(([^;\n]{1,220})""", code):
            arg_txt = m.group(1).strip()
            if ("+" in arg_txt or "String.format" in arg_txt) and "<" in arg_txt and not re.search(r"escapeHtml|htmlEscape|encodeForHtml|forHtml", code):
                ln_x = _ln(m.start())
                if not any((r, ln_x) in already for r in ("JAVA_XSS_RAW_HTML", "TAINT_XSS")):
                    send("JAVA_XSS_RAW_HTML", "error", "security",
                         "Unescaped dynamic HTML written to HTTP response (CWE-79).",
                         ln_x)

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

    braced_scopes_lazy = None
    if not _REDIRECT_SAFE_RE.search(code):
        for m in _OPEN_REDIRECT_RE.finditer(code):
            arg = m.group(1).strip()
            if _PURE_STR_ARG_RE.match(arg) or re.match(r"^['\"][^'\"]+['\"]$", arg) or is_safe_fixed_redirect(arg):
                continue
            ln = _ln(m.start())
            should_flag = False
            if file_type in ("javascript", "typescript", "tsx", "go", "java"):
                if braced_scopes_lazy is None:
                    braced_scopes_lazy = extract_braced_scopes(text, file_type, prepared=prep)
                sc_redir = scope_for_line(braced_scopes_lazy, ln)
                prov_redir = analyze_braced_expr(arg, sc_redir, ln, language=file_type, context_kind="open_redirect")
                if prov_redir.is_sanitized or prov_redir.is_numeric_safe:
                    continue
                if is_safe_fixed_redirect(arg) or any(is_safe_fixed_redirect(rhs) for _, _, rhs in prov_redir.var_chain):
                    continue
                should_flag = bool(prov_redir.has_request_input or REQUEST_INPUT_RE.search(arg))
            else:
                should_flag = bool(REQUEST_INPUT_RE.search(arg))
            if should_flag and ("JS_OPEN_REDIRECT", ln) not in already:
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
    if file_type == "java":
        def _java_local_xxe_safe(ln_no: int) -> bool:
            # Scan backwards/forwards within enclosing brace method scope (don't bleed into sibling methods!)
            start = max(0, ln_no - 1)
            depth = 0
            while start > 0:
                ln_txt = lines[start - 1]
                depth += ln_txt.count("}") - ln_txt.count("{")
                if depth < 0 and re.search(r"\)\s*(?:throws\s+[\w.,\s]+)?\{", ln_txt):
                    break
                if start < ln_no - 1 and re.match(r"^\s*(?:(?:public|private|protected|static)\s+)*[\w<>.\[\]]+\s+\w+\s*\([^;]*\)\s*(?:throws|\{)", ln_txt):
                    break
                start -= 1
            end = ln_no
            bdepth = 1
            while end < len(lines) and end < ln_no + 30:
                bdepth += lines[end].count("{") - lines[end].count("}")
                end += 1
                if bdepth <= 0:
                    break
            win = "\n".join(lines[max(0, start - 1):end])
            return bool(_XXE_JAVA_SAFE_RE.search(win))

        for pat in (_XXE_JAVA_FACTORY_RE, _XXE_JAVA_SINK_RE):
            for m in pat.finditer(code):
                ln = _ln(m.start())
                if _java_local_xxe_safe(ln):
                    continue
                if not any((r, ln) in already for r in ("JAVA_XXE_INJECTION",)):
                    send("XXE_UNPROTECTED_PARSER", "error", "security",
                         "Java XML parser instantiated/used without disabling DOCTYPE and external entities (CWE-611).",
                         ln)
        # Also emit on actual .parse/.read/.build/.unmarshal/.transform/.validate lines for XML parser vars
        xml_vars: Set[str] = set()
        for m_xv in re.finditer(
            r"\b(?:DocumentBuilder|SAXParser|XMLReader|SAXBuilder|SAXReader|Transformer|Unmarshaller|Validator|XMLInputFactory|Digester)\s+(\w+)"
            r"|\b(\w+)\s*=\s*(?:\w+\.)?(?:newDocumentBuilder|newSAXParser|createXMLReader|createUnmarshaller|newTransformer|newValidator)\s*\(",
            code,
        ):
            v = m_xv.group(1) or m_xv.group(2)
            if v:
                xml_vars.add(v)
        if xml_vars:
            xpat = "|".join(re.escape(v) for v in sorted(xml_vars))
            for m_xs in re.finditer(
                rf"\b(?:{xpat})\.(?:parse|parseString|read|build|unmarshal|transform|validate|createXMLStreamReader|createXMLEventReader)\s*\(",
                code,
            ):
                ln = _ln(m_xs.start())
                if not _java_local_xxe_safe(ln):
                    send("XXE_UNPROTECTED_PARSER", "error", "security",
                         "Java XML parser parses input without disabling DOCTYPE and external entities (CWE-611).",
                         ln)
    elif file_type in ("javascript", "typescript", "tsx"):
        xml_aliases = {"libxmljs", "libxmljs2"}
        for m_imp in _XXE_LIBXML_IMPORT_RE.finditer(code):
            alias = m_imp.group(1) or m_imp.group(2)
            if alias:
                xml_aliases.add(alias)
        alias_pat = "|".join(re.escape(a) for a in sorted(xml_aliases))
        for m in re.finditer(rf"\b(?:{alias_pat})\.(?:parseXml|parseXmlString|SaxParser|SaxPushParser)\s*\(([^;]{{0,220}})", code, re.S):
            if "noent: false" not in m.group(1):
                send("XXE_UNPROTECTED_PARSER", "error", "security",
                     "libxmljs XML parser called without disabling external entities (noent: false) (CWE-611).",
                     _ln(m.start()))
        for m in re.finditer(r"\bnew\s+(?:expat|nodeExpat)\.Parser\s*\(", code):
            send("XXE_UNPROTECTED_PARSER", "warning", "security",
                 "node-expat XML parser invoked without disabling external entities (CWE-611).",
                 _ln(m.start()))
    elif file_type == "php":
        has_entity_disable = "libxml_disable_entity_loader(true)" in code or "libxml_disable_entity_loader( true )" in code
        for m in _XXE_PHP_RE.finditer(code):
            args = m.group(1) or m.group(2) or ""
            if "LIBXML_NOENT" in args:
                send("XXE_UNPROTECTED_PARSER", "error", "security",
                     "PHP XML parser enables LIBXML_NOENT entity expansion, risking XXE (CWE-611).",
                     _ln(m.start()))
            elif not has_entity_disable and "LIBXML_NONET" not in args and re.search(r"\$\w+", args):
                # libxml2 >= 2.9 (every supported PHP) does not substitute external entities unless LIBXML_NOENT or
                # LIBXML_DTDLOAD is passed (slim ac00f5b BodyParsingMiddleware): a hardening note, not a vulnerability
                dtd = "LIBXML_DTDLOAD" in args or "LIBXML_DTDATTR" in args
                send("XXE_UNPROTECTED_PARSER", "warning" if dtd else "info", "security",
                     "PHP XML parser loads dynamic XML" + (" with DTD loading on" if dtd else "") + " without LIBXML_NONET; "
                     "external entities are only expanded with LIBXML_NOENT or on libxml2 older than 2.9 (CWE-611).",
                     _ln(m.start()))
    elif file_type == "go":
        for m in _XXE_GO_RE.finditer(code):
            send("XXE_UNPROTECTED_PARSER", "error", "security",
                 "Go libxml2 parser enables external entity expansion (XMLParseNoEnt) (CWE-611).",
                 _ln(m.start()))
        go_xml_vars = re.findall(r"\b(\w+)\s*:?=\s*(?:\w+\.)?New\s*\([^)]*XMLParseNoEnt", code)
        if go_xml_vars:
            gx_pat = "|".join(re.escape(v) for v in sorted(set(go_xml_vars)))
            for m_gxs in re.finditer(rf"\b(?:{gx_pat})\.(?:Parse|ParseString|ParseReader)\s*\(", code):
                send("XXE_UNPROTECTED_PARSER", "error", "security",
                     "Go libxml2 parser initialized with XMLParseNoEnt parses input (CWE-611).",
                     _ln(m_gxs.start()))

    for m in _XXE_PY_NODE_RE.finditer(code):
        send("XXE_UNPROTECTED_PARSER", "error", "security",
             "XML parser explicitly enables external entity resolution (CWE-611).",
             _ln(m.start()))

    # 10b. Multi-language SSRF & Path Traversal via expression + variable-chain provenance
    if file_type in ("javascript", "typescript", "tsx", "go", "java"):
        braced_scopes = braced_scopes_lazy if braced_scopes_lazy is not None else extract_braced_scopes(text, file_type, prepared=prep)
        braced_calls = find_calls(text, file_type, prepared=prep)

        def _is_bypassable_path_guard(fn_src: str) -> bool:
            if re.search(r"getAbsolutePath\s*\(\s*\)\s*\.\s*startsWith\b", fn_src) and not re.search(r"\bgetCanonicalPath|normalize\b", fn_src):
                return True
            if re.search(r"\.replace(?:All)?\s*\(\s*['\"](?:\\.\\./|\.\./)['\"]", fn_src) and not _PATH_SAFE_RE.search(fn_src):
                return True
            return False

        go_has_net_http = file_type == "go" and ("net/http" in code or "http.Client" in code)
        for c in braced_calls:
            recv_low = c.receiver.lower()
            m_name = c.method
            ssrf_arg: Optional[str] = None
            is_go_http_client = (
                go_has_net_http
                and m_name in ("Get", "Post", "PostForm", "Head", "Do", "NewRequest", "NewRequestWithContext")
                and not re.search(r"\b(?:c|ctx|gin|fiber|echo|r|req)\b", recv_low)
            )
            if c.full_name in ("http.Get", "http.Post", "http.Head", "https.get", "fetch", "got", "URI.create", "Jsoup.connect", "http.NewRequest", "http.NewRequestWithContext") or (
                m_name in ("get", "post", "put", "delete", "request", "getForObject", "getForEntity", "postForObject", "exchange", "uri")
                and re.search(r"\b(?:axios|got|resttemplate|webclient|http|https|fetch)\b", recv_low or m_name)
            ) or is_go_http_client or (m_name in ("openConnection", "openStream")):
                if c.full_name == "http.NewRequestWithContext" and len(c.args) >= 3:
                    ssrf_arg = c.args[2]
                elif m_name in ("NewRequest", "request") and len(c.args) >= 2:
                    ssrf_arg = c.args[1]
                elif m_name in ("openConnection", "openStream") and c.receiver:
                    ssrf_arg = c.receiver
                elif c.args:
                    ssrf_arg = c.args[0]

            if ssrf_arg and not (_PURE_STR_ARG_RE.match(ssrf_arg) or re.match(r"""^['"][^'"${}]+['"]$""", ssrf_arg) or is_safe_fixed_ssrf_url(ssrf_arg)):
                sc = scope_for_line(braced_scopes, c.line)
                fn_src = "\n".join(lines[max(0, (sc.start_line if sc else c.line) - 1):(sc.end_line if sc else c.line + 1)])
                if not _SSRF_SAFE_RE.search(fn_src) and not _SSRF_SAFE_RE.search(code):
                    prov = analyze_braced_expr(ssrf_arg, sc, c.line, language=file_type, context_kind="ssrf")
                    if not (is_safe_fixed_ssrf_url(ssrf_arg) or any(is_safe_fixed_ssrf_url(rhs) for _, _, rhs in prov.var_chain)):
                        if (prov.has_request_input or REQUEST_INPUT_RE.search(ssrf_arg)) and not prov.is_sanitized and not prov.is_numeric_safe:
                            if not any((r, c.line) in already for r in ("TAINT_SSRF", "JAVA_SSRF_URL")):
                                send("TAINT_SSRF", "warning", "security",
                                     f"Outbound HTTP request uses request-derived URL ({prov.evidence}) without an explicit host allowlist (CWE-918).",
                                     c.line)

            path_arg: Optional[str] = None
            if c.full_name == "http.ServeFile" and len(c.args) >= 3:
                path_arg = c.args[2]
            elif (m_name in ("readFile", "readFileSync", "writeFile", "writeFileSync", "createReadStream", "createWriteStream", "sendFile", "download", "ReadFile", "WriteFile", "Open", "OpenFile", "Create", "readAllBytes", "readString", "newInputStream", "newBufferedReader")
                  and re.search(r"\b(?:fs|fs\.promises|res|response|reply|os|ioutil|files)\b", recv_low)) or (c.full_name in ("Paths.get", "Path.of", "path.join", "path.resolve")):
                if c.args:
                    if c.full_name in ("res.sendFile", "response.sendFile") and len(c.args) >= 2 and "root:" in c.args[1]:
                        path_arg = None
                    elif c.full_name in ("Paths.get", "Path.of", "path.join", "path.resolve"):
                        path_arg = c.args[1] if len(c.args) >= 2 else c.args[0]
                    else:
                        path_arg = c.args[0]

            if path_arg and not (_PURE_STR_ARG_RE.match(path_arg) or re.match(r"""^['"][^'"${}]+['"]$""", path_arg)):
                sc = scope_for_line(braced_scopes, c.line)
                fn_src = "\n".join(lines[max(0, (sc.start_line if sc else c.line) - 1):(sc.end_line if sc else c.line + 1)])
                has_safe = bool(_PATH_SAFE_RE.search(fn_src)) and not _is_bypassable_path_guard(fn_src)
                if not has_safe:
                    prov = analyze_braced_expr(path_arg, sc, c.line, language=file_type, context_kind="path")
                    if (prov.has_request_input or REQUEST_INPUT_RE.search(path_arg)) and not prov.is_sanitized and not prov.is_numeric_safe:
                        if not any((r, c.line) in already for r in ("JS_PATH_TRAVERSAL", "JAVA_PATH_TRAVERSAL", "TAINT_PATH_TRAVERSAL")):
                            send("TAINT_PATH_TRAVERSAL", "warning", "security",
                                 f"Filesystem path derives from request input ({prov.evidence}) without canonical containment verification (CWE-22).",
                                 c.line)

        if not _SSRF_SAFE_RE.search(code):
            for m in _SSRF_MULTI_RE.finditer(code):
                arg = m.group(1).strip()
                if _PURE_STR_ARG_RE.match(arg) or re.match(r"""^['"][^'"${}]+['"]""", arg) or is_safe_fixed_ssrf_url(arg):
                    continue
                if REQUEST_INPUT_RE.search(arg):
                    ln = _ln(m.start())
                    if not any((r, ln) in already for r in ("TAINT_SSRF", "JAVA_SSRF_URL", "ENG-SSRF-001")):
                        send("TAINT_SSRF", "warning", "security",
                             "Outbound HTTP request uses a dynamically built/request-derived URL without an explicit host allowlist (CWE-918).",
                             ln)

        for m in _PATH_MULTI_RE.finditer(code):
            arg = m.group(1).strip()
            if _PURE_STR_ARG_RE.match(arg) or re.match(r"""^['"][^'"${}]+['"]""", arg):
                continue
            ln = _ln(m.start())
            win = "\n".join(lines[max(0, ln - 10):min(len(lines), ln + 3)])
            has_local_safe = bool(_PATH_SAFE_RE.search(win)) and not _is_bypassable_path_guard(win)
            if not has_local_safe and (REQUEST_INPUT_RE.search(arg) or (REQUEST_INPUT_RE.search(code) and re.search(r"\b(?:join|Join|concat)\b|\+|\$\{", code))):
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


def _java_var_is_only_literal(code: str, name: str) -> bool:
    """True when every assignment to ``name`` in the file is a plain string literal (and there is at least one)."""
    assigns = re.findall(rf"\b{re.escape(name)}\s*=(?!=)\s*([^;]+);", code)
    return bool(assigns) and all(re.fullmatch(r'"(?:[^"\\]|\\.)*"', a.strip()) for a in assigns)
