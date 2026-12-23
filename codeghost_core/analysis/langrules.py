"""Language and framework specific rules: JavaScript/TypeScript (Node, Express), Go, C/C++, Django, Spring.

Each ``check_*`` function appends ``FileErrorRecord``s through ``emit``. The deterministic fixes live in
``codeghost_core/healing/langfix.py``; a rule without one still goes to the local model.
"""

from __future__ import annotations

import ast
import re
from typing import Callable, List, Optional, Set, Tuple

from codeghost_core.analysis import provenance as _prov
from codeghost_core.analysis import secrets as _secrets

Emit = Callable[..., None]      # emit(rule_id, severity, category, message, line_no, column=1)

COMMENT = ("//", "/*", "*", "#", "--")
SQL_WORDS = _prov.SQL_KEYWORD_RE
TOKEN_CONTEXT = re.compile(r"token|secret|passw|session|nonce|csrf|salt|otp|reset|apikey|api_key|auth|uuid|random_?id|invite|verification", re.I)
NODE_FILE = re.compile(r"\brequire\s*\(|\bfrom\s+['\"](?:node:|express|fs|path|crypto|child_process|http|https|os)\b|\bprocess\.(?:env|argv)\b|\bexpress\s*\(")
REQ_INPUT = r"req(?:uest)?\.(?:params|query|body|headers|cookies)"
_HTML_TAG_RE = re.compile(r"<[A-Za-z][^>]*>")
_JS_SQL_METHODS = {"query", "execute", "all", "get", "run", "raw"}
_JS_JWT_CTX = re.compile(r"\b(?:jsonwebtoken|express-jwt|jwt-simple|njwt|jose|jwt\.sign|jwt\.verify|jwt\.decode|jwt\.encode|expressJwt)\b")
_GO_SQL_METHODS = {
    "Query", "QueryRow", "Exec", "QueryContext", "QueryRowContext", "ExecContext",
    "Select", "SelectContext", "Get", "GetContext", "NamedExec", "NamedExecContext",
    "QueryOne", "QueryOneContext", "Raw", "Where",
}
_GO_SQL_CTX_METHODS = {"QueryContext", "QueryRowContext", "ExecContext", "SelectContext", "GetContext", "NamedExecContext", "QueryOneContext"}


def _code(line: str) -> bool:
    return not line.lstrip().startswith(COMMENT[:3])


def _str_literal(expr: str) -> Optional[str]:
    s = expr.strip()
    if len(s) >= 2 and s[0] in ('"', "'", "`") and s[-1] == s[0] and s[0] not in s[1:-1]:
        return s[1:-1]
    return None


def _resolve_literal(expr: str, scope, line: int) -> Tuple[Optional[str], str]:
    lit = _str_literal(expr)
    if lit is not None:
        return lit, f"literal ({_secrets.redact(lit)})"
    name = expr.strip()
    if re.match(r"^[A-Za-z_$][\w$]*$", name) and scope is not None:
        defs = [a for a in scope.assignments if a.var == name and a.line < line and a.op == "="]
        if defs:
            rhs = defs[-1].rhs_code.strip()
            lit = _str_literal(rhs)
            if lit is not None:
                return lit, f"'{name}' (line {defs[-1].line}, {_secrets.redact(lit)})"
    return None, ""


# --------------------------------------------------------------------------------------------------------------- JS / TS
def check_js(text: str, lines: List[str], emit: Emit) -> None:
    node = bool(NODE_FILE.search(text))
    uses_child = "child_process" in text
    emitted: Set[Tuple[str, int]] = set()

    def send(rule: str, severity: str, category: str, message: str, ln: int) -> None:
        key = (rule, ln)
        if key not in emitted:
            emitted.add(key)
            emit(rule, severity, category, message, ln)

    for idx, line in enumerate(lines, 1):
        if not _code(line):
            continue
        if re.search(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*(?:=|\]\s*=)\s*['\"]0['\"]", line):
            send("JS_INSECURE_TLS", "error", "security", "TLS certificate verification is switched off, so the connection can be intercepted (CWE-295).", idx)
        if re.search(r"createHash\(\s*['\"](?:md5|sha1)['\"]", line, re.I):
            send("JS_WEAK_CRYPTO", "warning", "security", "MD5/SHA-1 is broken for security uses such as passwords, signatures and tokens (CWE-327).", idx)
        if node and "Math.random()" in line:
            around = "\n".join(lines[max(0, idx - 4):idx + 2])
            if TOKEN_CONTEXT.search(around):
                send("JS_INSECURE_RANDOM", "warning", "security", "Math.random() is predictable; use crypto.randomBytes() for tokens, ids and secrets (CWE-338).", idx)
        m_exec = re.search(
            r"(?:(?<!\.)\b|(?:child_process|cp|childProcess|shell|proc)\s*\.\s*)(?:exec|execSync)\s*\(\s*(`[^`]*\$\{|(?:'[^']*'|\"[^\"]*\")\s*\+|([A-Za-z_]\w*)\s*[,)])",
            line,
        )
        if uses_child and m_exec:
            cmd_var = m_exec.group(2)
            # Do not flag constant local string assigned to cmd_var (e.g. const cmd = "git status"; exec(cmd))
            if not (cmd_var and re.search(rf"\b(?:const|let|var)\s+{re.escape(cmd_var)}\s*=\s*(?:'[^']*'|\"[^\"]*\"|`[^`${{}}]*`)\s*[;\n]", "\n".join(lines[max(0, idx - 15):idx]))):
                send("JS_COMMAND_INJECTION", "error", "security", "A shell command is built from a variable; shell metacharacters in it run as commands (CWE-78).", idx)
        if re.search(r"\.(?:query|execute|all|get|run|raw)\s*\(\s*(?:`[^`]*\$\{|(?:'[^']*'|\"[^\"]*\")\s*\+)", line) and SQL_WORDS.search(line):
            send("JS_SQL_INJECTION", "error", "security", "SQL is built by inserting values into the string; use query parameters (CWE-89).", idx)
        if re.search(r"(?:readFile|readFileSync|createReadStream|sendFile|download|writeFile|writeFileSync|unlink|readdir)\s*\([^;]*" + REQ_INPUT, line) \
                and not re.search(r"basename|normalize|startsWith|realpath|\broot\s*:", "\n".join(lines[max(0, idx - 4):idx + 1])):
            send("JS_PATH_TRAVERSAL", "error", "security", "A file path is built from request input, so '../' can reach any file (CWE-22).", idx)
        if re.search(r"\.redirect\s*\(\s*" + REQ_INPUT + r"[\w.\[\]'\"]*\s*\)", line):
            win_redir = "\n".join(lines[max(0, idx - 8):min(len(lines), idx + 2)])
            if not re.search(
                r"""\b(?:ALLOWED_HOSTS|ALLOWED_REDIRECTS|ALLOWLIST|isSafeUrl|isSafeRedirect|validateRedirect|isValidRedirect)\b|"""
                r"""startsWith\s*\(\s*['"]/['"]|!\s*\w+\.startsWith\s*\(\s*['"]//['"]|\.pathname\b|\.test\s*\(""",
                win_redir,
            ):
                send("JS_OPEN_REDIRECT", "error", "security", "The redirect target comes straight from the request (CWE-601).", idx)
        if re.search(r"\bhttpOnly\s*:\s*false\b|\bsecure\s*:\s*false\b", line):
            send("EXPRESS_INSECURE_COOKIE", "warning", "security", "Cookie is sent without the httpOnly/secure flag (CWE-1004/614).", idx)
        if re.search(r"\bcors\s*\(\s*\)|\borigin\s*:\s*['\"]\*['\"]|Access-Control-Allow-Origin['\"]\s*,\s*['\"]\*['\"]", line) and re.search(r"cors|origin|Access-Control", line):
            send("EXPRESS_CORS_WILDCARD", "warning", "security", "Any website may call this API from a browser (CORS '*').", idx)
        if re.search(r"algorithms?\s*:\s*\[?\s*['\"]none['\"]", line, re.I):
            send("JS_JWT_NONE_ALG", "error", "security", "JWT algorithm 'none' accepts unsigned tokens (CWE-347).", idx)
        if re.search(r"\bres\.(?:send|write|end)\s*\(\s*(?:`[^`]*\$\{[^}]*" + REQ_INPUT + r"|['\"][^'\"]*<[^'\"]*['\"]\s*\+\s*" + REQ_INPUT + ")", line):
            send("JS_REFLECTED_XSS", "error", "security", "Request input is written into the HTML response unescaped (CWE-79).", idx)

    prep = _prov.prepare_text(text, "javascript")
    scopes = _prov.extract_braced_scopes(text, "javascript", prepared=prep)
    calls = _prov.find_calls(text, "javascript", prepared=prep)
    has_jwt = bool(_JS_JWT_CTX.search(prep.code))
    has_jquery = bool(re.search(r"\bjquery\b|\$\s*\(|\bjQuery\s*\(", prep.code, re.I))
    has_node_vm = bool(re.search(r"""require\s*\(\s*['"](?:node:)?vm['"]\s*\)|from\s+['"](?:node:)?vm['"]""", prep.code))

    for c in calls:
        sc = _prov.scope_for_line(scopes, c.line)
        recv_low = c.receiver.lower()

        if c.method in _JS_SQL_METHODS and c.args and ("JS_SQL_INJECTION", c.line) not in emitted:
            if not re.search(r"(?:^|\.)(?:req|res|window|document|path|fs|process|console|math|json)$", recv_low):
                prov = _prov.analyze_braced_expr(c.args[0], sc, c.line, language="javascript", context_kind="sql")
                if prov.is_dynamic:
                    joined_src = " ".join([c.args[0]] + [s for _, _, s in prov.var_chain])
                    if SQL_WORDS.search(joined_src):
                        send(
                            "JS_SQL_INJECTION", "error", "security",
                            f"SQL is built dynamically ({prov.evidence}); use query parameters (CWE-89).",
                            c.line,
                        )

        if c.method in ("send", "write", "end") and c.args and re.search(r"(?:^|\.)(?:res|response|reply)(?:\.|$)", recv_low):
            arg0 = c.args[0].strip()
            if not re.search(r"\.(?:json|jsonp|type|sendStatus)\b", recv_low) and not (
                arg0.startswith("{")
                or arg0.startswith("JSON.stringify(")
                or re.match(r"^(?:Buffer\.from|Number|parseInt|parseFloat)\s*\(", arg0)
            ):
                prov = _prov.analyze_braced_expr(arg0, sc, c.line, language="javascript", context_kind="html")
                if prov.is_dynamic and not prov.is_sanitized and not prov.is_numeric_safe:
                    combined = " ".join([arg0] + [s for _, _, s in prov.var_chain])
                    if not re.search(r"\bJSON\.stringify\s*\(", combined):
                        fn_hdr = "\n".join(lines[max(0, (sc.start_line if sc else max(1, c.line - 10)) - 1):c.line])
                        near_ctx = prep.code[max(0, c.start - 200):c.end]
                        non_html_ct = bool(
                            re.search(r"\b(?:application/json|text/plain|application/octet-stream|text/csv)\b", fn_hdr, re.I)
                            or re.search(r"\.(?:type|contentType)\s*\(\s*['\"](?:json|text|plain|txt|application/json|text/plain)['\"]\s*\)", fn_hdr, re.I)
                        )
                        if not non_html_ct and (
                            _HTML_TAG_RE.search(combined)
                            or (prov.has_request_input and not re.search(r"\bapplication/json\b|\btext/plain\b", near_ctx))
                        ):
                            send(
                                "JS_REFLECTED_XSS", "error", "security",
                                f"Dynamic value reaches '{c.receiver}.{c.method}()' without HTML escaping ({prov.evidence}) (CWE-79).",
                                c.line,
                            )
        elif (c.method == "SafeString" and "handlebars" in recv_low and c.args) or (
            c.method in ("render", "renderString", "compile") and re.search(r"(?:^|\.)(?:ejs|pug|jade|nunjucks|handlebars|mustache)$", recv_low) and c.args
        ):
            prov = _prov.analyze_braced_expr(c.args[0], sc, c.line, language="javascript", context_kind="html")
            if prov.is_dynamic and not prov.is_sanitized and (prov.has_request_input or prov.params_used or _HTML_TAG_RE.search(c.args[0])):
                send(
                    "JS_REFLECTED_XSS", "error", "security",
                    f"Dynamic template source passed to '{c.full_name}()' ({prov.evidence}) (CWE-79).",
                    c.line,
                )

        if has_jquery:
            # Since jQuery 1.9 a string is HTML only if it starts with "<"; `$("#id_" + prefix)` is a selector
            # (django admin inlines.js: 8 reports)
            # `$(elem)`, `$(this)`, `$(selector)` wrap elements or selectors; flag only request input or HTML markup
            # (django admin RelatedObjectLookups.js: 5 reports for function parameters)
            if c.method in ("$", "jQuery") and not c.receiver and c.args and not re.match(r"""^\s*(['"`])\s*[^<'"`\s$]""", c.args[0]):
                prov = _prov.analyze_braced_expr(c.args[0], sc, c.line, language="javascript", context_kind="html")
                if prov.is_dynamic and not prov.is_sanitized and (prov.has_request_input or _HTML_TAG_RE.search(c.args[0])
                                                                  or _HTML_TAG_RE.search(" ".join(s for _, _, s in prov.var_chain))):
                    send(
                        "JS_REFLECTED_XSS", "error", "security",
                        f"Dynamic input passed to jQuery selector '{c.method}()' risks DOM XSS ({prov.evidence}) (CWE-79).",
                        c.line,
                    )
            elif c.method in ("html", "append", "prepend", "after", "before", "wrap", "wrapAll", "appendTo", "prependTo", "insertBefore", "insertAfter") and len(c.args) == 1:
                if c.method in ("appendTo", "prependTo", "insertBefore", "insertAfter") and c.receiver:
                    m_sel = re.search(r"(?:\$|jQuery)\s*\((.+)\)\s*$", c.receiver)
                    target_expr = m_sel.group(1) if m_sel else c.receiver
                else:
                    target_expr = c.args[0]
                is_jq_target = bool("$" in c.receiver or "jquery" in recv_low or c.method in ("html", "wrap", "wrapAll", "appendTo", "prependTo", "insertBefore", "insertAfter"))
                if is_jq_target:
                    prov = _prov.analyze_braced_expr(target_expr, sc, c.line, language="javascript", context_kind="html")
                    if prov.is_dynamic and not prov.is_sanitized and (prov.has_request_input or prov.params_used or _HTML_TAG_RE.search(target_expr)):
                        send(
                            "JS_REFLECTED_XSS", "warning", "security",
                            f"Unsanitized dynamic HTML passed to jQuery '.{c.method}()' ({prov.evidence}) (CWE-79).",
                            c.line,
                        )
            elif c.method == "globalEval" and "jquery" in recv_low and c.args:
                prov = _prov.analyze_braced_expr(c.args[0], sc, c.line, language="javascript", context_kind="html")
                if prov.is_dynamic:
                    send("JS_DANGEROUS_EVAL", "error", "security", f"jQuery.globalEval() runs dynamic script ({prov.evidence}) (CWE-79/95).", c.line)

        if has_node_vm and c.args and c.method in ("runInNewContext", "runInThisContext", "runInContext", "compileFunction", "Script"):
            if recv_low in ("vm", "") or "vm" in recv_low:
                prov_vm = _prov.analyze_braced_expr(c.args[0], sc, c.line, language="javascript", context_kind="cmdi")
                if prov_vm.is_dynamic:
                    send(
                        "JS_DANGEROUS_EVAL", "error", "security",
                        f"Node vm.{c.method}() executes dynamically constructed JavaScript ({prov_vm.evidence}) (CWE-95).",
                        c.line,
                    )

        if has_jwt:
            is_jwt_recv = bool(re.search(r"(?:^|\.)(?:jwt|jsonwebtoken|jwtsimple|jwt[-_]?simple)$|^jose$|^njwt$", recv_low)) or (not c.receiver and c.method in ("sign", "verify", "encode", "decode", "jwtVerify", "SignJWT") and ("jsonwebtoken" in text or "jose" in text or "jwt-simple" in text))
            if (is_jwt_recv or "signjwt" in recv_low) and c.method in ("sign", "verify", "encode", "jwtVerify") and len(c.args) >= 1:
                sec_arg = c.args[0] if (c.method == "sign" and len(c.args) == 1) else (c.args[1] if len(c.args) >= 2 else "")
                m_enc = re.search(r"(?:TextEncoder\s*\([^)]*\)\s*\.\s*encode|Buffer\.from|createSecretKey\s*\(\s*Buffer\.from)\s*\(\s*(['\"`][^'\"`]+['\"`]|[A-Za-z_$][\w$]*)", sec_arg)
                if m_enc:
                    sec_arg = m_enc.group(1)
                if sec_arg:
                    lit, desc = _resolve_literal(sec_arg, sc, c.line)
                    if not lit:
                        lit, desc = _resolve_literal(sec_arg, scopes[0] if scopes else sc, c.line)
                    if not lit and re.match(r"^[A-Za-z_$][\w$]*$", sec_arg.strip()):
                        m_mod = re.search(rf"\b(?:const|let|var)\s+{re.escape(sec_arg.strip())}\s*=\s*(['\"`])([^'\"`\n]+)\1", text)
                        if m_mod:
                            lit, desc = m_mod.group(2), f"module const '{sec_arg.strip()}'"
                    if lit and len(lit) >= 3 and "BEGIN PUBLIC KEY" not in lit and not _secrets.PLACEHOLDER.search(lit):
                        send(
                            "SECRET_JWT", "error", "security",
                            f"Hardcoded JWT signing secret in {c.full_name}() via {desc} (CWE-798).",
                            c.line,
                        )
            if is_jwt_recv and c.method == "decode" and c.args:
                fn_body = "\n".join(lines[max(0, (sc.start_line if sc else c.line) - 1):(sc.end_line if sc else c.line + 5)])
                if not re.search(r"\bjwt\.verify\s*\(", fn_body):
                    send(
                        "JS_JWT_NONE_ALG", "error", "security",
                        "jwt.decode() reads JWT claims without verifying the signature; use jwt.verify() (CWE-347).",
                        c.line,
                    )
            if is_jwt_recv and c.method in ("verify", "sign") and len(c.args) >= 3:
                opts = c.args[2]
                if re.search(r"algorithms?\s*:\s*\[?\s*['\"]none['\"]", opts, re.I):
                    send("JS_JWT_NONE_ALG", "error", "security", "JWT algorithm 'none' accepts unsigned tokens (CWE-347).", c.line)
                if re.search(r"ignoreExpiration\s*:\s*true", opts, re.I):
                    send("JS_JWT_NONE_ALG", "warning", "security", "JWT ignoreExpiration: true disables token expiration enforcement (CWE-613).", c.line)
            if c.method in ("expressjwt", "expressJwt", "jwt") and not c.receiver and c.args:
                m_sec = re.search(r"\bsecret\s*:\s*(['\"`][^'\"`]+['\"`]|[A-Za-z_$][\w$]*)", c.args[0])
                if m_sec:
                    lit, desc = _resolve_literal(m_sec.group(1), sc, c.line)
                    if lit and len(lit) >= 3 and "BEGIN PUBLIC KEY" not in lit and not _secrets.PLACEHOLDER.search(lit):
                        send("SECRET_JWT", "error", "security", f"Hardcoded JWT secret in middleware config via {desc} (CWE-798).", c.line)

        if c.method in ("cookie", "cookieSession", "session") and c.args:
            opts = c.args[2] if c.method == "cookie" and len(c.args) >= 3 else c.args[0]
            if re.search(r"\bhttpOnly\s*:\s*false\b|\bsecure\s*:\s*false\b", opts):
                send("EXPRESS_INSECURE_COOKIE", "warning", "security", "Cookie options explicitly disable httpOnly or secure flag (CWE-1004/614).", c.line)

        if c.method == "cors" and not c.receiver and c.args:
            opts = c.args[0]
            has_star = bool(re.search(r"\borigin\s*:\s*['\"]\*['\"]", opts))
            ref_true = bool(re.search(r"\borigin\s*:\s*true\b", opts))
            creds = bool(re.search(r"\bcredentials\s*:\s*true\b", opts))
            if has_star or (ref_true and creds):
                send(
                    "EXPRESS_CORS_WILDCARD", "error" if creds else "warning", "security",
                    "CORS allows any origin" + (" with credentials enabled" if creds else "") + " (CWE-942).",
                    c.line,
                )
        elif c.method in ("setHeader", "set", "header") and re.search(r"(?:^|\.)(?:res|response|reply)$", recv_low) and len(c.args) >= 2:
            h_lit = _str_literal(c.args[0])
            if h_lit and h_lit.lower() == "access-control-allow-origin":
                val_arg = c.args[1]
                val_lit = _str_literal(val_arg)
                if val_lit == "*":
                    send("EXPRESS_CORS_WILDCARD", "warning", "security", "Access-Control-Allow-Origin is set to wildcard '*' (CWE-942).", c.line)
                else:
                    prov = _prov.analyze_braced_expr(val_arg, sc, c.line, language="javascript", context_kind="cors")
                    fn_body = "\n".join(lines[max(0, (sc.start_line if sc else c.line) - 1):(sc.end_line if sc else c.line + 1)])
                    allowlist_checked = bool(re.search(r"\.(?:includes|has|indexOf|test|startsWith)\s*\(|allowedOrigins|allowlist|whitelist", fn_body, re.I))
                    if prov.has_request_input and not allowlist_checked:
                        send(
                            "EXPRESS_CORS_WILDCARD", "error", "security",
                            f"Access-Control-Allow-Origin reflects unvalidated request Origin ({prov.evidence}) (CWE-942).",
                            c.line,
                        )


# --------------------------------------------------------------------------------------------------------------------- Go
def _go_sql_arg_index(method: str, args: Tuple[str, ...]) -> Optional[int]:
    if not args:
        return None
    if method in ("SelectContext", "GetContext"):
        return 2 if len(args) > 2 else None
    if method in ("Select", "Get"):
        return 1 if len(args) > 1 else None
    if method in _GO_SQL_CTX_METHODS:
        return 1 if len(args) > 1 else None
    return 0


def check_go(text: str, lines: List[str], emit: Emit) -> None:
    emitted: Set[Tuple[str, int]] = set()

    def send(rule: str, severity: str, category: str, message: str, ln: int) -> None:
        key = (rule, ln)
        if key not in emitted:
            emitted.add(key)
            emit(rule, severity, category, message, ln)

    for idx, line in enumerate(lines, 1):
        if not _code(line):
            continue
        if re.search(r"InsecureSkipVerify\s*:\s*true", line):
            send("GO_INSECURE_TLS", "error", "security", "TLS certificate verification is switched off (CWE-295).", idx)
        if re.search(r"\b(?:md5|sha1)\.(?:New|Sum)\s*\(", line):
            send("GO_WEAK_CRYPTO", "warning", "security", "MD5/SHA-1 is broken for security uses (CWE-327).", idx)
        m = re.search(r"\.(?:Query|QueryRow|Exec|QueryContext|QueryRowContext|ExecContext)\s*\((.*)$", line)
        if m and SQL_WORDS.search(line) and (re.search(r"fmt\.Sprintf\s*\(", m.group(1)) or re.search(r"\"\s*\+\s*[A-Za-z_]", m.group(1))):
            send("GO_SQL_INJECTION", "error", "security", "SQL is built by formatting values into the string; use placeholders (CWE-89).", idx)
        if re.search(r"exec\.Command(?:Context)?\s*\(\s*(?:ctx\s*,\s*)?\"(?:sh|bash|/bin/sh|/bin/bash|cmd|cmd\.exe|powershell)\"\s*,\s*\"(?:-c|/c|-Command)\"\s*,\s*(?!\"[^\"]*\"\s*\))", line):
            send("GO_COMMAND_INJECTION", "error", "security", "A shell command line is assembled from variables (CWE-78).", idx)
        if re.search(r"\btemplate\.(?:HTML|JS|URL)\s*\(\s*[A-Za-z_]", line):
            send("GO_UNESCAPED_HTML", "warning", "security", "template.HTML() on a variable turns off escaping, which allows XSS (CWE-79).", idx)

    prep = _prov.prepare_text(text, "go")
    scopes = _prov.extract_braced_scopes(text, "go", prepared=prep)
    calls = _prov.find_calls(text, "go", prepared=prep)

    for c in calls:
        sc = _prov.scope_for_line(scopes, c.line)
        recv_low = c.receiver.lower()

        if c.method in _GO_SQL_METHODS and ("GO_SQL_INJECTION", c.line) not in emitted:
            aidx = _go_sql_arg_index(c.method, c.args)
            if aidx is not None:
                arg_sql = c.args[aidx]
                prov = _prov.analyze_braced_expr(arg_sql, sc, c.line, language="go", context_kind="sql")
                if prov.is_dynamic:
                    joined_src = " ".join([arg_sql] + [s for _, _, s in prov.var_chain])
                    has_sql_ctx = SQL_WORDS.search(joined_src) or c.method in ("Query", "QueryRow", "QueryContext", "QueryRowContext", "Raw")
                    if has_sql_ctx:
                        send(
                            "GO_SQL_INJECTION", "error", "security",
                            f"SQL is built dynamically ({prov.evidence}); use placeholders ($1 / ?) (CWE-89).",
                            c.line,
                        )
        elif c.receiver == "fmt" and c.method == "Sprintf" and len(c.args) >= 2:
            inside_sink = any(outer.method in _GO_SQL_METHODS and outer.start < c.start and c.end <= outer.end for outer in calls)
            if not inside_sink and SQL_WORDS.search(c.args[0]) and ("GO_SQL_INJECTION", c.line) not in emitted:
                prov = _prov.analyze_braced_expr(f"fmt.Sprintf({c.raw_args})", sc, c.line, language="go", context_kind="sql")
                if prov.is_dynamic:
                    send(
                        "GO_SQL_INJECTION", "error", "security",
                        f"SQL string formatted via fmt.Sprintf() ({prov.evidence}); use parameterized queries (CWE-89).",
                        c.line,
                    )

        if c.receiver == "template" and c.method in ("HTML", "JS", "URL", "HTMLAttr") and c.args and ("GO_UNESCAPED_HTML", c.line) not in emitted:
            prov = _prov.analyze_braced_expr(c.args[0], sc, c.line, language="go", context_kind="html")
            if not prov.is_literal_only and not prov.is_sanitized and not prov.is_numeric_safe:
                send(
                    "GO_UNESCAPED_HTML", "warning", "security",
                    f"template.{c.method}() bypasses Go template auto-escaping ({prov.evidence}) (CWE-79).",
                    c.line,
                )
        elif (c.method in ("Fprintf", "Fprintln") and c.receiver == "fmt" and len(c.args) >= 2) or (
            c.method == "Write" and c.args and re.search(r"\b(?:w|rw|writer|resp)\b", recv_low)
        ):
            target_arg = c.args[1] if c.receiver == "fmt" else c.args[0]
            prov = _prov.analyze_braced_expr(target_arg, sc, c.line, language="go", context_kind="html")
            combined = " ".join([target_arg] + [s for _, _, s in prov.var_chain])
            if prov.is_dynamic and not prov.is_sanitized and _HTML_TAG_RE.search(combined):
                send(
                    "GO_UNESCAPED_HTML", "warning", "security",
                    f"Unescaped HTML written to HTTP response ({prov.evidence}) (CWE-79).",
                    c.line,
                )

        if '"text/template"' in text and '"html/template"' not in text and c.method in ("Execute", "ExecuteTemplate") and len(c.args) >= 2:
            if re.search(r"\bhttp\.ResponseWriter\b", text) and re.search(r"\b(?:w|rw|writer|resp)\b", c.args[0]):
                send(
                    "GO_UNESCAPED_HTML", "warning", "security",
                    "text/template renders HTTP response without HTML auto-escaping; use html/template (CWE-79).",
                    c.line,
                )

        if "jwt" in text.lower():
            if c.method == "SignedString" and c.args:
                m_b = re.match(r"^\[\]byte\s*\(\s*(.+?)\s*\)$", c.args[0])
                key_arg = m_b.group(1) if m_b else c.args[0]
                lit, desc = _resolve_literal(key_arg, sc, c.line)
                if lit and len(lit) >= 3 and "BEGIN PUBLIC KEY" not in lit and not _secrets.PLACEHOLDER.search(lit):
                    send("SECRET_JWT", "error", "security", f"Hardcoded JWT signing key in SignedString() via {desc} (CWE-798).", c.line)
            elif c.method == "ParseUnverified" and "jwt" in recv_low:
                send("JS_JWT_NONE_ALG", "error", "security", "jwt.ParseUnverified() skips JWT signature verification (CWE-347).", c.line)

        if c.method in ("Set", "Add") and "header()" in recv_low and len(c.args) >= 2:
            h_lit = _str_literal(c.args[0])
            if h_lit and h_lit.lower() == "access-control-allow-origin" and _str_literal(c.args[1]) == "*":
                send("CONFIG_PERMISSIVE_CORS", "warning", "security", "Access-Control-Allow-Origin is set to wildcard '*' (CWE-942).", c.line)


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


def check_python_sql(text: str, lines: List[str], emit: Emit, *, ast_tree: Optional[ast.AST] = None) -> None:
    if ast_tree is not None:
        tree = ast_tree
    else:
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError):
            tree = None
    if tree is not None:
        for line_no, evidence in _prov.py_find_sql_issues(tree):
            emit("PY_SQL_FORMAT", "warning", "security", f"SQL is built dynamically ({evidence}); use query parameters (CWE-89).", line_no)
        return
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
