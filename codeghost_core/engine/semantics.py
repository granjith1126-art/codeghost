"""Uniform CFG-aware forward taint, predicate guard, and framework semantic analyzer."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from codeghost_core.analysis.provenance import (
    HTML_SANITIZER_RE,
    NUMERIC_SAFE_CALL_RE,
    REQUEST_INPUT_RE,
    is_safe_fixed_redirect,
    is_safe_fixed_ssrf_url,
)
from codeghost_core.engine.ir import (
    CFGBlock,
    CallSite,
    DataFlowFinding,
    FunctionIR,
    ModuleIR,
    PredicateGuard,
)

# ---------------------------------------------------------------------------
# Sanitizer & Validator Semantic Table (CWE-scoped: never over-neutralize!)
# ---------------------------------------------------------------------------

_CWE_SANITIZERS: Tuple[Tuple[re.Pattern[str], Tuple[str, ...], str], ...] = (
    (NUMERIC_SAFE_CALL_RE, ("sqli", "cmdi", "xss", "path_traversal", "open_redirect", "ssrf", "ldap", "xpath", "ssti", "log_injection"), "numeric_cast"),
    (HTML_SANITIZER_RE, ("xss",), "html_escape"),
    (re.compile(r"\b(?:shlex\.quote|pipes\.quote|escapeshellarg|escapeshellcmd)\s*\("), ("cmdi",), "shell_quote"),
    (re.compile(r"\b(?:os\.path\.basename|path\.basename|filepath\.Base|FilenameUtils\.getName|secure_filename)\s*\("), ("path_traversal",), "basename_strip"),
    (re.compile(r"\b(?:urllib\.parse\.quote|encodeURIComponent|url\.QueryEscape|URLEncoder\.encode)\s*\("), ("open_redirect", "xss"), "url_encode"),
    (re.compile(r"\.test\s*\([^)]+\)\s*\?|\b(?:is_safe_url|isSafeUrl|url_for|url_has_allowed_host_and_scheme|validate_url|validateUrl)\b"), ("open_redirect", "ssrf"), "redirect_ssrf_guard"),
    (re.compile(r"\b(?:re\.sub\s*\([^,]*\[\\r\\n\]|\.replace\(['\"]\\n['\"]|\.replace\(['\"]\\r['\"]|sanitizeLog)\b"), ("log_injection",), "log_newline_strip"),
    (re.compile(r"\b(?:json\.loads|yaml\.safe_load|SafeLoader|CSafeLoader)\b"), ("deserialization",), "safe_loader"),
)

_IDENT_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\b")
_PURE_CONST_RE = re.compile(r"""^\s*(?:True|False|None|null|nil|\d+(?:\.\d+)?|["'][^"'{}]*["']|`[^`${}]*`)\s*$""")


def _mask_plain_strings(expr: str) -> str:
    """Replace plain string literal interiors with spaces while keeping f-string `{...}` and JS `${...}` code active."""
    out: List[str] = []
    n = len(expr)
    i = 0
    while i < n:
        ch = expr[i]
        if ch == "`":
            out.append(" ")
            i += 1
            while i < n:
                if expr[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if expr[i] == "`":
                    i += 1
                    break
                if expr.startswith("${", i):
                    out.append(" ")
                    i += 2
                    depth = 1
                    while i < n and depth > 0:
                        if expr[i] == "{":
                            depth += 1
                        elif expr[i] == "}":
                            depth -= 1
                            if depth == 0:
                                i += 1
                                break
                        out.append(expr[i])
                        i += 1
                    continue
                i += 1
            out.append(" ")
        elif ch in ('"', "'"):
            is_f = i > 0 and expr[i - 1] in ("f", "F") and (i < 2 or not (expr[i - 2].isalnum() or expr[i - 2] == "_"))
            quote = expr[i:i + 3] if expr[i:i + 3] == ch * 3 else ch
            out.append(" ")
            i += len(quote)
            while i < n:
                if expr[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if expr.startswith(quote, i):
                    i += len(quote)
                    break
                if is_f and expr[i] == "{":
                    if i + 1 < n and expr[i + 1] == "{":
                        i += 2
                        continue
                    out.append(" ")
                    i += 1
                    depth = 1
                    while i < n and depth > 0:
                        if expr[i] == "{":
                            depth += 1
                        elif expr[i] == "}":
                            depth -= 1
                            if depth == 0:
                                i += 1
                                break
                        out.append(expr[i])
                        i += 1
                    continue
                i += 1
            out.append(" ")
        else:
            out.append(ch)
            i += 1
    return "".join(out)

_ROUTE_DECORATOR_HINT = re.compile(r"\b(?:route|get|post|put|delete|patch|api_route|RequestMapping|GetMapping|PostMapping)\b", re.I)

# Sink rules mapped by callee or full_name
_SQL_EXEC_METHODS = {
    "execute", "executemany", "executescript", "raw",
    "executeQuery", "executeUpdate", "prepareStatement", "createStatement",
    "query", "queryForObject", "queryForList", "queryForMap",
    "Query", "QueryRow", "Exec", "QueryContext", "ExecContext", "Raw",
}

_CMD_SINKS = {
    "os.system": "cmdi",
    "os.popen": "cmdi",
    "subprocess.run": "cmdi",
    "subprocess.Popen": "cmdi",
    "subprocess.call": "cmdi",
    "subprocess.check_output": "cmdi",
    "subprocess.check_call": "cmdi",
    "child_process.exec": "cmdi",
    "child_process.execSync": "cmdi",
    "exec.Command": "cmdi",
    "exec.CommandContext": "cmdi",
    "Runtime.getRuntime().exec": "cmdi",
}

_SSRF_METHODS = {
    "requests.get", "requests.post", "requests.put", "requests.delete", "requests.patch", "requests.head", "requests.request",
    "session.get", "session.post", "session.put", "session.delete", "session.request",
    "httpx.get", "httpx.post", "httpx.put", "httpx.delete", "httpx.request",
    "urllib.request.urlopen", "urlopen", "urllib3.PoolManager().request",
    "http.client.HTTPConnection", "http.client.HTTPSConnection",
    "fetch", "axios", "axios.get", "axios.post", "axios.put", "axios.delete", "axios.request",
    "got", "got.get", "got.post", "http.request", "https.request", "https.get",
    "http.Get", "http.Post", "http.Head", "http.NewRequest", "http.NewRequestWithContext", "client.Do", "net.Dial",
    "restTemplate.getForObject", "restTemplate.getForEntity", "restTemplate.postForObject", "restTemplate.exchange",
    "HttpRequest.newBuilder", "URI.create", "Jsoup.connect", "openConnection", "openStream",
}

_XSS_METHODS = {
    "render_template_string", "Markup", "mark_safe",
    "res.send", "document.write", "document.writeln",
}

_PATH_METHODS = {
    "open", "io.open", "send_file", "send_from_directory", "shutil.copy", "shutil.copyfile", "shutil.move", "shutil.rmtree",
    "os.remove", "os.unlink", "os.makedirs", "pathlib.Path", "Path",
    "read_text", "read_bytes", "write_text", "write_bytes", "extractall",
    "readFile", "readFileSync", "writeFile", "writeFileSync", "createReadStream", "createWriteStream",
    "fs.readFile", "fs.readFileSync", "fs.writeFile", "fs.writeFileSync",
    "fs.promises.readFile", "fs.promises.writeFile", "fs.createReadStream", "fs.unlink",
    "res.sendFile", "res.download",
    "os.Open", "os.OpenFile", "os.ReadFile", "os.WriteFile", "os.Create", "os.Remove", "os.RemoveAll",
    "ioutil.ReadFile", "ioutil.WriteFile", "http.ServeFile",
    "Files.readString", "Files.readAllBytes", "Files.write", "Files.newInputStream", "Files.newBufferedReader",
    "Files.copy", "Files.move", "Paths.get", "Path.of", "File", "FileInputStream", "FileOutputStream", "FileReader", "FileWriter",
}

_DESER_METHODS = {
    "pickle.loads", "pickle.load", "cPickle.loads", "yaml.load", "yaml.unsafe_load",
    "marshal.loads", "jsonpickle.decode", "unserialize",
}

_REDIRECT_METHODS = {
    "redirect", "res.redirect", "sendRedirect", "http.Redirect",
}

_LOG_METHODS = {
    "logger.info", "logger.warning", "logger.error", "logger.debug",
    "logging.info", "logging.warning", "logging.error", "log.info", "log.error",
    "console.log", "console.error",
}


@dataclass
class _VarState:
    tainted: bool = False
    source_line: int = 0
    source_expr: str = ""
    sanitized_cwes: Set[str] = field(default_factory=set)
    is_constant: bool = False
    path: List[str] = field(default_factory=list)

    def copy(self) -> "_VarState":
        return _VarState(
            tainted=self.tainted,
            source_line=self.source_line,
            source_expr=self.source_expr,
            sanitized_cwes=set(self.sanitized_cwes),
            is_constant=self.is_constant,
            path=list(self.path),
        )


def _sanitized_cwes_for_expr(expr: str) -> Tuple[Set[str], List[str]]:
    cwes: Set[str] = set()
    names: List[str] = []
    for pat, cwe_tuple, name in _CWE_SANITIZERS:
        if pat.search(expr):
            cwes.update(cwe_tuple)
            names.append(name)
    if is_safe_fixed_ssrf_url(expr):
        cwes.add("ssrf")
        names.append("fixed_host_url")
    if is_safe_fixed_redirect(expr):
        cwes.add("open_redirect")
        names.append("fixed_relative_path")
    return cwes, names


def _merge_states(states: Iterable[Dict[str, _VarState]]) -> Dict[str, _VarState]:
    merged: Dict[str, _VarState] = {}
    for st in states:
        for var, vs in st.items():
            if var not in merged:
                merged[var] = vs.copy()
            else:
                cur = merged[var]
                if vs.tainted and not cur.tainted:
                    cur.tainted = True
                    cur.source_line = vs.source_line
                    cur.source_expr = vs.source_expr
                    cur.path = list(vs.path)
                # Conservative intersection of sanitizers across merged paths!
                if vs.tainted and cur.tainted:
                    cur.sanitized_cwes &= vs.sanitized_cwes
                elif not vs.tainted and not cur.tainted:
                    cur.sanitized_cwes |= vs.sanitized_cwes
    return merged


def _apply_guards(env: Dict[str, _VarState], guards: Sequence[PredicateGuard]) -> None:
    for g in guards:
        if g.negated:
            continue
        if g.var_name in env:
            env[g.var_name].sanitized_cwes.update(g.neutralizes_cwes)
        elif "." not in g.var_name:
            base_var = g.var_name
            env[base_var] = _VarState(sanitized_cwes=set(g.neutralizes_cwes))
        else:
            env[g.var_name] = _VarState(sanitized_cwes=set(g.neutralizes_cwes))


def _eval_expr_taint(expr: str, env: Dict[str, _VarState], line: int) -> _VarState:
    txt = (expr or "").strip()
    if not txt or _PURE_CONST_RE.match(txt):
        return _VarState(tainted=False, is_constant=True)

    expr_san, san_names = _sanitized_cwes_for_expr(txt)

    if REQUEST_INPUT_RE.search(txt):
        # Respect exact CFG predicate guards registered for this request expression (e.g. `req.query.next`)
        merged_san = set(expr_san)
        if txt in env:
            merged_san.update(env[txt].sanitized_cwes)
        return _VarState(
            tainted=True,
            source_line=line,
            source_expr=txt[:80],
            sanitized_cwes=merged_san,
            path=san_names[:],
        )

    # Propagate from referenced identifiers outside string literals in RHS
    best: Optional[_VarState] = None
    for ident in _IDENT_RE.findall(_mask_plain_strings(txt)):
        vs = env.get(ident)
        if vs is not None and vs.tainted:
            if best is None:
                best = vs.copy()
            else:
                best.sanitized_cwes &= vs.sanitized_cwes

    if best is None:
        return _VarState(tainted=False, sanitized_cwes=set(expr_san))

    best.sanitized_cwes.update(expr_san)
    if san_names:
        best.path.append(f"sanitized({','.join(san_names)})@{line}")
    return best


def _python_shell_true(call: CallSite) -> bool:
    for k, v in call.kw_args:
        if k == "shell" and v.strip() == "True":
            return True
    return False


def _python_shell_argv(call: CallSite) -> Optional[str]:
    """Return payload arg when `subprocess.run(["sh", "-c", payload])` invokes a shell interpreter."""
    if not call.args:
        return None
    arg0 = call.args[0].strip()
    if not (arg0.startswith("[") and arg0.endswith("]")):
        return None
    m_sh = re.match(r"""^\[\s*['"](?:[^'"]*[/\\])?(?:sh|bash|zsh|dash|ksh|cmd|cmd\.exe|powershell|pwsh)['"]\s*,\s*['"](?:-c|/c|-Command)['"]\s*,\s*(.+?)\s*(?:,\s*[^]]+)?\]$""", arg0)
    return m_sh.group(1).strip() if m_sh else None


def _is_safe_parameterized_sql(call: CallSite) -> bool:
    if len(call.args) + len(call.kw_args) < 2:
        # Prepare-then-execute pattern e.g. prepareStatement("SELECT ... ?") without string concat
        return False
    first = call.args[0].strip() if call.args else ""
    if re.search(r"[?]|%\w|\$\d+|:\w+", first) and not re.search(r"""\+|%[^s\d]|\.format\s*\(|f["']|\$\{""", first):
        return True
    if _PURE_CONST_RE.match(first):
        return True
    return False


_ORM_SESSION_USE = re.compile(r"\bsession\.(?:add|add_all|commit|exec|execute|query|refresh|flush|rollback|scalars?)\s*\(|"
                              r"\bSessionDep\b|\bAsyncSession\b|:\s*Session\b")


def _classify_sink(call: CallSite, language: str, fn_ir: Optional[FunctionIR] = None) -> Optional[Tuple[str, str, str, str]]:
    """Return (rule_id, cwe, category, severity) if ``call`` is a dangerous sink, else None."""
    full = call.full_name
    callee = call.callee
    if language == "python" and full.startswith("session.") and fn_ir is not None and _ORM_SESSION_USE.search(fn_ir.source_text):
        return None        # an ORM session (session.get(Hero, id), session.delete(hero), session.commit()), not HTTP

    if full in _CMD_SINKS or (callee == "system" and call.receiver == "os") or full.startswith(("os.spawn", "os.exec", "os.posix_spawn")) or full in ("pty.spawn", "asyncio.create_subprocess_shell"):
        if language == "python" and callee in ("run", "Popen", "call", "check_output", "check_call", "create_subprocess_exec"):
            if not _python_shell_true(call) and not _python_shell_argv(call) and call.args and call.args[0].strip().startswith("["):
                return None
        return ("ENG-CMDI-001", "CWE-78", "cmdi", "error")

    if callee in _SQL_EXEC_METHODS or full in _SQL_EXEC_METHODS:
        if _is_safe_parameterized_sql(call):
            return None
        return ("ENG-SQLI-001", "CWE-89", "sqli", "error")

    if full in _SSRF_METHODS or callee in ("urlopen", "openConnection", "openStream"):
        return ("ENG-SSRF-001", "CWE-918", "ssrf", "warning")
    if language == "go" and callee in ("Get", "Post", "PostForm", "Head", "Do", "NewRequest", "NewRequestWithContext") and call.receiver and not re.search(r"\b(?:c|ctx|gin|fiber|echo|r|req)\b", call.receiver.lower()):
        return ("ENG-SSRF-001", "CWE-918", "ssrf", "warning")

    if full in _XSS_METHODS or callee in ("render_template_string", "mark_safe"):
        return ("ENG-XSS-001", "CWE-79", "xss", "error")

    if full in _PATH_METHODS or callee in (
        "send_file", "sendFile", "readFileSync", "writeFileSync", "ServeFile",
        "readAllBytes", "newInputStream", "FileInputStream", "FileOutputStream",
    ):
        return ("ENG-PATH-001", "CWE-22", "path_traversal", "error")
    if callee in ("read_text", "read_bytes", "write_text", "write_bytes") and call.receiver:
        return ("ENG-PATH-001", "CWE-22", "path_traversal", "error")

    if full in _DESER_METHODS:
        if callee == "load" and any(k == "Loader" and "Safe" in v for k, v in call.kw_args):
            return None
        return ("ENG-DESER-001", "CWE-502", "deserialization", "error")

    if full in _REDIRECT_METHODS or callee in ("sendRedirect", "Redirect"):
        return ("ENG-REDIR-001", "CWE-601", "open_redirect", "warning")

    if full in _LOG_METHODS:
        return ("ENG-LOG-001", "CWE-117", "log_injection", "info")

    return None


def _fn_has_java_canonical_path_guard(fn_ir: FunctionIR, call: CallSite) -> bool:
    """In Java, `new File(base, name)` is safe when the enclosing method canonicalizes and checks base prefix."""
    if fn_ir.language != "java" or call.callee != "File":
        return False
    src = fn_ir.source_text or ""
    return bool(re.search(r"(?:getCanonicalPath|toRealPath|\.normalize)\s*\(\s*\)\s*\.\s*startsWith\s*\(", src))


def _sink_payload_exprs(call: CallSite, cat: str) -> List[str]:
    """Return candidate expressions feeding ``call`` (args, keyword url/path, or receiver)."""
    exprs: List[str] = []
    if cat == "ssrf":
        if call.full_name.endswith(".NewRequestWithContext") and len(call.args) >= 3:
            exprs.append(call.args[2])
        elif call.callee in ("request", "NewRequest") and len(call.args) >= 2:
            exprs.append(call.args[1])
        for k, v in call.kw_args:
            if k in ("url", "uri", "endpoint", "target"):
                exprs.append(v)
        if not exprs and call.args:
            exprs.append(call.args[0])
        if call.receiver and call.callee in ("openConnection", "openStream"):
            exprs.append(call.receiver)
        return [e for e in exprs if e]

    if cat == "path_traversal":
        if call.callee in ("read_text", "read_bytes", "write_text", "write_bytes", "open") and call.receiver and not call.args:
            return [call.receiver]
        if call.full_name == "http.ServeFile" and len(call.args) >= 3:
            return [call.args[2]]
        if call.callee in ("send_from_directory", "File", "get", "of", "copy", "copyfile", "move") and len(call.args) >= 2:
            exprs.extend(call.args)
        elif call.args:
            exprs.append(call.args[0])
        for k, v in call.kw_args:
            if k in ("path", "filename", "file", "dst", "src"):
                exprs.append(v)
        if call.receiver and call.callee == "extractall":
            exprs.append(call.receiver)
        return [e for e in exprs if e]

    if cat == "open_redirect" and call.full_name == "http.Redirect" and len(call.args) >= 3:
        return [call.args[2]]

    if cat == "cmdi":
        sh_arg = _python_shell_argv(call)
        if sh_arg:
            return [sh_arg]
        if call.full_name.startswith("os.spawn") and len(call.args) >= 2:
            return list(call.args[1:])
        return list(call.args[:2]) if call.args else []

    if call.args:
        return [call.args[0]]
    return []


_INJECTED_ANNOTATION = re.compile(r"\b(?:Depends|Security)\s*\(|^\s*(?:\w+\.)*(?:\w*Deps?|\w*Dependency|Session|AsyncSession|"
                                  r"BackgroundTasks|Response|HTTPConnection|SecurityScopes)\s*$")


def injected_params(fn_ir: FunctionIR) -> Set[str]:
    """FastAPI parameters the framework fills from dependencies (`session: SessionDep`, `db=Depends(get_db)`,
    `background: BackgroundTasks`): they are not request input (FastAPI SQLModel tutorials: session.delete(hero)
    was SSRF from `param:session`)."""
    if fn_ir.language != "python" or not fn_ir.source_text:
        return set()
    head = fn_ir.source_text.split(":\n", 1)[0]
    m = re.search(r"\bdef\s+\w+\s*\((.*)\)\s*(?:->[^:]*)?$", head, re.S)
    if not m:
        return set()
    out: Set[str] = set()
    depth, cur, parts = 0, "", []
    for ch in m.group(1):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    for part in parts:
        pm = re.match(r"\s*\**(\w+)\s*(?::\s*(.*?))?\s*(?:=\s*(.*))?$", part, re.S)
        if not pm:
            continue
        ann, default = pm.group(2) or "", pm.group(3) or ""
        if _INJECTED_ANNOTATION.search(ann) or re.search(r"\b(?:Depends|Security)\s*\(", default):
            out.add(pm.group(1))
    return out


def _is_entry_route(fn_ir: FunctionIR) -> bool:
    if any(_ROUTE_DECORATOR_HINT.search(d) for d in fn_ir.decorators):
        return True
    if fn_ir.language == "go" and any(p in ("w", "r", "c", "ctx") for p in fn_ir.params):
        return True
    if fn_ir.language in ("javascript", "typescript", "tsx") and any(p in ("req", "request", "ctx") for p in fn_ir.params):
        return True
    if fn_ir.language in ("python", "java") and any(p in ("req", "request", "httpServletRequest", "servletRequest") for p in fn_ir.params):
        return True
    if fn_ir.language == "python" and fn_ir.name == "lambda_handler" and "event" in fn_ir.params:
        return True
    return False


def analyze_function_flow(
    fn_ir: FunctionIR,
    *,
    tainted_params: Optional[Set[str]] = None,
) -> List[DataFlowFinding]:
    """Run intraprocedural CFG-aware forward taint analysis with predicate guards on ``fn_ir``."""
    findings: List[DataFlowFinding] = []
    if not fn_ir.blocks:
        return findings

    # Initial environment at entry block
    entry_env: Dict[str, _VarState] = {}
    auto_tainted = _is_entry_route(fn_ir)
    injected = injected_params(fn_ir) if auto_tainted else set()
    for p in fn_ir.params:
        if p in ("self", "cls") or p in injected and not (tainted_params and p in tainted_params):
            continue
        if (tainted_params and p in tainted_params) or auto_tainted:
            entry_env[p] = _VarState(
                tainted=True,
                source_line=fn_ir.start_line,
                source_expr=f"param:{p}",
                path=[f"entry({fn_ir.name}:{p})@{fn_ir.start_line}"],
            )
        else:
            entry_env[p] = _VarState(tainted=False)

    # Index assignments and calls by block id (only reachable blocks!)
    assigns_by_blk: Dict[int, List] = {}
    calls_by_blk: Dict[int, List[CallSite]] = {}
    for asg in fn_ir.assignments:
        if asg.line in fn_ir.unreachable_lines:
            continue
        blk = fn_ir.block_for_line(asg.line)
        bid = blk.id if blk else asg.block_id
        assigns_by_blk.setdefault(bid, []).append(asg)

    for c in fn_ir.calls:
        if c.line in fn_ir.unreachable_lines:
            continue
        blk = fn_ir.block_for_line(c.line)
        if blk and blk.reachable:
            calls_by_blk.setdefault(blk.id, []).append(c)

    # Worklist over CFG blocks (bounded passes for loops)
    in_states: Dict[int, Dict[str, _VarState]] = {0: entry_env}
    out_states: Dict[int, Dict[str, _VarState]] = {}

    for _pass in range(max(3, len(fn_ir.blocks) * 2)):
        changed = False
        for blk in fn_ir.blocks:
            if not blk.reachable:
                continue
            if blk.id == 0:
                env = {k: v.copy() for k, v in entry_env.items()}
            else:
                pred_outs = [out_states[p] for p in blk.preds if p in out_states]
                if not pred_outs:
                    continue
                env = _merge_states(pred_outs)
            _apply_guards(env, blk.guards_in)
            in_states[blk.id] = {k: v.copy() for k, v in env.items()}

            for asg in sorted(assigns_by_blk.get(blk.id, ()), key=lambda a: a.line):
                rhs_state = _eval_expr_taint(asg.value_expr, env, asg.line)
                if rhs_state.tainted:
                    rhs_state.path.append(f"{asg.target} <- {asg.value_expr[:60]}@{asg.line}")
                env[asg.target] = rhs_state

            prev = out_states.get(blk.id)
            if prev is None or len(prev) != len(env) or any(
                k not in prev or prev[k].tainted != v.tainted or prev[k].sanitized_cwes != v.sanitized_cwes
                for k, v in env.items()
            ):
                out_states[blk.id] = env
                changed = True
        if not changed:
            break

    # Evaluate sinks inside each reachable block using block-level environment ordered by line
    seen_findings: Set[Tuple[str, int, str]] = set()
    for blk in fn_ir.blocks:
        if not blk.reachable:
            continue
        env = {k: v.copy() for k, v in in_states.get(blk.id, {}).items()}
        events: List[Tuple[int, str, object]] = []
        for asg in assigns_by_blk.get(blk.id, ()):
            events.append((asg.line, "asg", asg))
        for call in calls_by_blk.get(blk.id, ()):
            events.append((call.line, "call", call))
        events.sort(key=lambda e: (e[0], 0 if e[1] == "asg" else 1))

        for _, kind, obj in events:
            if kind == "asg":
                asg = obj
                rhs = _eval_expr_taint(asg.value_expr, env, asg.line)
                if rhs.tainted:
                    rhs.path.append(f"{asg.target}={asg.value_expr[:50]}@{asg.line}")
                env[asg.target] = rhs
            else:
                call: CallSite = obj
                sink_info = _classify_sink(call, fn_ir.language, fn_ir)
                if sink_info is None:
                    continue
                rule_id, cwe, cat, sev = sink_info
                payloads = _sink_payload_exprs(call, cat)
                if not payloads:
                    continue
                for target_arg in payloads:
                    if cat == "path_traversal" and _fn_has_java_canonical_path_guard(fn_ir, call):
                        continue
                    arg_state = _eval_expr_taint(target_arg, env, call.line)
                    if not arg_state.tainted:
                        continue
                    if cat in arg_state.sanitized_cwes:
                        continue
                    # Additional SQL keyword check when callee is generic `execute`/`query`
                    if cat == "sqli" and call.callee in ("execute", "query", "raw") and not re.search(
                        r"(?:select|insert|update|delete|from|where|sql|stmt)",
                        f"{target_arg} {arg_state.source_expr} {' '.join(arg_state.path)}",
                        re.I,
                    ):
                        continue
                    fkey = (rule_id, call.line, call.full_name)
                    if fkey in seen_findings:
                        break
                    seen_findings.add(fkey)
                    findings.append(DataFlowFinding(
                        rule_id=rule_id,
                        cwe=cwe,
                        category=cat,
                        severity=sev,
                        file_path=fn_ir.file_path,
                        line=call.line,
                        function_name=fn_ir.qualified_name,
                        source_line=arg_state.source_line,
                        source_expr=arg_state.source_expr,
                        sink_expr=call.raw_expr[:120],
                        message=f"Tainted data from {arg_state.source_expr} (line {arg_state.source_line}) flows to {cat} sink '{call.full_name}' without {cat}-specific sanitization",
                        confidence=0.88 if arg_state.path else 0.78,
                        path_steps=tuple(arg_state.path + [f"sink:{call.full_name}@{call.line}"]),
                        evidence={
                            "cfg_block": blk.id,
                            "guards_active": [g.raw_condition for g in blk.guards_in],
                            "unreachable_lines_skipped": len(fn_ir.unreachable_lines),
                        },
                    ))
                    break

    return findings


def analyze_module(mod: ModuleIR) -> List[DataFlowFinding]:
    """Run intraprocedural CFG/semantic taint analysis across all functions in ``mod``."""
    out: List[DataFlowFinding] = []
    for fn in mod.functions:
        out.extend(analyze_function_flow(fn))
    return out
