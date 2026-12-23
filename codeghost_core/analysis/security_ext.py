"""Security checks that look at how a service is exposed, not at one dangerous call.

* Dockerfile: runs as root, unpinned base image, remote ``ADD``, secrets baked into layers, ``curl | sh``, SSH exposed, secret files copied in.
* OpenAPI / Swagger documents: no authentication defined, operations that opt out of it, plain-http servers, API keys in the query string,
  basic auth, the OAuth implicit flow.
* Missing authorization (CWE-862) and object-level access (CWE-639) in Python web handlers (Flask, FastAPI) and Express routes.

All of these are heuristics. They read the file in front of them: a login check done by a gateway, a router-level dependency or a
middleware registered in another file is invisible, so each finding says what was (not) seen and is left to a person. None has an
automatic fix.
"""
from __future__ import annotations

import ast
import json
import re
from typing import Callable, Dict, List, Optional, Set

Emit = Callable[..., None]

SECRET_NAME = re.compile(r"(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|CREDENTIAL)", re.I)
PLACEHOLDER = re.compile(r"^(\$|\{\{|<|your[_-]|changeme|change_me|replace|dummy|sample|example|xxx|todo|none$|null$|false$|true$|\"\"$|''$)|[_-]here$", re.I)
SECRET_FILES = re.compile(r"(^|/)(\.env(\.\w+)?|id_rsa|id_ed25519|\.pypirc|\.git-credentials|\.netrc|credentials|[\w.-]+\.pem|[\w.-]+\.p12|\.aws/?)(\s|$)", re.I)


# --------------------------------------------------------------------------------------------------------- Dockerfile
def check_dockerfile_ext(lines: List[str], emit: Emit) -> None:
    # join continuation lines but remember where each instruction starts
    instrs: List[tuple] = []
    cur, start = "", 0
    for i, raw in enumerate(lines, 1):
        s = raw.rstrip()
        if not cur and (not s.strip() or s.strip().startswith("#")):
            continue
        if not cur:
            start = i
        if s.endswith("\\"):
            cur += s[:-1] + " "
            continue
        instrs.append((start, (cur + s).strip()))
        cur = ""
    if cur:
        instrs.append((start, cur.strip()))
    stage_names: Set[str] = set()
    last_from, user_after_from, user_line = None, None, 0
    for ln, text in instrs:
        word, _, rest = text.partition(" ")
        op, rest = word.upper(), rest.strip()
        if op == "FROM":
            m = re.match(r"(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", rest, re.I)
            image, alias = (m.group(1), m.group(2)) if m else (rest, None)
            if image.lower() != "scratch" and image not in stage_names and "$" not in image and "@sha256:" not in image:
                name = image.rsplit("/", 1)[-1]
                if ":" not in name:
                    emit("DOCKER_FROM_UNPINNED", "warning", "config",
                         f"Base image '{image}' has no tag, so it means ':latest' and changes under you; pin a version or digest.", ln)
            if alias:
                stage_names.add(alias)
            last_from, user_after_from, user_line = ln, None, 0
        elif op == "USER":
            user_after_from, user_line = rest.split(":")[0].strip().lower(), ln
        elif op in ("ENV", "ARG"):
            for m in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)=((?:\"[^\"]*\"|'[^']*'|\S+))", rest):
                name, value = m.group(1), m.group(2).strip("\"'")
                if SECRET_NAME.search(name) and value and not PLACEHOLDER.match(value):
                    emit("DOCKER_SECRET_IN_ENV", "error", "security",
                         f"{op} {name} stores a literal secret in the image; anyone who can pull it can read it (docker history). Use a build secret or a runtime variable (CWE-798).", ln)
        elif op in ("ADD",):
            if re.match(r"(?:--\S+\s+)*https?://", rest, re.I) and "--checksum" not in rest:
                emit("DOCKER_ADD_REMOTE", "warning", "security",
                     "ADD fetches a URL with no checksum; download with curl/wget in a RUN step and verify a hash (or use ADD --checksum).", ln)
        if op in ("COPY", "ADD") and re.search(r"(^|\s|/)\.npmrc(\s|$)", " ".join(rest.split()[:-1]) + " ") and not SECRET_FILES.search(" ".join(rest.split()[:-1]) + " "):
            emit("DOCKER_COPY_NPMRC", "info", "security", ".npmrc is copied into the image; it is harmless config unless it holds a registry _authToken, which would stay in the image layers (use a build secret for tokens).", ln)
        if op in ("COPY", "ADD") and SECRET_FILES.search(" ".join(rest.split()[:-1]) + " "):
            emit("DOCKER_COPY_SECRETS", "error", "security", "A key, credential or .env file is copied into the image and stays in its layers; use a build secret or mount it at runtime.", ln)
        if op == "RUN" and re.search(r"\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b", rest):
            emit("DOCKER_PIPE_TO_SHELL", "error", "security", "Downloads and runs a script in one step without checking it; download, verify a checksum, then run.", ln)
        if op == "EXPOSE" and re.search(r"(?:^|\s)22(?:/tcp)?(?:\s|$)", rest):
            emit("DOCKER_SSH_EXPOSED", "warning", "security", "Port 22 is exposed: a container should not run an SSH server; use docker exec or the orchestrator.", ln)
    if last_from is not None and user_after_from in (None, "root", "0"):
        base = lines[last_from - 1].split()[1:2]
        if not (base and base[0].lower() == "scratch"):
            emit("DOCKER_RUN_AS_ROOT", "warning", "security",
                 "The final image runs as root (no USER instruction, or USER root); a bug in the app then owns the container. Create and switch to an unprivileged user.",
                 user_line or last_from)


# --------------------------------------------------------------------------------------------------------- OpenAPI
HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
PUBLIC_PATH = re.compile(r"login|logout|signin|signup|sign-up|register|token|oauth|auth|health|ping|status|callback|webhook|password|forgot|verify|public|version|metrics|openapi|swagger|docs", re.I)


def _load(text: str) -> Optional[dict]:
    try:
        doc = json.loads(text)
    except ValueError:
        try:
            import yaml
            doc = yaml.safe_load(text)
        except Exception:
            return None
    return doc if isinstance(doc, dict) else None


def _line_of(lines: List[str], pattern: str, after: int = 0) -> int:
    rx = re.compile(pattern)
    for i in range(max(after - 1, 0), len(lines)):
        if rx.search(lines[i]):
            return i + 1
    return after + 1 if after else 1


def check_openapi(text: str, lines: List[str], emit: Emit) -> None:
    if not re.search(r"""["']?(?:openapi|swagger)["']?\s*:""", text[:4000]):
        return
    doc = _load(text)
    if not doc or not (doc.get("openapi") or doc.get("swagger")) or not isinstance(doc.get("paths"), dict):
        return
    schemes = (doc.get("components") or {}).get("securitySchemes") or doc.get("securityDefinitions") or {}
    global_security = doc.get("security")
    paths = doc["paths"]
    ops = [(p, m, o) for p, item in paths.items() if isinstance(item, dict) for m, o in item.items() if m.lower() in HTTP_METHODS and isinstance(o, dict)]
    if ops and not schemes:
        emit("OPENAPI_NO_AUTH_DEFINED", "warning", "security",
             "The API document defines no security scheme, so every operation is described as open to anyone (CWE-306). If authentication is real, document it.", _line_of(lines, r"""^\s*["']?paths["']?\s*:"""))
    servers = [s.get("url", "") for s in (doc.get("servers") or []) if isinstance(s, dict)]
    if doc.get("host") and doc.get("schemes") and "http" in doc["schemes"] and "https" not in doc["schemes"]:
        servers.append("http://" + str(doc["host"]))
    for url in servers:
        if re.match(r"http://(?!(?:localhost|127\.|0\.0\.0\.0|\[::1\]|[\w.-]*\.(?:local|test|internal|example)\b|example\.))", url, re.I):
            emit("OPENAPI_HTTP_SERVER", "warning", "security", f"Server {url} uses plain http: credentials and data travel unencrypted (CWE-319).", _line_of(lines, re.escape(url.split("//", 1)[-1][:30])))
    for name, sch in (schemes.items() if isinstance(schemes, dict) else []):
        if not isinstance(sch, dict):
            continue
        at = _line_of(lines, r"""^\s*["']?""" + re.escape(str(name)) + r"""["']?\s*:""")
        if sch.get("type") == "apiKey" and sch.get("in") == "query":
            emit("OPENAPI_API_KEY_IN_QUERY", "warning", "security", f"Security scheme '{name}' sends the API key in the query string; URLs end up in logs, history and referrers (CWE-598). Use a header.", at)
        if sch.get("type") == "http" and str(sch.get("scheme", "")).lower() == "basic":
            emit("OPENAPI_BASIC_AUTH", "info", "security", f"Security scheme '{name}' is HTTP basic auth: the password is sent on every request; allow it only over https.", at)
        if sch.get("type") == "oauth2" and "implicit" in (sch.get("flows") or {}) or sch.get("flow") == "implicit":
            emit("OPENAPI_OAUTH_IMPLICIT", "warning", "security", f"Security scheme '{name}' uses the OAuth implicit flow, which puts tokens in the browser URL and is removed in OAuth 2.1; use authorization code with PKCE.", at)
    if schemes:
        for path, method, op in ops:
            sec = op.get("security", global_security)
            if PUBLIC_PATH.search(path) or method.lower() in ("get", "head", "options") and sec is None and not global_security:
                continue
            if not sec and (method.lower() in ("post", "put", "patch", "delete")):
                at = _line_of(lines, r"""^\s*["']?""" + re.escape(path) + r"""["']?\s*:""")
                at = _line_of(lines, r"""^\s*["']?""" + method.lower() + r"""["']?\s*:""", at)
                why = "opts out of authentication (security: [])" if "security" in op else "has no security requirement"
                emit("OPENAPI_OPERATION_NO_AUTH", "warning", "security", f"{method.upper()} {path} {why} although the API defines security schemes (CWE-862). Confirm it is meant to be public.", at)


# --------------------------------------------------------------------------------------------------------- Python handlers
AUTH_DECORATOR = re.compile(r"login|auth|jwt|permission|require|role|admin|protect|secure|token|verify|guard|access|scope", re.I)
AUTH_BODY = re.compile(r"current_user|request\.user|\bg\.user|session\[|session\.get|get_jwt|abort\(\s*40[13]|HTTPException\(\s*(?:status_code\s*=\s*)?40[13]|is_authenticated|is_admin|is_staff|has_perm|check_permission|verify_token|authorization|x-api-key|api_key|\.authenticate\(", re.I)
AUTH_DEP = re.compile(r"user|auth|token|current|permission|admin|role|security|verify|principal|credential|oauth", re.I)
SENSITIVE_PATH = re.compile(r"admin|internal|debug|manage|dump|export|backup|config|secret|impersonate|sudo|root", re.I)
AUTH_PARAM = re.compile(r"current_user|CurrentUser|get_current_\w+|Depends\(\s*\w*(?:user|auth|token|permission|admin|security|principal)", re.I)
OWNER_WORDS = re.compile(r"current_user|request\.user|\bg\.user|owner|user_id|\.user\b|tenant|org(?:anization)?_id|account_id|session|created_by|belongs", re.I)
ROUTE_VERBS = {"get", "post", "put", "patch", "delete"}


def _route_info(dec: ast.expr):
    """(methods, path, router-decorator) when ``dec`` is @app.route/@router.get/... else None."""
    if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
        return None
    attr = dec.func.attr.lower()
    if attr not in ROUTE_VERBS and attr != "route" and attr != "api_route":
        return None
    path = dec.args[0].value if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str) else None
    if path is None:
        for kw in dec.keywords:
            if kw.arg in ("path", "rule") and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                path = kw.value.value
    if path is None:
        return None
    methods = {attr.upper()} if attr in ROUTE_VERBS else set()
    for kw in dec.keywords:
        if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
            methods |= {e.value.upper() for e in kw.value.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)}
    return (methods or {"GET"}), path


def _dec_name(dec: ast.expr) -> str:
    node = dec.func if isinstance(dec, ast.Call) else dec
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def check_authz_py(text: str, lines: List[str], emit: Emit) -> None:
    if not re.search(r"\.(?:route|get|post|put|patch|delete|api_route)\s*\(", text):
        return
    if "before_request" in text or re.search(r"(?:APIRouter|include_router|FastAPI)\s*\([^)]*dependencies\s*=", text) or "add_middleware" in text:
        return                          # a file-wide guard exists; per-route reasoning would be mostly wrong
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return
    guarded_routers = set()                                     # r = APIRouter(dependencies=[Depends(get_current_user)])
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if any(kw.arg == "dependencies" and AUTH_DEP.search(ast.unparse(kw.value)) for kw in node.value.keywords):
                guarded_routers.add(node.targets[0].id)
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        routes = [r for r in (_route_info(d) for d in fn.decorator_list) if r]
        if not routes:
            continue
        methods = set().union(*(m for m, _ in routes))
        path = routes[0][1]
        body_src = "\n".join(lines[fn.lineno - 1:getattr(fn, "end_lineno", fn.lineno)])
        authed = any(AUTH_DECORATOR.search(_dec_name(d)) for d in fn.decorator_list if _route_info(d) is None)
        for a in list(fn.args.defaults) + [d for d in fn.args.kw_defaults if d is not None]:
            if isinstance(a, ast.Call) and _dec_name(a) in ("Depends", "Security", "fastapi.Depends", "fastapi.Security") and AUTH_DEP.search(ast.unparse(a)):
                authed = True
        authed = authed or bool(AUTH_BODY.search(body_src))
        for d in fn.decorator_list:                           # @router.post("/", dependencies=[Depends(get_current_user)])
            if isinstance(d, ast.Call):
                for kw in d.keywords:
                    if kw.arg == "dependencies" and AUTH_DEP.search(ast.unparse(kw.value)):
                        authed = True
                recv = d.func.value if isinstance(d.func, ast.Attribute) else None
                if isinstance(recv, ast.Name) and recv.id in guarded_routers:
                    authed = True
        if not authed and AUTH_PARAM.search(ast.unparse(fn.args)):
            authed = True                                       # def f(user: CurrentUser) / Depends(get_current_active_user)
        if not authed and not PUBLIC_PATH.search(path) and (methods & {"POST", "PUT", "PATCH", "DELETE"} or SENSITIVE_PATH.search(path)):
            emit("PY_ROUTE_NO_AUTH", "warning", "security",
                 f"{'/'.join(sorted(methods))} {path} has no authentication or permission check in its decorators, parameters or body (CWE-862). "
                 "If a gateway or middleware elsewhere guards it, say so in a comment; otherwise add the check.", fn.lineno)
            continue
        if authed:
            params = set(re.findall(r"[<{](?:[\w]+:)?(\w*id\w*)[>}]", path))
            if params and not OWNER_WORDS.search(body_src):
                for p in params:
                    m = re.search(r"(?:\.get\(\s*%s\b|get_or_404\(\s*%s\b|filter_by\(\s*\w*id\w*\s*=\s*%s\b|objects\.(?:get|filter)\(\s*(?:pk|id)\s*=\s*%s\b|get_object_or_404\([^)]*(?:pk|id)\s*=\s*%s\b)" % ((re.escape(p),) * 5), body_src)
                    if m:
                        emit("PY_IDOR_RISK", "warning", "security",
                             f"The record is looked up by '{p}' from the URL and nothing in this handler ties it to the signed-in user, so any user may be able to read or change anyone's record (CWE-639). "
                             "Filter by owner or check ownership.", fn.lineno + body_src[:m.start()].count("\n"))
                        break


# --------------------------------------------------------------------------------------------------------- Express
EXPRESS_ROUTE = re.compile(r"""\b(?:app|router|api|server)\.(post|put|patch|delete)\(\s*(['"`])([^'"`]+)\2\s*,\s*(?:async\s*)?(?:\(|function\b|\w+\s*=>)""")
JS_AUTH = re.compile(r"passport|authenticate|requireAuth|isAuthenticated|isLoggedIn|ensureLoggedIn|verifyToken|jwt|authMiddleware|authorize|checkAuth|protect\b|requireLogin|bearer|req\.user|req\.session|\bcan\(", re.I)


def check_authz_js(text: str, lines: List[str], emit: Emit) -> None:
    if not EXPRESS_ROUTE.search(text):
        return
    if re.search(r"\.use\(\s*[^)]*(?:auth|passport|jwt|protect|session)", text, re.I):
        return
    for idx, line in enumerate(lines, 1):
        m = EXPRESS_ROUTE.search(line)
        if not m or PUBLIC_PATH.search(m.group(3)) or line.lstrip().startswith(("*", "//", "/*")):   # usage examples in doc comments (hono)
            continue
        stop = next((j for j in range(idx, min(idx + 25, len(lines))) if re.match(r"\s*(?:app|router|api|server)\.\w+\(", lines[j])), min(idx + 25, len(lines)))
        window = "\n".join(lines[idx - 1:stop])
        if JS_AUTH.search(window):
            continue
        emit("JS_ROUTE_NO_AUTH", "warning", "security",
             f"{m.group(1).upper()} {m.group(3)} is registered with no auth middleware and its handler does not look at the user (CWE-862). "
             "If authentication is applied in another file, check that this route is covered.", idx)


# --------------------------------------------------------------------------------------------------------- fix metadata
MANUAL = {
    "DOCKER_RUN_AS_ROOT", "DOCKER_FROM_UNPINNED", "DOCKER_ADD_REMOTE", "DOCKER_SECRET_IN_ENV", "DOCKER_PIPE_TO_SHELL", "DOCKER_SSH_EXPOSED", "DOCKER_COPY_SECRETS", "DOCKER_COPY_NPMRC",
    "OPENAPI_NO_AUTH_DEFINED", "OPENAPI_OPERATION_NO_AUTH", "OPENAPI_HTTP_SERVER", "OPENAPI_API_KEY_IN_QUERY", "OPENAPI_BASIC_AUTH", "OPENAPI_OAUTH_IMPLICIT",
    "PY_ROUTE_NO_AUTH", "PY_IDOR_RISK", "JS_ROUTE_NO_AUTH",
}
HINTS = {
    "DOCKER_RUN_AS_ROOT": "Add near the end: RUN useradd --system --uid 10001 app  then  USER app  (and chown the folders the app writes to).",
    "DOCKER_FROM_UNPINNED": "Name a version: FROM python:3.12-slim, or a digest: FROM python@sha256:...",
    "DOCKER_ADD_REMOTE": "RUN curl -fsSLo file URL && echo \"<sha256>  file\" | sha256sum -c -  (or ADD --checksum=sha256:... URL).",
    "DOCKER_SECRET_IN_ENV": "Rotate the secret (it is already in the image layers). Pass it at run time (-e / secrets) or use RUN --mount=type=secret.",
    "DOCKER_PIPE_TO_SHELL": "Download to a file, verify its checksum or signature, then run it.",
    "DOCKER_SSH_EXPOSED": "Remove EXPOSE 22 and the SSH server; use docker exec / kubectl exec.",
    "DOCKER_COPY_SECRETS": "Rotate the credential, remove the file from the image (and add it to .dockerignore); use a build secret instead.",
    "DOCKER_COPY_NPMRC": "Open .npmrc: if it has an _authToken, rotate it and pass it with RUN --mount=type=secret instead; if it is plain config, ignore this note.",
    "OPENAPI_NO_AUTH_DEFINED": "Add components.securitySchemes (e.g. bearer JWT) and a top-level security requirement that matches how the API really authenticates.",
    "OPENAPI_OPERATION_NO_AUTH": "Add a security requirement to the operation, or confirm it is public (login, health) and keep security: [] on purpose.",
    "OPENAPI_HTTP_SERVER": "Change the server URL to https:// and redirect http to https at the edge.",
    "OPENAPI_API_KEY_IN_QUERY": "Move the key to a header (in: header, name: X-API-Key) and rotate keys already seen in logs.",
    "OPENAPI_BASIC_AUTH": "Prefer bearer tokens; if basic auth stays, serve it only over https.",
    "OPENAPI_OAUTH_IMPLICIT": "Use the authorization code flow with PKCE.",
    "PY_ROUTE_NO_AUTH": "Add the project's login/permission decorator or dependency, and check the caller may do this action.",
    "PY_IDOR_RISK": "Filter by the signed-in user (e.g. Model.query.filter_by(id=id, owner_id=current_user.id).first_or_404()) or compare owner_id before acting.",
    "JS_ROUTE_NO_AUTH": "Put the auth middleware in the route (app.post(path, requireAuth, handler)) or on the router, and check the user may do this action.",
}
