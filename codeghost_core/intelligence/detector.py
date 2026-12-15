"""Framework, entry-point, auth-boundary, infra, and trust-boundary detectors."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

from codeghost_core.analysis import iac_rules as _iac
from codeghost_core.analysis import langrules_ext as _ext
from codeghost_core.analysis.universal_scanner import classify_file_type
from codeghost_core.intelligence.models import (
    LANGUAGE_SUPPORT_TIERS,
    AuthBoundary,
    EntryPoint,
    FrameworkSignal,
    InfraAsset,
    TrustBoundary,
)

EXTRA_EXT_LANGUAGES: Dict[str, str] = {
    ".cs": "csharp",
    ".rb": "ruby",
    ".rake": "ruby",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".swift": "swift",
    ".php": "php",
    ".phtml": "php",
    ".prisma": "sql",
    ".graphql": "graphql",
    ".gql": "graphql",
}

_FRAMEWORK_PATTERNS: Tuple[Tuple[str, str, str, re.Pattern[str]], ...] = (
    ("Django", "python", "web", re.compile(r"\b(?:from\s+django|import\s+django)\b")),
    ("Flask", "python", "web", re.compile(r"\b(?:from\s+flask|import\s+flask)\b")),
    ("FastAPI", "python", "web", re.compile(r"\b(?:from\s+fastapi|import\s+fastapi)\b")),
    ("SQLAlchemy", "python", "orm", re.compile(r"\b(?:from\s+sqlalchemy|import\s+sqlalchemy)\b")),
    ("Jinja2", "python", "template", re.compile(r"\b(?:from\s+jinja2|import\s+jinja2)\b")),
    ("Spring Web", "java", "web", re.compile(r"org\.springframework\.web|@(?:Rest)?Controller\b")),
    ("Spring Security", "java", "auth", re.compile(r"org\.springframework\.security|SecurityFilterChain|@PreAuthorize")),
    ("Hibernate / JPA", "java", "orm", re.compile(r"(?:javax|jakarta)\.persistence|org\.hibernate")),
    ("Spring JDBC", "java", "database", re.compile(r"\b(?:JdbcTemplate|NamedParameterJdbcTemplate)\b")),
    ("Apache Turbine", "java", "web", re.compile(r"org\.apache\.turbine|\bBasePeer\b")),
    ("Jakarta Servlet", "java", "web", re.compile(r"(?:javax|jakarta)\.servlet|HttpServlet\b")),
    ("Express", "javascript", "web", re.compile(r"""require\(\s*['"]express['"]\s*\)|from\s+['"]express['"]""")),
    ("Next.js", "typescript", "web", re.compile(r"""from\s+['"]next(?:/[^'"]+)?['"]|require\(\s*['"]next['"]\s*\)""")),
    ("NestJS", "typescript", "web", re.compile(r"@nestjs/|@Controller\s*\(")),
    ("React", "javascript", "web", re.compile(r"""from\s+['"]react['"]|require\(\s*['"]react['"]\s*\)|dangerouslySetInnerHTML""")),
    ("Fastify", "javascript", "web", re.compile(r"""require\(\s*['"]fastify['"]\s*\)|from\s+['"]fastify['"]""")),
    ("jQuery", "javascript", "web", re.compile(r"\bjQuery\s*\(|\$\s*\([^)]+\)\.(?:html|append|css|on)\s*\(")),
    ("Gin", "go", "web", re.compile(r'"github\.com/gin-gonic/gin"')),
    ("Echo", "go", "web", re.compile(r'"github\.com/labstack/echo(?:/v\d+)?"')),
    ("GORM", "go", "orm", re.compile(r'"gorm\.io/gorm"|"github\.com/jinzhu/gorm"')),
    ("net/http", "go", "web", re.compile(r'"net/http"')),
    ("Laravel", "php", "web", re.compile(r"\bIlluminate\\|\bEloquent\b")),
    ("ASP.NET Core", "csharp", "web", re.compile(r"\busing\s+Microsoft\.AspNetCore\b|\[ApiController\]")),
    ("Ruby on Rails", "ruby", "web", re.compile(r"\bActionController::|ApplicationRecord\b")),
)

_PY_ROUTE_DECS = {"route", "get", "post", "put", "delete", "patch", "api_route", "websocket", "api_view"}
_PY_AUTH_DECS = re.compile(r"login_required|permission_required|jwt_required|auth_required|requires_auth|authenticated|Depends", re.I)

_JAVA_MAP_RE = re.compile(
    r"@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\s*(?:\(\s*(?:value\s*=\s*)?['\"]([^'\"]+)['\"])?"
)
_JAVA_AUTH_RE = re.compile(r"@(?:PreAuthorize|Secured|RolesAllowed|PermitAll)|SecurityContextHolder|isAuthenticated")

_JS_ROUTE_RE = re.compile(r"\b(?:app|router|server|fastify)\.(get|post|put|delete|patch|all|use)\s*\(\s*(['\"][^'\"]+['\"])")
_JS_AUTH_GUARD_RE = re.compile(r"\b(?:authenticate|requireAuth|ensureAuth|isAuthenticated|verifyToken|expressJwt|passport\.authenticate)\b|@UseGuards")

_GO_ROUTE_RE = re.compile(r"""\b(?:http|mux|r|router|e|api)\.(HandleFunc|Handle|GET|POST|PUT|DELETE|PATCH)\s*\(\s*"([^"]+)\"""")
_GO_AUTH_RE = re.compile(r"\b(?:authMiddleware|requireAuth|jwtMiddleware|VerifyToken|Authorize)\b")

_AUTH_BOUNDARY_PATTERNS: Tuple[Tuple[str, str, re.Pattern[str]], ...] = (
    ("jwt", "JWT authentication/verification", re.compile(r"(?:\b(?:jwt\.(?:verify|decode|encode)|Jwts\.parser|Algorithm\.HMAC|expressJwt|jwt\.Parse)|@jwt_required)\b")),
    ("spring_security", "Spring Security filter/authorization config", re.compile(r"(?:\b(?:SecurityFilterChain|HttpSecurity)|@(?:EnableWebSecurity|PreAuthorize|Secured|RolesAllowed))\b")),
    ("middleware", "Route/controller authentication middleware", re.compile(r"(?:\b(?:login_required|passport\.authenticate|requireAuth)|@UseGuards)\b|Depends\(\s*(?:get_current_user|verify_\w+|require_\w+|auth_\w+)")),
    ("oauth2", "OAuth2/OIDC configuration", re.compile(r"\b(?:oauth2Login|OAuth2ResourceServer|Authlib|OAuth2PasswordBearer)\b")),
    ("session", "Server-side session management", re.compile(r"\b(?:SESSION_COOKIE_SECURE|express-session|cookieSession|HttpSession)\b")),
)

_SINK_SIGNALS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("http_to_db", re.compile(r"\.(?:execute|executemany|executeQuery|executeUpdate|query|queryForObject|raw|Where|Raw)\s*\(|@Query\b")),
    ("http_to_exec", re.compile(r"\b(?:os\.system|subprocess\.\w+|Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder|exec\.Command|child_process\.exec)\b")),
    ("http_to_fs", re.compile(r"\b(?:open|send_file|readFileSync|createReadStream|new\s+FileInputStream|Files\.read|os\.Open)\s*\(")),
    ("http_to_http", re.compile(r"\b(?:requests\.(?:get|post|request)|httpx\.\w+|urlopen|fetch|axios\.\w+|openConnection|http\.Get)\s*\(")),
    ("http_to_html", re.compile(r"\b(?:render_template_string|make_response|mark_safe|dangerouslySetInnerHTML|\.innerHTML\b|getWriter\(\)\.(?:print|write)|template\.HTML)\b")),
)


def resolve_language(rel_path: str) -> str:
    """Resolve canonical language/type name cleanly using core + extended adapters."""
    ext = Path(rel_path).suffix.lower()
    if ext in EXTRA_EXT_LANGUAGES:
        return EXTRA_EXT_LANGUAGES[ext]
    return classify_file_type(rel_path)


def support_tier_for(language: str) -> str:
    return LANGUAGE_SUPPORT_TIERS.get(language, "generic_universal")


def detect_frameworks(rel_path: str, file_type: str, text: str) -> List[FrameworkSignal]:
    out: List[FrameworkSignal] = []
    seen: Set[str] = set()
    lines = text.splitlines()
    for fw, fw_lang, cat, pat in _FRAMEWORK_PATTERNS:
        if fw in seen:
            continue
        m = pat.search(text)
        if m:
            seen.add(fw)
            line_no = text.count("\n", 0, m.start()) + 1
            snip = lines[line_no - 1].strip()[:120] if 1 <= line_no <= len(lines) else ""
            out.append(FrameworkSignal(fw, fw_lang if fw_lang else file_type, cat, rel_path, line_no, snip))
    return out


def _py_entry_points(rel_path: str, text: str, lines: List[str]) -> List[EntryPoint]:
    out: List[EntryPoint] = []
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return out
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            decs = getattr(node, "decorator_list", [])
            route_dec = None
            method = ""
            route_path = ""
            auth_prot: Optional[bool] = None
            for d in decs:
                src = ast.get_source_segment(text, d) or ""
                target = d.func if isinstance(d, ast.Call) else d
                attr = target.attr if isinstance(target, ast.Attribute) else (target.id if isinstance(target, ast.Name) else "")
                if attr in _PY_ROUTE_DECS:
                    route_dec = src
                    method = attr.upper() if attr in ("get", "post", "put", "delete", "patch") else "ANY"
                    if isinstance(d, ast.Call) and d.args and isinstance(d.args[0], ast.Constant) and isinstance(d.args[0].value, str):
                        route_path = d.args[0].value
                if _PY_AUTH_DECS.search(src):
                    auth_prot = True
            if route_dec is not None:
                fn_src = ast.get_source_segment(text, node) or ""
                if auth_prot is None:
                    auth_prot = True if _PY_AUTH_DECS.search(fn_src) else False
                out.append(
                    EntryPoint(
                        kind="http_route",
                        name=node.name,
                        file_path=rel_path,
                        line=node.lineno,
                        method=method,
                        route_or_target=route_path or f"/{node.name}",
                        framework="python-web",
                        auth_protected=auth_prot,
                        evidence=route_dec[:100],
                    )
                )
            elif node.name in ("lambda_handler", "handler") and any(a.arg == "event" for a in node.args.args):
                out.append(EntryPoint("serverless", node.name, rel_path, node.lineno, "EVENT", node.name, "aws-lambda", None, f"def {node.name}(...)"))
        elif isinstance(node, ast.If):
            seg = ast.get_source_segment(text, node.test) or ""
            if "__name__" in seg and "__main__" in seg:
                out.append(EntryPoint("cli", "__main__", rel_path, node.lineno, "CLI", "__main__", "python", None, seg[:80]))
    return out


def detect_entry_points(rel_path: str, file_type: str, text: str) -> List[EntryPoint]:
    lines = text.splitlines()
    if file_type == "python":
        return _py_entry_points(rel_path, text, lines)

    out: List[EntryPoint] = []
    if file_type in ("javascript", "typescript", "tsx"):
        norm = rel_path.replace("\\", "/")
        if re.search(r"/route\.(?:js|ts|mjs|cjs)$", "/" + norm):
            for idx, line in enumerate(lines, 1):
                mh = re.match(r"\s*export\s+(?:async\s+)?function\s+(GET|POST|PUT|DELETE|PATCH)\b", line)
                if mh:
                    out.append(EntryPoint("http_route", mh.group(1), rel_path, idx, mh.group(1), norm, "Next.js", None, line.strip()[:100]))
        for idx, line in enumerate(lines, 1):
            m = _JS_ROUTE_RE.search(line)
            if m:
                win = "\n".join(lines[max(0, idx - 2):min(len(lines), idx + 3)])
                auth = bool(_JS_AUTH_GUARD_RE.search(win))
                out.append(EntryPoint("http_route", m.group(1).upper(), rel_path, idx, m.group(1).upper(), m.group(2).strip("'\""), "Express/Node", auth, line.strip()[:100]))
    elif file_type == "java":
        for idx, line in enumerate(lines, 1):
            m = _JAVA_MAP_RE.search(line)
            if m:
                above_below = "\n".join(lines[max(0, idx - 3):min(len(lines), idx + 6)])
                auth = bool(_JAVA_AUTH_RE.search(above_below))
                verb = m.group(1).replace("Mapping", "").upper()
                out.append(EntryPoint("http_route", m.group(1), rel_path, idx, verb, m.group(2) or "", "Spring", auth, line.strip()[:100]))
            elif re.search(r"\bdo(?:Get|Post|Put|Delete)\s*\(", line):
                out.append(EntryPoint("http_route", "Servlet", rel_path, idx, "HTTP", rel_path, "Servlet", None, line.strip()[:100]))
            elif re.search(r"\bpublic\s+static\s+void\s+main\s*\(", line):
                out.append(EntryPoint("cli", "main", rel_path, idx, "CLI", "main", "java", None, line.strip()[:100]))
    elif file_type == "go":
        for idx, line in enumerate(lines, 1):
            m = _GO_ROUTE_RE.search(line)
            if m:
                win = "\n".join(lines[max(0, idx - 2):min(len(lines), idx + 2)])
                auth = bool(_GO_AUTH_RE.search(win))
                out.append(EntryPoint("http_route", m.group(1), rel_path, idx, m.group(1).upper(), m.group(2), "Go HTTP", auth, line.strip()[:100]))
            elif re.match(r"^\s*func\s+main\s*\(\s*\)", line):
                out.append(EntryPoint("cli", "main", rel_path, idx, "CLI", "main", "go", None, line.strip()[:100]))
    elif file_type == "yaml" and _iac.is_github_workflow(rel_path):
        for idx, line in enumerate(lines, 1):
            if re.search(r"^\s*(?:on\s*:|pull_request_target\b|workflow_dispatch\b)", line):
                out.append(EntryPoint("ci_trigger", "github_actions", rel_path, idx, "CI", rel_path, "GitHub Actions", None, line.strip()[:100]))
                break
    return out


def detect_auth_boundaries(rel_path: str, file_type: str, text: str) -> List[AuthBoundary]:
    out: List[AuthBoundary] = []
    lines = text.splitlines()
    for mech, scope_desc, pat in _AUTH_BOUNDARY_PATTERNS:
        for m in pat.finditer(text):
            ln = text.count("\n", 0, m.start()) + 1
            snip = lines[ln - 1].strip()[:120] if 1 <= ln <= len(lines) else ""
            out.append(AuthBoundary(mech, rel_path, ln, scope_desc, snip))
            break
    if file_type in ("yaml", "json") and re.search(r"openapi|swagger", text[:800], re.I) and "securitySchemes" in text:
        ln = next((i for i, l in enumerate(lines, 1) if "securitySchemes" in l), 1)
        out.append(AuthBoundary("openapi_security", rel_path, ln, "OpenAPI securitySchemes declaration", lines[ln - 1].strip()[:120]))
    return out


def detect_infra_assets(rel_path: str, file_type: str, text: str) -> List[InfraAsset]:
    name_low = Path(rel_path).name.lower()
    if file_type == "dockerfile":
        return [InfraAsset("dockerfile", rel_path, "Container build definition")]
    if file_type == "tf":
        return [InfraAsset("terraform", rel_path, "Terraform infrastructure")]
    if file_type == "sql":
        return [InfraAsset("sql_schema", rel_path, "SQL schema / migration")]
    if file_type == "env":
        return [InfraAsset("env", rel_path, "Environment configuration")]
    if file_type == "yaml":
        if _iac.is_github_workflow(rel_path):
            return [InfraAsset("github_workflow", rel_path, "GitHub Actions CI/CD")]
        if ".gitlab-ci" in name_low:
            return [InfraAsset("gitlab_ci", rel_path, "GitLab CI pipeline")]
        if _iac.looks_like_kubernetes(text):
            return [InfraAsset("kubernetes", rel_path, "Kubernetes manifest")]
        if "compose" in name_low and "services:" in text:
            return [InfraAsset("compose", rel_path, "Docker Compose")]
    if file_type in ("yaml", "json") and re.search(r'"?(?:openapi|swagger)"?\s*:', text[:800], re.I):
        return [InfraAsset("openapi", rel_path, "OpenAPI/Swagger specification")]
    return []


def infer_trust_boundaries(
    entries: Sequence[EntryPoint],
    file_texts: Dict[str, str],
    file_edges: Dict[str, Set[str]],
) -> List[TrustBoundary]:
    """Connect HTTP/CI entry points to sensitive sink categories in the same file or direct dependencies."""
    out: List[TrustBoundary] = []
    seen: Set[Tuple[str, str, int, str, int]] = set()
    sink_cache: Dict[str, List[Tuple[str, int]]] = {}

    for rel, txt in file_texts.items():
        hits: List[Tuple[str, int]] = []
        for btype, pat in _SINK_SIGNALS:
            m = pat.search(txt)
            if m:
                hits.append((btype, txt.count("\n", 0, m.start()) + 1))
        if hits:
            sink_cache[rel] = hits

    for ep in entries:
        if ep.kind == "http_route":
            candidate_files = [ep.file_path] + sorted(file_edges.get(ep.file_path, ()))
            for target_file in candidate_files[:8]:
                for btype, sink_ln in sink_cache.get(target_file, ()):
                    key = (btype, ep.file_path, ep.line, target_file, sink_ln)
                    if key not in seen:
                        seen.add(key)
                        out.append(
                            TrustBoundary(
                                boundary_type=btype,
                                source_file=ep.file_path,
                                source_line=ep.line,
                                sink_file=target_file,
                                sink_line=sink_ln,
                                summary=f"HTTP {ep.method or 'route'} '{ep.route_or_target}' reaches {btype.split('_to_')[-1]} sink ({target_file}:{sink_ln})",
                            )
                        )
        elif ep.kind == "ci_trigger":
            txt = file_texts.get(ep.file_path, "")
            m = re.search(r"^\s*(?:-\s*)?run\s*:", txt, re.M)
            if m:
                sink_ln = txt.count("\n", 0, m.start()) + 1
                out.append(TrustBoundary("ci_to_shell", ep.file_path, ep.line, ep.file_path, sink_ln, f"CI workflow trigger runs shell step ({ep.file_path}:{sink_ln})"))
    return out


def is_generated_or_excluded(rel_path: str, lines: List[str]) -> bool:
    return _ext.is_generated("\n".join(lines[:20]))
