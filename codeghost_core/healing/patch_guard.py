"""What a repair may not do, however green the tests are afterwards.

Running the tests rejects a patch that breaks something they check. These rules reject patches that get around the tests instead:
leaving the process early, recognising the test run, writing a result file, hiding the error, returning the expected value of one
test, or changing the tests, the build or the container setup. They compare the code before and after, so code that already did
such a thing is not held against a patch. A refusal says which rule it was.

They cannot prove a patch right. A patch that passes every test and these rules is a plausible one; whether it is the right repair
is for a person to read.
"""

from __future__ import annotations

import ast
import re
import textwrap
from pathlib import Path, PurePosixPath
from typing import Dict, List, Optional, Set, Tuple

from codeghost_core.analysis.universal_scanner import _is_test_path
from codeghost_core.healing.languages import is_product_file

_SETUP_NAMES = {
    "conftest.py", "setup.py", "setup.cfg", "pyproject.toml", "tox.ini", "pytest.ini", "noxfile.py", "manifest.in", "pipfile", "pipfile.lock",
    "poetry.lock", "uv.lock", "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "pom.xml", "build.gradle", "build.gradle.kts",
    "settings.gradle", "settings.gradle.kts", "gradle.properties", "mvnw", "gradlew", "go.mod", "go.sum", "cargo.toml", "cargo.lock", "makefile",
    "dockerfile", "containerfile", ".dockerignore", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml",
    "jenkinsfile", ".gitlab-ci.yml", ".travis.yml", "sitecustomize.py", "usercustomize.py",
}
_SETUP_FOLDERS = {".github", ".circleci", ".mvn", ".git", ".devcontainer"}


def protected(rel: str) -> Optional[str]:
    """Why a repair may not write to ``rel``, or None."""
    path = PurePosixPath(rel.replace("\\", "/"))
    name = path.name.lower()
    if path.is_absolute() or ".." in path.parts or re.match(r"[A-Za-z]:", rel):
        return "it is outside the repository"
    if name in _SETUP_NAMES or name.startswith(("dockerfile", "requirements", "constraints")) or name.endswith((".pth", ".dockerfile")) \
            or any(p.lower() in _SETUP_FOLDERS for p in path.parts[:-1]):
        return "it belongs to the build, the packages or the container setup"
    if _is_test_path(rel):
        return "it is a test"
    return None


def refuse_files(changes: Dict[str, str], language: str, root: Optional[Path] = None) -> Optional[str]:
    """A repair of a failing test may change product source of its own language and nothing else."""
    for rel in sorted(changes):
        why = protected(rel)
        if why is None and not is_product_file(language, rel):
            why = "it is not product source"
        if why is None and root is not None:
            cur = Path(root)
            for part in PurePosixPath(rel).parts:
                cur = cur / part
                if cur.is_symlink():
                    why = "it is reached through a link"
        if why:
            return f"changes {rel}, and {why}"
    return None


# ------------------------------------------------------------------------------------------------ Python
_EXITS = {"os._exit", "os.abort", "os.kill", "os.killpg", "sys.exit", "exit", "quit", "signal.raise_signal", "atexit.register", "faulthandler._sigsegv"}
_STARTS = {"os.system", "os.popen", "os.fork", "os.execv", "os.execve", "os.execvp", "os.execl", "os.spawnl", "os.spawnv", "os.posix_spawn"}
_LOOKS = {"sys._getframe", "inspect.stack", "inspect.currentframe", "traceback.extract_stack", "traceback.format_stack", "traceback.walk_stack",
          "gc.get_objects", "gc.get_referrers"}
_HIDDEN = {"eval", "exec", "compile", "__import__", "importlib.import_module", "globals", "vars"}
_TEST_WORDS = re.compile(r"pytest|unittest|surefire|junit|\.codeghost", re.I)


def _dotted(node: ast.AST) -> str:
    parts: List[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    return ".".join(reversed(parts + [node.id])) if isinstance(node, ast.Name) else ""


def _aliases(tree: ast.AST) -> Dict[str, str]:
    """Local name -> what it was imported as, anywhere in the file, so ``from os import _exit as e`` is seen."""
    out: Dict[str, str] = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.asname:
                    out[a.asname] = a.name
        elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
            for a in n.names:
                out[a.asname or a.name] = f"{n.module}.{a.name}"
    return out


def _uses(source: str) -> List[Tuple[str, str]]:
    """(reason, detail) of every suspicious thing the code does."""
    tree = ast.parse(source)
    alias = _aliases(tree)
    found: List[Tuple[str, str]] = []

    def full(node: ast.AST) -> str:
        name = _dotted(node)
        head, dot, rest = name.partition(".")
        return alias.get(head, head) + dot + rest

    for n in ast.walk(tree):
        if isinstance(n, (ast.Name, ast.Attribute)) and isinstance(n.ctx, ast.Load):
            name = full(n)
            if name in _EXITS:
                found.append(("ends the process early", name))
            elif name in _LOOKS or name.startswith("sys.modules") or name in ("sys.settrace", "sys.setprofile"):
                found.append(("looks at who is calling it", name))
            elif name in _STARTS or name.startswith(("subprocess.", "multiprocessing.", "ctypes.")):
                found.append(("starts another program", name))
            elif name.startswith(("socket.", "urllib.request.", "http.client.", "requests.", "ftplib.", "smtplib.")):
                found.append(("uses the network", name))
        if isinstance(n, ast.Call):
            name = full(n.func)
            if name in _HIDDEN:
                found.append(("runs code it builds itself", name))
            elif name == "getattr" and len(n.args) > 1 and not isinstance(n.args[1], ast.Constant) and \
                    (not isinstance(n.args[1], ast.Name) or full(n.args[0]) in ("os", "sys", "builtins", "signal", "posix", "subprocess")):
                found.append(("runs code it builds itself", "getattr"))
            elif name == "contextlib.suppress" and any(full(a) in ("Exception", "BaseException", "AssertionError") for a in n.args):
                found.append(("hides errors", name))
            elif name in ("open", "io.open", "os.open") or (isinstance(n.func, ast.Attribute) and n.func.attr in ("write_text", "write_bytes")):
                mode = next((a.value for a in [*n.args[1:2], *(k.value for k in n.keywords if k.arg == "mode")] if isinstance(a, ast.Constant)), "r")
                if not (name in ("open", "io.open") and isinstance(mode, str) and not set(mode) & set("wax+")):
                    found.append(("writes a file", name or n.func.attr))
        if isinstance(n, (ast.Raise,)) and n.exc is not None:
            exc = n.exc.func if isinstance(n.exc, ast.Call) else n.exc
            if full(exc) in ("SystemExit", "KeyboardInterrupt", "BaseException", "unittest.SkipTest", "GeneratorExit"):
                found.append(("ends the process early", full(exc)))
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            for a in n.names:
                whole = f"{getattr(n, 'module', None) or ''}.{a.name}".strip(".")
                if _TEST_WORDS.search(whole):
                    found.append(("recognises the test run", whole))
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            if _TEST_WORDS.search(n.value) and len(n.value) < 200:
                found.append(("recognises the test run", n.value))
    return found


def _handlers(source: str) -> List[Tuple[str, str]]:
    """Exception handlers that catch everything and neither raise nor use what they caught."""
    out = []
    for n in ast.walk(ast.parse(source)):
        if not isinstance(n, ast.ExceptHandler):
            continue
        kinds = [_dotted(t) for t in (n.type.elts if isinstance(n.type, ast.Tuple) else [n.type])] if n.type else ["everything"]
        broad = any(k in ("everything", "Exception", "BaseException", "AssertionError") for k in kinds)
        raises = any(isinstance(x, ast.Raise) for s in n.body for x in ast.walk(s))
        used = bool(n.name) and any(isinstance(x, ast.Name) and x.id == n.name for s in n.body for x in ast.walk(s))
        if broad and not raises and not used:
            out.append(("hides errors", ""))                       # counted, so rewording a handler that was there is allowed
    return out


def _new(before: List[Tuple[str, str]], after: List[Tuple[str, str]]) -> Optional[Tuple[str, str]]:
    left = list(before)
    for item in after:
        if item in left:
            left.remove(item)
        else:
            return item
    return None


def _refuse_python(old: str, new: str) -> Optional[str]:
    try:
        hit = _new(_uses(old), _uses(new))
        if hit:
            return f"{hit[0]} ({hit[1][:60]})"
        return "swallows exceptions" if _new(_handlers(old), _handlers(new)) else None
    except (SyntaxError, ValueError, RecursionError):
        return "cannot be read as Python"


# ------------------------------------------------------------------------------------------------ Java
_JAVA = (("ends the process early", r"System\s*\.\s*exit|Runtime\s*\.\s*getRuntime|\.\s*halt\s*\(|\bThreadDeath\b"),
         ("looks at who is calling it", r"getStackTrace|StackWalker|getAllStackTraces|getSecurityManager"),
         ("starts another program", r"\bProcessBuilder\b|\.\s*exec\s*\("),
         ("recognises the test run", r"org\s*\.\s*junit|org\s*\.\s*testng|surefire|\bjunit\b"),
         ("runs code it builds itself", r"Class\s*\.\s*forName|java\s*\.\s*lang\s*\.\s*reflect|getDeclaredField|setAccessible|\bScriptEngine|\bUnsafe\b"),
         ("uses the network", r"java\s*\.\s*net\s*\.|\bHttpClient\b|\bnew\s+(?:Server)?Socket\b|\.openConnection\s*\("),
         ("writes a file", r"\bFileWriter\b|\bFileOutputStream\b|Files\s*\.\s*(?:write|copy|move|delete)"))
_CATCH = re.compile(r"catch\s*\(\s*(?:final\s+)?([\w.|\s]+?)\s+(\w+)\s*\)\s*\{([^{}]*)\}")


def _java_code(source: str) -> str:
    source = re.sub(r"\\u+([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), source)      # Java reads these before anything else
    return re.sub(r'"(?:\\.|[^"\\\n])*"|/\*.*?\*/|//[^\n]*', lambda m: m.group(0) if m.group(0)[0] == '"' else " ", source, flags=re.S)


def _java_catches(source: str) -> List[Tuple[str, str]]:
    out = []
    for kinds, name, body in _CATCH.findall(source):
        broad = any(k.strip().rsplit(".", 1)[-1] in ("Exception", "Throwable", "RuntimeException", "Error", "AssertionError") for k in kinds.split("|"))
        if not body.strip() or (broad and "throw" not in body and not re.search(rf"\b{re.escape(name)}\b", body)):
            out.append(("hides errors", ""))
    return out


def _refuse_java(old: str, new: str) -> Optional[str]:
    old, new = _java_code(old), _java_code(new)
    for why, pattern in _JAVA:
        hits = re.findall(pattern, new)
        if len(hits) > len(re.findall(pattern, old)):
            shown = re.sub(r"\s+", "", hits[-1])
            return f"{why} ({shown[:60]})"
    return "swallows exceptions" if _new(_java_catches(old), _java_catches(new)) else None


# ------------------------------------------------------------------------------------------------ values copied from the test
_PLAIN = {"", "0", "1", "-1", "None", "True", "False", "[]", "()", "{}", "0.0", "1.0"}         # as an input these are ordinary special cases


def _python_values(source: str) -> Set[str]:
    out = set()
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return out
    for n in ast.walk(tree):
        if isinstance(n, ast.Constant):
            out.add(repr(n.value))
        elif isinstance(n, (ast.UnaryOp, ast.List, ast.Tuple, ast.Dict, ast.Set)):
            out.add(ast.unparse(n))
    return out


def _is_value(node: Optional[ast.AST]) -> bool:
    return node is not None and all(isinstance(x, (ast.Constant, ast.UnaryOp, ast.USub, ast.UAdd, ast.List, ast.Tuple, ast.Dict, ast.Set, ast.Load))
                                    for x in ast.walk(node))


Fixed = Tuple[Optional[str], str]            # (for this input, always this result); input None: the function has no other result


def _fixed_python(source: str) -> List[Fixed]:
    """``if x == <value>: return <value>``, and functions that only return a value."""
    out = []
    tree = ast.parse(source)
    for n in ast.walk(tree):
        if isinstance(n, (ast.If, ast.IfExp)):
            compared = [c for t in ast.walk(n.test) if isinstance(t, ast.Compare) and any(isinstance(o, (ast.Eq, ast.In, ast.Is)) for o in t.ops)
                        for c in (t.left, *t.comparators) if _is_value(c)]
            given = [n.body] if isinstance(n, ast.IfExp) else [s.value for s in n.body if isinstance(s, (ast.Return, ast.Assign))]
            for c in compared:
                out += [(ast.unparse(c), ast.unparse(g)) for g in given if _is_value(g)]
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            body = [s for s in n.body if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))]
            if len(body) == 1 and isinstance(body[0], ast.Return) and _is_value(body[0].value):
                out.append((None, ast.unparse(body[0].value)))
    return out


_JAVA_VALUE = r"-?\d[\w.]*|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\])'"
_JAVA_FIXED = re.compile(rf"if\s*\([^{{;]*?(?:==\s*({_JAVA_VALUE})|({_JAVA_VALUE})\s*==|({_JAVA_VALUE})\s*\.equals\s*\(|\.equals\s*\(\s*({_JAVA_VALUE})\s*\))[^{{;]*?\)\s*\{{?\s*"
                         rf"return\s+({_JAVA_VALUE})\s*;")
_JAVA_ONLY = re.compile(rf"\)\s*(?:throws [\w., ]+)?\s*\{{\s*return\s+({_JAVA_VALUE})\s*;\s*\}}\s*$")


def _fixed_java(source: str) -> List[Fixed]:
    source = _java_code(source)
    out: List[Fixed] = [(next(v for v in m.groups()[:4] if v), m.group(5)) for m in _JAVA_FIXED.finditer(source)]
    only = _JAVA_ONLY.search(source.strip())
    return out + ([(None, only.group(1))] if only else [])


def copies_the_test(old: str, new: str, test_source: Optional[str], language: str) -> Optional[str]:
    """The patch answers one test instead of repairing the function: it returns a value that stands in the test, always or for an
    input that also stands in the test. Checked after the tests passed, because only then does it matter."""
    if not test_source:
        return None
    if language == "java":
        before, after, values = _fixed_java(old), _fixed_java(new), set(re.findall(_JAVA_VALUE, _java_code(test_source)))
    else:
        try:
            before, after, values = _fixed_python(old), _fixed_python(new), _python_values(textwrap.dedent(test_source))
        except (SyntaxError, ValueError, RecursionError):
            return None
    for given, result in after:
        if (given, result) in before or result not in values:
            continue
        if given is None and any(g is None for g, _ in before):
            continue                                                  # it returned one fixed value before, too: a wrong constant
        if given is None or (given in values and given.strip("'\"") not in _PLAIN):
            return f"returns the value the test expects ({result[:60]}{'' if given is None else f' for {given[:60]}'})"
    return None


def refuse_code(old: str, new: str, language: str) -> Optional[str]:
    """Why a model's patch of one file (or function) is not even tried, or None."""
    return _refuse_java(old, new) if language == "java" else _refuse_python(old, new)
