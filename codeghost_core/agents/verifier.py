"""The verifier: checks the patch itself (not the fixer's memory of it) on a fresh copy of the repository."""

from __future__ import annotations

import ast
import json
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path
from typing import Dict, List, Tuple

from codeghost_core.analysis.universal_scanner import classify_file_type, detect_file_errors


def _run(cmd: List[str], cwd: Path, timeout: int = 60) -> Tuple[int, str]:
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, errors="replace")
        return p.returncode, (p.stdout + p.stderr).strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, str(exc)


def syntax_check(root: Path, rel: str) -> Tuple[str, str]:
    """(status, tool): status is ok | failed: <message> | not checked."""
    ft = classify_file_type(rel)
    path = root / rel
    text = path.read_text(encoding="utf-8", errors="replace")
    if ft == "python":
        try:
            ast.parse(text)
            return "ok", "python ast"
        except SyntaxError as exc:
            return f"failed: {exc.msg} (line {exc.lineno})", "python ast"
    if ft == "json":
        try:
            json.loads(text)
            return "ok", "json"
        except ValueError as exc:
            return f"failed: {exc}", "json"
    if ft in ("php", "phtml", "inc") and shutil.which("php"):
        code, out = _run(["php", "-l", rel], root)
        return ("ok" if code == 0 else f"failed: {out[:200]}"), "php -l"
    if ft == "javascript" and shutil.which("node"):
        code, out = _run(["node", "--check", rel], root)
        return ("ok" if code == 0 else f"failed: {out[:200]}"), "node --check"
    if ft == "go" and shutil.which("gofmt"):
        code, out = _run(["gofmt", "-e", rel], root)
        return ("ok" if code == 0 else f"failed: {out[:200]}"), "gofmt -e"
    if ft == "shell" and shutil.which("bash"):
        code, out = _run(["bash", "-n", rel], root)
        return ("ok" if code == 0 else f"failed: {out[:200]}"), "bash -n"
    if ft in ("yaml",):
        try:
            import yaml
            list(yaml.safe_load_all(text))
            return "ok", "yaml"
        except ImportError:
            return "not checked", "none"
        except Exception as exc:                                   # noqa: BLE001 - any parse failure is a failed check
            return f"failed: {str(exc)[:200]}", "yaml"
    if ft == "xml":
        import xml.etree.ElementTree as ET
        try:
            ET.fromstring(text.encode("utf-8"))
            return "ok", "xml"
        except ET.ParseError as exc:
            return f"failed: {exc}", "xml"
    if ft == "toml":
        try:
            try:
                import tomllib
            except ModuleNotFoundError:
                import tomli as tomllib
            tomllib.loads(text)
            return "ok", "toml"
        except Exception as exc:                                   # noqa: BLE001
            return f"failed: {str(exc)[:200]}", "toml"
    return "not checked", "no checker installed for this file type"


def verify_patch(repo: Path, patch: Path) -> Dict:
    """Apply ``patch`` to a copy of ``repo`` and check every file it touches."""
    result: Dict = {"applied": False, "files": [], "new_findings": [], "findings_before": 0, "findings_after": 0}
    if not patch.is_file() or not patch.read_text(errors="replace").strip():
        result["applied"] = True
        return result
    with tempfile.TemporaryDirectory(prefix="codeghost_verify_") as tmp:
        work = Path(tmp) / "r"
        shutil.copytree(repo, work, symlinks=True, ignore=shutil.ignore_patterns(".git", "node_modules", ".venv"))
        _run(["git", "init", "-q"], work)
        code, out = _run(["git", "apply", "--whitespace=nowarn", str(patch.resolve())], work)
        if code != 0:
            result["error"] = out[:300]
            return result
        result["applied"] = True
        touched = sorted({line[6:].split("\t")[0] for line in patch.read_text(errors="replace").splitlines() if line.startswith("+++ b/")})
        before, after = Counter(), Counter()
        for rel in touched:
            if not (work / rel).is_file():
                continue
            status, tool = syntax_check(work, rel)
            result["files"].append({"file": rel, "syntax": status, "checked_with": tool})
            b = (repo / rel).read_bytes() if (repo / rel).is_file() else b""
            a = (work / rel).read_bytes()
            for e in detect_file_errors(rel, b)[2]:
                if e.severity in ("error", "warning"):
                    before[e.rule_id] += 1
            for e in detect_file_errors(rel, a)[2]:
                if e.severity in ("error", "warning"):
                    after[e.rule_id] += 1
        result["findings_before"], result["findings_after"] = sum(before.values()), sum(after.values())
        result["new_findings"] = sorted(r for r in after if after[r] > before.get(r, 0))
    return result
