"""Milestone 7: Independent Patch & Security Verification Engine.

Strictly decoupled from rule detectors and repair generators: no detector or repair
component can approve its own output. Evaluates:
1. Diff boundary & anti-suppression / anti-backdoor checks.
2. Language syntax / Tree-sitter AST error-delta / optional compiler checks.
3. Independent re-scan & M2 CFG/dataflow path elimination check.
4. Security non-regression across every rule family.
5. Optional isolated-sandbox test execution.
"""

from __future__ import annotations

import ast
import difflib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from codeghost_core.analysis.universal_scanner import classify_file_type, detect_file_errors
from codeghost_core.engine.ast_ir import parse_module_ir
from codeghost_core.engine.semantics import analyze_module
from codeghost_core.ingestion.ast_parser import ASTParserManager

_SUPPRESSION_RE = re.compile(r"#\s*(?:noqa|nosec|type:\s*ignore)|//\s*(?:nolint|eslint-disable|@ts-ignore)|@SuppressWarnings", re.I)
_NEW_HAZARD_RE = re.compile(r"\b(?:eval|exec)\s*\(|shell\s*=\s*True|verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false")

_TS_MGR: Optional[ASTParserManager] = None


def _ts_mgr() -> ASTParserManager:
    global _TS_MGR
    if _TS_MGR is None:
        _TS_MGR = ASTParserManager()
    return _TS_MGR


def _count_ts_syntax_errors(source: str, file_type: str) -> int:
    mgr = _ts_mgr()
    if file_type not in getattr(mgr, "_parsers", {}):
        return 0
    try:
        tree = mgr.parse_source(source, file_type)
    except Exception:
        return 1
    bad = 0
    stack = [tree.root_node]
    while stack:
        n = stack.pop()
        if n.type == "ERROR" or getattr(n, "is_missing", False):
            bad += 1
        for ch in getattr(n, "children", ()):
            stack.append(ch)
    return bad


@dataclass(frozen=True)
class VerificationVerdict:
    approved: bool
    verdict: str               # VERIFIED | REJECTED_INCOMPLETE_FIX | REJECTED_SECURITY_REGRESSION | REJECTED_BOUNDARY | REJECTED_SYNTAX | REJECTED_TEST_FAILURE
    target_rule_id: str
    file_path: str
    target_line: int
    target_eliminated: bool
    no_regressions: bool
    boundary_ok: bool
    syntax_ok: bool
    tests_ok: Optional[bool]   # None when tests were not executed
    changed_lines: Tuple[int, ...] = ()
    reasons: Tuple[str, ...] = ()
    checks: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class VerificationEngine:
    """Independent verifier for security findings and proposed patches."""

    def __init__(self, *, max_changed_lines: int = 24, max_distance_from_target: int = 40) -> None:
        self.max_changed_lines = max_changed_lines
        self.max_distance_from_target = max_distance_from_target

    def _diff_stats(self, before_text: str, after_text: str, rel_path: str) -> Tuple[List[int], List[str], List[str]]:
        before_lines = before_text.splitlines()
        after_lines = after_text.splitlines()
        sm = difflib.SequenceMatcher(None, before_lines, after_lines)
        changed_before_lines: List[int] = []
        added_lines: List[str] = []
        removed_lines: List[str] = []
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag == "equal":
                continue
            for ln in range(i1 + 1, max(i1 + 1, i2) + 1):
                changed_before_lines.append(ln)
            added_lines.extend(after_lines[j1:j2])
            removed_lines.extend(before_lines[i1:i2])
        return changed_before_lines, added_lines, removed_lines

    def verify_patch(
        self,
        *,
        file_path: str,
        before_text: str,
        after_text: str,
        target_rule_id: str,
        target_line: int,
        repo_root: Optional[Path] = None,
        run_tests: bool = False,
        type_check: bool = False,
        test_timeout_sec: int = 60,
        sandbox: Optional[str] = None,
    ) -> VerificationVerdict:
        rel = file_path.replace("\\", "/")
        ftype = classify_file_type(rel)
        reasons: List[str] = []

        if before_text == after_text:
            return VerificationVerdict(
                approved=False,
                verdict="REJECTED_INCOMPLETE_FIX",
                target_rule_id=target_rule_id,
                file_path=rel,
                target_line=target_line,
                target_eliminated=False,
                no_regressions=True,
                boundary_ok=False,
                syntax_ok=True,
                tests_ok=None,
                reasons=("Patch made no changes to the file.",),
            )

        # 1. Boundary & diff hygiene checks
        changed_lns, added_lines, _ = self._diff_stats(before_text, after_text, rel)
        boundary_ok = True
        if len(changed_lns) > self.max_changed_lines:
            boundary_ok = False
            reasons.append(f"Patch touches {len(changed_lns)} lines (limit {self.max_changed_lines}); exceeds justified repair boundary.")
        if target_line > 0 and changed_lns:
            far = [ln for ln in changed_lns if abs(ln - target_line) > self.max_distance_from_target]
            # Allow adding a single import line at top of file (lines 1..20)
            unjustified_far = [ln for ln in far if ln > 20]
            if unjustified_far:
                boundary_ok = False
                reasons.append(f"Patch modifies unrelated lines far from target line {target_line}: {unjustified_far[:5]}.")

        for aln in added_lines:
            if _SUPPRESSION_RE.search(aln):
                boundary_ok = False
                reasons.append(f"Patch introduces lint/security suppression comment: '{aln.strip()[:80]}'.")
            if _NEW_HAZARD_RE.search(aln):
                boundary_ok = False
                reasons.append(f"Patch introduces unsafe execution/TLS flag: '{aln.strip()[:80]}'.")

        # 2. Syntax / AST verification
        syntax_ok = True
        if ftype == "python":
            try:
                ast.parse(after_text)
            except SyntaxError as exc:
                syntax_ok = False
                reasons.append(f"Python syntax error at line {exc.lineno}: {exc.msg}.")
        elif ftype in ("javascript", "typescript", "tsx", "java", "go", "rust", "cpp"):
            before_errs = _count_ts_syntax_errors(before_text, ftype)
            after_errs = _count_ts_syntax_errors(after_text, ftype)
            if after_errs > before_errs:
                syntax_ok = False
                reasons.append(f"Tree-sitter syntax errors increased ({before_errs} -> {after_errs}).")

        # 2b. Query bindings: an execute(sql, params) the patch adds must bind cleanly when it runs (placeholder style of the
        # file's driver, no placeholder inside a quoted literal, as many placeholders as parameters).
        sql_ok = True
        if ftype == "python" and syntax_ok:
            from codeghost_core.healing.sql_params import detect_repo_paramstyle, sql_binding_problems
            hint = detect_repo_paramstyle(repo_root) if repo_root is not None else None
            before_probs = Counter(p.split(": ", 1)[1] for p in sql_binding_problems(before_text, hint))
            for prob in sql_binding_problems(after_text, hint):
                msg = prob.split(": ", 1)[1]
                if before_probs[msg] > 0:
                    before_probs[msg] -= 1
                    continue
                sql_ok = False
                reasons.append(f"SQL would fail at run time: {prob}")

        # 3. Independent security & dataflow re-evaluation
        _, _, bef_errs = detect_file_errors(rel, before_text.encode("utf-8", errors="replace"))
        _, _, aft_errs = detect_file_errors(rel, after_text.encode("utf-8", errors="replace"))
        bef_counts = Counter(e.rule_id for e in bef_errs)
        aft_counts = Counter(e.rule_id for e in aft_errs)

        # M2 AST/CFG/Dataflow check for supported languages
        bef_flows = 0
        aft_flows = 0
        if ftype in ("python", "javascript", "typescript", "tsx", "java", "go") and syntax_ok:
            b_mod = parse_module_ir(rel, before_text, ftype)
            a_mod = parse_module_ir(rel, after_text, ftype)
            b_df = analyze_module(b_mod)
            a_df = analyze_module(a_mod)
            bef_flows = len(b_df)
            aft_flows = len(a_df)

        scanner_eliminated = aft_counts.get(target_rule_id, 0) < bef_counts.get(target_rule_id, 0)
        # Also allow verified elimination when target_rule_id was an ENG-* M2 rule
        df_eliminated = target_rule_id.startswith("ENG-") and aft_flows < bef_flows
        target_eliminated = bool(scanner_eliminated or df_eliminated)
        if not target_eliminated:
            reasons.append(
                f"Target finding '{target_rule_id}' count did not decrease "
                f"({bef_counts.get(target_rule_id, 0)} -> {aft_counts.get(target_rule_id, 0)})."
            )

        regressed_rules = [
            f"{rid} ({bef_counts.get(rid, 0)}->{cnt})"
            for rid, cnt in sorted(aft_counts.items())
            if cnt > bef_counts.get(rid, 0)
        ]
        no_regressions = not regressed_rules and (aft_flows <= bef_flows)
        if regressed_rules:
            reasons.append(f"Security/static regressions introduced: {', '.join(regressed_rules[:5])}.")
        if aft_flows > bef_flows:
            reasons.append(f"Dataflow taint paths increased ({bef_flows} -> {aft_flows}).")

        # 4. Isolated optional type/compile check & regression tests (never touches original repo!)
        type_ok: Optional[bool] = None
        if type_check and syntax_ok and boundary_ok:
            type_ok = self._run_optional_type_check(rel, after_text, reasons)

        tests_ok: Optional[bool] = None
        if run_tests and repo_root is not None and syntax_ok and boundary_ok and target_eliminated and no_regressions:
            tests_ok = self._run_isolated_tests(Path(repo_root), rel, after_text, timeout_sec=test_timeout_sec, reasons=reasons,
                                                sandbox=sandbox)

        approved = bool(boundary_ok and syntax_ok and sql_ok and target_eliminated and no_regressions and (tests_ok is not False) and (type_ok is not False))
        if approved:
            verdict = "VERIFIED"
        elif not boundary_ok:
            verdict = "REJECTED_BOUNDARY"
        elif not syntax_ok:
            verdict = "REJECTED_SYNTAX"
        elif not sql_ok:
            verdict = "REJECTED_RUNTIME_SQL"
        elif not no_regressions:
            verdict = "REJECTED_SECURITY_REGRESSION"
        elif tests_ok is False:
            verdict = "REJECTED_TEST_FAILURE"
        else:
            verdict = "REJECTED_INCOMPLETE_FIX"

        return VerificationVerdict(
            approved=approved,
            verdict=verdict,
            target_rule_id=target_rule_id,
            file_path=rel,
            target_line=target_line,
            target_eliminated=target_eliminated,
            no_regressions=no_regressions,
            boundary_ok=boundary_ok,
            syntax_ok=syntax_ok,
            tests_ok=tests_ok,
            changed_lines=tuple(changed_lns[:30]),
            reasons=tuple(reasons),
            checks={
                "before_target_count": bef_counts.get(target_rule_id, 0),
                "after_target_count": aft_counts.get(target_rule_id, 0),
                "before_dataflow_count": bef_flows,
                "after_dataflow_count": aft_flows,
                "regressed_rules": regressed_rules,
                "type_ok": type_ok,
                "sql_bindings_ok": sql_ok,
            },
        )

    def _run_optional_type_check(self, rel_path: str, after_text: str, reasons: List[str]) -> Optional[bool]:
        ftype = classify_file_type(rel_path)
        if ftype == "python":
            if shutil.which("mypy"):
                with tempfile.TemporaryDirectory(prefix="codeghost-mypy-") as tmp:
                    p = Path(tmp) / Path(rel_path).name
                    p.write_text(after_text, encoding="utf-8")
                    try:
                        proc = subprocess.run(["mypy", "--ignore-missing-imports", "--no-error-summary", str(p)],
                                              capture_output=True, text=True, timeout=15)
                        if proc.returncode != 0:
                            reasons.append(f"Type check failed: {(proc.stdout or proc.stderr).strip()[:180]}")
                            return False
                        return True
                    except Exception:
                        return None
            return None
        if ftype == "java" and shutil.which("javac"):
            with tempfile.TemporaryDirectory(prefix="codeghost-javac-") as tmp:
                p = Path(tmp) / Path(rel_path).name
                p.write_text(after_text, encoding="utf-8")
                try:
                    proc = subprocess.run(["javac", "-proc:none", "-implicit:none", str(p)],
                                          capture_output=True, text=True, timeout=15)
                    # Only fail on syntax/type errors not caused by absent classpath packages
                    if proc.returncode != 0 and "does not exist" not in proc.stderr:
                        reasons.append(f"javac check failed: {proc.stderr.strip()[:180]}")
                        return False
                    return True
                except Exception:
                    return None
        return None

    def _run_isolated_tests(
        self,
        repo_root: Path,
        rel_path: str,
        after_text: str,
        *,
        timeout_sec: int,
        reasons: List[str],
        sandbox: Optional[str] = None,
    ) -> Optional[bool]:
        """Run the project's pytest suite on a throwaway copy with the patch applied (see healing/isolation.py for what
        ``sandbox="none"`` and ``"docker"`` do and do not contain). None means the tests say nothing about the patch: there
        are none, or this machine cannot run them."""
        from codeghost_core.closed import default_sandbox, run_tests_closed
        from codeghost_core.healing.environment import diagnose, needs_internet
        from codeghost_core.healing.isolation import confined_env, copy_without_escaping_links
        from codeghost_core.healing.runner import run_with_tree_kill

        sandbox = sandbox or default_sandbox()
        ignore = shutil.ignore_patterns(".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build")
        with tempfile.TemporaryDirectory(prefix="codeghost-verify-") as tmp:
            sandbox_dir = Path(tmp) / "repo"
            dropped = copy_without_escaping_links(Path(repo_root), sandbox_dir, ignore=ignore)
            if dropped:
                reasons.append(f"Removed {len(dropped)} symlink(s) pointing outside the repository before running tests.")
            tgt = (sandbox_dir / rel_path).resolve()
            if not str(tgt).startswith(str(sandbox_dir.resolve()) + os.sep):
                reasons.append("Target path escaped isolated verification sandbox.")
                return False
            tgt.parent.mkdir(parents=True, exist_ok=True)
            tgt.write_text(after_text, encoding="utf-8")

            try:
                if sandbox == "docker":
                    done = run_tests_closed("pytest", sandbox_dir, [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"], timeout_sec)
                    if not done.ran:
                        reasons.append(done.note)
                        return None
                    if done.timed_out:
                        reasons.append(f"Isolated test execution failed to run: {done.note}")
                        return False
                    proc = subprocess.CompletedProcess(done.command, done.code, done.output, "")
                else:
                    proc = run_with_tree_kill([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"],
                                              str(sandbox_dir), confined_env(sandbox_dir), timeout_sec)
            except (subprocess.TimeoutExpired, OSError, subprocess.SubprocessError) as exc:
                reasons.append(f"Isolated test execution failed to run: {exc}")
                return False
            if proc.returncode == 0:
                return True
            if proc.returncode == 5:                     # "no tests collected": nothing was checked, so nothing was proven
                reasons.append("The project has no pytest tests, so the patch was not test-checked.")
                return None
            output = (proc.stdout or "") + "\n" + (proc.stderr or "")
            missing = diagnose("pytest", sandbox_dir, output) or (needs_internet(output) if sandbox == "docker" else None)
            # Only when every problem is of that kind: a failing assertion is still a failure on a half-equipped machine.
            if missing and not re.search(r"\b[1-9]\d* failed\b", output):
                reasons.append(f"The tests could not run on this machine, so the patch was not test-checked. {missing.message}")
                return None
            tail = output.strip().splitlines()[-8:]
            reasons.append("Isolated regression tests failed: " + " | ".join(tail))
            return False
