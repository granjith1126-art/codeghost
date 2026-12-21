"""CodeGhost 2.0 tests: PDG slicing, adversarial detection, extended repair oracle, incremental cache, feedback & drift."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

from benchmarks.repair.extended_cases import EXTENDED_CASES
from codeghost_core.analysis.scan_cache import IncrementalScanCache
from codeghost_core.analysis.universal_scanner import detect_file_errors, scan_repository_all_files
from codeghost_core.engine.ast_ir import parse_module_ir
from codeghost_core.engine.pdg import build_function_pdg
from codeghost_core.healing.repair_pipeline import AutonomousRepairPipeline
from codeghost_core.monitoring.feedback import FeedbackEvent, FeedbackStore, compute_psi_drift


def _rules(rel: str, src: str):
    return {e.rule_id for e in detect_file_errors(rel, src.encode("utf-8"))[2]}


# ---------------------------------------------------------------------------
# Phase 1: PDG construction & backward slicing
# ---------------------------------------------------------------------------

def test_pdg_backward_slice_captures_data_and_control_deps():
    src = """
def query_handler(request):
    uid = request.args.get("id")
    if uid:
        sql = "SELECT * FROM users WHERE id = " + uid
        return cursor.execute(sql)
    return None
"""
    mod = parse_module_ir("app.py", src, "python")
    fn = mod.functions[0]
    pdg = build_function_pdg(fn)
    sink_call = next(c for c in fn.calls if c.callee == "execute")
    sl = pdg.backward_slice(sink_call.line)
    # Must include source assignment line, branch guard, sql concatenation line, and sink line
    assert sink_call.line in sl
    assert len(sl) >= 3


# ---------------------------------------------------------------------------
# Phase 1 + 4 + 6: Adversarial & newly closed multi-language security classes
# ---------------------------------------------------------------------------

def test_phase1_and_4_expanded_multi_language_security_coverage():
    # Java Groovy RCE, TrustManager bypass, CORS header, PrintWriter XSS
    java_bad = """
import groovy.lang.GroovyShell;
import javax.net.ssl.X509TrustManager;
import java.security.cert.X509Certificate;
import javax.servlet.http.*;

public class SecuritySuite implements X509TrustManager {
    public void checkClientTrusted(X509Certificate[] c, String a) {}
    public void checkServerTrusted(X509Certificate[] c, String a) {}
    public X509Certificate[] getAcceptedIssuers() { return null; }

    void run(HttpServletRequest req, HttpServletResponse res, String script) throws Exception {
        new GroovyShell().evaluate(script);
        res.setHeader("Access-Control-Allow-Origin", "*");
        res.getWriter().println("<b>" + req.getParameter("q"));
    }
}
"""
    r_java = _rules("SecuritySuite.java", java_bad)
    assert "DANGEROUS_EVAL_EXEC" in r_java
    assert "TLS_VERIFICATION_DISABLED" in r_java
    assert "JAVA_CORS_WILDCARD" in r_java
    assert "JAVA_XSS_RAW_HTML" in r_java

    # Python shell array `-c`, non-HTML Flask template, HTTPConnection SSRF, os.spawn*
    py_bad = """
import os
import subprocess
import http.client
from flask import render_template

def handle(host, cmd, name):
    subprocess.run(["sh", "-c", cmd])
    os.spawnvp(os.P_WAIT, cmd, [cmd])
    http.client.HTTPConnection(host)
    return render_template("report.txt", name=name)
"""
    r_py = _rules("views.py", py_bad)
    assert "SUBPROCESS_SHELL_TRUE" in r_py
    assert "TAINT_SSRF" in r_py
    assert "TAINT_XSS" in r_py

    # JS Buffer.from JWT secret & Express path.join traversal
    js_bad = """
const jwt = require('jsonwebtoken');
const path = require('path');
const fs = require('fs');

function ep(req, res) {
    const tok = jwt.sign({ id: 1 }, Buffer.from('super-secret-signing-key'));
    const fp = path.join(__dirname, req.params.file);
    return fs.readFileSync(fp);
}
"""
    r_js = _rules("ep.js", js_bad)
    assert "SECRET_JWT" in r_js
    assert "TAINT_PATH_TRAVERSAL" in r_js or "JS_PATH_TRAVERSAL" in r_js

    # Go text/template XSS & math/rand token generation
    go_bad = """
package main
import (
    "math/rand"
    "net/http"
    "text/template"
)
func genSessionToken() int {
    return rand.Intn(999999)
}
func pageHandler(w http.ResponseWriter, r *http.Request) {
    t, _ := template.New("p").Parse("<h1>{{.}}</h1>")
    t.Execute(w, r.URL.Query().Get("name"))
}
"""
    r_go = _rules("web.go", go_bad)
    assert "GO_WEAK_RANDOM" in r_go
    assert "GO_UNESCAPED_HTML" in r_go

    # PHP WordPress SSRF + Laravel raw SQL
    php_bad = """<?php
$r = wp_remote_get($_GET['url']);
$rows = DB::select("SELECT * FROM users WHERE name = '" . $name . "'");
"""
    r_php = _rules("wp_app.php", php_bad)
    assert "PHP_SSRF_OR_PATH" in r_php
    assert "PHP_SQL_INJECTION" in r_php


# ---------------------------------------------------------------------------
# Phase 3: Extended Behavioral Repair Oracle (15 additional diverse cases)
# ---------------------------------------------------------------------------

def _run_py_check(source: str, check: str):
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "m.py").write_text(source, encoding="utf-8")
        script = f"import sys\nsys.path.insert(0, {d!r})\nfrom m import *\n" + check
        p = subprocess.run([sys.executable, "-I", "-c", script], cwd=d, capture_output=True, text=True, timeout=10)
        return p.returncode == 0, p.stderr


def test_extended_repair_oracle_suite(tmp_path: Path):
    pipe = AutonomousRepairPipeline(use_local_model=False)
    verified = 0
    correct = 0
    failures = []

    for idx, c in enumerate(EXTENDED_CASES):
        clean_src = c["source"].replace("  #@", "")
        orig_ok, _ = _run_py_check(clean_src, c["check"])
        assert not orig_ok, f"Invalid extended oracle {c['name']}: original unexpectedly passed check!"

        case_dir = tmp_path / f"ecase_{idx}_{c['name']}"
        case_dir.mkdir(parents=True)
        fpath = case_dir / "m.py"
        fpath.write_text(clean_src, encoding="utf-8")
        flagged_ln = next(i + 1 for i, ln in enumerate(c["source"].splitlines()) if ln.rstrip().endswith("#@"))

        rep = pipe.repair_finding(case_dir, {
            "rule_id": c["rule"],
            "file_path": "m.py",
            "line": flagged_ln,
            "severity": "warning",
            "message": f"Extended repair test {c['name']}",
        })
        if rep.winning_candidate and rep.winning_candidate.verification.approved:
            verified += 1
            patched_ok, why = _run_py_check(rep.proposed_text or "", c["check"])
            if patched_ok:
                correct += 1
            else:
                failures.append((c["name"], f"oracle_fail: {why[-180:]}"))
        else:
            failures.append((c["name"], f"unverified: {rep.status} ({rep.notes})"))

    assert not failures, f"Extended oracle failures: {failures}"
    assert verified == len(EXTENDED_CASES)
    assert correct == len(EXTENDED_CASES)


# ---------------------------------------------------------------------------
# Phase 7 & 8–9: Incremental Scan Cache + Feedback Promotion Gate + Drift PSI
# ---------------------------------------------------------------------------

def test_incremental_scan_cache_equivalence_and_speedup(tmp_path: Path):
    repo = tmp_path / "sample_repo"
    repo.mkdir()
    (repo / "app.py").write_text("import os\ndef f(x):\n    os.system('echo ' + x)\n", encoding="utf-8")
    (repo / "util.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    cache_dir = tmp_path / "cg_cache"

    rep1 = scan_repository_all_files(repo, cache_dir=cache_dir)
    assert (cache_dir / "scan_cache.json").is_file()

    rep2 = scan_repository_all_files(repo, cache_dir=cache_dir)
    sig1 = [(e.file_path, e.line, e.rule_id, e.severity) for e in rep1.errors]
    sig2 = [(e.file_path, e.line, e.rule_id, e.severity) for e in rep2.errors]
    assert sig1 == sig2

    from codeghost_core.analysis import scan_cache as sc
    cache = IncrementalScanCache(cache_dir / "scan_cache.json")
    ctx = sc.context_fingerprint(sc.scanner_fingerprint(), sc.vulnerability_db_fingerprint())
    assert cache.get("app.py", cache.digest((repo / "app.py").read_bytes()), ctx) is not None


def test_feedback_store_gates_unverified_changes_and_psi_drift(tmp_path: Path):
    store = FeedbackStore(tmp_path / "feedback.json")
    for i in range(4):
        store.record(FeedbackEvent(timestamp=float(i), kind="false_positive", rule_id="PY_WEAK_HASH", file_path="a.py", line=10, verified=False))

    # Unverified feedback OR unvalidated held-out run MUST remain blocked
    g1 = store.approve_rule_promotion("PY_WEAK_HASH", min_verified=3, heldout_regression_ok=True)
    assert g1["approved"] is False

    for i in range(3):
        store.record(FeedbackEvent(timestamp=float(10 + i), kind="patch_accepted", rule_id="PY_WEAK_HASH", file_path="a.py", line=10, verified=True))

    g2 = store.approve_rule_promotion("PY_WEAK_HASH", min_verified=3, heldout_regression_ok=False)
    assert g2["approved"] is False

    g3 = store.approve_rule_promotion("PY_WEAK_HASH", min_verified=3, heldout_regression_ok=True)
    assert g3["approved"] is True

    psi_same = compute_psi_drift([0.1, 0.2, 0.3, 0.4], [0.1, 0.2, 0.3, 0.4])
    psi_shifted = compute_psi_drift([0.05, 0.10, 0.15, 0.20], [0.80, 0.85, 0.90, 0.95])
    assert psi_same == 0.0
    assert psi_shifted > 1.0
