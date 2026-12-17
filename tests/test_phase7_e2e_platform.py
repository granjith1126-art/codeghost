"""Phase 7 End-to-End Autonomous Validation across all 10 pipeline stages on an unseen multi-language repo."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from codeghost_core import monitor
from codeghost_core.analysis.universal_scanner import scan_repository_all_files
from codeghost_core.engine import trace_cross_language_flows
from codeghost_core.healing.repair_pipeline import AutonomousRepairPipeline
from codeghost_core.intelligence import build_repository_profile
from codeghost_core.investigation import SecurityInvestigator
from codeghost_core.pipeline import run_fix
from codeghost_core.risk.scoring import score_repository


def test_phase7_full_end_to_end_unseen_repository(tmp_path: Path):
    repo = tmp_path / "unseen_fullstack_app"
    (repo / "src" / "frontend").mkdir(parents=True)
    (repo / "src" / "backend").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)

    (repo / "requirements.txt").write_text("fastapi==0.115.0\nrequests==2.32.0\npyyaml==6.0.2\n", encoding="utf-8")
    (repo / "package.json").write_text('{"name": "ui", "dependencies": {"react": "^18.0.0"}}', encoding="utf-8")

    (repo / "src" / "frontend" / "Search.tsx").write_text(
        "export async function fetchOrder(id: string) {\n"
        "  return fetch(`/api/orders/${id}`);\n"
        "}\n",
        encoding="utf-8",
    )

    srv_py = repo / "src" / "backend" / "server.py"
    srv_src = (
        "from fastapi import FastAPI\n"
        "import sqlite3\n"
        "import yaml\n\n"
        "app = FastAPI()\n\n"
        "@app.get('/api/orders/{order_id}')\n"
        "def get_order(order_id: str):\n"
        "    conn = sqlite3.connect('orders.db')\n"
        "    return conn.execute(f\"SELECT * FROM orders WHERE id = '{order_id}'\").fetchall()\n\n"
        "def load_config(text: str):\n"
        "    return yaml.load(text, Loader=yaml.Loader)\n\n"
        "def avg_price(total: float, count: int) -> float:\n"
        "    return total / count\n"
    )
    srv_py.write_text(srv_src, encoding="utf-8")

    (repo / "tests" / "test_server.py").write_text(
        "import sys\nfrom pathlib import Path\n"
        "sys.path.insert(0, str(Path(__file__).resolve().parents[1]))\n"
        "from src.backend.server import avg_price, load_config\n\n"
        "def test_ok():\n"
        "    assert avg_price(10.0, 2) == 5.0\n"
        "    assert load_config('a: 1') == {'a': 1}\n",
        encoding="utf-8",
    )

    subprocess.run(["git", "init", "--quiet"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Dev"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "--quiet", "-m", "initial commit"], cwd=repo, check=True)
    # Create a real bug-fix commit so git history mining & risk scoring execute
    srv_py.write_text(srv_src + "\ndef ping():\n    return 'pong'\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "--quiet", "-m", "fix division edge bug and add ping"], cwd=repo, check=True)

    snapshot_before = srv_py.read_text(encoding="utf-8")

    # 1. Repository Ingestion & Intelligence
    profile = build_repository_profile(repo)
    assert any(l.language == "python" and l.support_tier == "full_ast_and_taint" for l in profile.languages)
    assert any(fw.framework == "FastAPI" for fw in profile.frameworks)

    # 2. AST / CFG / Cross-Language Flow
    _, fe_calls, be_entries, xflows, ip_findings = trace_cross_language_flows(repo)
    assert len(fe_calls) >= 1 and len(be_entries) >= 1
    assert any(f.cwe == "CWE-89" for f in xflows)

    # 3. Bug Detection across whole repo
    scan = scan_repository_all_files(repo)
    assert any(e.rule_id == "UNSAFE_DESERIALIZATION" for e in scan.errors)
    assert any(e.rule_id == "UNGUARDED_DIVISION" for e in scan.errors)

    # 4-5. Risk Scoring on fresh unseen git repo
    risks = score_repository(repo)
    assert len(risks) >= 2
    assert all(0.0 <= r.probability <= 1.0 for r in risks)

    # 6. Evidence-Grounded Investigation & Explainability
    inv = SecurityInvestigator()
    yaml_err = next(e for e in scan.errors if e.rule_id == "UNSAFE_DESERIALIZATION")
    inv_rep = inv.investigate(repo, yaml_err, dataflow_findings=ip_findings)
    assert inv_rep.status == "CONFIRMED_RISK"
    assert inv_rep.cwe == "CWE-502"

    # 7-8. Automated Repair & Isolated Regression Test Verification
    pipe = AutonomousRepairPipeline(use_local_model=False)
    div_err = next(e for e in scan.errors if e.rule_id == "UNGUARDED_DIVISION")
    rep_yaml = pipe.repair_finding(repo, yaml_err, run_tests=True)
    rep_div = pipe.repair_finding(repo, div_err, run_tests=True)
    assert rep_yaml.status == "VERIFIED_FIX" and rep_yaml.winning_candidate.verification.tests_ok is True
    assert rep_div.status == "VERIFIED_FIX" and rep_div.winning_candidate.verification.tests_ok is True
    assert srv_py.read_text(encoding="utf-8") == snapshot_before

    # 9. Report Generation (SARIF + Markdown + corrected copy + monitor state)
    out_dir = tmp_path / "e2e_out"
    run = run_fix(str(repo), str(out_dir), scan_only=False, use_model=False)
    assert Path(run.outputs["sarif"]).is_file()
    assert Path(run.outputs["report"]).is_file()
    sarif = json.loads(Path(run.outputs["sarif"]).read_text(encoding="utf-8"))
    assert sarif.get("version") == "2.1.0"

    mon = monitor.run_monitor(str(repo), tmp_path / "mon_state.json", tmp_path / "mon_out")
    assert Path(mon["outputs"]["html"]).is_file()
    assert Path(mon["outputs"]["json"]).is_file()
