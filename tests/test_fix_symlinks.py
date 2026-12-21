"""Symlinks in the scanned repository: a dangling link must not abort the fix, and no fix may write through a link."""
import os
from pathlib import Path

import pytest

from codeghost_core.pipeline import run_fix

VULN = 'import subprocess\n\ndef run(cmd):\n    subprocess.call(cmd, shell=True)\n\nPASSWORD = "hunter2hunter2"\nDEBUG = True\n'


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_dangling_and_outside_symlinks(tmp_path: Path):
    repo = tmp_path / "repo"
    (repo / "docs").mkdir(parents=True)
    (repo / "app.py").write_text(VULN)
    outside = tmp_path / "outside.py"
    outside.write_text(VULN)
    (repo / "docs" / "missing.md").symlink_to("../NOPE.md")          # dangling, as in black's docs/
    (repo / "linked.py").symlink_to(outside)                          # points outside the repository
    out = tmp_path / "out"
    summary = run_fix(str(repo), out_dir=str(out), use_model=False, write_tree=False).to_dict()
    assert summary["status"] != "failed"
    assert outside.read_text() == VULN                                # never modified through the link
    patch = (out / "codeghost-fixes.patch").read_text() if (out / "codeghost-fixes.patch").exists() else ""
    assert "linked.py" not in patch
    assert summary["findings_fixed"] >= 1                             # the real file was still fixed
