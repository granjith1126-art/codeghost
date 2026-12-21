"""Offline checks of the repair-benchmark harness (no checkout, no tests run)."""
from pathlib import Path

import pytest

from evaluation import repair_bugsinpy as rb

PATCH = """diff --git a/pkg/mod.py b/pkg/mod.py
--- a/pkg/mod.py
+++ b/pkg/mod.py
@@ -10,3 +12,4 @@ def f():
     a = 1
-    b = 2
+    b = 3
+    c = 4
"""


def test_patch_lines_old_and_new_side():
    assert rb.patch_files_lines(PATCH) == {"pkg/mod.py": {10, 11, 12}}
    assert rb.patch_files_lines(PATCH, side="new") == {"pkg/mod.py": {12, 13, 14, 15}}


def test_describe_patch_locality():
    other = PATCH.replace("pkg/mod.py", "other.py")
    d = rb.describe_patch(PATCH + other, rb.patch_files_lines(PATCH), PATCH)
    assert d["files_shared_with_reference"] == ["pkg/mod.py"]
    assert d["unintended_files"] == ["other.py"]
    assert d["lines_shared_with_reference"] == 3
    assert not d["identical_to_reference"]
    assert rb.describe_patch(PATCH, rb.patch_files_lines(PATCH), PATCH)["identical_to_reference"]


def test_crlf_patch_bytes_survive(tmp_path: Path):
    crlf = PATCH.replace("\n", "\r\n")
    (tmp_path / "p").write_bytes(crlf.encode())
    assert (tmp_path / "p").read_bytes().decode() == crlf


def test_summary_counts_abstention_and_breakage():
    rows = [{"bug": "a/1", "outcome": "abstained"}, {"bug": "a/2", "outcome": "incorrect_breaks_tests", "reproduced": True,
             "patch": {"files_shared_with_reference": [], "unintended_files": ["x"], "identical_to_reference": False}},
            {"bug": "b/1", "outcome": "env_failed"}]
    s = rb.summarise(rows)
    assert s["abstention_rate"] == round(1 / 3, 4)
    assert s["patches_that_break_tests"] == 1 and s["patches_with_unintended_files"] == 1
    assert s["per_project"]["b"] == {"env_failed": 1}


def test_heldout_bugs_cannot_be_hand_picked(tmp_path: Path):
    (tmp_path / "bugsinpy").mkdir()
    (tmp_path / "bugsinpy" / "dev.txt").write_text("a/1\n")
    (tmp_path / "bugsinpy" / "heldout.txt").write_text("a/2\n")
    with pytest.raises(SystemExit):
        rb.main(["--bugsinpy", str(tmp_path), "--splits", str(tmp_path), "--work", str(tmp_path / "w"),
                 "--split", "dev", "--bugs", "a/2", "--out", str(tmp_path / "o")])
    with pytest.raises(SystemExit):
        rb.main(["--bugsinpy", str(tmp_path), "--splits", str(tmp_path), "--work", str(tmp_path / "w"),
                 "--split", "heldout", "--bugs", "a/2", "--out", str(tmp_path / "o")])


def test_bugsinpy_info_and_utf16(tmp_path: Path):
    (tmp_path / "bug.info").write_text('python_version="3.7.0"\ntest_file="t/a.py;t/b.py"\n')
    assert rb._info(tmp_path / "bug.info")["test_file"] == "t/a.py;t/b.py"
    (tmp_path / "r.txt").write_bytes("six==1.0\n".encode("utf-16"))
    assert rb._text(tmp_path / "r.txt").strip() == "six==1.0"


def test_setup_scripts_install_in_place():
    s = rb.setup_script("pip3 install pytest==3.10.1\r\npython setup.py install\npip install .[dev]\npip install numpy\n")
    assert "setup.py develop" in s and "pip install -e .[dev]" in s and "pip install numpy" in s and "\r" not in s
