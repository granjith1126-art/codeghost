"""Plumbing of evaluation/cve_pairs.py (the fix commits themselves are not in the repository)."""
from pathlib import Path

from evaluation.cve_pairs import C_CWE_RULES, _hunk_lines, c_functions, cvefixes_advisories, py_functions


def test_c_functions_finds_qualified_definitions():
    src = """#include <x.h>
static int f(int a) { return a; }
namespace ns { class A { void m() { } }; int A::g(int x) { return x; } }
extern "C" { char *h(void) { return 0; } }
#ifdef X
int k(void) { return 1; }
#endif
"""
    assert c_functions(src) == {"f": (2, 2), "ns::A::m": (3, 3), "ns::A::g": (3, 3), "h": (4, 4), "k": (6, 6)}


def test_python_functions_and_hunks():
    assert py_functions("def a():\n    pass\nclass B:\n    def c(self):\n        pass\n") == {"a": (1, 2), "B.c": (4, 5)}
    assert _hunk_lines("@@ -3,1 +3,2 @@\n-x\n+y\n+z\n") == ({3}, {3, 4})


def test_cvefixes_advisories_split_cwe_and_straddling(tmp_path: Path):
    (tmp_path / "pv").mkdir()
    rows = ['{"commit_id": "aaaa111", "target": 1, "cwe": ["CWE-787"]}',
            '{"commit_id": "bbbb222", "target": 1, "cwe": ["CWE-787"]}',
            '{"commit_id": "cccc333", "target": 1, "cwe": ["CWE-416"]}',
            '{"commit_id": "dddd444", "target": 1, "cwe": ["CWE-1"]}']
    (tmp_path / "pv" / "primevul_train.jsonl").write_text("\n".join(rows))
    for n in ("primevul_valid.jsonl", "primevul_test.jsonl"):
        (tmp_path / "pv" / n).write_text("")
    (tmp_path / "splits" / "cvefixes").mkdir(parents=True)
    (tmp_path / "splits" / "cvefixes" / "heldout.txt").write_text("bbbb222\ncccc333\n")
    (tmp_path / "f.tsv").write_text("\n".join([
        "CVE-1\taaaa111\thttps://github.com/o/r", "CVE-1\tbbbb222\thttps://github.com/o/r",   # both sides: left out
        "CVE-2\tcccc333\thttps://github.com/o/r.git", "CVE-3\tdddd444\thttps://github.com/o/r",  # CWE-1: no rule
        "CVE-4\teeee555\thttps://github.com/o/r", "CVE-5\tffff666\thttps://gitlab.com/o/r"]))
    held = cvefixes_advisories(tmp_path / "f.tsv", tmp_path / "pv", "heldout", tmp_path / "splits", C_CWE_RULES)
    dev = cvefixes_advisories(tmp_path / "f.tsv", tmp_path / "pv", "dev", tmp_path / "splits", C_CWE_RULES)
    assert list(held) == ["CVE-2"] and held["CVE-2"]["cwes"] == [416]
    assert held["CVE-2"]["commits"] == [("o", "r", "cccc333")]
    assert dev == {}
