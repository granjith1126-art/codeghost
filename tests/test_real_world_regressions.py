"""Regressions found by scanning real public repositories (reports/validation/real_world/)."""

from __future__ import annotations

from codeghost_core.analysis.universal_scanner import detect_file_errors

ZLIB_STYLE = b"""#include "zutil.h"
#  define MOD63(a) \\
    do { /* this assumes a is not negative */ \\
        z_off64_t tmp = (a >> 16) >> 16; \\
        a &= (z_off64_t)0xffffffffL; \\
    } while (0)

uLong ZEXPORT adler32_z(uLong adler, const Bytef *buf, z_size_t len) {
    return adler;
}
"""


def test_macro_heavy_c_is_a_parse_limitation_not_a_syntax_error():
    # zlib 3a4e515: 438 CPP_SYNTAX_ERROR findings on code that compiles
    _, _, errs = detect_file_errors("adler32.c", ZLIB_STYLE)
    rules = {e.rule_id for e in errs}
    assert "CPP_SYNTAX_ERROR" not in rules and "C_SYNTAX_ERROR" not in rules
    lim = [e for e in errs if e.rule_id == "C_PARSE_LIMITATION"]
    assert len(lim) <= 1 and all(e.severity == "info" for e in lim)


def test_c_project_result_is_cached_and_invalidated(tmp_path):
    from codeghost_core.analysis.universal_scanner import scan_repository_all_files

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.c").write_text("#include <stdlib.h>\nvoid f(char *p){ free(p); free(p); }\n")
    cache = tmp_path / "cache"
    r1 = scan_repository_all_files(repo, cache_dir=cache)
    assert (cache / "c_project.json").is_file()
    r2 = scan_repository_all_files(repo, cache_dir=cache)
    key = lambda r: sorted((e.file_path, e.line, e.rule_id) for e in r.errors)
    assert key(r1) == key(r2)
    assert any(e.rule_id == "C_FLOW_DOUBLE_FREE" for e in r2.errors)
    (repo / "a.c").write_text("#include <stdlib.h>\nvoid f(char *p){ free(p); }\n")
    r3 = scan_repository_all_files(repo, cache_dir=cache)
    assert not any(e.rule_id == "C_FLOW_DOUBLE_FREE" for e in r3.errors)


def test_skipped_analyses_are_reported(tmp_path, monkeypatch):
    import codeghost_core.analysis.universal_scanner as us

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.c").write_text("int main(void){ return 0; }\n")
    monkeypatch.setattr(us, "_C_PROJECT_MAX_BYTES", 5)
    rep = us.scan_repository_all_files(repo)
    assert any(e.rule_id == "ANALYSIS_LIMITATION" and "C/C++" in e.message for e in rep.errors)


def test_c_rules_ignore_comments():
    # zlib 3a4e515: inflate.h "operating system (gzip)" and crc32.c "by the system (OSXSAVE" were C_COMMAND_INJECTION
    src = b"""typedef enum {
    OS,         /* i: waiting for extra flags and operating system (gzip) */
} m;
/* registers saved by the system (OSXSAVE, AVX)
   and strcpy (dst) in prose */
int run(const char *cmd) { return system(cmd); }  // system(cmd) again in a comment
"""
    _, _, errs = detect_file_errors("inflate.c", src)
    lines = sorted(e.line for e in errs if e.rule_id in ("C_COMMAND_INJECTION", "CPP_UNSAFE_FUNCTION"))
    assert lines and set(lines) == {6}
