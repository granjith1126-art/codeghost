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


def test_state_machine_switch_null_is_not_reported():
    # zlib contrib/infback9 3a4e515: lencode = Z_NULL, then for(;;) switch(mode) sets it in one case and reads it in another
    from codeghost_core.analysis.c_taint import analyze_c_files

    sm = """
typedef struct { int bits; } code;
extern code lenfix[];
int run(int mode, unsigned k) {
    const code *lencode;
    code here;
    lencode = 0;
    for (;;)
        switch (mode) {
        case 1:
            lencode = lenfix;
            mode = 2;
            break;
        case 2:
            here = lencode[k];
            return here.bits;
        }
}
"""
    straight = """
int run2(unsigned k) {
    int *p = 0;
    return p[k];
}
"""
    f = analyze_c_files({"sm.c": sm, "s.c": straight})
    rules = {(x.file, x.rule) for x in f}
    assert ("sm.c", "C_NULL_DEREFERENCE") not in rules
    assert ("s.c", "C_NULL_DEREFERENCE") in rules


def test_guard_on_value_behind_address_of_local():
    # zlib contrib/blast 3a4e515: blast(..., &left, NULL) with left = 0; `if (left != NULL && *left) s.in = *in;` cannot run
    from codeghost_core.analysis.c_taint import analyze_c_files

    src = """
int take(unsigned *left, unsigned char **in) {
    unsigned char *p = 0;
    if (left != 0 && *left) {
        p = *in;
    }
    return p != 0;
}
int main(void) {
    unsigned left;
    left = 0;
    return take(&left, 0);
}
"""
    assert not [x for x in analyze_c_files({"b.c": src}) if x.rule == "C_NULL_DEREFERENCE"]
