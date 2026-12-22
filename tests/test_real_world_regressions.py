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
