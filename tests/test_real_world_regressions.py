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


def test_conditional_between_if_and_else_in_a_body():
    # jq src/jv_dtoa.c Bfree: if (v->k > Kmax) #ifdef FREE FREE(v); #else free(v); #endif else { v->next = ...; }
    from codeghost_core.analysis.c_taint import analyze_c_files, resolve_body_conditionals

    src = """#include <stdlib.h>
struct B { int k; struct B *next; };
struct B *freelist[8];
void Bfree(struct B *v) {
    if (v) {
        if (v->k > 7)
#ifdef FREE
            FREE((void*)v);
#else
            free((void*)v);
#endif
        else {
            v->next = freelist[v->k];
            freelist[v->k] = v;
        }
    }
}
"""
    assert resolve_body_conditionals(src).count("\\n") == src.count("\\n")
    assert not [x for x in analyze_c_files({"d.c": src}) if x.rule == "C_FLOW_USE_AFTER_FREE"]


def test_short_circuit_decided_by_constant_left_side():
    # zlib contrib/minizip/zip.c: comment NULL => size_comment = 0; (size_comment == 0 || isutf8(comment, ...))
    from codeghost_core.analysis.c_taint import analyze_c_files

    src = """#include <string.h>
static int first(const unsigned char *s, unsigned n) { return n ? s[0] : 0; }
static int head(const unsigned char *s) { return s[0]; }
int open_entry(const char *comment) {
    unsigned size_comment;
    if (comment == 0)
        size_comment = 0;
    else
        size_comment = (unsigned)strlen(comment);
    return size_comment == 0 || head((const unsigned char *)comment);
}
int main(void) { return open_entry(0); }
"""
    assert not [x for x in analyze_c_files({"z.c": src}) if x.rule == "C_NULL_DEREFERENCE"]


def test_address_of_parenthesized_field_is_not_its_value():
    # zlib inflate.c: syncsearch(&(state->have), buf, len) with state->have = 0 read as a NULL pointer
    from codeghost_core.analysis.c_taint import analyze_c_files

    src = """
struct st { unsigned have; };
static unsigned search(unsigned *have, unsigned len) { unsigned got = *have; *have = got + len; return got; }
int sync(struct st *state, unsigned len) {
    state->have = 0;
    return (int)search(&(state->have), len);
}
"""
    assert not [x for x in analyze_c_files({"i.c": src}) if x.rule == "C_NULL_DEREFERENCE"]


def test_header_arithmetic_through_a_cast_is_not_an_invalid_free():
    # jq src/jv_dtoa.c: rv_alloc returns (char *)(r + 1); freedtoa frees (Bigint *)((int *)s - 1)
    from codeghost_core.analysis.c_taint import analyze_c_files

    src = """#include <stdlib.h>
char *rv_alloc(int k) { int *r = (int *)malloc(64); *r = k; return (char *)(r + 1); }
void freedtoa(char *s) { void *b = (void *)((int *)s - 1); free(b); }
int main(void) { char *s = rv_alloc(3); freedtoa(s); return 0; }
"""
    moved = """#include <stdlib.h>
int main(void) { char *p = malloc(16); p++; free(p); return 0; }
"""
    assert not [x for x in analyze_c_files({"d.c": src}) if x.rule == "C_FLOW_INVALID_FREE"]
    assert [x for x in analyze_c_files({"m.c": moved}) if x.rule == "C_FLOW_INVALID_FREE"]


def test_null_return_that_no_caller_checks_is_not_reported_everywhere():
    # jq src/jv.c jvp_array_read(a, i): NULL only for i out of range, and none of its many callers checks it
    from codeghost_core.analysis.c_taint import analyze_c_files

    lib = """struct arr { int n; int v[8]; };
static int *read_at(struct arr *a, int i) { if (i >= 0 && i < a->n) return &a->v[i]; else return 0; }
"""
    trusting = lib + """int sum(struct arr *a) { int s = 0; for (int i = 0; i < a->n; i++) s += *read_at(a, i); return s; }
int first(struct arr *a) { return *read_at(a, 0); }
int last(struct arr *a) { return *read_at(a, a->n - 1); }
"""
    deviant = lib + """int one(struct arr *a, int i) { int *p = read_at(a, i); if (!p) return -1; return *p; }
int two(struct arr *a, int i) { int *p = read_at(a, i); if (p == 0) return -1; return *p; }
int three(struct arr *a, int i) { int *p = read_at(a, i); return *p; }
"""
    assert not [x for x in analyze_c_files({"t.c": trusting}) if x.rule == "C_NULL_DEREFERENCE"]
    assert [x.line for x in analyze_c_files({"d.c": deviant}) if x.rule == "C_NULL_DEREFERENCE"] == [5]


def test_divisor_checked_positive_and_prefix_decrement_index():
    # libpng contrib/gregbook/wpng.c: if (exponent > 0.0) default_gamma = 1.0 / exponent;
    # libpng contrib/libtests/pngvalid.c: if (j == 0) { ...; j = 4; } b = random_bytes[--j];
    from codeghost_core.analysis.c_taint import analyze_c_files

    div = """#include <stdlib.h>
double g(void){ double d = 2.2; char *p; if ((p = getenv("G")) != NULL) { double e = atof(p); if (e > 0.0) d = 1.0 / e; } return d; }
int main(void){ return (int)g(); }"""
    idx = """void mk(unsigned char *b);
int f(int n){ unsigned char rb[4]; int j = 0, s = 0; for (int i=0;i<n;i++){ if (j==0){ mk(rb); j = 4; } s += rb[--j]; } return s; }"""
    post = "int f(void){ unsigned char rb[4]; int j = 4; return rb[j--]; }"
    assert analyze_c_files({"d.c": div}) == []
    assert analyze_c_files({"i.c": idx}) == []
    assert [x.rule for x in analyze_c_files({"p.c": post})] == ["C_BUFFER_OVERREAD"]
    assert [x.rule for x in analyze_c_files({"u.c": div.replace("if (e > 0.0) ", "")})] == ["C_DIVIDE_BY_ZERO"]


def test_c_analysis_failure_does_not_abort_the_scan(tmp_path, monkeypatch):
    # sqlite aa57340: RuntimeError (dictionary changed size during iteration) in the C pass ended the whole scan
    import codeghost_core.analysis.c_taint as ct
    from codeghost_core.analysis.universal_scanner import scan_repository_all_files

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.c").write_text("int main(void){ return 0; }\n")
    (repo / "b.py").write_text("import os\nos.system(input())\n")

    def boom(*a, **k):
        raise RuntimeError("dictionary changed size during iteration")

    monkeypatch.setattr(ct, "analyze_c_files", boom)
    rep = scan_repository_all_files(repo)
    assert any(e.rule_id == "ANALYSIS_LIMITATION" and "RuntimeError" in e.message for e in rep.errors)
    assert any(e.file_path == "b.py" and e.severity == "error" for e in rep.errors)


def test_delete_form_is_read_from_the_tokens():
    # CVEfixes dev snapshot: `delete` whose operand text was empty crashed with ValueError (empty separator)
    from codeghost_core.analysis.c_taint import analyze_c_files

    src = "void f(){\n int *p = new int[4];\n delete p;\n int *q = new int;\n delete[] q;\n int *r = new int[2];\n delete [] r;\n}"
    assert [(x.rule, x.line) for x in analyze_c_files({"a.cpp": src})] == [("C_FLOW_ALLOC_MISMATCH", 3), ("C_FLOW_ALLOC_MISMATCH", 5)]


def test_python_and_docs_false_positives_from_flask():
    # flask 49943b5: rst heading underlines, a bare except that re-raises, __repr__ returning "<flask.g of ...>"
    _, _, errs = detect_file_errors("docs/changes.rst", b"Changes\n=======\n\nVersion 3\n---------\n")
    assert not [e for e in errs if e.rule_id == "GIT_CONFLICT_MARKER"]
    _, _, errs = detect_file_errors("a.txt", b"x\n<<<<<<< HEAD\na\n=======\nb\n>>>>>>> other\n")
    assert sorted(e.line for e in errs if e.rule_id == "GIT_CONFLICT_MARKER") == [2, 4, 6]
    src = b"""import sys
def run():
    try:
        work()
    except:
        cleanup()
        raise

def swallow():
    try:
        work()
    except:
        pass
"""
    _, _, errs = detect_file_errors("app.py", src)
    assert [e.line for e in errs if e.rule_id == "BARE_EXCEPT"] == [12]
    ctx = b"""from flask import request
class G:
    def __repr__(self):
        return f"<flask.g of '{self.name}'>"
@app.route("/x")
def page():
    return f"<b>{request.args['q']}</b>"
"""
    _, _, errs = detect_file_errors("ctx.py", ctx)
    assert 4 not in [e.line for e in errs if e.rule_id == "TAINT_XSS"]


def test_yaml_tags_and_docs_examples():
    # fastapi 2d6a884: mkdocs.yml '!!python/name:...' was a YAML syntax error; 27 tutorial JWTs in docs_src/ were errors
    _, _, errs = detect_file_errors("docs/en/mkdocs.yml", b"x:\n  emoji_index: !!python/name:material.extensions.emoji.twemoji\n  y: !Ref Foo\n")
    assert not errs
    _, _, errs = detect_file_errors("bad.yml", b"a: [1, 2\nb: c\n")
    assert [e.rule_id for e in errs] == ["YAML_SYNTAX_ERROR"]
    jwt = b'TOKEN = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJqb2huZG9lIn0.abcdefghijklmnop"\n'
    sev = {e.rule_id: e.severity for e in detect_file_errors("docs_src/security/tutorial004.py", jwt)[2]}
    sev_src = {e.rule_id: e.severity for e in detect_file_errors("app/auth.py", jwt)[2]}
    assert sev_src.get("SECRET_JWT") == "error" and sev.get("SECRET_JWT") == "warning"
    aws = b'KEY = "AKIAIOSFODNN7EXAMPLEX"\n'
    assert {e.rule_id: e.severity for e in detect_file_errors("examples/s3.py", aws)[2]}.get("SECRET_AWS_KEY") == \
        {e.rule_id: e.severity for e in detect_file_errors("app/s3.py", aws)[2]}.get("SECRET_AWS_KEY")


def test_go_java_ts_real_world_false_positives():
    # gin fb80bbd: "0.0.0.0/0" CIDR strings were division by zero; the declaration of Context.Query was a SQL call
    go = (b'package gin\n\nvar defaultTrustedCIDRs = []string{"0.0.0.0/0", "::/0"} // 0.0.0.0/0\n\n'
          b'func (c *Context) Query(key string) (value string) {\n\tvalue, _ = c.GetQuery(key)\n\treturn\n}\n'
          b'func f(a int) int { return a / 0 }\n')
    rules = [(e.rule_id, e.line) for e in detect_file_errors("context.go", go)[2]]
    assert ("LITERAL_ZERO_DIVISION", 9) in rules and [r for r in rules if r[0] == "LITERAL_ZERO_DIVISION"] == [("LITERAL_ZERO_DIVISION", 9)]
    assert not any(r[0] == "GO_SQL_INJECTION" for r in rules)
    # commons-io 126ac97: IOUtils.copy writer.write(buffer, 0, n) is not an HTTP response
    java = (b"package org.apache.commons.io;\nimport java.io.*;\npublic class IOUtils {\n"
            b"  public static void copy(Reader in, Writer writer, char[] buffer) throws IOException {\n"
            b"    int n; while ((n = in.read(buffer)) != -1) { writer.write(buffer, 0, n); }\n  }\n}\n")
    assert "JAVA_XSS_RAW_HTML" not in {e.rule_id for e in detect_file_errors("src/main/java/IOUtils.java", java)[2]}
    servlet = (b"import javax.servlet.http.*;\nimport java.io.*;\npublic class S extends HttpServlet {\n"
               b"  protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {\n"
               b"    PrintWriter writer = resp.getWriter();\n    String name = req.getParameter(\"n\");\n"
               b"    writer.write(\"<p>\" + name + \"</p>\");\n  }\n}\n")
    assert "JAVA_XSS_RAW_HTML" in {e.rule_id for e in detect_file_errors("src/main/java/S.java", servlet)[2]}
    # hono f740898: valid TypeScript the grammar cannot read gave one error per line; now one warning per file
    ts = (b"interface Get<E extends Env> {\n  <Key extends keyof E['Variables']>(key: Key): E['Variables'][Key]\n"
          b"  <Key extends keyof ContextVariableMap>(key: Key): ContextVariableMap[Key]\n}\n")
    syn = [e for e in detect_file_errors("src/context.ts", ts)[2] if e.rule_id == "TYPESCRIPT_SYNTAX_ERROR"]
    assert len(syn) <= 1 and all(e.severity == "warning" for e in syn)
    # hono: sample JWTs in *.test.ts drop to warning
    jwt = b'const token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJqb2huZG9lIn0.abcdefghijklmnop"\n'
    assert {e.rule_id: e.severity for e in detect_file_errors("src/utils/jwt/jwt.test.ts", jwt)[2]}.get("SECRET_JWT") == "warning"
