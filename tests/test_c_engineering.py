"""Memory lifetime, NULL pointers, API contracts, call summaries and integer safety in the C/C++ analysis.

Synthetic unit tests, written as vulnerable/fixed pairs: each fixed version must lose the finding. They are not benchmark
results (see reports/validation/engineering/ for the development measurements).
"""
import pytest

pytest.importorskip("tree_sitter_cpp")

from codeghost_core.analysis.c_taint import analyze_c_files  # noqa: E402


def found(files, contracts=None):
    if isinstance(files, str):
        files = {"a.c": files}
    return {(f.rule, f.line) for f in analyze_c_files(files, contracts)}


def rules(files, contracts=None):
    return {r for r, _ in found(files, contracts)}


# ------------------------------------------------------------------------------------------------ memory lifetime
UAF_CALLEE = """
struct conn { char *buf; int len; };
void conn_reset(struct conn *c) { free(c->buf); }
int conn_send(struct conn *c) {
    conn_reset(c);
    return c->buf[0];
}
"""
UAF_CALLEE_FIXED = """
struct conn { char *buf; int len; };
void conn_reset(struct conn *c) { free(c->buf); c->buf = NULL; }
int conn_send(struct conn *c) {
    conn_reset(c);
    if (!c->buf) return -1;
    return c->buf[0];
}
"""


def test_use_after_free_of_a_parameter_field_freed_in_a_callee():
    assert ("C_FLOW_USE_AFTER_FREE", 6) in found(UAF_CALLEE)
    assert "C_FLOW_USE_AFTER_FREE" not in rules(UAF_CALLEE_FIXED)


DF_GOTO = """
int parse(const char *s) {
    char *tmp = malloc(10);
    if (!tmp) return -1;
    if (s[0] == 'x') {
        free(tmp);
        goto err;
    }
    free(tmp);
    return 0;
err:
    free(tmp);
    return -1;
}
"""


def test_double_free_on_an_error_path_after_goto():
    assert ("C_FLOW_DOUBLE_FREE", 12) in found(DF_GOTO)
    assert "C_FLOW_DOUBLE_FREE" not in rules(DF_GOTO.replace("        free(tmp);\n        goto err;", "        goto err;"))


def test_cleanup_label_after_a_return_is_analysed():
    src = """
int f(int x) {
    char *p = malloc(4);
    if (!p) return -1;
    if (x) goto out;
    free(p);
    return 0;
out:
    free(p);
    free(p);
    return 1;
}
"""
    assert ("C_FLOW_DOUBLE_FREE", 10) in found(src)


def test_invalid_free_of_stack_array_and_interior_pointer():
    assert "C_FLOW_INVALID_FREE" in rules("void f(void) { char buf[10]; buf[0] = 0; free(buf); }")
    assert "C_FLOW_INVALID_FREE" in rules("void f(void) { char *p = malloc(10); if (!p) return; p++; free(p); }")
    assert "C_FLOW_INVALID_FREE" not in rules("void f(void) { char *p = malloc(10); if (!p) return; free(p); }")


def test_allocation_release_mismatch():
    assert "C_FLOW_ALLOC_MISMATCH" in rules({"a.cpp": "void f() { int *p = new int[4]; delete p; }"})
    assert "C_FLOW_ALLOC_MISMATCH" in rules({"a.cpp": "void f() { char *q = (char*)malloc(4); delete q; }"})
    assert "C_FLOW_ALLOC_MISMATCH" not in rules({"a.cpp": "void f() { int *p = new int[4]; delete[] p; }"})


def test_returning_a_local_array():
    assert "C_FLOW_RETURN_LOCAL" in rules("char *f(void) { char buf[32]; buf[0] = 0; return buf; }")
    assert "C_FLOW_RETURN_LOCAL" not in rules("char *f(void) { static char buf[32]; buf[0] = 0; return buf; }")


def test_file_used_and_closed_after_close():
    src = """
void f(void) {
    FILE *fp = fopen("x", "r");
    if (!fp) return;
    fclose(fp);
    fgetc(fp);
    fclose(fp);
}
"""
    assert {("C_FLOW_RESOURCE_LIFETIME", 6), ("C_FLOW_RESOURCE_LIFETIME", 7)} <= found(src)
    assert "C_FLOW_RESOURCE_LIFETIME" not in rules(src.replace("    fgetc(fp);\n    fclose(fp);\n", ""))


def test_pointer_into_memory_that_realloc_moved():
    bad = ("void f(char *s, int n) { char *b = malloc(8); if (!b) return; char *q = b; char *nb = realloc(b, n);"
           " if (!nb) { free(b); return; } memcpy(q, s, 4); free(nb); }")
    good = ("void f(char *s, int n) { char *b = malloc(8); if (!b) return; char *nb = realloc(b, n);"
            " if (!nb) { free(b); return; } b = nb; memcpy(b, s, 4); free(b); }")
    assert "C_FLOW_USE_AFTER_FREE" in rules(bad)
    assert rules(good) == set()


# ------------------------------------------------------------------------------------------------ NULL pointers
def test_unchecked_malloc_result():
    assert "C_NULL_DEREFERENCE" in rules("void f(void) { char *p = malloc(16); p[0] = 1; free(p); }")
    assert "C_NULL_DEREFERENCE" not in rules("void f(void) { char *p = malloc(16); if (p == NULL) return; p[0] = 1; free(p); }")
    assert "C_NULL_DEREFERENCE" not in rules("void f(void) { char *p = xmalloc(16); p[0] = 1; }")


def test_function_that_returns_null_on_some_path():
    lookup = ("struct node { int key; struct node *next; };\n"
              "struct node *find(struct node *h, int k) { for (; h; h = h->next) if (h->key == k) return h; return NULL; }\n")
    assert "C_NULL_DEREFERENCE" in rules(lookup + "int get(struct node *h, int k) { struct node *n = find(h, k); return n->key; }\n")
    assert "C_NULL_DEREFERENCE" not in rules(lookup + "int get(struct node *h, int k) { struct node *n = find(h, k);"
                                                       " if (!n) return -1; return n->key; }\n")


# ------------------------------------------------------------------------------------------------ API contracts
PARSE = """
#include "parse.h"
int hdr_parse(const unsigned char *data, size_t len) {
    unsigned char out[16];
    memcpy(out, data, len);
    return out[0];
}
"""
HDR = {"include/parse.h": "int hdr_parse(const unsigned char *data, size_t len);\n"}


def test_inferred_public_parse_entry_point_is_medium_confidence():
    fs = analyze_c_files({"lib/parse.c": PARSE, **HDR})
    assert [(f.rule, f.confidence) for f in fs] == [("C_TAINT_BUFFER_ACCESS", "medium")]
    assert "inferred public entry point" in fs[0].message
    fixed = PARSE.replace("    memcpy", "    if (len > sizeof(out)) return -1;\n    memcpy")
    assert analyze_c_files({"lib/parse.c": fixed, **HDR}) == []


def test_parameters_are_not_untrusted_without_a_contract():
    src = "int copy_it(const unsigned char *data, size_t len) { unsigned char out[16]; memcpy(out, data, len); return out[0]; }"
    assert analyze_c_files({"lib/x.c": src}) == []                                      # not in a header, not a parser
    assert analyze_c_files({"lib/x.c": src}, {"infer": "off"}) == []
    low = analyze_c_files({"lib/x.c": src}, {"infer": "low"})
    assert [(f.rule, f.confidence) for f in low] == [("C_TAINT_BUFFER_ACCESS", "low")]


def test_explicit_contract_and_fuzz_entry_are_high_confidence():
    src = "int net_in(void *c, char *pkt, int n) { char b[32]; memcpy(b, pkt, n); return 0; }"
    cfg = {"functions": [{"name": "net_*", "params": {"pkt": "untrusted_buffer", "n": "untrusted_length"},
                          "evidence": "packets from the wire"}]}
    assert [(f.rule, f.confidence) for f in analyze_c_files({"a.c": src}, cfg)] == [("C_TAINT_BUFFER_ACCESS", "high")]
    fuzz = "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) { char b[8]; int i = data[0]; b[i] = 1; return 0; }"
    assert [(f.rule, f.confidence) for f in analyze_c_files({"f.c": fuzz})] == [("C_TAINT_BUFFER_ACCESS", "high")]


def test_callback_registered_with_an_input_api():
    src = """
static size_t on_body(char *ptr, size_t size, size_t nmemb, void *ud) { char b[64]; memcpy(b, ptr, size * nmemb); return 0; }
void go(void *h) { curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, on_body); }
"""
    fs = analyze_c_files({"a.c": src})
    assert ("C_TAINT_BUFFER_ACCESS", "medium") in {(f.rule, f.confidence) for f in fs}
    assert "libcurl write callback" in next(f.message for f in fs if f.rule == "C_TAINT_BUFFER_ACCESS")


# ------------------------------------------------------------------------------------------------ interprocedural
def _chain(sink: str) -> str:
    chain = "\n".join(f"void l{i}(char *s) {{ l{i + 1}(s); }}" for i in range(1, 9))
    return f"void l9(char *s) {{ {sink} }}\n{chain}\nint main(void) {{ char b[64]; fgets(b, 64, stdin); l1(b); return 0; }}\n"


def test_call_summary_reaches_a_sink_deeper_than_inlining():
    fs = analyze_c_files({"a.c": _chain("system(s);")})
    assert [(f.rule, f.line, f.confidence) for f in fs] == [("C_TAINT_COMMAND_INJECTION", 1, "medium")]
    assert "call summary of" in fs[0].message
    assert analyze_c_files({"a.c": _chain('system("ls");')}) == []


def test_recursive_function_uses_its_summary():
    src = """
void walk(char *s, int d) { if (d > 0) walk(s, d - 1); else system(s); }
int main(void) { char b[64]; fgets(b, 64, stdin); walk(b, 3); return 0; }
"""
    assert "C_TAINT_COMMAND_INJECTION" in rules(src)


def test_call_through_a_struct_function_pointer():
    src = """
struct ops { void (*run)(char *); };
static void do_run(char *c) { system(c); }
static void do_log(char *c) { puts(c); }
static struct ops RUN = { .run = do_run };
static struct ops LOG = { .run = do_log };
void dispatch(struct ops *o, char *c) { o->run(c); }
int main(void) { char b[64]; fgets(b, 64, stdin); dispatch(&RUN, b); return 0; }
"""
    assert ("C_TAINT_COMMAND_INJECTION", 3) in found(src)


def test_unresolved_indirect_call_lowers_confidence():
    src = """
void dispatch(void *o, char *c, int n) { int a[4]; ((struct x *)o)->cb(c); a[n] = 1; }
int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { dispatch(0, (char*)d, d[0]); return 0; }
"""
    fs = [f for f in analyze_c_files({"a.c": src}) if f.rule == "C_TAINT_BUFFER_ACCESS"]
    assert fs and fs[0].confidence == "medium" and "Call graph incomplete" in fs[0].message


def test_flow_across_files():
    files = {"a.c": "void sink_it(char *s);\nint main(void) { char b[64]; fgets(b, 64, stdin); sink_it(b); return 0; }\n",
             "b.c": "void sink_it(char *s) { char cmd[128]; sprintf(cmd, \"echo %s\", s); system(cmd); }\n"}
    assert ("C_TAINT_COMMAND_INJECTION", 1) in found(files)


# ------------------------------------------------------------------------------------------------ integer safety
FUZZ = "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) {{ {} return 0; }}"


def test_size_multiplication_overflow():
    assert "C_INT_OVERFLOW" in rules(FUZZ.format("unsigned w = d[0] | d[1] << 8 | d[2] << 16; unsigned h = d[3];"
                                                 " unsigned t = w * h * 4; char *p = malloc(t); free(p);"))
    assert rules(FUZZ.format("unsigned w = d[0]; unsigned h = d[3]; if (w > 4096 || h > 4096) return 0;"
                             " unsigned t = w * h * 4; char *p = malloc(t); free(p);")) == set()


def test_unsigned_subtraction_underflow():
    assert "C_INT_UNDERFLOW" in rules(FUZZ.format("char b[256]; size_t body = n - 4; memcpy(b, d + 4, body);"))
    assert rules(FUZZ.format("char b[256]; if (n < 4 || n > 260) return 0; size_t body = n - 4; memcpy(b, d + 4, body);")) == set()


def test_truncation_to_a_narrow_type_used_as_a_size():
    assert "C_INT_TRUNCATION" in rules(FUZZ.format("unsigned short len = n; char *p = malloc(len); if (!p) return 0;"
                                                   " memcpy(p, d, n); free(p);"))
    assert "C_INT_TRUNCATION" not in rules(FUZZ.format("if (n > 1000) return 0; unsigned short len = n; char *p = malloc(len);"
                                                       " if (!p) return 0; memcpy(p, d, len); free(p);"))


def test_divisor_from_input():
    assert "C_DIVIDE_BY_ZERO" in rules(FUZZ.format("int s = d[1]; return 100 / s;"))
    assert rules(FUZZ.format("int s = d[1]; if (s == 0) return 0; return 100 / s;")) == set()
