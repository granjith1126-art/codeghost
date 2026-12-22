"""C/C++ data-flow and memory-safety analysis (codeghost_core/analysis/c_taint.py).

These are synthetic unit tests of the analysis rules. They are not benchmark results.
"""
from pathlib import Path

import pytest

pytest.importorskip("tree_sitter_cpp")

from codeghost_core.analysis.c_taint import analyze_c_files  # noqa: E402


def rules(src: str, name: str = "t.c", extra=None):
    files = {name: src}
    files.update(extra or {})
    return {(f.file, f.line, f.rule) for f in analyze_c_files(files)}


def lines(src: str, rule: str, **kw):
    return sorted(line for _, line, r in rules(src, **kw) if r == rule)


def test_command_from_stdin_to_system():
    src = """
#include <stdio.h>
void f(void) {
    char buf[100] = "ls ";
    size_t n = strlen(buf);
    if (fgets(buf + n, (int)(100 - n), stdin) != NULL) {
        system(buf);
    }
}
"""
    assert lines(src, "C_TAINT_COMMAND_INJECTION") == [7]


def test_constant_command_is_not_reported():
    src = """
void f(void) {
    char buf[100] = "ls ";
    strcat(buf, "-l");
    system(buf);
}
"""
    assert lines(src, "C_TAINT_COMMAND_INJECTION") == []


def test_number_conversion_removes_string_taint():
    src = """
void f(void) {
    char buf[32];
    char cmd[64];
    fgets(buf, 32, stdin);
    int n = atoi(buf);
    snprintf(cmd, 64, "sleep %d", n);
    system(cmd);
}
"""
    # the number still carries taint into the command text: snprintf copies it in
    assert lines(src, "C_TAINT_COMMAND_INJECTION") == [8]
    src_const = src.replace('snprintf(cmd, 64, "sleep %d", n);', 'strcpy(cmd, "sleep 1");')
    assert lines(src_const, "C_TAINT_COMMAND_INJECTION") == []


def test_format_string_from_environment():
    src = """
#include <stdlib.h>
void f(void) {
    char *env = getenv("NAME");
    if (env != NULL) {
        printf(env);
        printf("%s", env);
    }
}
"""
    assert lines(src, "C_TAINT_FORMAT_STRING") == [6]


def test_path_from_socket_through_helper_in_other_file():
    a = """
void open_it(char *p);
void f(int s) {
    char name[256] = "";
    recv(s, name, 255, 0);
    open_it(name);
}
"""
    b = """
#include <stdio.h>
void open_it(char *p) {
    FILE *fp = fopen(p, "r");
}
"""
    assert ("b.c", 4, "C_TAINT_PATH_TRAVERSAL") in rules(a, name="a.c", extra={"b.c": b})


def test_branch_that_cannot_run_carries_nothing():
    src = """
static const int FIVE = 5;
void f(void) {
    char buf[100] = "";
    if (FIVE != 5) {
        fgets(buf, 100, stdin);
    }
    system(buf);
}
"""
    assert lines(src, "C_TAINT_COMMAND_INJECTION") == []


def test_strcpy_into_smaller_stack_buffer():
    src = """
void f(void) {
    char src[100];
    char dst[50];
    memset(src, 'A', 99);
    src[99] = '\\0';
    strcpy(dst, src);
}
"""
    assert lines(src, "C_BUFFER_OVERFLOW") == [7]


def test_memcpy_sizes_and_safe_copy():
    src = """
void f(void) {
    int *data = (int *)malloc(10);
    int source[10] = {0};
    memcpy(data, source, 10 * sizeof(int));
    int *ok = (int *)malloc(10 * sizeof(int));
    memcpy(ok, source, 10 * sizeof(int));
}
"""
    assert lines(src, "C_BUFFER_OVERFLOW") == [5]


def test_loop_writes_past_end():
    src = """
void f(void) {
    char buf[10];
    size_t i;
    for (i = 0; i < 11; i++) {
        buf[i] = 'a';
    }
}
"""
    assert lines(src, "C_BUFFER_OVERFLOW") == [6]


def test_negative_index_and_pointer_before_buffer():
    src = """
void f(void) {
    int buffer[10] = {0};
    int idx = -5;
    if (idx < 10) {
        buffer[idx] = 1;
    }
    char data[100];
    char *p = data - 8;
    strcpy(p, "abc");
}
"""
    assert lines(src, "C_BUFFER_UNDERWRITE") == [6, 10]


def test_tainted_index_needs_both_bounds():
    src = """
void f(void) {
    char in[16];
    int buffer[10] = {0};
    fgets(in, 16, stdin);
    int i = atoi(in);
    if (i < 10) {
        buffer[i] = 1;
    }
    if (i >= 0 && i < 10) {
        buffer[i] = 2;
    }
}
"""
    assert lines(src, "C_TAINT_BUFFER_ACCESS") == [8]


def test_double_free_and_use_after_free():
    src = """
void f(void) {
    char *p = (char *)malloc(10);
    if (p == NULL) { exit(1); }
    free(p);
    free(p);
    char *q = (char *)malloc(10);
    free(q);
    q[0] = 'a';
}
"""
    assert lines(src, "C_FLOW_DOUBLE_FREE") == [6]
    assert lines(src, "C_FLOW_USE_AFTER_FREE") == [9]


def test_division_by_zero_and_guard():
    src = """
void f(void) {
    char in[16];
    fgets(in, 16, stdin);
    int d = atoi(in);
    int a = 100 / d;
    if (d != 0) {
        int b = 100 / d;
    }
    float z = 0.0F;
    if (fabs(z) > 0.000001) {
        int c = (int)(100.0 / z);
    }
}
"""
    assert lines(src, "C_DIVIDE_BY_ZERO") == [6]


def test_allocation_size_from_input_and_overflow():
    src = """
#include <limits.h>
void f(void) {
    char in[16];
    fgets(in, 16, stdin);
    size_t n = strtoul(in, NULL, 10);
    char *a = (char *)malloc(n);
    if (n > 0 && n < 100) {
        char *b = (char *)malloc(n);
    }
    int big = INT_MAX / 2 + 2;
    int *c = (int *)malloc(big * sizeof(int));
}
"""
    assert lines(src, "C_ALLOC_SIZE") == [7, 12]


def test_cpp_class_constructor_and_destructor():
    src = """
#include <stdlib.h>
class Runner {
public:
    Runner(char *d);
    ~Runner();
private:
    char *data;
};
Runner::Runner(char *d) {
    data = d;
    char *env = getenv("CMD");
    if (env != NULL) {
        strcat(data, env);
    }
}
Runner::~Runner() {
    system(data);
}
void f(void) {
    char buf[100] = "";
    Runner *r = new Runner(buf);
    delete r;
}
"""
    assert lines(src, "C_TAINT_COMMAND_INJECTION", name="t.cpp") == [18]


def test_function_pointer_and_pointer_to_pointer():
    src = """
static void sink(char *d) { system(d); }
static void source(char **pp) {
    fgets(*pp, 100, stdin);
}
void f(void) {
    char buf[100] = "";
    char *data = buf;
    void (*fp)(char *) = sink;
    source(&data);
    fp(data);
}
"""
    assert lines(src, "C_TAINT_COMMAND_INJECTION") == [2]


def test_scanner_reports_c_flows(tmp_path: Path):
    from codeghost_core.analysis.universal_scanner import scan_repository_all_files

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.c").write_text(
        "#include <stdio.h>\nint main(void) {\n    char b[64];\n    fgets(b, 64, stdin);\n    system(b);\n    return 0;\n}\n"
    )
    result = scan_repository_all_files(tmp_path)
    errs = result["errors"] if isinstance(result, dict) else result.errors
    found = {(e["rule_id"] if isinstance(e, dict) else e.rule_id, e["line"] if isinstance(e, dict) else e.line) for e in errs}
    assert ("C_TAINT_COMMAND_INJECTION", 5) in found


# ---- real-repository idioms (found while diagnosing zlib and nbd on the dev split)
NBD_LIKE = """#include <unistd.h>
#include <stdlib.h>
#define BUFSIZE 100
struct reply { unsigned magic; unsigned error; char handle[8]; };
struct request { unsigned magic; unsigned len; };
void err(const char *s) { exit(1); }
void readit(int f, void *buf, size_t len) {
    ssize_t res;
    while (len > 0) {
        if ((res = read(f, buf, len)) <= 0) { err("read"); } else { len -= res; buf += res; }
    }
}
int mainloop(int net) {
    struct request request;
    char buf[BUFSIZE];
    size_t len;
    readit(net, &request, sizeof(request));
    len = request.len;
    if (len > LIMIT)
        err("too big");
    readit(net, buf, len);
    return 0;
}
int serve(int n) { return mainloop(n); }
"""


def test_length_read_into_a_struct_and_checked_too_loosely_overflows():
    vuln = NBD_LIKE.replace("LIMIT", "BUFSIZE + sizeof(struct reply)")
    found = [f for f in analyze_c_files({"s.c": vuln}) if f.rule == "C_BUFFER_OVERFLOW"]
    assert [f.line for f in found] == [10]
    assert "Reached through the call at s.c:21" in found[0].message
    assert lines(NBD_LIKE.replace("LIMIT", "BUFSIZE"), "C_BUFFER_OVERFLOW") == []


def test_kr_definitions_and_declaration_macros_are_analysed():
    src = """#define local static
#define OF(args) args
local void fill OF((char *b, unsigned n));
local void fill(b, n)
    char *b;
    unsigned n;
{
    b[n] = 0;
}
int main(void) {
    char buf[8];
    fill(buf, 8);
    return 0;
}
"""
    assert lines(src, "C_BUFFER_OVERFLOW") == [8]


def test_functions_after_a_misnested_ifdef_are_still_found():
    src = """#ifdef DEBUGGING
#define TRACE(a) printf(a)
#else
#define TRACE(a)
#endif
#ifdef NEVER
void x(void) {
#else
void x(int q) {
#endif
    (void)q;
}
int main(void) {
    char b[4];
    b[4] = 0;
    return 0;
}
"""
    assert lines(src, "C_BUFFER_OVERFLOW") == [15]
