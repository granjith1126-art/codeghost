from pathlib import Path

import pytest

from codeghost_core.analysis import java_taint as jt
from codeghost_core.analysis.universal_scanner import scan_repository_all_files

HEAD = "import javax.servlet.http.*;\nimport java.sql.*;\npublic class T extends HttpServlet {\n  public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
TAIL = "\n  }\n}\n"


def rules(body: str, extra: str = "", props=None):
    return {r for _, r in jt.analyze(HEAD + body + TAIL + extra, props)[0]}


def test_request_value_reaching_sql_is_flagged_and_constant_is_not():
    assert "JAVA_SQL_INJECTION" in rules('String p = request.getParameter("a");\nString sql = "select * from t where a=\'" + p + "\'";\nStatement s = null;\ns.executeQuery(sql);')
    assert "JAVA_SQL_INJECTION" not in rules('String p = "fixed";\nString sql = "select * from t where a=\'" + p + "\'";\nStatement s = null;\ns.executeQuery(sql);')


def test_parameterised_query_is_not_flagged():
    body = 'String p = request.getParameter("a");\nPreparedStatement s = c.prepareStatement("select * from t where a=?");\ns.setString(1, p);\ns.executeQuery();'
    assert "JAVA_SQL_INJECTION" not in rules(body)


def test_branches_that_cannot_run_are_skipped():
    body = 'String p = request.getParameter("a");\nint n = 106;\nString bar = (7 * 18) + n > 200 ? "safe" : p;\nresponse.getWriter().println(bar);'
    assert "JAVA_XSS_RAW_HTML" not in rules(body)
    body = 'String p = request.getParameter("a");\nint n = 1;\nString bar = (7 * 18) + n > 200 ? "safe" : p;\nresponse.getWriter().println(bar);'
    assert "JAVA_XSS_RAW_HTML" in rules(body)


def test_switch_on_a_constant_follows_only_the_taken_case():
    tpl = 'String p = request.getParameter("a");\nString g = "ABC";\nchar c = g.charAt(%d);\nString bar;\nswitch (c) {\n case \'A\': bar = p; break;\n case \'C\': bar = "bob"; break;\n default: bar = p;\n}\nresponse.getWriter().println(bar);'
    assert "JAVA_XSS_RAW_HTML" in rules(tpl % 0)
    assert "JAVA_XSS_RAW_HTML" not in rules(tpl % 2)


def test_list_and_map_elements_are_tracked_one_by_one():
    lst = 'String p = request.getParameter("a");\njava.util.List<String> l = new java.util.ArrayList<String>();\nl.add("safe");\nl.add(p);\nl.remove(%d);\nresponse.getWriter().println(l.get(0));'
    assert "JAVA_XSS_RAW_HTML" in rules(lst % 0)          # the safe one was removed, the request value is element 0
    assert "JAVA_XSS_RAW_HTML" not in rules(lst % 1)       # the request value was removed
    mp = 'String p = request.getParameter("a");\njava.util.HashMap<String,Object> m = new java.util.HashMap<String,Object>();\nm.put("x", p);\nm.put("y", "ok");\nresponse.getWriter().println(m.get("%s"));'
    assert "JAVA_XSS_RAW_HTML" in rules(mp % "x") and "JAVA_XSS_RAW_HTML" not in rules(mp % "y")


def test_an_encoder_only_removes_the_danger_it_is_made_for():
    html = 'String p = request.getParameter("a");\nString e = org.owasp.esapi.ESAPI.encoder().encodeForHTML(p);\nresponse.getWriter().println(e);'
    assert "JAVA_XSS_RAW_HTML" not in rules(html)
    sql = 'String p = request.getParameter("a");\nString e = org.owasp.esapi.ESAPI.encoder().encodeForHTML(p);\nString q = "select " + e;\nStatement s = null;\ns.executeQuery(q);'
    assert "JAVA_SQL_INJECTION" in rules(sql)               # HTML encoding does not stop SQL injection
    num = 'String p = request.getParameter("a");\nint n = Integer.parseInt(p);\nStatement s = null;\ns.executeQuery("select " + n);'
    assert "JAVA_SQL_INJECTION" not in rules(num)


def test_helper_methods_of_the_same_file_are_followed():
    helper = '  String pass(String x) { return x; }\n  String drop(String x) { return "bar"; }\n'
    assert "JAVA_COMMAND_EXEC" in rules('String p = request.getParameter("a");\nString c = pass(p);\nRuntime.getRuntime().exec(c);', helper)
    assert "JAVA_COMMAND_EXEC" not in rules('String p = request.getParameter("a");\nString c = drop(p);\nRuntime.getRuntime().exec(c);', helper)


def test_spring_parameters_are_sources():
    src = 'import java.io.*;\n@RestController class C {\n @GetMapping("/f") String f(@RequestParam String name) throws Exception {\n  return new FileInputStream(name).toString();\n }\n}\n'
    assert "JAVA_PATH_TRAVERSAL" in {r for _, r in jt.analyze(src)[0]}


def test_weak_algorithms_are_resolved_through_properties():
    body = 'java.util.Properties pr = new java.util.Properties();\nString a = pr.getProperty("hashAlg", "SHA-256");\njava.security.MessageDigest.getInstance(a);'
    assert "JAVA_WEAK_CRYPTO" not in rules(body)
    assert "JAVA_WEAK_CRYPTO" in rules(body, props={"hashAlg": "MD5"})
    assert "JAVA_WEAK_CIPHER" in rules('javax.crypto.Cipher.getInstance("DES/CBC/PKCS5Padding");')
    assert "JAVA_WEAK_CIPHER" in rules('javax.crypto.Cipher.getInstance("AES");')               # no mode: ECB
    assert "JAVA_WEAK_CIPHER" not in rules('javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");')


def test_cookie_without_secure_flag():
    assert "JAVA_INSECURE_COOKIE" in rules('javax.servlet.http.Cookie c = new javax.servlet.http.Cookie("a", "b");\nresponse.addCookie(c);')
    assert "JAVA_INSECURE_COOKIE" not in rules('javax.servlet.http.Cookie c = new javax.servlet.http.Cookie("a", "b");\nc.setSecure(true);\nresponse.addCookie(c);')


def test_unparsable_source_does_not_crash():
    assert jt.analyze("class {{{ ((( 'x")[0] == []


def test_helper_in_another_file_is_followed_by_declared_type(tmp_path: Path):
    (tmp_path / "Helper.java").write_text("public class Helper {\n  public String clean(String s) { return \"bar\"; }\n  public String same(String s) { return s; }\n}\n")
    (tmp_path / "Servlet.java").write_text(
        "import javax.servlet.http.*;\npublic class Servlet extends HttpServlet {\n"
        "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
        "    Helper h = new Helper();\n    String p = request.getParameter(\"a\");\n"
        "    response.getWriter().println(h.clean(p));\n    response.getWriter().println(h.same(p));\n  }\n}\n")
    report = scan_repository_all_files(tmp_path)
    xss = sorted(e.line for e in report.errors if e.rule_id == "JAVA_XSS_RAW_HTML")
    assert xss == [7]                                        # only the line that passes the request value through


# ---- taint-aware sinks: a sink is withdrawn only when every value reaching it is known and clean

def safe(text: str, rule: str = "JAVA_SQL_INJECTION"):
    return jt.analyze_with_safety(text)[2][rule]


LIB = "import java.sql.*;\nimport java.util.*;\npublic class L {\n"


def test_constant_query_is_proven_safe_and_unknown_parameter_is_not():
    text = (LIB + '  static final String TABLE = "users";\n'
            '  public void a(Statement s) throws Exception {\n    s.executeQuery("select * from " + TABLE);\n  }\n'
            '  public void b(Statement s, String name) throws Exception {\n    s.executeQuery("select * from " + name);\n  }\n}\n')
    assert safe(text) == {6}                       # b() is never called here, so its parameter is unknown, not clean


def test_compound_assignment_keeps_earlier_taint():
    text = (LIB + '  public void f(Statement s, String field) throws Exception {\n'
            '    String sql = "select ";\n    sql += field;\n    sql += " from t";\n    s.executeQuery(sql);\n  }\n}\n')
    assert safe(text) == set()


def test_private_helper_is_safe_only_when_every_caller_passes_clean_values():
    helper = '  private void run(Statement s, String q) throws Exception {\n    s.executeQuery(q);\n  }\n'
    clean = LIB + helper + '  public void a(Statement s) throws Exception {\n    run(s, "select 1");\n    run(s, "select 2");\n  }\n}\n'
    mixed = clean.replace('run(s, "select 2")', 'run(s, System.getenv("Q"))')
    assert safe(clean) == {5}
    assert safe(mixed) == set()


def test_c_style_array_declaration_is_tracked():
    body = 'String p = request.getParameter("a");\nString parts[] = {p};\nStatement s = null;\ns.executeQuery("select " + parts[0]);'
    assert "JAVA_SQL_INJECTION" in rules(body)


def test_field_store_taints_the_object():
    body = ('String p = request.getParameter("a");\nHolder h = new Holder();\nh.value = p;\nStatement s = null;\n'
            's.executeQuery("select " + h.value);')
    assert "JAVA_SQL_INJECTION" in rules(body)


def test_values_loaded_from_a_properties_file_are_not_proven_clean():
    text = (LIB + '  public void f(Statement s) throws Exception {\n    Properties p = new Properties();\n'
            '    p.load(new java.io.FileInputStream("app.properties"));\n'
            '    s.executeQuery("select * from " + p.getProperty("table"));\n  }\n}\n')
    assert safe(text) == set()


def test_scanner_drops_pattern_findings_on_proven_safe_sinks(tmp_path: Path):
    (tmp_path / "Q.java").write_text(
        LIB.replace("class L", "class Q") + '  static final String TABLE = "users";\n'
        '  public void a(Statement s) throws Exception {\n    s.executeQuery("select * from " + TABLE);\n  }\n'
        '  public void b(Statement s, String name) throws Exception {\n    s.executeQuery("select * from " + name);\n  }\n}\n')
    report = scan_repository_all_files(tmp_path)
    sql = sorted(e.line for e in report.errors if e.rule_id in ("JAVA_SQL_INJECTION", "TAINT_SQL_INJECTION", "SPRING_QUERY_CONCAT"))
    assert 6 not in sql and 9 in sql


def test_method_called_on_a_new_object_in_another_file_is_followed(tmp_path: Path):
    (tmp_path / "Db.java").write_text("import java.sql.*;\npublic class Db {\n"
                                      "  public void query(Statement s, String q) throws Exception {\n    s.executeQuery(q);\n  }\n}\n")
    (tmp_path / "Servlet.java").write_text(
        "import javax.servlet.http.*;\nimport java.sql.*;\npublic class Servlet extends HttpServlet {\n"
        "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
        "    Statement s = null;\n    new Db().query(s, request.getParameter(\"a\"));\n  }\n}\n")
    report = scan_repository_all_files(tmp_path)
    assert any(e.file_path.endswith("Db.java") and e.line == 4 and "SQL" in e.rule_id for e in report.errors)


@pytest.mark.parametrize("loop", ["while (it.next() != null);", "for (int i = 0; i < 3; i++);", "do ; while (it.hasNext());", "for (String x : l) ;",
                                  "if (it.hasNext()) ; else l.clear();"])
def test_an_empty_statement_does_not_stop_the_scan_or_hide_the_sink_after_it(tmp_path: Path, loop: str):
    (tmp_path / "A.java").write_text(
        "import java.util.*;\nimport javax.servlet.http.*;\npublic class A extends HttpServlet {\n"
        "  public void doGet(HttpServletRequest q, HttpServletResponse p) throws Exception {\n"
        "    List<String> l = new ArrayList<>(); Iterator<String> it = l.iterator(); String s = q.getParameter(\"x\");\n"
        f"    {loop}\n    Runtime.getRuntime().exec(s);\n  }}\n}}\n")
    found = [(e.line, e.rule_id) for e in scan_repository_all_files(tmp_path).errors]
    assert (7, "JAVA_COMMAND_EXEC") in found and "ANALYSIS_LIMITATION" not in {r for _, r in found}


def test_a_java_file_the_index_cannot_read_is_reported_and_the_others_are_still_scanned(tmp_path: Path, monkeypatch):
    from codeghost_core.analysis import java_taint
    sink = ("import javax.servlet.http.*;\npublic class {} extends HttpServlet {{\n"
            "  public void doGet(HttpServletRequest q, HttpServletResponse p) throws Exception {{\n"
            "    Runtime.getRuntime().exec(q.getParameter(\"x\"));\n  }}\n}}\n")
    (tmp_path / "Good.java").write_text(sink.format("Good"))
    (tmp_path / "Odd.java").write_text(sink.format("Odd"))
    real = java_taint.Analyzer.call if hasattr(java_taint.Analyzer, "call") else None
    assert real is not None

    def call(self, *a, **k):
        if self.path == "Odd.java":
            raise TypeError("a construct nobody thought of")
        return real(self, *a, **k)

    monkeypatch.setattr(java_taint.Analyzer, "call", call)
    found = {(e.file_path, e.rule_id) for e in scan_repository_all_files(tmp_path).errors}
    assert ("Good.java", "JAVA_COMMAND_EXEC") in found and ("Odd.java", "ANALYSIS_LIMITATION") in found
