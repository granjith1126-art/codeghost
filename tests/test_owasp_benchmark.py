from evaluation import owasp_benchmark as ob

SERVLET = """import javax.servlet.http.*;
import java.sql.*;
public class BenchmarkTest%s extends HttpServlet {
  public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
    String param = %s;
    String sql = "select * from t where a='" + param + "'";
    Statement st = null;
    st.executeQuery(sql);
  }
}
"""


def test_scoring_counts_only_findings_of_the_cases_own_category(tmp_path):
    root = tmp_path / "BenchmarkJava"
    code = root / "src/main/java/org/owasp/benchmark/testcode"
    code.mkdir(parents=True)
    (code / "BenchmarkTest00001.java").write_text(SERVLET % ("00001", 'request.getParameter("a")'))
    (code / "BenchmarkTest00002.java").write_text(SERVLET % ("00002", '"constant"'))
    (code / "BenchmarkTest00003.java").write_text(SERVLET % ("00003", 'request.getParameter("a")'))     # an sqli bug in a case that is about xss
    (root / "expectedresults-1.2.csv").write_text(
        "# test name, category, real vulnerability, cwe, Benchmark version: 1.2\n"
        "BenchmarkTest00001,sqli,true,89\nBenchmarkTest00002,sqli,false,89\nBenchmarkTest00003,xss,true,79\n")
    expected = ob.load_expected(root)
    assert expected["BenchmarkTest00002"] == {"category": "sqli", "vulnerable": False, "cwe": "89"}
    result = ob.score(expected, ob.scan(root, tmp_path / "out"))
    sqli, xss = result["categories"]["sqli"], result["categories"]["xss"]
    assert (sqli["tp"], sqli["tn"], sqli["fp"], sqli["fn"]) == (1, 1, 0, 0) and sqli["score"] == 1.0
    assert (xss["tp"], xss["fn"]) == (0, 1)                     # SQL injection findings earn no credit in an xss case
    assert result["overall"]["tpr"] == 0.5 and result["overall"]["fpr"] == 0.0


def test_markdown_table_lists_every_category():
    result = {"cases": 2, "categories": {"sqli": {"vulnerable": 1, "safe": 1, "tpr": 1.0, "fpr": 0.0, "score": 1.0}},
              "overall": {"vulnerable": 1, "safe": 1, "tpr": 1.0, "fpr": 0.0, "score": 1.0}}
    md = ob.markdown(result, {"version": "1.0.0", "seconds": 3})
    assert "| sqli | 1 | 1 | 100.0% | 0.0% | +1.00 |" in md and "**+1.00**" in md
