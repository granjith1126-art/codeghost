"""Scoring plumbing of evaluation/independent_benchmark.py (the datasets themselves are not in the repository)."""
from evaluation.independent_benchmark import CWE_RULES, OWASP_PY_CATEGORY, _case_id, c_regions, java_regions, rates

C = """#include "std_testcase.h"
#ifndef OMITBAD
void CWE134_x_01_bad()
{
    printf(data);
}
#endif /* OMITBAD */
#ifndef OMITGOOD
static void goodG2B()
{
    printf("%s", data);
}
#endif /* OMITGOOD */
"""

JAVA = """public class CWE89_x_01 extends AbstractTestCase
{
    public void bad() throws Throwable
    {
        run("a" + data);
    }
    private void goodG2B() throws Throwable
    {
        run("b");
    }
    public static void main(String[] args) { }
}
"""


def test_c_regions_follow_omitbad_and_omitgood_blocks():
    r = c_regions(C)
    assert r[5] == "bad" and r[11] == "good" and 1 not in r


def test_java_regions_follow_bad_and_good_methods():
    r = java_regions(JAVA)
    assert r[5] == "bad" and r[9] == "good" and 11 not in r


def test_multi_file_cases_group_together():
    assert _case_id("CWE89_SQL_Injection__x_54a") == _case_id("CWE89_SQL_Injection__x_54e") == "CWE89_SQL_Injection__x_54"
    assert _case_id("CWE476_x_81_bad") == _case_id("CWE476_x_81_goodG2B") == "CWE476_x_81"


def test_uncovered_categories_have_no_rules_and_rates_handle_empty_sides():
    assert OWASP_PY_CATEGORY["ldapi"] == set() and 190 not in CWE_RULES
    assert rates({"tp": 1, "fn": 1})["tpr"] == 0.5 and rates({"tp": 1, "fn": 1})["fpr"] is None
