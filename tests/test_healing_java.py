"""Tests for Java self-healing support: language detection, localization,
patching and Surefire parsing. Uses a ScriptedModel, so no local model
weights or network access are needed. Running `mvn test` itself needs Maven
Central reachable and a JDK -- that part is exercised separately (see
scripts/run_java_bug_hunt.py) rather than in this unit-test file, so these
tests stay fast and hermetic.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from codeghost_core.healing.java_runner import _parse_surefire_report
from codeghost_core.healing.languages import detect_language, is_product_file
from codeghost_core.healing.local_model import ScriptedModel
from codeghost_core.healing.loop import HealingLoop, _test_source_java
from codeghost_core.healing.polyglot import (
    build_prompt_java,
    called_method_names,
    extract_function_spans,
    extract_method_java,
    localize_java,
    looks_like_cheating_java,
    splice_java,
)
from codeghost_core.healing.runner import TestFailure

GREETER = '''package com.amigoscode.bughunt.easy.bug01;

public class Greeter {

    public String greet(String name) {
        return "Hello, " + name.toUpperCase() + "!";
    }
}
'''

GREETER_FIXED = '''package com.amigoscode.bughunt.easy.bug01;

public class Greeter {

    public String greet(String name) {
        if (name == null) {
            return "Hello, GUEST!";
        }
        return "Hello, " + name.toUpperCase() + "!";
    }
}
'''

GREETER_TEST = '''package com.amigoscode.bughunt.easy.bug01;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class GreeterTest {

    private final Greeter greeter = new Greeter();

    @Test
    void greetsNamedUser() {
        assertThat(greeter.greet("ada")).isEqualTo("Hello, ADA!");
    }

    @Test
    void greetsNullAsGuest() {
        assertThat(greeter.greet(null)).isEqualTo("Hello, GUEST!");
    }
}
'''

SUREFIRE_FAILURE_XML = '''<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="com.amigoscode.bughunt.easy.bug01.GreeterTest" tests="2" failures="1" errors="0">
  <testcase name="greetsNamedUser" classname="com.amigoscode.bughunt.easy.bug01.GreeterTest" time="0.01"/>
  <testcase name="greetsNullAsGuest" classname="com.amigoscode.bughunt.easy.bug01.GreeterTest" time="0.01">
    <failure message="java.lang.NullPointerException" type="java.lang.NullPointerException">java.lang.NullPointerException: Cannot invoke "String.toUpperCase()" because "name" is null
	at com.amigoscode.bughunt.easy.bug01.Greeter.greet(Greeter.java:6)
	at com.amigoscode.bughunt.easy.bug01.GreeterTest.greetsNullAsGuest(GreeterTest.java:18)
</failure>
  </testcase>
</testsuite>
'''


@pytest.fixture
def java_project(tmp_path):
    root = tmp_path / "proj"
    pkg = "com/amigoscode/bughunt/easy/bug01"
    main_dir = root / "src" / "main" / "java" / pkg
    test_dir = root / "src" / "test" / "java" / pkg
    main_dir.mkdir(parents=True)
    test_dir.mkdir(parents=True)
    (main_dir / "Greeter.java").write_text(GREETER)
    (test_dir / "GreeterTest.java").write_text(GREETER_TEST)
    return root


def test_detect_language_java(java_project):
    assert detect_language(java_project) == "java"


def test_is_product_file_excludes_tests():
    assert is_product_file("java", "src/main/java/com/foo/Bar.java") is True
    assert is_product_file("java", "src/test/java/com/foo/BarTest.java") is False
    assert is_product_file("java", "src/main/java/com/foo/Bar.py") is False


def test_extract_function_spans_java_finds_method():
    spans = extract_function_spans("java", GREETER)
    names = [s.qualname for s in spans]
    assert "Greeter.greet" in names
    span = next(s for s in spans if s.qualname == "Greeter.greet")
    assert "toUpperCase" in span.code


def test_localize_java_from_stack_frame(java_project):
    failure = TestFailure(
        test_id="com.amigoscode.bughunt.easy.bug01.GreeterTest::greetsNullAsGuest",
        error_type="NullPointerException",
        message='Cannot invoke "String.toUpperCase()" because "name" is null',
        traceback=(
            'java.lang.NullPointerException: Cannot invoke "String.toUpperCase()" because "name" is null\n'
            "\tat com.amigoscode.bughunt.easy.bug01.Greeter.greet(Greeter.java:6)\n"
            "\tat com.amigoscode.bughunt.easy.bug01.GreeterTest.greetsNullAsGuest(GreeterTest.java:18)\n"
        ),
    )
    suspects = localize_java(java_project, failure)
    assert suspects, "expected at least one suspect"
    assert suspects[0].span.qualname == "Greeter.greet"
    assert suspects[0].file_path.endswith("Greeter.java")


def test_localize_java_falls_back_to_called_test_methods(java_project):
    """AssertionError-style failures (assertThat(...).isEqualTo(...)) never put the
    product method on the Java stack trace either -- same gap as the Python case."""
    failure = TestFailure(
        test_id="com.amigoscode.bughunt.easy.bug01.GreeterTest::greetsNamedUser",
        error_type="AssertionError",
        message='expected: "Hello, ADA!" but was: "Hello, ADA"',
        traceback=(
            "org.opentest4j.AssertionFailedError: expected: \"Hello, ADA!\" but was: \"Hello, ADA\"\n"
            "\tat org.junit.jupiter.api.AssertionUtils.fail(AssertionUtils.java:55)\n"
            "\tat com.amigoscode.bughunt.easy.bug01.GreeterTest.greetsNamedUser(GreeterTest.java:14)\n"
        ),
    )
    test_source = extract_function_spans("java", GREETER_TEST)
    greet_test_src = next(s.code for s in test_source if s.qualname.split(".")[-1] == "greetsNamedUser")
    assert "greet" in called_method_names("java", greet_test_src)
    suspects = localize_java(java_project, failure, test_source=greet_test_src)
    assert suspects and suspects[0].span.qualname == "Greeter.greet"


def test_splice_and_extract_round_trip(java_project):
    spans = extract_function_spans("java", GREETER)
    suspect_span = next(s for s in spans if s.qualname == "Greeter.greet")

    from codeghost_core.healing.polyglot import PolyglotSuspect
    suspect = PolyglotSuspect("Greeter.java", suspect_span, "test", 1.0)

    answer = (
        "```java\n"
        "public String greet(String name) {\n"
        "    if (name == null) {\n"
        '        return "Hello, GUEST!";\n'
        "    }\n"
        '    return "Hello, " + name.toUpperCase() + "!";\n'
        "}\n"
        "```"
    )
    new_method = extract_method_java(answer, "greet")
    assert new_method is not None
    assert "GUEST" in new_method

    new_source = splice_java(GREETER, suspect, new_method)
    assert new_source is not None
    assert "GUEST" in new_source
    assert "class Greeter" in new_source  # rest of the file intact


def test_extract_method_java_rejects_invalid_syntax():
    assert extract_method_java("```java\npublic String greet(String name) { return \n```", "greet") is None


def test_looks_like_cheating_java_detects_swallowed_exception():
    original = 'public String greet(String name) { return name.toUpperCase(); }'
    cheat = 'public String greet(String name) { try { return name.toUpperCase(); } catch (Exception e) {} return null; }'
    assert looks_like_cheating_java(cheat, original) == "swallows exceptions"
    assert looks_like_cheating_java(original, original) is None


def test_build_prompt_java_mentions_method_and_traceback():
    spans = extract_function_spans("java", GREETER)
    span = next(s for s in spans if s.qualname == "Greeter.greet")
    from codeghost_core.healing.polyglot import PolyglotSuspect
    suspect = PolyglotSuspect("Greeter.java", span, "on failing stack", 1.0)
    failure = TestFailure("T::t", "NullPointerException", "msg", "trace here")
    prompt = build_prompt_java(suspect, failure)
    assert "Greeter.greet" in prompt
    assert "```java" in prompt


def test_parse_surefire_report(tmp_path):
    xml_path = tmp_path / "TEST-GreeterTest.xml"
    xml_path.write_text(SUREFIRE_FAILURE_XML)
    passed, failed = _parse_surefire_report(xml_path)
    assert passed == ["com.amigoscode.bughunt.easy.bug01.GreeterTest::greetsNamedUser"]
    assert len(failed) == 1
    assert failed[0].error_type == "NullPointerException"
    assert "Greeter.java:6" in failed[0].traceback


def test_test_source_java_resolves_method(java_project):
    src = _test_source_java(java_project, "com.amigoscode.bughunt.easy.bug01.GreeterTest::greetsNamedUser")
    assert src is not None
    assert "greetsNamedUser" in src


def test_healing_loop_rejects_unsupported_language():
    with pytest.raises(ValueError):
        HealingLoop(language="javascript")


def test_healing_loop_java_end_to_end_with_scripted_model(java_project, monkeypatch):
    """Exercises the full HealingLoop with language='java', but with a fake
    Maven runner (real `mvn test` needs Maven Central, unavailable in this
    sandbox) so the localize -> model -> splice -> accept wiring itself is
    verified without a network dependency."""
    from codeghost_core.healing import java_runner
    from codeghost_core.healing.runner import TestRun

    calls = {"n": 0}

    def fake_run_java_tests(workdir, test_args=None, timeout=300, use_docker=False):
        calls["n"] += 1
        greeter_path = Path(workdir) / "src/main/java/com/amigoscode/bughunt/easy/bug01/Greeter.java"
        text = greeter_path.read_text()
        if "GUEST" in text:
            return TestRun(
                passed=["com.amigoscode.bughunt.easy.bug01.GreeterTest::greetsNamedUser",
                        "com.amigoscode.bughunt.easy.bug01.GreeterTest::greetsNullAsGuest"],
                failed=[], errors_output="", returncode=0,
            )
        failure = TestFailure(
            test_id="com.amigoscode.bughunt.easy.bug01.GreeterTest::greetsNullAsGuest",
            error_type="NullPointerException",
            message='Cannot invoke "String.toUpperCase()" because "name" is null',
            traceback=(
                "java.lang.NullPointerException\n"
                "\tat com.amigoscode.bughunt.easy.bug01.Greeter.greet(Greeter.java:6)\n"
                "\tat com.amigoscode.bughunt.easy.bug01.GreeterTest.greetsNullAsGuest(GreeterTest.java:18)\n"
            ),
        )
        return TestRun(
            passed=["com.amigoscode.bughunt.easy.bug01.GreeterTest::greetsNamedUser"],
            failed=[failure], errors_output="", returncode=1,
        )

    monkeypatch.setattr(java_runner, "run_java_tests", fake_run_java_tests)
    monkeypatch.setattr("codeghost_core.healing.loop.run_java_tests", fake_run_java_tests)

    model = ScriptedModel([
        "```java\n"
        "public String greet(String name) {\n"
        "    if (name == null) {\n"
        '        return "Hello, GUEST!";\n'
        "    }\n"
        '    return "Hello, " + name.toUpperCase() + "!";\n'
        "}\n"
        "```"
    ])
    loop = HealingLoop(model, max_attempts=3, language="java")
    result = loop.heal(java_project, in_place=True)
    assert result.status == "healed", result.summary()
    fixed = (java_project / "src/main/java/com/amigoscode/bughunt/easy/bug01/Greeter.java").read_text()
    assert "GUEST" in fixed


def test_timeout_kills_the_whole_process_tree(tmp_path):
    """A child that spawns a long-running grandchild must not keep the run hanging after the timeout."""
    import sys, time
    from codeghost_core.healing.runner import run_with_tree_kill
    script = tmp_path / "spawn.py"
    script.write_text("import subprocess, sys, time\nsubprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\ntime.sleep(60)\n")
    t0 = time.time()
    with pytest.raises(subprocess.TimeoutExpired):
        run_with_tree_kill([sys.executable, str(script)], tmp_path, dict(__import__("os").environ), 2)
    assert time.time() - t0 < 20


def test_same_named_methods_in_other_packages_are_not_suspects(tmp_path):
    from codeghost_core.healing.polyglot import localize_java
    from codeghost_core.healing.runner import TestFailure
    for pkg, body in (("app.one", "return a + b;"), ("app.two", "return a - b;")):
        d = tmp_path / "src/main/java" / pkg.replace(".", "/")
        d.mkdir(parents=True)
        (d / "Calc.java").write_text(f"package {pkg};\npublic class Calc {{\n    public int total(int a, int b) {{\n        {body}\n    }}\n}}\n")
    failure = TestFailure("app.one.CalcTest::sums", "AssertionError", "expected 3", "")
    suspects = localize_java(tmp_path, failure, test_source="void sums() { assertThat(new Calc().total(1, 2)).isEqualTo(3); }")
    assert [s.file_path for s in suspects] == ["src/main/java/app/one/Calc.java"]


def test_model_repeating_itself_is_asked_again_before_a_test_run(tmp_path):
    d = tmp_path / "src/main/java/app"
    d.mkdir(parents=True)
    (d / "Greeter.java").write_text('package app;\npublic class Greeter {\n    public String greet(String n) {\n        return "Hi " + n.toUpperCase();\n    }\n}\n')
    t = tmp_path / "src/test/java/app"
    t.mkdir(parents=True)
    (t / "GreeterTest.java").write_text('package app;\nclass GreeterTest {\n    @Test\n    void guest() {\n        assertThat(new Greeter().greet(null)).isEqualTo("Hi GUEST");\n    }\n}\n')
    same = '```java\npublic String greet(String n) {\n    if (n == null) throw new IllegalArgumentException();\n    return "Hi " + n.toUpperCase();\n}\n```'
    better = '```java\npublic String greet(String n) {\n    return "Hi " + (n == null ? "GUEST" : n.toUpperCase());\n}\n```'
    model = ScriptedModel([same, same, better])
    loop = HealingLoop(model, language="java")
    failure = TestFailure("app.GreeterTest::guest", "AssertionError", "boom", "")
    first = loop._proposals(tmp_path, failure, {}, {}, [], 1)[0]
    second = loop._proposals(tmp_path, failure, {}, {}, [], 1)[0]
    assert first.refused is None and "IllegalArgumentException" in first.changes["src/main/java/app/Greeter.java"]
    assert second.refused is None and 'n == null ? "GUEST"' in second.changes["src/main/java/app/Greeter.java"]
    assert len(model.prompts) == 3        # 1 for the first patch, then 2 more because the second answer repeated it
