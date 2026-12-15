import os

from codeghost_core.healing import findings_fix, local_model
from codeghost_core.healing.local_model import MODEL_FILES, resolve_model_path

GB = 2 ** 30


SIZES = [int(4.7 * GB), int(2.1 * GB), int(1.1 * GB)]


def _folder(tmp_path, *names):
    for n, size in zip(names, SIZES):
        with open(tmp_path / n, "wb") as fh:
            fh.truncate(size)            # sparse file: only its size matters here
    return tmp_path


def test_largest_model_that_fits_is_chosen(tmp_path, monkeypatch):
    monkeypatch.delenv("CODEGHOST_MODEL_PATH", raising=False)
    d = _folder(tmp_path, *MODEL_FILES)
    assert resolve_model_path(d, free_bytes=16 * GB).name == MODEL_FILES[0]      # 7B
    assert resolve_model_path(d, free_bytes=5 * GB).name == MODEL_FILES[1]       # falls back to 3B
    assert resolve_model_path(d, free_bytes=3 * GB).name == MODEL_FILES[2]       # 1.5B is the floor


def test_unknown_memory_never_picks_the_7b(tmp_path, monkeypatch):
    monkeypatch.delenv("CODEGHOST_MODEL_PATH", raising=False)
    d = _folder(tmp_path, *MODEL_FILES)
    monkeypatch.setattr(local_model, "available_memory_bytes", lambda: None)      # as on a machine where RAM cannot be read
    assert resolve_model_path(d).name in MODEL_FILES[1:]


def test_explicit_path_wins(tmp_path, monkeypatch):
    d = _folder(tmp_path, *MODEL_FILES)
    monkeypatch.setenv("CODEGHOST_MODEL_PATH", str(tmp_path / "mine.gguf"))
    assert resolve_model_path(d, free_bytes=16 * GB).name == "mine.gguf"


def test_missing_models_fall_back_to_the_default_name(tmp_path, monkeypatch):
    monkeypatch.delenv("CODEGHOST_MODEL_PATH", raising=False)
    assert resolve_model_path(tmp_path, free_bytes=16 * GB).name == MODEL_FILES[-1]


class _Recorder:
    name = "recorder"

    def __init__(self):
        self.calls = []

    def generate(self, prompt, max_tokens=768, temperature=0.2):
        self.calls.append((prompt, temperature))
        return "```python\n    return 0\n```"          # useless answer: forces a retry


def test_prompt_carries_a_recipe_and_retries_use_a_higher_temperature(tmp_path):
    (tmp_path / "a.py").write_text("def avg(v):\n    return sum(v) / len(v)\n", encoding="utf-8")
    rec = _Recorder()
    findings_fix.FindingsFixer(rec, compile_check=False).fix(
        tmp_path, [{"file_path": "a.py", "line": 2, "rule_id": "UNGUARDED_DIVISION", "message": "m", "severity": "warning"}])
    assert len(rec.calls) == 3                 # 3 candidates, none usable
    assert "How to fix it" in rec.calls[0][0] and "ZeroDivisionError" in rec.calls[0][0]
    assert rec.calls[1][1] > rec.calls[0][1] and rec.calls[2][1] >= rec.calls[1][1]


def test_duplicate_dict_key_keeps_the_value_python_actually_used(tmp_path):
    code = "OPTIONS = {\n    'mode': 'fast',\n    'retries': 3,\n    'mode': 'safe',\n}\n"
    (tmp_path / "o.py").write_text(code, encoding="utf-8")
    res = findings_fix.FindingsFixer(None, compile_check=False).fix(
        tmp_path, [{"file_path": "o.py", "line": 4, "rule_id": "DUPLICATE_DICT_KEY",
                    "message": "Duplicate dictionary key 'mode' overwrites entry at line 2.", "severity": "warning"}])
    new = res.changed_files["o.py"]
    ns = {}
    exec(new, ns)
    assert ns["OPTIONS"] == {"retries": 3, "mode": "safe"}      # same dict the old file produced


def test_a_model_fix_that_uses_an_unimported_name_is_rejected(tmp_path):
    class Lazy:
        name = "lazy"

        def generate(self, prompt, max_tokens=768, temperature=0.2):
            return "```python\n    return json.loads(blob)\n```"          # forgot `import json`

    (tmp_path / "l.py").write_text("import pickle\n\n\ndef load(blob):\n    return pickle.loads(blob)\n", encoding="utf-8")
    res = findings_fix.FindingsFixer(Lazy(), compile_check=False).fix(
        tmp_path, [{"file_path": "l.py", "line": 5, "rule_id": "UNSAFE_DESERIALIZATION", "message": "m", "severity": "warning"}])
    assert "l.py" not in res.changed_files
    assert findings_fix._undefined_names("import json\nx = json.loads('1')\n") == set()


class _Votes:
    """Returns the scripted answers in order; used to test candidate selection."""
    name = "votes"

    def __init__(self, answers):
        self.answers, self.n = answers, 0

    def generate(self, prompt, max_tokens=768, temperature=0.2):
        self.n += 1
        return self.answers[min(self.n - 1, len(self.answers) - 1)]


def _div_fix(tmp_path, answers, candidates=3):
    (tmp_path / "a.py").write_text("def avg(v):\n    return sum(v) / len(v)\n", encoding="utf-8")
    model = _Votes(answers)
    res = findings_fix.FindingsFixer(model, compile_check=False, candidates=candidates).fix(
        tmp_path, [{"file_path": "a.py", "line": 2, "rule_id": "UNGUARDED_DIVISION", "message": "m", "severity": "warning"}])
    return res, model


def test_two_identical_verified_answers_stop_the_search_and_raise_confidence(tmp_path):
    good = "```python\ndef avg(v):\n    return sum(v) / len(v) if v else 0\n```"
    res, model = _div_fix(tmp_path, [good])
    a = res.attempts[0]
    assert a.outcome == "accepted" and model.n == 2            # the second identical answer ended it
    assert a.candidates == 2 and a.verified == 2 and a.confidence >= 0.85
    assert "Checked" in a.explanation and "built-in rule" not in a.explanation


def test_the_smallest_of_different_verified_answers_wins(tmp_path):
    big = "```python\ndef avg(v):\n    total = sum(v)\n    if len(v) == 0:\n        return 0\n    return total / len(v)\n```"
    small = "```python\ndef avg(v):\n    return sum(v) / len(v) if v else 0\n```"
    res, _ = _div_fix(tmp_path, [big, small, "```python\ndef avg(v):\n    return 0\n```"])      # third answer deletes the division: rejected
    a = res.attempts[0]
    assert a.outcome == "accepted" and a.verified == 2
    assert "if v else 0" in res.changed_files["a.py"]
    assert a.confidence < 0.85                                 # the answers disagreed


def test_single_candidate_mode_and_rule_fixes_carry_confidence(tmp_path):
    good = "```python\ndef avg(v):\n    return sum(v) / len(v) if v else 0\n```"
    res, model = _div_fix(tmp_path, [good], candidates=1)
    assert model.n == 1 and res.attempts[0].verified == 1
    (tmp_path / "b.py").write_text("try:\n    pass\nexcept:\n    pass\n", encoding="utf-8")
    res = findings_fix.FindingsFixer(None, compile_check=False).fix(
        tmp_path, [{"file_path": "b.py", "line": 3, "rule_id": "BARE_EXCEPT", "message": "m", "severity": "warning"}])
    assert res.attempts[0].confidence == 0.95 and "built-in rule" in res.attempts[0].explanation


class _Say:
    name = "rec"

    def __init__(self, answer):
        self.answer, self.prompts = answer, []

    def generate(self, prompt, max_tokens=768, temperature=0.2):
        self.prompts.append(prompt)
        return self.answer


def _run(tmp_path, rel, code, rule, line, model, strict=True):
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(code, encoding="utf-8")
    res = findings_fix.FindingsFixer(model, compile_check=False, candidates=1, strict=strict).fix(
        tmp_path, [{"file_path": rel, "line": line, "rule_id": rule, "message": "m", "severity": "warning"}])
    return res


def test_the_model_is_not_asked_about_test_code_or_marked_intentional_lines(tmp_path):
    f = {"rule_id": "UNGUARDED_DIVISION"}
    assert findings_fix.abstain_reason("tests/test_a.py", ["x = 1 / n"], 0, f)
    assert findings_fix.abstain_reason("src/a.py", ["x = 1 / n  # intentional"], 0, f)
    assert findings_fix.abstain_reason("src/a.py", ["x = eval(s)  # nosec"], 0, f)
    assert findings_fix.abstain_reason("src/a.py", ["x = 1 / n"], 0, f) is None
    assert findings_fix.abstain_reason("tests/test_a.py", ["k = 'AKIA...'"], 0, {"rule_id": "SECRET_AWS_KEY"}) is None
    model = _Say("```python\nx = 1\n```")
    res = _run(tmp_path, "a.py", "def f(s):\n    return eval(s)  # intentional\n", "DANGEROUS_EVAL_EXEC", 2, model)
    assert model.prompts == [] and res.attempts[0].outcome == "manual_review"


def test_dead_code_and_literal_zero_division_are_left_to_a_person(tmp_path):
    model = _Say("```python\npass\n```")
    res = _run(tmp_path, "a.py", "def f():\n    return 1\n    print('x')\n", "UNREACHABLE_CODE", 3, model)
    assert model.prompts == [] and res.attempts[0].outcome == "manual_review"


def test_a_patch_that_removes_the_neighbouring_assignment_cannot_be_spliced_in(tmp_path):
    code = "def f(v):\n    total = sum(v)\n    return total / len(v)\n"
    # the model answers with the whole function minus the assignment: after echo trimming only the statement is replaced
    model = _Say("```python\ndef f(v):\n    return total / len(v) if v else 0\n```")
    res = _run(tmp_path, "a.py", code, "UNGUARDED_DIVISION", 3, model)
    new = res.changed_files.get("a.py", code)
    assert "total = sum(v)" in new


def test_the_reviewer_rejects_a_model_patch_with_a_wrong_stdlib_call(tmp_path):
    code = "def f(s):\n    return eval(s)\n"
    model = _Say("```python\nimport ast\nreturn ast.literal_eval(s, {})\n```".replace("return ast.literal_eval(s, {})", "    return ast.literal_eval(s, {})"))
    fixer = findings_fix.FindingsFixer(model, compile_check=False, candidates=1)
    (tmp_path / "a.py").write_text(code, encoding="utf-8")
    res = fixer.fix(tmp_path, [{"file_path": "a.py", "line": 2, "rule_id": "DANGEROUS_EVAL_EXEC", "message": "m", "severity": "error"}])
    assert "a.py" not in res.changed_files or "literal_eval(s, {})" not in res.changed_files["a.py"]


def test_a_guard_that_parenthesises_the_divisor_still_counts_as_keeping_the_division():
    keep = findings_fix._keeps_division
    assert keep("    return sum(xs) / len(xs)", "def f(xs):\n    return sum(xs) / (len(xs) if len(xs) > 0 else 1)\n")
    assert keep("    return sum(xs) / len(xs)", "def f(xs):\n    return sum(xs) / len(xs) if xs else 0\n")
    assert keep("    return i % n", "def f(i, n):\n    return i % n if n else 0\n")
    assert not keep("    return sum(xs) / len(xs)", "def f(xs):\n    return 0\n")
    assert not keep("    return a / b", "def f(a, b):\n    return a * b\n")


def test_a_whole_function_reply_with_an_import_and_a_dedented_statement_reply_are_both_usable(tmp_path):
    code = "def parse(text):\n    return eval(text)\n"
    whole = _Say("```python\nimport ast\n\ndef parse(text):\n    return ast.literal_eval(text)\n```")
    res = _run(tmp_path, "a.py", code, "DANGEROUS_EVAL_EXEC", 2, whole)
    assert "ast.literal_eval(text)" in res.changed_files["a.py"] and "import ast" in res.changed_files["a.py"]
    code2 = "def to_int(s):\n    try:\n        return int(s)\n    except:\n        return 0\n"
    flat = _Say("```python\ntry:\n    return int(s)\nexcept Exception:\n    return 0\n```")
    res = _run(tmp_path, "b.py", code2, "BARE_EXCEPT", 4, flat)
    assert "except Exception" in res.changed_files["b.py"]
