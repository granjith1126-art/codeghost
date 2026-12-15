from codeghost_core.healing.patch_review import review_python_patch as review


def codes(old, new):
    return sorted({r.split("]")[0].lstrip("[") for r in review(old, new)})


GEN_OLD = '''
def t():
    async def ctx(app):
        raise RuntimeError("foo")
        yield
    app = make()
    app.add(ctx)
'''


def test_deleting_the_assignment_the_next_line_uses_is_rejected():
    new = GEN_OLD.replace("    app = make()\n", "")
    assert "scope-name" in codes(GEN_OLD, new)


def test_removing_the_yield_changes_the_function_kind():
    assert "function-kind" in codes(GEN_OLD, GEN_OLD.replace("        yield\n", ""))


def test_removing_a_raise_is_rejected():
    assert "lost-raise" in codes(GEN_OLD, GEN_OLD.replace('        raise RuntimeError("foo")\n', ""))


def test_a_pasted_duplicate_function_header_is_rejected():
    old = "def calc(root):\n    code = compile(root, 'x', 'exec')\n    exec(code, {})\n"
    new = "import ast\n\ndef calc(root):\n\ndef calc(root):\n    code = compile(root, 'x', 'exec')\n    ast.literal_eval(code, {})\n"
    # the duplicated header makes the file unparseable here, so use a parseable duplicate
    new = "def calc(root):\n    return 1\n\ndef calc(root):\n    code = compile(root, 'x', 'exec')\n    return code\n"
    assert "duplicate-def" in codes(old, new)


def test_a_call_that_does_not_fit_the_standard_library_signature_is_rejected():
    old = "def f(code):\n    exec(code, {})\n"
    new = "import ast\n\ndef f(code):\n    ast.literal_eval(code, {})\n"
    assert "api-signature" in codes(old, new)


def test_a_correct_division_guard_passes():
    old = "def mean(xs):\n    return sum(xs) / len(xs)\n"
    new = "def mean(xs):\n    return sum(xs) / len(xs) if xs else 0\n"
    assert review(old, new) == []


def test_a_correct_import_and_call_passes():
    old = "def f(s):\n    return eval(s)\n"
    new = "import ast\n\ndef f(s):\n    return ast.literal_eval(s)\n"
    assert review(old, new) == []


def test_names_from_an_enclosing_function_stay_visible():
    old = "def outer():\n    x = 1\n    def inner():\n        return x / 0\n    return inner\n"
    new = "def outer():\n    x = 1\n    def inner():\n        return x\n    return inner\n"
    assert review(old, new) == []
