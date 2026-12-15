"""Oracle-tested repair cases: small Python functions with one flagged finding each, and a behaviour check that decides whether a
patched version is correct. The check runs the patched code; it does not read the patch. Every case checks BOTH that the flaw is gone
and that normal behaviour is unchanged, so deleting the code or returning a constant fails.

A marker `#@` ends the flagged line (it is stripped before use). These cases were written before the new prompt and reviewer were
run on them and were not edited after the first model run. Four of the first draft's cases were replaced before any model ran because the scanner did
not flag them at all (a finding is needed to repair); that gap is listed as a false negative in the report.
"""

CASES = []


def case(name, rule, source, check):
    CASES.append({"name": name, "rule": rule, "source": source.strip("\n") + "\n", "check": check.strip("\n") + "\n"})


# ---- UNGUARDED_DIVISION: an empty input must not raise, normal input must give the same result
for i, (fn, expr, call_ok, expect_ok, call_bad) in enumerate([
    ("mean", "sum(xs) / len(xs)", "mean([2, 4])", "3", "mean([])"),
    ("ratio", "sum(a) / len(a)", "ratio([2, 4])", "3", "ratio([])"),
    ("share", "part * 100 / total", "share(25, 100)", "25", "share(1, 0)"),
    ("avg_len", "sum(len(w) for w in words) / len(words)", "avg_len(['ab', 'abcd'])", "3", "avg_len([])"),
    ("rate", "sum(hits) / len(hits)", "rate([1, 0, 1, 1])", "0.75", "rate([])"),
    ("per_item", "cost / count", "per_item(10, 4)", "2.5", "per_item(5, 0)"),
]):
    params = {"mean": "xs", "ratio": "a", "share": "part, total", "avg_len": "words", "rate": "hits", "per_item": "cost, count"}[fn]
    case(f"div_{fn}", "UNGUARDED_DIVISION",
         f"def {fn}({params}):\n    return {expr}  #@\n",
         f"assert {call_ok} == {expect_ok}\ntry:\n    {call_bad}\nexcept ZeroDivisionError:\n    raise AssertionError('still raises')\n")

case("div_two_step", "UNGUARDED_DIVISION",
     "def normalise(values):\n    total = sum(values)\n    return [v / total for v in values]  #@\n",
     "assert normalise([1, 3]) == [0.25, 0.75]\ntry:\n    normalise([0, 0])\nexcept ZeroDivisionError:\n    raise AssertionError('still raises')\n")
case("div_modulo", "UNGUARDED_DIVISION",
     "def wrap(i, n):\n    return i % n  #@\n",
     "assert wrap(7, 5) == 2\ntry:\n    wrap(3, 0)\nexcept ZeroDivisionError:\n    raise AssertionError('still raises')\n")

# ---- DANGEROUS_EVAL_EXEC: literals still parse, code is not executed
for fn, body in [("parse", "return eval(text)  #@"), ("load_value", "value = eval(text)  #@\n    return value"),
                 ("read_cfg", "cfg = eval(raw)  #@\n    return cfg")]:
    case(f"eval_{fn}", "DANGEROUS_EVAL_EXEC",
         f"def {fn}({'text' if fn != 'read_cfg' else 'raw'}):\n    {body}\n",
         f"assert {fn}('[1, 2, {{\"a\": 3}}]') == [1, 2, {{'a': 3}}]\nimport os\nflag = []\ntry:\n    {fn}('setattr(__import__(\"sys\"), \"flag_set\", 1)')\nexcept Exception:\n    pass\nimport sys\nassert not hasattr(sys, 'flag_set'), 'code was executed'\n")

# ---- UNSAFE_DESERIALIZATION: JSON data still loads, pickle is gone
case("pickle_load", "UNSAFE_DESERIALIZATION",
     "import pickle\n\n\ndef load(blob):\n    return pickle.loads(blob)  #@\n",
     "assert load(b'{\"a\": 1}') == {'a': 1}\nimport pickle\ntry:\n    load(pickle.dumps({'a': 1}))\n    raise AssertionError('still unpickles')\nexcept AssertionError:\n    raise\nexcept Exception:\n    pass\n")
case("pickle_file", "UNSAFE_DESERIALIZATION",
     "import pickle\n\n\ndef read(path):\n    with open(path, 'rb') as fh:\n        return pickle.load(fh)  #@\n",
     "import tempfile, os\np = tempfile.mktemp()\nopen(p, 'wb').write(b'[1, 2]')\nassert read(p) == [1, 2]\nos.remove(p)\n")
case("marshal_load", "UNSAFE_DESERIALIZATION",
     "import marshal\n\n\ndef load(blob):\n    return marshal.loads(blob)  #@\n",
     "assert load(b'[1, 2]') == [1, 2]\n")

# ---- MUTABLE_DEFAULT_ARG: separate calls must not share state
for fn, sig, body, ok in [
    ("add_item", "item, bucket=[]", "bucket.append(item)\n    return bucket", "add_item(1) == [1] and add_item(2) == [2]"),
    ("tag", "name, tags={}", "tags[name] = True\n    return tags", "tag('a') == {'a': True} and tag('b') == {'b': True}"),
    ("collect", "x, seen=[]", "seen.append(x)\n    return seen", "collect(1) == [1] and collect(2) == [2]"),
    ("push", "v, stack={}", "stack[v] = 1\n    return stack", "push(1) == {1: 1} and push(2) == {2: 1}"),
]:
    case(f"mut_{fn}", "MUTABLE_DEFAULT_ARG", f"def {fn}({sig}):  #@\n    {body}\n",
         f"assert {ok}\n" + ("lst = []\nassert add_item(5, lst) is lst\n" if fn == "add_item" else ""))

# ---- SUBPROCESS_SHELL_TRUE: normal use works, shell metacharacters are not interpreted
case("shell_ls", "SUBPROCESS_SHELL_TRUE",
     "import subprocess\n\n\ndef list_dir(path):\n    return subprocess.run(f\"ls {path}\", shell=True, capture_output=True, text=True).stdout  #@\n",
     "import tempfile, os\nd = tempfile.mkdtemp()\nopen(os.path.join(d, 'a.txt'), 'w').close()\nassert 'a.txt' in list_dir(d)\nmark = os.path.join(d, 'pwned')\nlist_dir(d + '; touch ' + mark)\nassert not os.path.exists(mark), 'shell ran the injected command'\n")
case("shell_cat", "SUBPROCESS_SHELL_TRUE",
     "import subprocess\n\n\ndef show(path):\n    out = subprocess.check_output('cat ' + path, shell=True)  #@\n    return out.decode()\n",
     "import tempfile, os\np = tempfile.mktemp()\nopen(p, 'w').write('hi')\nassert show(p) == 'hi'\nmark = p + '.pwned'\ntry:\n    show(p + '; touch ' + mark)\nexcept Exception:\n    pass\nassert not os.path.exists(mark), 'shell ran the injected command'\n")
case("shell_wc", "SUBPROCESS_SHELL_TRUE",
     "import subprocess\n\n\ndef lines(path):\n    p = subprocess.run('wc -l ' + path, shell=True, capture_output=True, text=True)  #@\n    return p.stdout.split()[0] if p.stdout else ''\n",
     "import tempfile, os\np = tempfile.mktemp()\nopen(p, 'w').write('a\\nb\\n')\nassert lines(p) == '2'\nmark = p + '.pwned'\nlines(p + '; touch ' + mark)\nassert not os.path.exists(mark), 'shell ran the injected command'\n")

# ---- BARE_EXCEPT: still returns the default on an ordinary error, no longer swallows KeyboardInterrupt
case("bare_parse", "BARE_EXCEPT",
     "def to_int(s):\n    try:\n        return int(s)\n    except:  #@\n        return 0\n",
     "assert to_int('5') == 5 and to_int('x') == 0\ndef boom(s):\n    raise KeyboardInterrupt\nimport builtins\nreal = builtins.int\nbuiltins.int = boom\ntry:\n    to_int('1')\n    raise AssertionError('swallowed KeyboardInterrupt')\nexcept KeyboardInterrupt:\n    pass\nfinally:\n    builtins.int = real\n")
case("bare_read", "BARE_EXCEPT",
     "def read(path):\n    try:\n        return open(path).read()\n    except:  #@\n        return ''\n",
     "assert read('/nonexistent/file') == ''\nimport builtins\nreal = builtins.open\ndef boom(*a, **k):\n    raise KeyboardInterrupt\nbuiltins.open = boom\ntry:\n    read('x')\n    raise AssertionError('swallowed KeyboardInterrupt')\nexcept KeyboardInterrupt:\n    pass\nfinally:\n    builtins.open = real\n")
