import json
from pathlib import Path

from codeghost_core import cli
from codeghost_core.analysis.codegraph import build_graph


def tree(tmp_path, files):
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return tmp_path


def test_python_imports_calls_aliases_and_relative(tmp_path):
    g = build_graph(tree(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/util.py": "def helper_value():\n    return 1\n",
        "pkg/core.py": "from .util import helper_value\nfrom . import util as u\n\ndef run_job():\n    helper_value()\n    u.helper_value()\n",
        "app.py": "import pkg.core as core\n\ndef main():\n    core.run_job()\n",
    }))
    assert g.file_edges["pkg/core.py"] == {"pkg/util.py"}
    assert g.file_edges["app.py"] == {"pkg/core.py"}
    assert g.call_edges["pkg/core.py::run_job"]["pkg/util.py::helper_value"] == "high"
    assert g.call_edges["app.py::main"]["pkg/core.py::run_job"] == "high"
    assert g.dependents("pkg/util.py") == {"pkg/core.py", "app.py"}
    assert g.dependencies("app.py") == {"pkg/core.py", "pkg/util.py"}
    assert g.callers("pkg/util.py::helper_value") == {"pkg/core.py::run_job", "app.py::main"}


def test_python_cycle_and_unique_name_is_low_confidence(tmp_path):
    g = build_graph(tree(tmp_path, {
        "a.py": "import b\n\ndef first_step():\n    b.second_step()\n    other_unique_thing()\n",
        "b.py": "import a\n\ndef second_step():\n    a.first_step()\n",
        "c.py": "def other_unique_thing():\n    pass\n",
    }))
    assert g.cycles() == [["a.py", "b.py"]]
    assert g.call_edges["a.py::first_step"]["c.py::other_unique_thing"] == "low"


def test_common_names_are_not_guessed(tmp_path):
    g = build_graph(tree(tmp_path, {"a.py": "def f():\n    obj.get()\n", "b.py": "def get():\n    pass\n"}))
    assert not g.call_edges.get("a.py::f")


def test_js_ts_imports_and_calls(tmp_path):
    g = build_graph(tree(tmp_path, {
        "src/lib/math.ts": "export function addNumbers(a: number, b: number) {\n  return a + b;\n}\nexport const scaleBy = (x: number) => {\n  return x * 2;\n};\n",
        "src/index.ts": "import { addNumbers, scaleBy as sb } from './lib/math';\nfunction total() {\n  return addNumbers(1, 2) + sb(3);\n}\n",
        "src/old.js": "const m = require('./lib/math');\nfunction legacy() { return m.addNumbers(1, 1); }\n",
    }))
    assert g.file_edges["src/index.ts"] == {"src/lib/math.ts"}
    assert g.file_edges["src/old.js"] == {"src/lib/math.ts"}
    callee = {c.split("::")[1].split(":")[0] for c in g.call_edges["src/index.ts::total:2"]}
    assert callee == {"addNumbers", "scaleBy"}


def test_go_module_imports(tmp_path):
    g = build_graph(tree(tmp_path, {
        "go.mod": "module example.com/app\n\ngo 1.21\n",
        "util/util.go": "package util\n\nfunc Compute() int {\n\treturn 1\n}\n",
        "main.go": "package main\n\nimport \"example.com/app/util\"\n\nfunc main() {\n\tutil.Compute()\n}\n",
    }))
    assert g.file_edges["main.go"] == {"util/util.go"}
    assert g.call_edges["main.go::main"]["util/util.go::Compute"] == "high"


def test_java_php_rust_c(tmp_path):
    g = build_graph(tree(tmp_path, {
        "src/a/Service.java": "package a;\n\nimport b.Repo;\n\npublic class Service {\n    public void load() {\n        Repo.fetchAll();\n    }\n}\n",
        "src/b/Repo.java": "package b;\n\npublic class Repo {\n    public static void fetchAll() {\n    }\n}\n",
        "web/index.php": "<?php\nrequire_once 'lib.php';\nfunction page() {\n    render_header();\n}\n",
        "web/lib.php": "<?php\nfunction render_header() {\n    echo 1;\n}\n",
        "r/src/main.rs": "mod util;\nfn main() {\n    util::tick();\n}\n",
        "r/src/util.rs": "pub fn tick() {\n}\n",
        "c/app.c": "#include \"calc.h\"\nint run(void) {\n    return calc_sum(1, 2);\n}\n",
        "c/calc.c": "#include \"calc.h\"\nint calc_sum(int a, int b) {\n    return a + b;\n}\n",
        "c/calc.h": "int calc_sum(int a, int b);\n",
    }))
    assert g.file_edges["src/a/Service.java"] == {"src/b/Repo.java"}
    assert "src/b/Repo.java::fetchAll:4" in g.call_edges["src/a/Service.java::load:6"]
    assert g.file_edges["web/index.php"] == {"web/lib.php"}
    assert g.file_edges["r/src/main.rs"] == {"r/src/util.rs"}
    assert g.file_edges["c/app.c"] == {"c/calc.h"}
    assert g.file_edges["c/calc.c"] == {"c/calc.h"}


def test_priority_weights_by_dependents(tmp_path):
    g = build_graph(tree(tmp_path, {
        "base.py": "def b_fn():\n    pass\n",
        "m1.py": "import base\n", "m2.py": "import base\n", "m3.py": "import m1\n", "leaf.py": "x = 1\n",
    }))
    rows = g.priority({"base.py": 3.0, "leaf.py": 3.0})
    assert rows[0]["file"] == "base.py" and rows[0]["dependents"] == 3 and rows[0]["score"] > rows[1]["score"]
    r = g.inherited({"base.py": 2.0})
    assert r["m1.py"] == 1.0 and r["m3.py"] == 0.5 and r["leaf.py"] == 0.0


def test_broken_and_huge_files_do_not_crash(tmp_path):
    g = build_graph(tree(tmp_path, {"bad.py": "def (:\n", "ok.py": "def fine_function():\n    pass\n", "empty.ts": ""}))
    assert "ok.py::fine_function" in g.functions and "bad.py" in g.files


def test_cli_graph_json(tmp_path, capsys):
    repo = tree(tmp_path / "r", {"a.py": "import b\n", "b.py": "def thing_here():\n    pass\n"})
    out = tmp_path / "g.json"
    assert cli.main(["graph", str(repo), "--impact", "b.py", "--out", str(out), "--json", "--quiet"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["impact"]["all"] == ["a.py"]
    assert {"from": "a.py", "to": "b.py"} in json.loads(out.read_text())["imports"]
    assert cli.main(["graph", str(repo), "--impact", "nope.py", "--quiet"]) == 2
