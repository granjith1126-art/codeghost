import os

from backend.healing import findings_fix, local_model
from backend.healing.local_model import MODEL_FILES, resolve_model_path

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
    assert len(rec.calls) == 2
    assert "How to fix it" in rec.calls[0][0] and "ZeroDivisionError" in rec.calls[0][0]
    assert rec.calls[1][1] > rec.calls[0][1]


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
