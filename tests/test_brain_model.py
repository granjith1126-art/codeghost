"""The central brain hands the local model through unchanged: which file is loaded, what goes wrong with it, how many answers are asked
for and how they are checked. llama.cpp is replaced by a small stand-in here, so CodeGhost's own loading code runs. The comparison with a
real model is in reports/validation/central-brain.md."""
import json
import sys
import types
from pathlib import Path

import pytest

from codeghost_core import cli
from codeghost_core.agents.orchestrator import run_agents
from codeghost_core.agents.reviewer import review
from codeghost_core.brain.task import RUN_CODE, Task
from codeghost_core.healing import local_model as lm
from codeghost_core.healing.findings_fix import FindingsFixer
from codeghost_core.healing.languages import detect_language
from codeghost_core.pipeline import resume_request, run_fix, start_request
from tests.test_brain import _stop_after, project, temp_root  # noqa: F401 - fixtures

SHOP = "import requests\n\n\ndef fetch(url):\n    return requests.get(url)\n\n\ndef price(total, count):\n    return total / count\n"
GUARDED = "```python\n\n\ndef price(total, count):\n    return total / count if count else 0\n```"


@pytest.fixture
def llama(tmp_path, monkeypatch):
    """The part of llama_cpp that CodeGhost uses. ``answers`` are given in turn; ``loaded`` and ``calls`` show what was asked."""
    class Fake:
        answers, loaded, calls = [], [], []

    class Llama:
        def __init__(self, model_path, **options):
            if Path(model_path).read_bytes()[:4] == b"BAD!":
                raise ValueError(f"Failed to load model from file: {model_path}")
            Fake.loaded.append((Path(model_path).name, options["n_ctx"], options["seed"]))

        def create_chat_completion(self, messages, max_tokens, temperature, top_p):
            Fake.calls.append({"prompt": messages[1]["content"], "max_tokens": max_tokens, "temperature": temperature})
            answer = Fake.answers.pop(0) if Fake.answers else "I do not know."
            if isinstance(answer, Exception):
                raise answer
            return {"choices": [{"message": {"content": answer}}]}
    Fake.answers, Fake.loaded, Fake.calls = [], [], []
    monkeypatch.setitem(sys.modules, "llama_cpp", types.SimpleNamespace(Llama=Llama))
    monkeypatch.setattr(lm, "_shared", None)
    monkeypatch.setattr(lm, "_shared_for", None)
    folder = tmp_path / "models"
    folder.mkdir()
    monkeypatch.setattr(lm, "DEFAULT_MODEL_DIR", folder)
    monkeypatch.delenv("CODEGHOST_MODEL_PATH", raising=False)
    Fake.folder = folder
    return Fake


def _model_file(path, megabytes=0):
    with open(path, "wb") as fh:
        fh.write(b"GGUF")
        if megabytes:
            fh.truncate(megabytes * 2 ** 20)                       # sparse: it takes no room
    return path


@pytest.fixture
def shop(tmp_path):
    repo = tmp_path / "shop"
    repo.mkdir()
    (repo / "shop.py").write_bytes(SHOP.encode())
    return repo


# ------------------------------------------------------------------------------------------------------- which model
@pytest.mark.parametrize("free_gb, want", [(12, "7b"), (5, "3b"), (3, "1.5b")])
def test_the_largest_model_that_fits_is_used(shop, tmp_path, llama, monkeypatch, free_gb, want):
    for name, size in zip(lm.MODEL_FILES, (4700, 2100, 1100)):
        _model_file(llama.folder / name, size)
    monkeypatch.setattr(lm, "available_memory_bytes", lambda: free_gb * 2 ** 30)
    run = run_fix(str(shop), str(tmp_path / "o"))
    assert llama.loaded == [(run.model + ".gguf", 8192, 42)] and f"-{want}-" in run.model


def test_the_model_a_person_names_wins_for_that_request_only(shop, tmp_path, llama, monkeypatch, capsys):
    named, usual = _model_file(tmp_path / "named.gguf"), _model_file(tmp_path / "usual.gguf")
    monkeypatch.setenv("CODEGHOST_MODEL_PATH", str(usual))
    used = []
    for argv in (["fix", str(shop), "--model-path", str(named)], ["fix", str(shop)], ["investigate", str(shop), "--model-path", str(named)],
                 ["investigate", str(shop)], ["fix", str(shop), "--no-model"]):
        assert cli.main([*argv, "--out", str(tmp_path / "o"), "--json", "--quiet"]) == 0
        used.append(json.loads(capsys.readouterr().out)["model"])
    assert used == ["named", "usual", "named", "usual", None]


@pytest.mark.parametrize("command", ["fix", "investigate"])
def test_a_continued_request_keeps_its_model(shop, tmp_path, llama, temp_root, command):  # noqa: F811
    named, out = _model_file(tmp_path / "named.gguf"), str(tmp_path / "o")
    with pytest.raises(KeyboardInterrupt):
        if command == "fix":
            start_request("fix", str(shop), out, options={"model_path": str(named)}, keep_when_stopped=True, after_step=_stop_after("scan"))
        else:
            run_agents(str(shop), out, model_path=str(named), keep_when_stopped=True, after_step=_stop_after("scan"))
    assert resume_request(out).run.model == "named" and [name for name, *_ in llama.loaded] == ["named.gguf"]


def test_a_request_continued_with_another_model_says_so(shop, tmp_path, llama, temp_root, monkeypatch):  # noqa: F811
    monkeypatch.setenv("CODEGHOST_MODEL_PATH", str(_model_file(tmp_path / "one.gguf")))
    options, out = {"ask": True}, str(tmp_path / "o")
    with pytest.raises(KeyboardInterrupt):
        start_request("fix", str(shop), out, options=options, ask=lambda p: ("no", None), keep_when_stopped=True, after_step=_stop_after("fix"))
    monkeypatch.setenv("CODEGHOST_MODEL_PATH", str(_model_file(tmp_path / "two.gguf")))
    run = resume_request(out, ask=lambda p: ("no", None)).run
    assert run.model == "two" and "one and continued with two" in run.model_note


# ------------------------------------------------------------------------------------------------ what can go wrong
def _broken(kind, tmp_path, monkeypatch):
    path = tmp_path / "m.gguf"
    if kind == "damaged file":
        path.write_bytes(b"BAD!")
    elif kind != "no file":
        _model_file(path)
    if kind == "no library":
        monkeypatch.setitem(sys.modules, "llama_cpp", None)
    monkeypatch.setenv("CODEGHOST_MODEL_PATH", str(path))


@pytest.mark.parametrize("kind, words", [("no file", "not found at"), ("no library", "not installed"), ("damaged file", "could not be loaded")])
def test_without_a_usable_model_the_rules_still_work(project, tmp_path, llama, monkeypatch, kind, words):  # noqa: F811
    _broken(kind, tmp_path, monkeypatch)
    with_rules = run_fix(str(project), str(tmp_path / "rules"), use_model=False)
    run = run_fix(str(project), str(tmp_path / "o"))
    assert run.model is None and words in run.model_note and "used built-in rules only" in run.model_note
    assert run.findings_fixed == with_rules.findings_fixed == 2
    assert (tmp_path / "o" / "codeghost-fixes.patch").read_bytes() == (tmp_path / "rules" / "codeghost-fixes.patch").read_bytes()
    assert not with_rules.model_note                                                    # not wanted is not the same as not available


def test_the_website_says_why_there_is_no_model(project, tmp_path, llama, monkeypatch):  # noqa: F811
    pytest.importorskip("fastapi")
    from codeghost_core.api import app as app_module
    from codeghost_core.api.scan_service import ScanService
    from tests.test_brain_website import _heal, _scan
    monkeypatch.setenv("CODEGHOST_ALLOW_LOCAL", "1")
    monkeypatch.setenv("CODEGHOST_ALLOW_TEST_EXECUTION", "0")
    _broken("damaged file", tmp_path, monkeypatch)
    app_module.service = ScanService(data_dir=tmp_path / "web")
    try:
        client = fastapi_client(app_module.app)
        heal = _heal(client, _scan(client, project)[0])
        assert "could not be loaded" in json.dumps(heal) and heal["result_states"] == {"partially_verified": 2}
        monkeypatch.setenv("CODEGHOST_MODEL_PATH", str(_model_file(tmp_path / "good.gguf")))
        assert "good" in json.dumps(_heal(client, _scan(client, project)[0]))
    finally:
        app_module.service = None


def fastapi_client(app):
    from fastapi.testclient import TestClient
    return TestClient(app)


def test_a_failed_answer_costs_one_finding_not_the_request(shop, tmp_path, llama, monkeypatch):
    (shop / "zlast.py").write_text("def price(total, count):\n    return total / count\n")
    monkeypatch.setenv("CODEGHOST_MODEL_PATH", str(_model_file(tmp_path / "m.gguf")))
    llama.answers = [ValueError("Requested tokens (9000) exceed context window of 8192"), GUARDED, GUARDED]
    job = start_request("fix", str(shop), str(tmp_path / "o"))
    assert {a.file_path: a.outcome for a in job.attempts if a.rule_id == "UNGUARDED_DIVISION"} == {"shop.py": "model_error", "zlast.py": "accepted"}
    assert job.run.model == "m" and [(u["file_path"], u["why"]) for u in job.run.unfixed if u["rule_id"] == "UNGUARDED_DIVISION"] == [("shop.py", "model_error")]


# ------------------------------------------------------------------------------------- answers and how they are checked
DELETES = "```python\n\n\ndef price(total, count):\n    return total\n```"
BREAKS = "```python\n\n\ndef price(total, count:\n    return total / count\n```"
UNKNOWN_NAME = "```python\n\n\ndef price(total, count):\n    return total / count if count else DEFAULT\n```"
OTHER = "```python\n\n\ndef price(total, count):\n    return total / count if count != 0 else 0\n```"
ANSWERS = {"accepted at once": [GUARDED, GUARDED], "bad answers first": [DELETES, BREAKS, GUARDED], "never usable": [DELETES, UNKNOWN_NAME, BREAKS],
           "a majority decides": [OTHER, GUARDED, GUARDED], "no code": ["no", "no", "no"], "an error first": [RuntimeError("x"), GUARDED], "an error in between": [GUARDED, RuntimeError("x"), GUARDED]}


@pytest.mark.parametrize("candidates", [1, 3, 5])
@pytest.mark.parametrize("case", ANSWERS)
def test_the_fixer_sees_the_same_model_with_and_without_the_brain(shop, tmp_path, llama, monkeypatch, case, candidates):
    """Same prompts, temperatures and number of answers, same choice, same verdicts as when the fixer is called directly."""
    monkeypatch.setenv("CODEGHOST_MODEL_PATH", str(_model_file(tmp_path / "m.gguf")))
    run_fix(str(shop), str(tmp_path / "scan"), scan_only=True)
    todo = [f for f in json.loads((tmp_path / "scan" / "findings.json").read_text()) if f["severity"] in ("error", "warning")]
    for reviewer in (None, review):
        llama.answers, llama.calls = list(ANSWERS[case]), []
        direct = FindingsFixer(lm.load_shared_model(), candidates=candidates, reviewer=reviewer).fix(shop, todo)
        calls, llama.answers, llama.calls = llama.calls, list(ANSWERS[case]), []
        job = start_request("fix", str(shop), str(tmp_path / "o"), options={"candidates": candidates}, reviewer=reviewer)
        assert llama.calls == calls and calls and job.attempts == direct.attempts and job.changed == direct.changed_files
        assert detect_language(shop) == job.language == "python"
    fix = next((f for f in job.run.fixes if f["rule_id"] == "UNGUARDED_DIVISION"), None)
    assert (fix is None) == (case in ("never usable", "no code", "an error first") or (case == "bad answers first" and len(calls) < 3) or (reviewer is not None and not direct.changed_files))
    if case in ("never usable", "no code", "an error first"):
        assert fix is None and "UNGUARDED_DIVISION" in {u["rule_id"] for u in job.run.unfixed}
    if fix:
        assert fix["source"] == "model:m" and fix["state"] == "partially_verified" and fix["candidates"] >= fix["verified"] >= 1


def test_a_model_fix_that_breaks_a_test_is_undone(shop, tmp_path, llama, monkeypatch):
    """The model's answer passes the second scan, but the project's tests expect the old behaviour."""
    (shop / "tests").mkdir()
    (shop / "tests" / "test_shop.py").write_text(
        "import sys, types\nsys.modules.setdefault('requests', types.SimpleNamespace())\nimport pytest\nfrom shop import price\n\n\n"
        "def test_zero():\n    with pytest.raises(ZeroDivisionError):\n        price(1, 0)\n")
    monkeypatch.setenv("CODEGHOST_MODEL_PATH", str(_model_file(tmp_path / "m.gguf")))
    llama.answers = [GUARDED, GUARDED]
    out = tmp_path / "o"
    job = start_request("fix", str(shop), str(out), options={"verify_tests": True}, permissions=[RUN_CODE])
    fix = next(f for f in Task.load(out).fixes if f["rule_id"] == "UNGUARDED_DIVISION")
    assert fix["source"] == "model:m" and fix["state"] == "tested" and "undone" in fix["why"]
    assert "if count else" not in "".join(job.changed.values())
