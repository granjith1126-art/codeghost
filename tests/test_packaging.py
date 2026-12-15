import os
import subprocess
import sys
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_pyproject_exposes_the_commands_and_ships_the_package():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert data["project"]["name"] == "codeghost"
    assert data["project"]["scripts"] == {"codeghost": "codeghost_core.cli:main", "codeghost-hook": "codeghost_core.hook:main"}
    assert "codeghost_core.data*" in data["tool"]["setuptools"]["packages"]["find"]["exclude"]
    # the lean install must match requirements-cli.txt so a pip install behaves like the checkout
    wanted = {l.split(">=")[0].strip() for l in (ROOT / "requirements-cli.txt").read_text().splitlines() if l and not l.startswith("#")}
    have = {d.split(">=")[0] for d in data["project"]["dependencies"]}
    assert wanted == have


def test_hook_manifest_points_at_an_installed_command():
    text = (ROOT / ".pre-commit-hooks.yaml").read_text()
    assert "entry: codeghost-hook" in text and "language: python" in text and "- id: codeghost" in text


def test_hook_blocks_an_error_and_passes_clean_files(tmp_path, monkeypatch, capsys):
    from codeghost_core.hook import main
    key = "AKIA" + "IOSFODNN7EXAMPLE"
    (tmp_path / "bad.py").write_text(f'KEY = "{key}"\n')
    (tmp_path / "ok.py").write_text("x = 1\n")
    monkeypatch.chdir(tmp_path)
    assert main(["ok.py"]) == 0
    assert main(["bad.py", "ok.py"]) == 1
    out = capsys.readouterr().out
    assert "bad.py:1: SECRET_AWS_KEY" in out and key not in out
    assert main(["deleted.py"]) == 0                       # a file removed by the commit is skipped
    (tmp_path / ".codeghost.yml").write_text("ignore_rules:\n  - SECRET_AWS_KEY\n")
    assert main(["bad.py"]) == 0                           # the repository's own configuration applies


def test_model_folder_falls_back_to_the_home_folder_without_a_checkout(monkeypatch, tmp_path):
    import importlib
    from codeghost_core.healing import local_model
    monkeypatch.delenv("CODEGHOST_MODEL_DIR", raising=False)
    assert local_model._default_model_dir() == ROOT / "models"        # source checkout
    monkeypatch.setattr(local_model, "__file__", str(tmp_path / "site" / "codeghost_core" / "healing" / "local_model.py"))
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    assert local_model._default_model_dir() == tmp_path / "home" / ".codeghost" / "models"
    monkeypatch.setenv("CODEGHOST_MODEL_DIR", str(tmp_path / "m"))
    assert local_model._default_model_dir() == tmp_path / "m"
    importlib.reload(local_model)


def test_version_flag():
    r = subprocess.run([sys.executable, str(ROOT / "codeghost.py"), "--version"], capture_output=True, text=True, env={**os.environ})
    assert r.returncode == 0 and r.stdout.startswith("codeghost ")


def test_shipped_models_do_not_reference_the_old_package_name():
    """A pickle stores the module path of its classes, so a renamed package breaks old model files (found while renaming `backend`)."""
    import glob
    import pickletools
    for path in glob.glob("codeghost_core/data/models/*.joblib"):
        if path.endswith(("risk_v3_file.joblib", "risk_v3_function.joblib")):
            continue                          # untracked research artefacts, not shipped
        raw = open(path, "rb").read()
        assert b"backend.risk" not in raw and b"backend.models" not in raw, path
