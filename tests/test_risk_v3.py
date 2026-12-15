"""Risk model v3: graph helpers, monotone constraints, calibration, explanations, no look-ahead."""
import numpy as np
import pandas as pd
import pytest

from codeghost_core.risk.features_v3 import called_names, file_import_edges, module_imports
from codeghost_core.risk.v3_model import (
    FUNCTION_BASE, RiskModelV3, Spec, add_percentiles, expected_calibration_error, monotone_vector,
)


def test_called_names_resolves_plain_and_method_calls():
    code = "    def run(self):\n        helper(1)\n        self.store.save(x)\n"
    assert called_names(code) == ("helper", "save")
    assert called_names("def broken(:") == ()


def test_module_imports_and_edges():
    assert ("os", 0, ()) in module_imports("import os\nfrom .util import a, b\n")
    assert (("util", 1, ("a", "b")) in module_imports("from .util import a, b\n"))
    edges = file_import_edges({
        "pkg/__init__.py": "",
        "pkg/a.py": "from .b import thing\n",
        "pkg/b.py": "def thing(): pass\n",
    })
    assert "pkg/b.py" in edges.get("pkg/a.py", set())
    assert "pkg/a.py" not in edges.get("pkg/b.py", set())


def test_monotone_vector_directions():
    v = monotone_vector(["fn_changes_365d", "pct_fn_changes_365d", "fn_days_since_change", "lines_of_code_unknown"])
    assert v[0] == 1 and v[1] == 1 and v[2] == -1 and v[3] == 0


def _toy(n_repos=4, n=1500, seed=0):
    rng = np.random.default_rng(seed)
    rows = []
    for r in range(n_repos):
        f = rng.poisson(2, n).astype(float)
        p = 1 / (1 + np.exp(-(-3.2 + 0.5 * f)))
        d = pd.DataFrame({"repo": f"o/r{r}", "snapshot_epoch": 1.0, "fn_changes_365d": f, "lines_of_code": rng.integers(3, 200, n).astype(float),
                          "label": (rng.random(n) < p).astype(int)})
        rows.append(d)
    return pd.concat(rows, ignore_index=True)


def test_percentiles_are_computed_per_repository():
    df = add_percentiles(_toy(), ["fn_changes_365d"])
    g = df.groupby("repo")["pct_fn_changes_365d"].agg(["min", "max"])
    assert (g["min"] >= 0).all() and (g["max"] <= 1).all()


def test_logistic_and_tree_learn_signal_and_calibrate():
    pytest.importorskip("lightgbm")
    df = add_percentiles(_toy(), ["fn_changes_365d"])
    train, test = df[df["repo"] != "o/r0"], df[df["repo"] == "o/r0"]
    for spec in (
        Spec("lg", "logistic", ("fn_changes_365d",)),
        Spec("tree", "lgbm", ("pct_fn_changes_365d",), monotone=True, num_leaves=4, n_estimators=60),
    ):
        m = RiskModelV3.train(train, spec)
        p = m.predict_proba(test)
        assert p.shape == (len(test),) and (p >= 0).all() and (p <= 1).all()
        from sklearn.metrics import roc_auc_score
        assert roc_auc_score(test["label"], p) > 0.6
        assert abs(p.mean() - test["label"].mean()) < 0.03
        assert expected_calibration_error(test["label"].to_numpy(), p) < 0.05


def test_monotone_tree_never_lowers_risk_for_more_changes():
    pytest.importorskip("lightgbm")
    df = add_percentiles(_toy(), ["fn_changes_365d"])
    m = RiskModelV3.train(df, Spec("tree", "lgbm", ("pct_fn_changes_365d",), monotone=True, num_leaves=4, n_estimators=60), calibrate=False)
    grid = pd.DataFrame({"pct_fn_changes_365d": np.linspace(0, 1, 50)})
    assert (np.diff(m.raw(grid)) >= -1e-9).all()


def test_explanations_name_the_reason_and_blend_works(tmp_path):
    pytest.importorskip("lightgbm")
    df = add_percentiles(_toy(), ["fn_changes_365d"])
    tree = Spec("tree", "lgbm", ("pct_fn_changes_365d",), monotone=True, num_leaves=4, n_estimators=60)
    blend = Spec("blend", "blend", parts=(Spec("lg", "logistic", ("fn_changes_365d",)), tree))
    m = RiskModelV3.train(df, blend, calibrate=False)
    hot = df.nlargest(3, "fn_changes_365d")
    why = m.explain(hot)
    assert why[0] and why[0][0]["feature"] == "fn_changes_365d" and why[0][0]["impact"] > 0
    m.save(tmp_path / "m.joblib")
    again = RiskModelV3.load(tmp_path / "m.joblib")
    assert np.allclose(again.raw(hot), m.raw(hot))
    assert "fn_changes_365d" in m.importance


def test_function_base_has_no_duplicates():
    assert len(FUNCTION_BASE) == len(set(FUNCTION_BASE))
