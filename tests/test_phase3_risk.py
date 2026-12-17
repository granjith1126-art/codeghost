"""Tests for Phase 3 risk models (v3 sklearn HGB, RF, Blend, and calibration without leakage)."""

from __future__ import annotations

import numpy as np
import pandas as pd

from codeghost_core.risk.v3_model import (
    FUNCTION_BASE,
    FUNCTION_FEATURES,
    RiskModelV3,
    Spec,
    add_percentiles,
    expected_calibration_error,
)


def test_v3_hgb_rf_and_blend_work_without_lightgbm(tmp_path):
    rng = np.random.default_rng(7)
    n = 240
    df = pd.DataFrame({
        "repo": ["r1"] * 120 + ["r2"] * 120,
        "snapshot_epoch": [1000] * 60 + [2000] * 60 + [1000] * 60 + [2000] * 60,
        **{f: rng.uniform(0, 10, size=n) for f in FUNCTION_BASE},
    })
    df["fn_fixes_365d"] = rng.integers(0, 6, size=n)
    df["lines_of_code"] = rng.integers(10, 120, size=n)
    prob_true = 1 / (1 + np.exp(-(0.5 * df["fn_fixes_365d"] + 0.02 * df["lines_of_code"] - 2.0)))
    df["label"] = (rng.random(n) < prob_true).astype(int)
    df = add_percentiles(df, FUNCTION_BASE)

    pct = tuple(f"pct_{f}" for f in FUNCTION_BASE)
    spec_log = Spec("logi", "logistic", tuple(FUNCTION_FEATURES))
    spec_hgb = Spec("hgb", "hgb", pct, monotone=True, n_estimators=40)
    spec_rf = Spec("rf", "rf", pct, n_estimators=30)
    spec_blend = Spec("blend", "blend", parts=(spec_log, spec_hgb, spec_rf))

    mdl = RiskModelV3.train(df, spec_blend, horizon_days=180, calibrate=True)
    preds = mdl.predict_proba(df)
    assert preds.shape == (n,)
    assert np.all((preds >= 0.0) & (preds <= 1.0))
    ece = expected_calibration_error(df["label"].to_numpy(), preds, bins=5)
    assert 0.0 <= ece <= 0.35

    save_path = tmp_path / "risk_v3_test.joblib"
    mdl.save(save_path)
    loaded = RiskModelV3.load(save_path)
    assert np.allclose(preds, loaded.predict_proba(df))
