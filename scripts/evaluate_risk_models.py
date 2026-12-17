"""Phase 3: Reproducible risk-prediction benchmark on real repository git snapshots.

Evaluates baseline heuristics, v2 Logistic Regression, v3 Logistic Regression,
monotone HistGradientBoostingClassifier, RandomForest, and calibrated blends under
leakage-free chronological (horizon-gap) and held-out package-group validation.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import brier_score_loss

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from codeghost_core.risk.features_v3 import add_v3_features
from codeghost_core.risk.history_miner import mine_change_events
from codeghost_core.risk.snapshot_dataset import MODEL_FEATURES, SnapshotDatasetBuilder, add_relative_features
from codeghost_core.risk.v2_model import baseline_scores, evaluate_scores, temporal_split
from codeghost_core.risk.v3_model import (
    FUNCTION_BASE,
    FUNCTION_FEATURES,
    RiskModelV3,
    Spec,
    add_percentiles,
    expected_calibration_error,
)

PCT_FEATURES = tuple(f"pct_{f}" for f in FUNCTION_BASE)
V2_REF = Spec("logistic_v2", "logistic", tuple(MODEL_FEATURES))
V3_LOGI = Spec("logistic_v3", "logistic", tuple(FUNCTION_FEATURES))
V3_HGB = Spec("hgb_monotone_v3", "hgb", PCT_FEATURES, monotone=True, n_estimators=200)
V3_RF = Spec("rf_v3", "rf", PCT_FEATURES, n_estimators=200)
V3_BLEND = Spec("blend_logi_hgb_rf", "blend", parts=(V3_LOGI, V3_HGB, V3_RF))

CANDIDATES = [V2_REF, V3_LOGI, V3_HGB, V3_RF, V3_BLEND]


def score_split(tr: pd.DataFrame, te: pd.DataFrame, horizon_days: float) -> dict:
    out = {}
    y = te["label"].to_numpy(int)
    loc = te["lines_of_code"].to_numpy(float)

    for bname, bscores in baseline_scores(te).items():
        m = evaluate_scores(y, bscores, loc)
        out[f"baseline:{bname}"] = m

    # Also evaluate pre-trained production risk_v2.joblib (trained on 10 external repos; CODE GHOST is completely unseen!)
    from codeghost_core.risk.scoring import DEFAULT_MODEL_PATH
    from codeghost_core.risk.v2_model import RiskModelV2
    if DEFAULT_MODEL_PATH.is_file():
        v2_prod = RiskModelV2.load(DEFAULT_MODEL_PATH)
        p_prod = np.clip(v2_prod.predict_proba(te), 0.0, 1.0)
        m_prod = evaluate_scores(y, p_prod, loc)
        m_prod["ece"] = round(float(expected_calibration_error(y, p_prod, bins=min(10, max(2, len(y) // 50)))), 5)
        m_prod["brier"] = round(float(brier_score_loss(y, p_prod)), 5)
        out["pretrained_risk_v2_unseen_repo"] = {
            k: (round(float(v), 5) if isinstance(v, (int, float, np.floating)) and not np.isnan(v) else v)
            for k, v in m_prod.items()
        }

    can_cal = int(tr["label"].sum()) >= 12
    for spec in CANDIDATES:
        if int(tr["label"].sum()) < 2:
            continue
        mdl = RiskModelV3.train(tr, spec, horizon_days=horizon_days, calibrate=can_cal)
        probs = np.clip(mdl.predict_proba(te), 0.0, 1.0)
        m = evaluate_scores(y, probs, loc)
        m["calibrated"] = can_cal
        m["ece"] = round(float(expected_calibration_error(y, probs, bins=min(10, max(2, len(y) // 50)))), 5)
        m["brier"] = round(float(brier_score_loss(y, probs)), 5)
        out[spec.name] = {k: (round(float(v), 5) if isinstance(v, (int, float, np.floating)) and not np.isnan(v) else v) for k, v in m.items()}
    return out


def run_benchmark(repo_path: Path, horizon_days: float = 5.0, step_days: float = 1.0, min_history_days: float = 5.0) -> dict:
    events = mine_change_events(repo_path)
    df = SnapshotDatasetBuilder(horizon_days=horizon_days, step_days=step_days, min_history_days=min_history_days).build(
        repo_path, repo_path.name, events
    )
    if df.empty:
        raise RuntimeError("No snapshots built from repository")
    df = add_relative_features(df)
    df = add_v3_features(df, repo_path, events)
    df = add_percentiles(df, FUNCTION_BASE)

    tr_t, te_t = temporal_split(df, horizon_days=horizon_days, test_fraction=0.35)
    temporal_res = score_split(tr_t, te_t, horizon_days) if not tr_t.empty and not te_t.empty else {}

    # Package-group held-out validation (unseen top-level modules)
    pkg = df["file_path"].apply(lambda p: p.split("/")[1] if "/" in p else "root")
    pos_by_pkg = df.groupby(pkg)["label"].sum()
    active_pkgs = sorted([p for p, c in pos_by_pkg.items() if c > 0])
    held_pkgs = set(active_pkgs[::2]) if len(active_pkgs) >= 2 else set()
    tr_g = df[~pkg.isin(held_pkgs)].copy() if held_pkgs else df.iloc[0:0]
    te_g = df[pkg.isin(held_pkgs)].copy() if held_pkgs else df.iloc[0:0]
    group_res = score_split(tr_g, te_g, horizon_days) if not tr_g.empty and not te_g.empty and tr_g["label"].sum() >= 2 and te_g["label"].sum() >= 2 else {}

    return {
        "repository": str(repo_path),
        "dataset": {
            "total_rows": int(len(df)),
            "snapshots": int(df["snapshot_epoch"].nunique()),
            "total_positives": int(df["label"].sum()),
            "base_rate": round(float(df["label"].mean()), 5),
            "horizon_days": horizon_days,
            "temporal_train_rows": int(len(tr_t)),
            "temporal_train_positives": int(tr_t["label"].sum()) if not tr_t.empty else 0,
            "temporal_test_rows": int(len(te_t)),
            "temporal_test_positives": int(te_t["label"].sum()) if not te_t.empty else 0,
            "heldout_packages": sorted(held_pkgs),
            "group_train_rows": int(len(tr_g)),
            "group_test_rows": int(len(te_g)),
        },
        "temporal_split": temporal_res,
        "heldout_module_groups": group_res,
    }


def main() -> int:
    out_path = ROOT / "reports" / "performance" / "phase_3_risk_experiments.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    res = run_benchmark(ROOT)
    out_path.write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
