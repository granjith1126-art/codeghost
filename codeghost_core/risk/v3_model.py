"""Risk model v3: gradient-boosted trees on history, ownership, defect-density and dependency-graph features.

* ``FunctionRiskModel`` / ``FileRiskModel``: LightGBM with an isotonic calibrator, so the number it prints is a probability
  ("about 6% that a bug fix touches this within 180 days"), not just a rank.
* explanations come from LightGBM's own per-row contributions (log-odds, the same quantity SHAP computes for trees), grouped
  under plain-language labels, so no extra dependency is needed.

Evaluation lives in ``scripts/run_risk_v3.py``: leave-one-repository-out and a chronological backtest, against the v2
logistic regression and simple baselines.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.isotonic import IsotonicRegression

from codeghost_core.risk.features_v3 import V3_FEATURES
from codeghost_core.risk.snapshot_dataset import ALL_FEATURES

FUNCTION_BASE = ALL_FEATURES + V3_FEATURES
FUNCTION_FEATURES = FUNCTION_BASE + [f"pct_{f}" for f in FUNCTION_BASE]

LABELS: Dict[str, str] = {
    "lines_of_code": "Long function", "num_parameters": "Many parameters", "max_nesting_depth": "Deep nesting",
    "num_branches": "Many branches", "num_loops": "Many loops", "has_exception_handling": "Has exception handling",
    "cyclomatic_complexity": "High complexity",
    "fn_changes_90d": "Changed often in the last 90 days", "fn_changes_365d": "Changed often in the last year",
    "fn_changes_total": "Long change history", "fn_lines_changed_365d": "Heavy recent churn",
    "fn_authors_365d": "Many recent authors", "fn_authors_total": "Many authors overall",
    "fn_days_since_change": "Changed recently", "file_changes_365d": "File changes often",
    "file_authors_365d": "Many authors in the file", "file_function_count": "Large file",
    "fn_fixes_365d": "Bug-fixed in the last year", "fn_fixes_total": "Bug-fixed before", "file_fixes_365d": "File had recent bug fixes",
    "fn_top_author_share": "No clear owner", "fn_minor_authors": "Many minor contributors",
    "fn_author_experience_min": "Edited by authors new to the project", "fn_author_experience_mean": "Edited by less experienced authors",
    "fn_newcomers_365d": "Edited by newcomers", "fn_avg_change_size_365d": "Large recent edits",
    "fn_max_change_size_365d": "A very large recent edit", "fn_changes_30d": "Changed in the last 30 days",
    "fn_fix_ratio_365d": "Most recent changes were bug fixes", "file_top_author_share": "File has no clear owner",
    "file_minor_authors": "File has many minor contributors", "file_changes_total": "File has a long change history",
    "file_authors_total": "Many authors in the file", "fn_defect_density": "High past defect density",
    "file_defect_density": "File has high past defect density", "file_fixes_total": "File had many bug fixes",
    "fn_days_since_fix": "Bug-fixed recently", "file_days_since_fix": "File bug-fixed recently",
    "file_loc": "Large file", "file_max_complexity": "File holds very complex code", "fn_share_of_file": "A big part of its file",
    "fn_complexity_rank_in_file": "More complex than most of its file", "file_fan_in": "Imported by many files",
    "file_fan_out": "Imports many files", "dep_fix_pressure": "Imports files that were bug-fixed recently",
    "dependents_fix_pressure": "Used by files that were bug-fixed recently", "fn_fan_in": "Called from many places",
    "fn_fan_out": "Calls many functions", "callee_fix_pressure": "Calls code that was bug-fixed recently",
    "caller_fix_pressure": "Called by code that was bug-fixed recently", "callee_changes_365d": "Calls code that changes often",
}


def label_of(feature: str) -> str:
    base = feature[4:] if feature.startswith("pct_") else feature
    return LABELS.get(base, base)


def add_percentiles(df: pd.DataFrame, features: Sequence[str]) -> pd.DataFrame:
    """Percentile rank of each feature within its (repo, snapshot): makes functions comparable across projects."""
    g = df.groupby(["repo", "snapshot_epoch"])
    rel = {f"pct_{f}": g[f].rank(pct=True) for f in features}
    return pd.concat([df.drop(columns=[c for c in rel if c in df.columns]), pd.DataFrame(rel, index=df.index)], axis=1)


# Direction in which each feature may move the risk. Telling the trees that more past bug fixes can never mean LESS risk
# stops them learning one project's quirks (the main way a boosted model loses to logistic regression across projects).
MONOTONE_UP = {
    "lines_of_code", "num_parameters", "max_nesting_depth", "num_branches", "num_loops", "cyclomatic_complexity",
    "fn_changes_90d", "fn_changes_365d", "fn_changes_total", "fn_lines_changed_365d", "fn_authors_365d", "fn_authors_total",
    "file_changes_365d", "file_authors_365d", "fn_fixes_365d", "fn_fixes_total", "file_fixes_365d", "fn_minor_authors",
    "fn_newcomers_365d", "fn_avg_change_size_365d", "fn_max_change_size_365d", "fn_changes_30d", "fn_fix_ratio_365d",
    "file_minor_authors", "fn_defect_density", "file_defect_density", "file_fixes_total", "callee_fix_pressure",
    "caller_fix_pressure", "dep_fix_pressure", "dependents_fix_pressure", "fn_complexity_rank_in_file",
}
MONOTONE_DOWN = {"fn_days_since_change", "fn_days_since_fix", "file_days_since_fix", "fn_top_author_share",
                 "file_top_author_share", "fn_author_experience_min", "fn_author_experience_mean"}


def monotone_vector(features: Sequence[str]) -> List[int]:
    out = []
    for f in features:
        base = f[4:] if f.startswith("pct_") else f
        out.append(1 if base in MONOTONE_UP else -1 if base in MONOTONE_DOWN else 0)
    return out


def lgbm(seed: int = 42, n_estimators: int = 300, num_leaves: int = 15, monotone: Optional[List[int]] = None, min_child: int = 200):
    try:
        from lightgbm import LGBMClassifier
        return LGBMClassifier(
            n_estimators=n_estimators, learning_rate=0.03, num_leaves=num_leaves, min_child_samples=min_child, subsample=0.8,
            subsample_freq=1, colsample_bytree=0.7, reg_lambda=5.0, n_jobs=2, random_state=seed, verbose=-1, max_bin=63,
            **({"monotone_constraints": monotone, "monotone_constraints_method": "advanced"} if monotone else {}),
        )
    except ImportError:
        return hgb(seed=seed, max_iter=n_estimators, monotone=monotone, min_samples_leaf=min_child)


def hgb(seed: int = 42, max_iter: int = 250, monotone: Optional[List[int]] = None, min_samples_leaf: int = 60):
    from sklearn.ensemble import HistGradientBoostingClassifier
    return HistGradientBoostingClassifier(
        max_iter=max_iter,
        learning_rate=0.04,
        max_depth=4,
        min_samples_leaf=min_samples_leaf,
        l2_regularization=5.0,
        random_state=seed,
        **({"monotonic_cst": monotone} if monotone else {}),
    )


def rf_model(seed: int = 42, n_estimators: int = 200, min_samples_leaf: int = 10):
    from sklearn.ensemble import RandomForestClassifier
    return RandomForestClassifier(
        n_estimators=n_estimators,
        min_samples_leaf=min_samples_leaf,
        max_features="sqrt",
        class_weight="balanced_subsample",
        n_jobs=2,
        random_state=seed,
    )


def spec_columns(spec: "Spec") -> List[str]:
    """Every feature column a recipe (and the parts of a blend) needs."""
    cols: List[str] = list(spec.features)
    for p in spec.parts:
        cols += spec_columns(p)
    return sorted(set(cols))


@dataclass(frozen=True)
class Spec:
    """A model recipe: which features, which learner, which settings. ``blend`` averages the probabilities of its parts."""

    name: str
    kind: str                                   # "logistic" | "lgbm" | "blend"
    features: Tuple[str, ...] = ()
    monotone: bool = False
    num_leaves: int = 15
    n_estimators: int = 300
    parts: Tuple["Spec", ...] = ()


class Fitted:
    """A trained ``Spec``. ``predict`` returns probabilities."""

    def __init__(self, spec: Spec, models: List[object]):
        self.spec, self.models = spec, models

    def predict(self, df: pd.DataFrame) -> np.ndarray:
        if self.spec.kind == "blend":
            return np.mean([m.predict(df) for m in self.models], axis=0)
        return self.models[0].predict_proba(df[list(self.spec.features)].to_numpy(np.float32))[:, 1]

    def tree_member(self) -> Optional[Tuple[Spec, object]]:
        """The LightGBM part (for explanations), if there is one."""
        if self.spec.kind == "lgbm":
            return self.spec, self.models[0]
        if self.spec.kind == "blend":
            for m in self.models:
                found = m.tree_member()
                if found:
                    return found
        return None


def fit_spec(spec: Spec, df: pd.DataFrame, seed: int = 42) -> Fitted:
    if spec.kind == "blend":
        return Fitted(spec, [fit_spec(p, df, seed) for p in spec.parts])
    X, y = df[list(spec.features)].to_numpy(np.float32), df["label"].to_numpy(int)
    if spec.kind == "logistic":
        from codeghost_core.risk.v2_model import make_model
        return Fitted(spec, [make_model("logistic_regression").fit(X, y)])
    mono = monotone_vector(spec.features) if spec.monotone else None
    min_leaf = max(5, min(60, len(df) // 25))
    if spec.kind == "hgb":
        return Fitted(spec, [hgb(seed, spec.n_estimators, mono, min_samples_leaf=min_leaf).fit(X, y)])
    if spec.kind == "rf":
        return Fitted(spec, [rf_model(seed, spec.n_estimators, min_samples_leaf=max(3, min_leaf // 3)).fit(X, y)])
    return Fitted(spec, [lgbm(seed, spec.n_estimators, spec.num_leaves, mono, min_child=min_leaf).fit(X, y)])


def fit_calibrator(spec: Spec, df: pd.DataFrame, seed: int = 42) -> IsotonicRegression:
    """Isotonic map from raw scores to observed bug rates, learned out-of-fold without leakage."""
    from sklearn.model_selection import GroupKFold, StratifiedKFold

    groups = df["repo"].to_numpy()
    y = df["label"].to_numpy(int)
    n_groups = len(np.unique(groups))
    oof = np.zeros(len(y))
    if n_groups >= 2:
        splits = GroupKFold(n_splits=min(4, n_groups)).split(df, y, groups)
    else:
        n_pos = int(y.sum())
        n_splits = max(2, min(4, n_pos))
        splits = StratifiedKFold(n_splits=n_splits, shuffle=False).split(df, y)
    for tr, va in splits:
        if len(np.unique(y[tr])) < 2:
            oof[va] = float(y[tr].mean())
        else:
            oof[va] = fit_spec(spec, df.iloc[tr], seed).predict(df.iloc[va])
    return IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0).fit(oof, y)


@dataclass
class RiskModelV3:
    level: str                                   # "function" or "file"
    spec: Spec
    fitted: Fitted
    calibrator: Optional[IsotonicRegression]
    horizon_days: float
    trained_on: List[str]
    base_rate: float
    importance: Dict[str, float] = field(default_factory=dict)

    @property
    def features(self) -> List[str]:
        feats: List[str] = []
        stack = [self.spec]
        while stack:
            sp = stack.pop()
            feats += list(sp.features)
            stack += list(sp.parts)
        return sorted(set(feats))

    @classmethod
    def train(cls, df: pd.DataFrame, spec: Spec, level: str = "function", horizon_days: float = 180,
              calibrate: bool = True) -> "RiskModelV3":
        fitted = fit_spec(spec, df)
        cal = fit_calibrator(spec, df) if calibrate else None
        imp: Dict[str, float] = {}
        tree = fitted.tree_member()
        if tree:
            sp, m = tree
            gain = np.asarray(m.booster_.feature_importance("gain"), float)
            gain = gain / (gain.sum() or 1.0)
            for f, v in zip(sp.features, gain):
                base = f[4:] if f.startswith("pct_") else f
                imp[base] = imp.get(base, 0.0) + float(v)
        return cls(level, spec, fitted, cal, horizon_days, sorted(df["repo"].unique().tolist()), float(df["label"].mean()),
                   dict(sorted(imp.items(), key=lambda kv: -kv[1])))

    def raw(self, df: pd.DataFrame) -> np.ndarray:
        return self.fitted.predict(df)

    def predict_proba(self, df: pd.DataFrame) -> np.ndarray:
        p = self.raw(df)
        return self.calibrator.predict(p) if self.calibrator is not None else p

    def contributions(self, df: pd.DataFrame) -> pd.DataFrame:
        """Per-row log-odds contribution of every feature (a feature and its percentile twin are summed)."""
        tree = self.fitted.tree_member()
        if tree is None:
            raise TypeError("this model has no tree part to explain")
        sp, m = tree
        c = m.predict(df[list(sp.features)].to_numpy(np.float32), pred_contrib=True)[:, :-1]
        merged: Dict[str, np.ndarray] = {}
        for f, col in zip(sp.features, c.T):
            base = f[4:] if f.startswith("pct_") else f
            merged[base] = merged.get(base, 0.0) + col
        return pd.DataFrame(merged, index=df.index)

    def explain(self, df: pd.DataFrame, top_k: int = 3) -> List[List[Dict[str, object]]]:
        """For each row, the reasons that raise its risk the most, in plain words."""
        c = self.contributions(df)
        out: List[List[Dict[str, object]]] = []
        for _, row in c.iterrows():
            top = row[row > 0.05].sort_values(ascending=False).head(top_k)
            out.append([{"feature": f, "label": LABELS.get(f, f), "impact": round(float(v), 3)} for f, v in top.items()])
        return out

    def save(self, path: Path) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, path)

    @staticmethod
    def load(path: Path) -> "RiskModelV3":
        return joblib.load(path)


# --------------------------------------------------------------------------- file level
FILE_SUM = ["lines_of_code", "num_branches", "num_loops"]
FILE_MAX = ["cyclomatic_complexity", "max_nesting_depth", "fn_changes_365d", "fn_changes_90d", "fn_lines_changed_365d",
            "fn_fixes_365d", "fn_fixes_total", "fn_defect_density", "fn_fan_in", "fn_fan_out", "callee_fix_pressure",
            "caller_fix_pressure", "fn_max_change_size_365d", "fn_newcomers_365d", "fn_minor_authors"]
FILE_MEAN = ["fn_author_experience_min", "fn_top_author_share", "fn_fix_ratio_365d"]
FILE_PASS = ["file_changes_365d", "file_authors_365d", "file_fixes_365d", "file_fixes_total", "file_changes_total",
             "file_authors_total", "file_top_author_share", "file_minor_authors", "file_days_since_fix", "file_defect_density",
             "file_fan_in", "file_fan_out", "dep_fix_pressure", "dependents_fix_pressure", "file_max_complexity"]
FILE_BASE = ([f"sum_{c}" for c in FILE_SUM] + [f"max_{c}" for c in FILE_MAX] + [f"mean_{c}" for c in FILE_MEAN] + FILE_PASS
             + ["n_functions"])
FILE_FEATURES = FILE_BASE + [f"pct_{f}" for f in FILE_BASE]


def file_dataset(df: pd.DataFrame) -> pd.DataFrame:
    """One row per (repo, snapshot, file): aggregated function features; label = any function in it got a bug fix."""
    keys = ["repo", "snapshot_epoch", "file_path"]
    g = df.groupby(keys, sort=False)
    parts = [g[FILE_SUM].sum().add_prefix("sum_"), g[FILE_MAX].max().add_prefix("max_"), g[FILE_MEAN].mean().add_prefix("mean_"),
             g[FILE_PASS].first(), g.size().rename("n_functions"), g["label"].max()]
    out = pd.concat(parts, axis=1).reset_index()
    out["lines_of_code"] = out["sum_lines_of_code"]
    return add_percentiles(out, FILE_BASE)


# --------------------------------------------------------------------------- metrics beyond ranking
def expected_calibration_error(y: np.ndarray, p: np.ndarray, bins: int = 10) -> float:
    order = np.argsort(p)
    err = 0.0
    for c in np.array_split(order, bins):
        err += len(c) / len(y) * abs(float(p[c].mean()) - float(y[c].mean()))
    return err
