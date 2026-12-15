"""Risk model v2: training, evaluation protocols and scoring.

Evaluation follows how the tool is actually used: a team reviews the top of a
ranked list, so besides ROC-AUC / PR-AUC we report

* ``precision_at_10pct``   – share of the top-10% ranked functions that really
  get a bug fix within the horizon;
* ``recall_at_20pct_loc``  – share of future bug fixes caught by reviewing the
  riskiest functions until 20% of the code (by lines) has been read
  ("effort-aware recall"; random ranking gets ~0.20).

Two protocols:

* ``temporal_split``     – per repo, the last 25% of snapshot dates are test;
  training uses only snapshots whose label window closed before the first
  test snapshot (a ``horizon`` gap), so no future information leaks in;
* ``leave_one_repo_out`` – train on every other repository, test on one that
  the model has never seen.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

from codeghost_core.risk.snapshot_dataset import (
    ALL_FEATURES,
    CODE_FEATURES,
    DAY,
    HISTORY_FEATURES,
    MODEL_FEATURES,
    PROCESS_FEATURES,
    add_relative_features,
)

logger = logging.getLogger(__name__)

FEATURE_SETS: Dict[str, List[str]] = {
    "code_only": CODE_FEATURES,
    "process_only": PROCESS_FEATURES,
    "history_only": HISTORY_FEATURES,
    "process+history": PROCESS_FEATURES + HISTORY_FEATURES,
    "all (raw)": ALL_FEATURES,
    "all (raw + percentile)": MODEL_FEATURES,
}
DEFAULT_KIND = "logistic_regression"

FEATURE_LABELS: Dict[str, str] = {
    "lines_of_code": "Long function",
    "num_parameters": "Many parameters",
    "max_nesting_depth": "Deep nesting",
    "num_branches": "Many branches",
    "num_loops": "Many loops",
    "has_exception_handling": "Has exception handling",
    "cyclomatic_complexity": "High complexity",
    "fn_changes_90d": "Changed often in last 90 days",
    "fn_changes_365d": "Changed often in last year",
    "fn_changes_total": "Long change history",
    "fn_lines_changed_365d": "Heavy recent churn",
    "fn_authors_365d": "Many recent authors",
    "fn_authors_total": "Many authors overall",
    "fn_days_since_change": "Recently changed",
    "file_changes_365d": "File changes often",
    "file_authors_365d": "Many authors in file",
    "file_function_count": "Large file",
    "fn_fixes_365d": "Bug-fixed in last year",
    "fn_fixes_total": "Bug-fixed before",
    "file_fixes_365d": "File had recent bug fixes",
}


def make_model(kind: str, seed: int = 42):
    if kind == "gradient_boosting":
        # Shallow and heavily regularised: deeper trees overfit project quirks.
        # Unweighted classes keep probabilities calibrated.
        return HistGradientBoostingClassifier(
            max_iter=200, learning_rate=0.05, max_depth=3, min_samples_leaf=200,
            l2_regularization=1.0, random_state=seed,
        )
    if kind == "random_forest":
        return RandomForestClassifier(
            n_estimators=300, min_samples_leaf=10, max_features="sqrt",
            class_weight="balanced_subsample", n_jobs=2, random_state=seed,
        )
    if kind == "logistic_regression":
        return make_pipeline(
            FunctionTransformer(np.log1p),
            StandardScaler(),
            LogisticRegression(max_iter=2000),  # unweighted: probabilities stay calibrated
        )
    raise ValueError(f"unknown model kind: {kind}")


# --------------------------------------------------------------------------- metrics

def precision_at_fraction(y: np.ndarray, score: np.ndarray, frac: float = 0.10) -> float:
    k = max(1, int(round(len(y) * frac)))
    tiebreak = np.random.default_rng(0).random(len(y))
    top = np.lexsort((tiebreak, -score))[:k]
    return float(y[top].mean())


def risk_density(score: np.ndarray, loc: np.ndarray) -> np.ndarray:
    """Risk per line of code: the ranking to use when review effort is measured in lines."""
    return score / np.maximum(loc, 1.0)


def recall_at_effort(y: np.ndarray, score: np.ndarray, loc: np.ndarray, effort: float = 0.20) -> float:
    """Share of positives found reviewing functions in order of risk per line until ``effort`` of total LOC."""
    if y.sum() == 0:
        return float("nan")
    # Ties are broken randomly (fixed seed): with a stable sort they would fall
    # back to row order, which is chronological and silently leaks structure
    # (a constant score would then look like a strong ranking).
    tiebreak = np.random.default_rng(0).random(len(y))
    order = np.lexsort((tiebreak, -risk_density(score, loc)))
    budget = effort * loc.sum()
    cum = np.cumsum(loc[order])
    chosen = order[cum <= budget]
    return float(y[chosen].sum() / y.sum())


def evaluate_scores(y: np.ndarray, score: np.ndarray, loc: np.ndarray) -> Dict[str, float]:
    has_both = 0 < y.sum() < len(y)
    return {
        "n": int(len(y)),
        "positives": int(y.sum()),
        "base_rate": float(y.mean()) if len(y) else float("nan"),
        "roc_auc": float(roc_auc_score(y, score)) if has_both else float("nan"),
        "pr_auc": float(average_precision_score(y, score)) if has_both else float("nan"),
        "precision_at_10pct": precision_at_fraction(y, score, 0.10),
        "recall_at_20pct_loc": recall_at_effort(y, score, loc, 0.20),
    }


def baseline_scores(df: pd.DataFrame, seed: int = 0) -> Dict[str, np.ndarray]:
    """Simple rankings every model must beat."""
    rng = np.random.default_rng(seed)
    return {
        "random": rng.random(len(df)),
        "largest_first (LOC)": df["lines_of_code"].to_numpy(dtype=float),
        "most_changed_last_year": df["fn_changes_365d"].to_numpy(dtype=float) + 1e-6 * df["lines_of_code"].to_numpy(dtype=float),
    }


# --------------------------------------------------------------------------- splits

def temporal_split(df: pd.DataFrame, horizon_days: float, test_fraction: float = 0.25) -> Tuple[pd.DataFrame, pd.DataFrame]:
    train_parts, test_parts = [], []
    for _, g in df.groupby("repo"):
        times = np.sort(g["snapshot_epoch"].unique())
        if len(times) < 4:
            continue
        cut = times[int(np.floor(len(times) * (1 - test_fraction)))]
        test_parts.append(g[g["snapshot_epoch"] >= cut])
        train_parts.append(g[g["snapshot_epoch"] + horizon_days * DAY <= cut])
    return pd.concat(train_parts), pd.concat(test_parts)


def leave_one_repo_out(df: pd.DataFrame, repo: str) -> Tuple[pd.DataFrame, pd.DataFrame]:
    return df[df["repo"] != repo], df[df["repo"] == repo]


# --------------------------------------------------------------------------- model

@dataclass
class RiskModelV2:
    """A fitted classifier plus the feature list and reference stats it was trained with."""

    kind: str
    features: List[str]
    model: object
    feature_importance: Dict[str, float]
    reference_quantiles: Dict[str, Dict[str, float]]
    horizon_days: float
    trained_on: List[str]

    @classmethod
    def train(
        cls,
        df: pd.DataFrame,
        kind: str = DEFAULT_KIND,
        features: Optional[Sequence[str]] = None,
        horizon_days: float = 180,
    ) -> "RiskModelV2":
        feats = list(features or MODEL_FEATURES)
        model = make_model(kind)
        model.fit(df[feats].to_numpy(dtype=float), df["label"].to_numpy(dtype=int))
        importance = _importance(model, df, feats)
        quantiles = {f: {"p50": float(df[f].quantile(0.5)), "p90": float(df[f].quantile(0.9))} for f in feats}
        return cls(kind, feats, model, importance, quantiles, horizon_days, sorted(df["repo"].unique().tolist()))

    def predict_proba(self, df: pd.DataFrame) -> np.ndarray:
        return self.model.predict_proba(df[self.features].to_numpy(dtype=float))[:, 1]

    def contributions(self, df: pd.DataFrame) -> pd.DataFrame:
        """Per-row, per-base-feature contribution to the log-odds (logistic regression only).

        Contribution of a feature = coefficient x its standardised value, which
        is exact for a linear model. A raw feature and its percentile twin are
        summed under the raw feature's name.
        """
        if not hasattr(self.model, "steps"):
            raise TypeError("exact contributions are only available for logistic_regression")
        log_tf, scaler, lr = (step for _, step in self.model.steps)
        z = scaler.transform(log_tf.transform(df[self.features].to_numpy(dtype=float)))
        contrib = pd.DataFrame(z * lr.coef_.ravel(), columns=self.features, index=df.index)
        merged = {}
        for f in self.features:
            base = f[4:] if f.startswith("pct_") else f
            merged[base] = merged.get(base, 0.0) + contrib[f]
        return pd.DataFrame(merged, index=df.index)

    def explain_row(self, row: pd.Series, top_k: int = 3) -> List[Dict[str, float]]:
        """Top reasons that push this function's risk UP, in plain language."""
        frame = row.to_frame().T
        if hasattr(self.model, "steps"):
            c = self.contributions(frame).iloc[0].sort_values(ascending=False)
            return [{"feature": f, "label": FEATURE_LABELS.get(f, f), "impact": round(float(v), 3)}
                    for f, v in c.items() if v > 0][:top_k]
        # Tree models: transparent fallback (important features where the
        # function sits above the training 90th percentile).
        reasons = []
        for f, imp in self.feature_importance.items():
            q = self.reference_quantiles.get(f)
            if q and float(row[f]) > q["p90"] and float(row[f]) > 0:
                base = f[4:] if f.startswith("pct_") else f
                reasons.append({"feature": base, "label": FEATURE_LABELS.get(base, base), "impact": round(imp, 3)})
        return reasons[:top_k]

    def save(self, path: Path) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, path)

    @staticmethod
    def load(path: Path) -> "RiskModelV2":
        return joblib.load(path)


def _importance(model, df: pd.DataFrame, feats: List[str]) -> Dict[str, float]:
    """Permutation-free importance: tree impurity where available, else |coef|."""
    est = model
    if hasattr(model, "steps"):
        est = model.steps[-1][1]
    if hasattr(est, "feature_importances_"):
        vals = np.asarray(est.feature_importances_, dtype=float)
    elif hasattr(est, "coef_"):
        vals = np.abs(np.asarray(est.coef_, dtype=float)).ravel()
    else:
        # HistGradientBoosting has no impurity importances: use a cheap
        # single-feature AUC as a proxy for how informative each feature is.
        y = df["label"].to_numpy(dtype=int)
        vals = []
        for f in feats:
            x = df[f].to_numpy(dtype=float)
            try:
                auc = roc_auc_score(y, -x if f == "fn_days_since_change" else x)
            except ValueError:
                auc = 0.5
            vals.append(max(auc - 0.5, 0.0))
        vals = np.asarray(vals, dtype=float)
    total = vals.sum() or 1.0
    return dict(sorted(((f, float(v / total)) for f, v in zip(feats, vals)), key=lambda kv: -kv[1]))


def reliability_table(y: np.ndarray, p: np.ndarray, bins: int = 10) -> pd.DataFrame:
    """Predicted vs observed bug rate per probability-quantile bin."""
    order = np.argsort(p)
    chunks = np.array_split(order, bins)
    return pd.DataFrame(
        {
            "mean_predicted": [float(p[c].mean()) for c in chunks],
            "observed_rate": [float(y[c].mean()) for c in chunks],
            "n": [len(c) for c in chunks],
        }
    )
