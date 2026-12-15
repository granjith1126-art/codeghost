"""Benchmark for risk model v3 (gradient boosting + ownership / defect-density / dependency-graph features).

    python scripts/build_risk_dataset.py --repos-dir ../repos --names owner/name ...      # once per project
    python scripts/run_risk_v3.py

Protocol (so that the reported numbers are not tuned on the projects they are reported on):
  1. the projects are split at random into a development half and a test half (fixed seed);
  2. every candidate model is compared on the development half only (leave-one-project-out *inside* that half);
  3. the best candidate by a rule written down before running is locked;
  4. the locked model and the reference (the v2 logistic regression) are scored on the test half, each test project
     predicted by a model trained on all the OTHER projects, so it has never seen that project.
Writes ``reports/risk_v3/results.json`` and the final models ``codeghost_core/data/models/risk_v3_{function,file}.joblib``.
"""
from __future__ import annotations

import argparse
import gc
import json
import logging
import sys
import time
from dataclasses import replace
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import brier_score_loss, roc_auc_score

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from codeghost_core.risk.features_v3 import CONTEXT_FEATURES, DEFECT_FEATURES, DEVELOPER_FEATURES, GRAPH_FEATURES  # noqa: E402
from codeghost_core.risk.snapshot_dataset import ALL_FEATURES, MODEL_FEATURES  # noqa: E402
from codeghost_core.risk.v2_model import baseline_scores, evaluate_scores, recall_at_effort, temporal_split  # noqa: E402
from codeghost_core.risk.v3_model import (  # noqa: E402
    FILE_BASE, FILE_FEATURES, FUNCTION_BASE, FUNCTION_FEATURES, RiskModelV3, Spec, add_percentiles,
    expected_calibration_error, file_dataset, fit_calibrator, fit_spec, spec_columns,
)

log = logging.getLogger("v3")
SEED = 7
PCT = tuple(f"pct_{f}" for f in FUNCTION_BASE)
CHURN = ["fn_changes_90d", "fn_changes_365d", "fn_changes_total", "fn_lines_changed_365d", "fn_authors_365d", "fn_authors_total",
         "fn_days_since_change", "file_changes_365d", "file_authors_365d", "fn_changes_30d", "fn_avg_change_size_365d",
         "fn_max_change_size_365d", "file_changes_total", "file_authors_total", "fn_newcomers_365d", "fn_minor_authors",
         "file_minor_authors", "fn_author_experience_min", "fn_author_experience_mean", "callee_changes_365d"]

REF = Spec("logistic regression (v2 features)", "logistic", tuple(MODEL_FEATURES))
LOGI3 = Spec("logistic regression (v3 features)", "logistic", tuple(FUNCTION_FEATURES))
TREE = Spec("LightGBM (percentile features, monotone)", "lgbm", PCT, monotone=True)
CANDIDATES = [
    REF,
    LOGI3,
    Spec("LightGBM (all features)", "lgbm", tuple(FUNCTION_FEATURES)),
    TREE,
    Spec("LightGBM (small, monotone)", "lgbm", PCT, monotone=True, num_leaves=7, n_estimators=200),
    Spec("blend: logistic v2 + LightGBM", "blend", parts=(REF, TREE)),
    Spec("blend: logistic v3 + LightGBM", "blend", parts=(LOGI3, TREE)),
]


def without(spec: Spec, drop):
    keep = tuple(f for f in spec.features if (f[4:] if f.startswith("pct_") else f) not in set(drop))
    return replace(spec, features=keep, name=f"{spec.name} without {len(drop)} features")


def cold(test, score):
    mask = (test["fn_changes_365d"] == 0).to_numpy()
    y = test["label"].to_numpy(int)[mask]
    if y.sum() < 3 or y.sum() == len(y):
        return {"cold_auc": float("nan"), "cold_recall20": float("nan"), "cold_positives": int(y.sum())}
    loc = test["lines_of_code"].to_numpy(float)[mask]
    return {"cold_auc": float(roc_auc_score(y, score[mask])), "cold_recall20": recall_at_effort(y, score[mask], loc, 0.20),
            "cold_positives": int(y.sum())}


def metrics(te, score, raw=None):
    y, loc = te["label"].to_numpy(int), te["lines_of_code"].to_numpy(float)
    r = {**evaluate_scores(y, score, loc), **cold(te, score)}
    p = np.clip(score, 0, 1)
    r.update(brier=float(brier_score_loss(y, p)), ece=expected_calibration_error(y, p), mean_pred=float(p.mean()), base_rate=float(y.mean()))
    if raw is not None:
        r.update(brier_raw=float(brier_score_loss(y, np.clip(raw, 0, 1))), ece_raw=expected_calibration_error(y, np.clip(raw, 0, 1)),
                 mean_pred_raw=float(np.clip(raw, 0, 1).mean()))
    return r


PRED_DIR = ROOT / "codeghost_core" / "data" / "risk_v3_preds"


def _trim():
    gc.collect()
    try:
        import ctypes
        ctypes.CDLL("libc.so.6").malloc_trim(0)
    except OSError:
        pass


def pred_path(tag, repo):
    return PRED_DIR / (tag.replace(" ", "_").replace("/", "-").replace(":", "") + "__" + repo.replace("/", "__") + ".npy")


def loro(df, spec, repos, pool, tag="", rows=None, on_save=None):
    """Score each repository in ``repos`` with a model trained on the other repositories of ``pool``.

    Raw predictions are written to disk per repository, and finished repositories in ``rows`` are skipped, so a run can resume."""
    rows = {} if rows is None else rows
    tag = tag or spec.name
    PRED_DIR.mkdir(parents=True, exist_ok=True)
    cols = spec_columns(spec) + ["repo", "label", "lines_of_code", "fn_changes_365d"]
    cols = list(dict.fromkeys(c for c in cols if c in pool.columns))
    small = pool[cols]
    small_df = small if df is pool else df[cols]
    for repo in repos:
        if repo in rows and pred_path(tag, repo).exists():
            continue
        t0 = time.time()
        _trim()
        tr, te = small[small["repo"] != repo], small_df[small_df["repo"] == repo]
        raw = fit_spec(spec, tr).predict(te)
        np.save(pred_path(tag, repo), raw.astype("float32"))
        rows[repo] = metrics(te, raw)
        log.info("%s | %s | auc=%.3f rec20=%.3f (%.0fs)", tag, repo, rows[repo]["roc_auc"], rows[repo]["recall_at_20pct_loc"], time.time() - t0)
        if on_save:
            on_save()
        del tr, te
    return rows


def calibrated_rows(df, repos, tag, calibrator):
    """Apply a calibrator (fitted on other projects) to the saved raw predictions of ``repos``."""
    out = {}
    for repo in repos:
        raw = np.load(pred_path(tag, repo)).astype(float)
        te = df[df["repo"] == repo]
        out[repo] = metrics(te, calibrator.predict(raw), raw)
    return out


def mean_of(rows, key):
    v = [r[key] for r in rows.values() if r[key] == r[key]]
    return float(np.mean(v)) if v else float("nan")


def paired(a, b, key, seed=0):
    repos = sorted(set(a) & set(b))
    d = np.array([a[r][key] - b[r][key] for r in repos])
    rng = np.random.default_rng(seed)
    boots = [rng.choice(d, len(d)).mean() for _ in range(5000)]
    return {"mean_diff": float(d.mean()), "wins": int((d > 0).sum()), "of": len(d), "ci95": [float(np.percentile(boots, 2.5)), float(np.percentile(boots, 97.5))]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", type=Path, default=ROOT / "codeghost_core" / "data" / "risk_v3")
    ap.add_argument("--out", type=Path, default=ROOT / "reports" / "risk_v3")
    ap.add_argument("--quick", action="store_true", help="skip the ablations")
    ap.add_argument("--resume", action="store_true", help="reuse the development results already in results.json")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    args.out.mkdir(parents=True, exist_ok=True)

    frames = {}
    for p in sorted(args.cache.glob("*.pkl")):
        d = pd.read_pickle(p)
        head = d["repo_head"].iloc[0]
        d = d.drop(columns=[c for c in ("snapshot_sha", "function", "start_line", "end_line") if c in d.columns]).copy()
        d["repo_head"] = head
        d["repo_head"] = d["repo_head"].astype("category")
        for c in d.select_dtypes("float64").columns:
            d[c] = d[c].astype("float32")
        frames[d["repo"].iloc[0]] = d
    df = add_percentiles(pd.concat(frames.values(), ignore_index=True), FUNCTION_BASE)
    repos = sorted(frames)
    order = list(np.random.default_rng(SEED).permutation(repos))
    dev, test = sorted(order[: len(order) // 2]), sorted(order[len(order) // 2:])
    heads = {r: str(frames[r]["repo_head"].iloc[0])[:8] for r in repos}
    prior = json.loads((args.out / "results.json").read_text()) if args.resume and (args.out / "results.json").exists() else {}
    results = {"seed": SEED, "development_repos": dev, "test_repos": test, "heads": heads,
               "dataset": {r: {"rows": int(len(g)), "snapshots": int(g["snapshot_epoch"].nunique()), "positive_rate": float(g["label"].mean())}
                           for r, g in df.groupby("repo")}}
    save = lambda: (args.out / "results.json").write_text(json.dumps(results, indent=1))
    save()

    # 1) choose on the development half only
    dev_df = df[df["repo"].isin(dev)]
    results["development"] = {}
    for spec in CANDIDATES:
        if spec.name in prior.get("development", {}) and prior.get("development_repos") == dev:
            results["development"][spec.name] = prior["development"][spec.name]
            continue
        rows = loro(dev_df, spec, dev, dev_df)
        results["development"][spec.name] = rows
        save()
    score = {n: mean_of(r, "roc_auc") + mean_of(r, "recall_at_20pct_loc") for n, r in results["development"].items()}
    results["selection_rule"] = "highest mean(ROC-AUC) + mean(bugs caught at 20% of code) over the development projects"
    results["selection_scores"] = score
    locked = max((c for c in CANDIDATES), key=lambda c: score[c.name])
    results["locked_model"] = locked.name
    log.info("locked model: %s", locked.name)
    save()

    # 2) the test half: each project predicted by a model trained on all the other projects
    results["test"] = prior.get("test", {}) if prior.get("test_repos") == test else {}
    results["test"].setdefault("baselines", {})
    results["test"].setdefault("models", {})
    for name in ["random", "largest_first (LOC)", "most_changed_last_year"]:
        results["test"]["baselines"][name] = {r: {**evaluate_scores(g["label"].to_numpy(int), baseline_scores(g)[name], g["lines_of_code"].to_numpy(float)),
                                                  **cold(g, baseline_scores(g)[name])} for r, g in df[df["repo"].isin(test)].groupby("repo")}
    models = results["test"]["models"]
    run = lambda spec, repos, pool, store_key, tag=None: loro(df, spec, repos, pool, tag=tag or spec.name, rows=models.setdefault(store_key, {}), on_save=save)

    # the calibrator is fitted ONLY on development projects: raw out-of-project predictions of the locked model on them
    dev_rows = loro(df, locked, dev, dev_df, tag=locked.name + " [dev]", rows={}, on_save=None)
    dev_raw = np.concatenate([np.load(pred_path(locked.name + " [dev]", r)) for r in dev]).astype(float)
    dev_y = np.concatenate([df[df["repo"] == r]["label"].to_numpy(int) for r in dev])
    from sklearn.isotonic import IsotonicRegression
    calibrator = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0).fit(dev_raw, dev_y)
    results["calibration_fit"] = {"rows": int(len(dev_y)), "observed_rate": float(dev_y.mean()), "mean_raw_prediction": float(dev_raw.mean())}

    results["test"]["models"] = models
    run(REF, test, df, REF.name)
    run(locked, test, df, locked.name + " (raw)", tag=locked.name)
    models[locked.name + " (calibrated)"] = calibrated_rows(df, test, locked.name, calibrator)
    if locked.name != TREE.name:
        run(TREE, test, df, TREE.name)
    save()
    ref = results["test"]["models"][REF.name]
    results["test"]["paired_vs_reference"] = {k: {m: paired(v, ref, m) for m in ("roc_auc", "recall_at_20pct_loc", "precision_at_10pct", "cold_auc")}
                                              for k, v in results["test"]["models"].items() if k != REF.name}
    save()

    # 3) which feature groups matter (locked model, test projects)
    if not args.quick and locked.kind != "blend":
        results["test"]["ablation"] = {}
        for label, drop in [("developer history", DEVELOPER_FEATURES), ("defect density", DEFECT_FEATURES), ("dependency graph", GRAPH_FEATURES),
                            ("code context", CONTEXT_FEATURES), ("all change-count features", CHURN)]:
            results["test"]["ablation"][f"without {label}"] = loro(df, without(locked, drop), test, df, tag=f"-{label}")
            save()

    # 4) chronological backtest, all projects pooled
    train, te = temporal_split(df, 180)
    y, loc = te["label"].to_numpy(int), te["lines_of_code"].to_numpy(float)
    results["temporal"] = {"_sizes": {"train": int(len(train)), "test": int(len(te)), "test_positives": int(y.sum())}}
    for spec in (REF, locked):
        s = fit_spec(spec, train).predict(te)
        results["temporal"][spec.name] = {**evaluate_scores(y, s, loc), **cold(te, s)}
    for name, s in baseline_scores(te).items():
        results["temporal"][f"baseline: {name}"] = {**evaluate_scores(y, s, loc), **cold(te, s)}
    save()

    # 5) file level (same family, no extra tuning)
    fdf = file_dataset(df)
    flog = Spec("file logistic", "logistic", tuple(f"pct_{f}" for f in FILE_BASE) + tuple(FILE_BASE))
    ftree = Spec("file LightGBM", "lgbm", tuple(f"pct_{f}" for f in FILE_BASE), monotone=True)
    results["file_level"] = {"base_rate": float(fdf["label"].mean())}
    for spec in (flog, ftree):
        rows = {}
        for repo in test:
            tr, g = fdf[fdf["repo"] != repo], fdf[fdf["repo"] == repo]
            rows[repo] = evaluate_scores(g["label"].to_numpy(int), fit_spec(spec, tr).predict(g), g["lines_of_code"].to_numpy(float))
        results["file_level"][spec.name] = rows
    for name in ["largest_first (LOC)", "most_changed_last_year"]:
        rows = {}
        for repo, g in fdf[fdf["repo"].isin(test)].groupby("repo"):
            s = g["lines_of_code"].to_numpy(float) if name.startswith("largest") else g["file_changes_365d"].to_numpy(float) + 1e-6 * g["lines_of_code"].to_numpy(float)
            rows[repo] = evaluate_scores(g["label"].to_numpy(int), s, g["lines_of_code"].to_numpy(float))
        results["file_level"][f"baseline: {name}"] = rows
    save()

    # 6) final models: all projects
    fm = RiskModelV3.train(df, locked, "function")
    fm.save(ROOT / "codeghost_core" / "data" / "models" / "risk_v3_function.joblib")
    RiskModelV3.train(fdf, ftree, "file").save(ROOT / "codeghost_core" / "data" / "models" / "risk_v3_file.joblib")
    results["importance"] = dict(list(fm.importance.items())[:15])
    save()
    log.info("done")


if __name__ == "__main__":
    main()
