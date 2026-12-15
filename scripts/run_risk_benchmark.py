"""Reproducible benchmark for CodeGhost risk model v2.

    python scripts/run_risk_benchmark.py --repos-dir ../repos

Mines each repository's full history, builds leakage-free snapshot datasets,
and evaluates with (1) a chronological backtest and (2) leave-one-repo-out.
Writes ``reports/risk_v2/README.md``, ``results.json`` and two charts, and
saves the final model to ``codeghost_core/data/models/risk_v2.joblib``.
"""

from __future__ import annotations

import argparse
import json
import logging
import pickle
import platform
import subprocess
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from codeghost_core.risk.history_miner import mine_change_events  # noqa: E402
from codeghost_core.risk.snapshot_dataset import SnapshotDatasetBuilder, add_relative_features  # noqa: E402
from codeghost_core.risk.v2_model import (  # noqa: E402
    DEFAULT_KIND,
    FEATURE_SETS,
    RiskModelV2,
    baseline_scores,
    evaluate_scores,
    leave_one_repo_out,
    reliability_table,
    temporal_split,
)

DEFAULT_REPOS = [
    "pallets/flask", "pallets/click", "pallets/werkzeug", "pallets/jinja", "psf/requests",
    "encode/httpx", "Textualize/rich", "psf/black", "python-attrs/attrs", "marshmallow-code/marshmallow",
]
MODELS = ["logistic_regression", "gradient_boosting", "random_forest"]
log = logging.getLogger("benchmark")


def load_repo(repo_dir: Path, name: str, cache: Path, builder: SnapshotDatasetBuilder) -> pd.DataFrame:
    cache.mkdir(parents=True, exist_ok=True)
    head = subprocess.run(["git", "-C", str(repo_dir), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    data_file = cache / f"{name.replace('/', '__')}_{head[:10]}.pkl"
    if data_file.exists():
        return add_relative_features(pd.read_pickle(data_file))
    t0 = time.time()
    events = mine_change_events(repo_dir)
    with open(cache / f"{name.replace('/', '__')}_{head[:10]}_events.pkl", "wb") as f:
        pickle.dump(events, f)
    df = builder.build(repo_dir, name, events)
    df["repo_head"] = head
    df.to_pickle(data_file)
    log.info("%s: %d events, %d rows in %.1fs", name, len(events), len(df), time.time() - t0)
    return df


def fmt(x: float, pct: bool = False) -> str:
    if x is None or (isinstance(x, float) and np.isnan(x)):
        return "–"
    return f"{100 * x:.1f}%" if pct else f"{x:.3f}"


def table(rows, cols) -> str:
    head = "| " + " | ".join(c for c, _ in cols) + " |\n|" + "|".join("---" for _ in cols) + "|\n"
    body = "".join("| " + " | ".join(fn(r) for _, fn in cols) + " |\n" for r in rows)
    return head + body


METRIC_COLS = [
    ("ROC-AUC", lambda r: fmt(r["roc_auc"])),
    ("PR-AUC", lambda r: fmt(r["pr_auc"])),
    ("Precision @ top 10%", lambda r: fmt(r["precision_at_10pct"], True)),
    ("Bugs caught reviewing 20% of code", lambda r: fmt(r["recall_at_20pct_loc"], True)),
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repos-dir", type=Path, required=True, help="folder with one full clone per repo")
    ap.add_argument("--repos", nargs="*", default=DEFAULT_REPOS)
    ap.add_argument("--out", type=Path, default=ROOT / "reports" / "risk_v2")
    ap.add_argument("--cache", type=Path, default=ROOT / "codeghost_core" / "data" / "risk_v2")
    ap.add_argument("--model-path", type=Path, default=ROOT / "codeghost_core" / "data" / "models" / "risk_v2.joblib")
    ap.add_argument("--horizon-days", type=float, default=180)
    ap.add_argument("--step-days", type=float, default=90)
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")

    builder = SnapshotDatasetBuilder(horizon_days=args.horizon_days, step_days=args.step_days)
    frames = []
    for name in args.repos:
        repo_dir = args.repos_dir / name.split("/")[1]
        if not (repo_dir / ".git").exists():
            log.warning("skipping %s: no clone at %s", name, repo_dir)
            continue
        frames.append(load_repo(repo_dir, name, args.cache, builder))
    df = pd.concat(frames, ignore_index=True)
    repos = sorted(df["repo"].unique())
    results: dict = {"dataset": {}, "temporal": {}, "ablation": {}, "loro": {}, "calibration": None}

    for repo, g in df.groupby("repo"):
        results["dataset"][repo] = {
            "rows": int(len(g)), "snapshots": int(g["snapshot_epoch"].nunique()),
            "functions_at_last_snapshot": int((g["snapshot_epoch"] == g["snapshot_epoch"].max()).sum()),
            "positive_rate": float(g["label"].mean()), "head": g["repo_head"].iloc[0],
        }

    # 1) Chronological backtest -------------------------------------------------
    train, test = temporal_split(df, args.horizon_days)
    y, loc = test["label"].to_numpy(int), test["lines_of_code"].to_numpy(float)
    for bname, s in baseline_scores(test).items():
        results["temporal"][f"baseline: {bname}"] = evaluate_scores(y, s, loc)
    for kind in MODELS:
        m = RiskModelV2.train(train, kind=kind, horizon_days=args.horizon_days)
        p = m.predict_proba(test)
        results["temporal"][kind] = evaluate_scores(y, p, loc)
        if kind == DEFAULT_KIND:
            results["calibration"] = reliability_table(y, p).to_dict(orient="list")
            temporal_probs = p
    for fs_name, feats in FEATURE_SETS.items():
        m = RiskModelV2.train(train, kind=DEFAULT_KIND, features=feats, horizon_days=args.horizon_days)
        results["ablation"][fs_name] = evaluate_scores(y, m.predict_proba(test), loc)
    results["temporal_sizes"] = {"train_rows": int(len(train)), "test_rows": int(len(test)),
                                 "test_positives": int(y.sum())}

    # 2) Leave-one-repo-out -----------------------------------------------------
    for repo in repos:
        tr, te = leave_one_repo_out(df, repo)
        if te["label"].sum() == 0:
            continue
        yy, ll = te["label"].to_numpy(int), te["lines_of_code"].to_numpy(float)
        m = RiskModelV2.train(tr, kind=DEFAULT_KIND, horizon_days=args.horizon_days)
        entry = {"model": evaluate_scores(yy, m.predict_proba(te), ll)}
        for bname, s in baseline_scores(te).items():
            entry[f"baseline: {bname}"] = evaluate_scores(yy, s, ll)
        results["loro"][repo] = entry

    # Final model on everything ---------------------------------------------------
    final = RiskModelV2.train(df, kind=DEFAULT_KIND, horizon_days=args.horizon_days)
    final.save(args.model_path)
    results["final_model"] = {"path": str(args.model_path.relative_to(ROOT)), "rows": int(len(df)),
                              "top_features": dict(list(final.feature_importance.items())[:8])}
    results["environment"] = {"python": platform.python_version(), "run_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                              "horizon_days": args.horizon_days, "step_days": args.step_days}

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "results.json").write_text(json.dumps(results, indent=2))
    _charts(args.out, results, y, temporal_probs, loc)
    _report(args.out, results)
    log.info("wrote %s", args.out / "README.md")
    return 0


def _charts(out: Path, results: dict, y, p, loc) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    cal = results["calibration"]
    fig, ax = plt.subplots(figsize=(5, 5), dpi=120)
    ax.plot([0, max(cal["mean_predicted"]) * 1.1], [0, max(cal["mean_predicted"]) * 1.1], "--", color="#999", label="perfect")
    ax.plot(cal["mean_predicted"], cal["observed_rate"], "o-", color="#7C6CFF", label="risk model v2")
    ax.set_xlabel("Predicted probability of a bug fix (6 months)")
    ax.set_ylabel("Observed rate")
    ax.set_title("Calibration on the chronological test set")
    ax.legend()
    fig.tight_layout()
    fig.savefig(out / "calibration.png")
    plt.close(fig)

    order = np.argsort(-(p / np.maximum(loc, 1.0)))
    effort = np.cumsum(loc[order]) / loc.sum()
    found = np.cumsum(y[order]) / max(y.sum(), 1)
    fig, ax = plt.subplots(figsize=(5, 5), dpi=120)
    ax.plot(effort, found, color="#7C6CFF", label="risk model v2")
    ax.plot([0, 1], [0, 1], "--", color="#999", label="random order")
    ax.axvline(0.2, color="#D4A017", lw=1)
    ax.set_xlabel("Share of code reviewed (by lines)")
    ax.set_ylabel("Share of future bug fixes found")
    ax.set_title("Effort-aware recall")
    ax.legend()
    fig.tight_layout()
    fig.savefig(out / "effort_curve.png")
    plt.close(fig)


def _report(out: Path, r: dict) -> None:
    ds = r["dataset"]
    lines = ["# Risk model v2 — benchmark report", "",
             f"Run {r['environment']['run_at']} · label = function gets a bug-fix commit within "
             f"{int(r['environment']['horizon_days'])} days · snapshots every {int(r['environment']['step_days'])} days.",
             "Reproduce with `python scripts/run_risk_benchmark.py --repos-dir <clones>`.", "",
             "## Data", "",
             table([{"repo": k, **v} for k, v in ds.items()], [
                 ("Repository", lambda x: x["repo"]), ("Snapshots", lambda x: str(x["snapshots"])),
                 ("Function rows", lambda x: f"{x['rows']:,}"), ("Positive rate", lambda x: fmt(x["positive_rate"], True)),
                 ("Commit", lambda x: f"`{x['head'][:8]}`")]),
             "", "## 1. Chronological backtest (all repos pooled)", "",
             f"Train: {r['temporal_sizes']['train_rows']:,} rows from older snapshots whose 6-month label window closed "
             f"before testing starts. Test: {r['temporal_sizes']['test_rows']:,} rows from the newest 25% of snapshots "
             f"({r['temporal_sizes']['test_positives']:,} positives).", "",
             table([{"name": k, **v} for k, v in r["temporal"].items()], [("Ranking", lambda x: x["name"])] + METRIC_COLS),
             "", "Effort column: functions reviewed in order of predicted risk per line of code, for every ranking alike.", "",
             "### Ablation (logistic regression, same split)", "",
             table([{"name": k, **v} for k, v in r["ablation"].items()], [("Features", lambda x: x["name"])] + METRIC_COLS),
             "", "## 2. Leave-one-repository-out (generalisation to unseen projects)", "",
             table([{"repo": k, **v} for k, v in r["loro"].items()], [
                 ("Held-out repo", lambda x: x["repo"]),
                 ("ROC-AUC", lambda x: fmt(x["model"]["roc_auc"])),
                 ("Bugs caught @20% code: model", lambda x: fmt(x["model"]["recall_at_20pct_loc"], True)),
                 ("…best baseline", lambda x: fmt(max(x[k]["recall_at_20pct_loc"] for k in x if k.startswith("baseline")), True)),
                 ("…random", lambda x: fmt(x["baseline: random"]["recall_at_20pct_loc"], True))]),
             ""]
    loro = r["loro"].values()
    mean = lambda key: float(np.nanmean([v["model"][key] for v in loro]))  # noqa: E731
    lines += [f"Mean over held-out repos: ROC-AUC {fmt(mean('roc_auc'))}, bugs caught reviewing 20% of code "
              f"{fmt(mean('recall_at_20pct_loc'), True)}.", "",
              "## Calibration and effort curve", "",
              "![calibration](calibration.png) ![effort](effort_curve.png)", "",
              "## Most informative features (final model)", "",
              table([{"f": k, "v": v} for k, v in r["final_model"]["top_features"].items()],
                    [("Feature", lambda x: f"`{x['f']}`"), ("Relative importance", lambda x: fmt(x["v"], True))]),
              "", "## Limitations", "",
              "- Bug-fix commits are found from commit messages by a keyword heuristic, so labels are noisy.",
              "- Functions are matched by file path + qualified name; renamed functions start a new history.",
              "- Retrieval-similarity features (past-bug embeddings) are not in this benchmark.",
              "- Positive rates differ a lot between projects (2–14%), partly from different commit-message habits.",
              "- Python only; product code only (tests, docs and examples are excluded)."]
    (out / "README.md").write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    raise SystemExit(main())
