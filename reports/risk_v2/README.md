# Risk model v2 — benchmark report

Run 2026-12-12T09:03:46Z · label = function gets a bug-fix commit within 180 days · snapshots every 90 days.
Reproduce with `python scripts/run_risk_benchmark.py --repos-dir <clones>`.

## Data

| Repository | Snapshots | Function rows | Positive rate | Commit |
|---|---|---|---|---|
| Textualize/rich | 23 | 17,932 | 3.1% | `3a109ccd` |
| encode/httpx | 25 | 10,744 | 2.5% | `e347fb5e` |
| marshmallow-code/marshmallow | 47 | 11,516 | 5.5% | `567dfde1` |
| pallets/click | 46 | 19,262 | 2.8% | `656c391b` |
| pallets/flask | 62 | 17,222 | 2.1% | `49943b5a` |
| pallets/jinja | 69 | 36,887 | 1.7% | `5ef70112` |
| pallets/werkzeug | 74 | 64,381 | 2.9% | `0f43c6eb` |
| psf/black | 30 | 13,999 | 7.7% | `6afc958c` |
| psf/requests | 59 | 19,107 | 2.8% | `76dfda3d` |
| python-attrs/attrs | 43 | 5,087 | 9.2% | `d58e3a2c` |


## 1. Chronological backtest (all repos pooled)

Train: 146,532 rows from older snapshots whose 6-month label window closed before testing starts. Test: 64,496 rows from the newest 25% of snapshots (754 positives).

| Ranking | ROC-AUC | PR-AUC | Precision @ top 10% | Bugs caught reviewing 20% of code |
|---|---|---|---|---|
| baseline: random | 0.502 | 0.012 | 1.2% | 20.3% |
| baseline: largest_first (LOC) | 0.768 | 0.052 | 5.1% | 11.9% |
| baseline: most_changed_last_year | 0.720 | 0.037 | 3.4% | 25.3% |
| logistic_regression | 0.779 | 0.062 | 5.2% | 32.2% |
| gradient_boosting | 0.737 | 0.048 | 4.3% | 23.1% |
| random_forest | 0.763 | 0.069 | 4.9% | 28.2% |


Effort column: functions reviewed in order of predicted risk per line of code, for every ranking alike.

### Ablation (logistic regression, same split)

| Features | ROC-AUC | PR-AUC | Precision @ top 10% | Bugs caught reviewing 20% of code |
|---|---|---|---|---|
| code_only | 0.770 | 0.055 | 5.0% | 22.9% |
| process_only | 0.728 | 0.040 | 3.7% | 26.5% |
| history_only | 0.709 | 0.053 | 4.4% | 27.9% |
| process+history | 0.739 | 0.051 | 4.3% | 28.6% |
| all (raw) | 0.783 | 0.062 | 5.2% | 29.8% |
| all (raw + percentile) | 0.779 | 0.062 | 5.2% | 32.2% |


## 2. Leave-one-repository-out (generalisation to unseen projects)

| Held-out repo | ROC-AUC | Bugs caught @20% code: model | …best baseline | …random |
|---|---|---|---|---|
| Textualize/rich | 0.819 | 50.2% | 54.3% | 22.2% |
| encode/httpx | 0.771 | 47.2% | 69.1% | 27.9% |
| marshmallow-code/marshmallow | 0.819 | 55.6% | 38.9% | 29.0% |
| pallets/click | 0.688 | 30.3% | 33.8% | 29.0% |
| pallets/flask | 0.793 | 42.5% | 34.5% | 18.6% |
| pallets/jinja | 0.647 | 17.6% | 38.5% | 27.8% |
| pallets/werkzeug | 0.648 | 23.0% | 30.1% | 30.1% |
| psf/black | 0.645 | 26.8% | 43.3% | 30.4% |
| psf/requests | 0.811 | 57.2% | 47.8% | 27.2% |
| python-attrs/attrs | 0.763 | 35.2% | 41.6% | 29.4% |


Mean over held-out repos: ROC-AUC 0.740, bugs caught reviewing 20% of code 38.5%.

## Calibration and effort curve

![calibration](calibration.png) ![effort](effort_curve.png)

## Most informative features (final model)

| Feature | Relative importance |
|---|---|
| `file_authors_365d` | 7.8% |
| `file_changes_365d` | 6.3% |
| `fn_authors_total` | 5.8% |
| `pct_fn_authors_total` | 5.3% |
| `fn_changes_total` | 4.9% |
| `fn_changes_90d` | 4.7% |
| `lines_of_code` | 4.4% |
| `file_fixes_365d` | 4.3% |


## Limitations

- Bug-fix commits are found from commit messages by a keyword heuristic, so labels are noisy.
- Functions are matched by file path + qualified name; renamed functions start a new history.
- Retrieval-similarity features (past-bug embeddings) are not in this benchmark.
- Positive rates differ a lot between projects (2–14%), partly from different commit-message habits.
- Python only; product code only (tests, docs and examples are excluded).
