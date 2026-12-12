# Risk model v2 — benchmark report

Run 2026-12-12T08:42:49Z · label = function gets a bug-fix commit within 180 days · snapshots every 90 days.
Reproduce with `python scripts/run_risk_benchmark.py --repos-dir <clones>`.

## Data

| Repository | Snapshots | Function rows | Positive rate | Commit |
|---|---|---|---|---|
| Textualize/rich | 23 | 17,932 | 3.6% | `3a109ccd` |
| encode/httpx | 25 | 10,744 | 6.1% | `e347fb5e` |
| marshmallow-code/marshmallow | 47 | 11,516 | 9.1% | `567dfde1` |
| pallets/click | 46 | 19,262 | 4.0% | `656c391b` |
| pallets/flask | 62 | 17,222 | 2.9% | `49943b5a` |
| pallets/jinja | 69 | 36,887 | 2.3% | `5ef70112` |
| pallets/werkzeug | 74 | 64,381 | 3.4% | `0f43c6eb` |
| psf/black | 30 | 13,999 | 12.3% | `6afc958c` |
| psf/requests | 59 | 19,107 | 3.1% | `76dfda3d` |
| python-attrs/attrs | 43 | 5,087 | 13.8% | `d58e3a2c` |


## 1. Chronological backtest (all repos pooled)

Train: 146,532 rows from older snapshots whose 6-month label window closed before testing starts. Test: 64,496 rows from the newest 25% of snapshots (1,927 positives).

| Ranking | ROC-AUC | PR-AUC | Precision @ top 10% | Bugs caught reviewing 20% of code |
|---|---|---|---|---|
| baseline: random | 0.496 | 0.030 | 3.1% | 26.0% |
| baseline: largest_first (LOC) | 0.726 | 0.095 | 10.0% | 20.1% |
| baseline: most_changed_last_year | 0.679 | 0.070 | 7.7% | 23.1% |
| logistic_regression | 0.753 | 0.118 | 11.0% | 37.4% |
| gradient_boosting | 0.700 | 0.094 | 9.0% | 24.2% |
| random_forest | 0.736 | 0.110 | 10.0% | 32.2% |


Effort column: functions reviewed in order of predicted risk per line of code, for every ranking alike.

### Ablation (logistic regression, same split)

| Features | ROC-AUC | PR-AUC | Precision @ top 10% | Bugs caught reviewing 20% of code |
|---|---|---|---|---|
| code_only | 0.730 | 0.095 | 10.0% | 29.7% |
| process_only | 0.681 | 0.075 | 8.0% | 29.8% |
| history_only | 0.715 | 0.105 | 10.3% | 33.9% |
| process+history | 0.718 | 0.093 | 9.3% | 32.4% |
| all (raw) | 0.749 | 0.110 | 10.8% | 33.0% |
| all (raw + percentile) | 0.753 | 0.118 | 11.0% | 37.4% |


## 2. Leave-one-repository-out (generalisation to unseen projects)

| Held-out repo | ROC-AUC | Bugs caught @20% code: model | …best baseline | …random |
|---|---|---|---|---|
| Textualize/rich | 0.809 | 50.5% | 54.1% | 22.2% |
| encode/httpx | 0.761 | 33.9% | 50.0% | 24.8% |
| marshmallow-code/marshmallow | 0.704 | 35.2% | 30.9% | 29.4% |
| pallets/click | 0.712 | 30.0% | 34.2% | 28.8% |
| pallets/flask | 0.769 | 33.0% | 31.0% | 16.8% |
| pallets/jinja | 0.619 | 16.2% | 29.1% | 27.3% |
| pallets/werkzeug | 0.671 | 25.0% | 29.4% | 29.4% |
| psf/black | 0.633 | 22.8% | 31.0% | 31.0% |
| psf/requests | 0.815 | 57.0% | 46.7% | 26.2% |
| python-attrs/attrs | 0.768 | 33.6% | 33.6% | 29.0% |


Mean over held-out repos: ROC-AUC 0.726, bugs caught reviewing 20% of code 33.7%.

## Calibration and effort curve

![calibration](calibration.png) ![effort](effort_curve.png)

## Most informative features (final model)

| Feature | Relative importance |
|---|---|
| `fn_changes_total` | 6.6% |
| `lines_of_code` | 6.5% |
| `file_authors_365d` | 6.5% |
| `fn_fixes_total` | 5.4% |
| `pct_fn_changes_total` | 5.4% |
| `fn_changes_365d` | 4.8% |
| `max_nesting_depth` | 4.5% |
| `pct_max_nesting_depth` | 4.2% |


## Limitations

- Bug-fix commits are found from commit messages by a keyword heuristic, so labels are noisy.
- Functions are matched by file path + qualified name; renamed functions start a new history.
- Retrieval-similarity features (past-bug embeddings) are not in this benchmark.
- Positive rates differ a lot between projects (2–14%), partly from different commit-message habits.
- Python only; product code only (tests, docs and examples are excluded).
