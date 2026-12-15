"""Score every function in a repository's current code with risk model v2."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence

import numpy as np

from codeghost_core.risk.history_miner import ChangeEvent, mine_change_events
from codeghost_core.risk.snapshot_dataset import SnapshotDatasetBuilder
from codeghost_core.risk.v2_model import RiskModelV2, risk_density

DEFAULT_MODEL_PATH = Path(__file__).resolve().parent.parent / "data" / "models" / "risk_v2.joblib"


@dataclass
class FunctionRisk:
    file_path: str
    function: str
    start_line: int
    end_line: int
    lines_of_code: int
    probability: float  # chance of a bug-fix commit within the model's horizon
    score: float  # 0–10, relative to other functions in this repository
    reasons: List[Dict[str, float]] = field(default_factory=list)


def _relative_scores(values: np.ndarray) -> np.ndarray:
    """0–10 score from a value's percentile within this repository."""
    if len(values) == 0:
        return values
    ranks = values.argsort(kind="stable").argsort(kind="stable").astype(float)
    return np.round(10.0 * (ranks + 1) / len(values), 1)


def score_repository(
    repo_path: Path,
    repo_name: Optional[str] = None,
    model_path: Path = DEFAULT_MODEL_PATH,
    top_n: Optional[int] = None,
    rank_by: str = "probability",
    events: Optional[Sequence[ChangeEvent]] = None,
) -> List[FunctionRisk]:
    """Rank the functions at HEAD.

    ``rank_by="probability"`` (default) lists the functions most likely to need
    a bug fix. ``rank_by="density"`` orders by risk per line of code, which is
    the order that catches the most bugs per line reviewed (see the benchmark).
    """
    if rank_by not in ("probability", "density"):
        raise ValueError("rank_by must be 'probability' or 'density'")
    repo_path = Path(repo_path)
    model = RiskModelV2.load(model_path)
    if events is None:
        events = mine_change_events(repo_path)
    df = SnapshotDatasetBuilder(horizon_days=model.horizon_days).build_head(
        repo_path, repo_name or repo_path.name, events
    )
    if df.empty:
        return []
    prob = model.predict_proba(df)
    density = risk_density(prob, df["lines_of_code"].to_numpy(dtype=float))
    key = prob if rank_by == "probability" else density
    df = df.assign(probability=prob, density=density, score=_relative_scores(key))
    df = df.sort_values(rank_by, ascending=False, kind="stable")
    if top_n:
        df = df.head(top_n)
    return [
        FunctionRisk(
            file_path=r.file_path,
            function=r.function,
            start_line=int(r.start_line),
            end_line=int(r.end_line),
            lines_of_code=int(r.lines_of_code),
            probability=round(float(r.probability), 4),
            score=float(r.score),
            reasons=model.explain_row(df.loc[idx]),
        )
        for idx, r in zip(df.index, df.itertuples())
    ]
