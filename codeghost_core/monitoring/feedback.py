"""Phase 8 & 9: Self-improving feedback store, validation gate, and ML risk drift monitoring."""

from __future__ import annotations

import json
import math
import os
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence


@dataclass(frozen=True)
class FeedbackEvent:
    timestamp: float
    kind: str           # patch_accepted | patch_rejected | false_positive | false_negative | bug_confirmed
    rule_id: str
    file_path: str
    line: int
    verified: bool
    notes: str = ""


class FeedbackStore:
    """Crash-safe persisted engineering feedback store with strict promotion gating."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def record(self, event: FeedbackEvent) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        events = [asdict(e) for e in self.load_all()]
        events.append(asdict(event))
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"events": events}, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    def load_all(self) -> List[FeedbackEvent]:
        if not self.path.is_file():
            return []
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return [FeedbackEvent(**row) for row in data.get("events", []) if isinstance(row, dict)]
        except (OSError, ValueError, TypeError):
            return []

    def summarize(self) -> Dict[str, Any]:
        events = self.load_all()
        by_rule: Dict[str, Dict[str, int]] = {}
        for ev in events:
            bucket = by_rule.setdefault(ev.rule_id, {"accepted": 0, "rejected": 0, "fp": 0, "fn": 0, "verified": 0})
            if ev.kind == "patch_accepted":
                bucket["accepted"] += 1
            elif ev.kind == "patch_rejected":
                bucket["rejected"] += 1
            elif ev.kind == "false_positive":
                bucket["fp"] += 1
            elif ev.kind == "false_negative":
                bucket["fn"] += 1
            if ev.verified:
                bucket["verified"] += 1
        return {"total_events": len(events), "by_rule": by_rule}

    def approve_rule_promotion(
        self,
        rule_id: str,
        *,
        min_verified: int = 3,
        heldout_regression_ok: bool = False,
    ) -> Dict[str, Any]:
        """Strictly gate rule/threshold promotion: unverified feedback can NEVER alter production rules."""
        summary = self.summarize()["by_rule"].get(rule_id, {})
        verified_count = int(summary.get("verified", 0))
        approved = bool(heldout_regression_ok and verified_count >= min_verified)
        reason = (
            "Approved: independent validation passed and verified feedback meets threshold."
            if approved
            else (
                "Blocked: independent held-out regression validation required."
                if not heldout_regression_ok
                else f"Blocked: only {verified_count}/{min_verified} verified events recorded."
            )
        )
        return {
            "rule_id": rule_id,
            "approved": approved,
            "verified_count": verified_count,
            "heldout_regression_ok": heldout_regression_ok,
            "reason": reason,
        }


def compute_psi_drift(reference_probs: Sequence[float], current_probs: Sequence[float], *, bins: int = 10) -> float:
    """Compute Population Stability Index (PSI) between reference and current predicted risk probabilities."""
    if not reference_probs or not current_probs or bins <= 1:
        return 0.0
    eps = 1e-6
    ref_counts = [0.0] * bins
    cur_counts = [0.0] * bins
    for p in reference_probs:
        idx = min(bins - 1, max(0, int(min(0.999999, max(0.0, float(p))) * bins)))
        ref_counts[idx] += 1.0
    for p in current_probs:
        idx = min(bins - 1, max(0, int(min(0.999999, max(0.0, float(p))) * bins)))
        cur_counts[idx] += 1.0
    n_ref = float(len(reference_probs))
    n_cur = float(len(current_probs))
    psi = 0.0
    for rc, cc in zip(ref_counts, cur_counts):
        pr = max(eps, rc / n_ref)
        pc = max(eps, cc / n_cur)
        psi += (pc - pr) * math.log(pc / pr)
    return round(psi, 5)
