"""Build the leakage-free snapshot dataset (v2 + v3 features) for repositories and cache it.

    python scripts/build_risk_dataset.py --repos-dir ../repos2 --names tornadoweb/tornado aio-libs/aiohttp
"""
from __future__ import annotations

import argparse
import logging
import pickle
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import pandas as pd  # noqa: E402

from codeghost_core.risk.features_v3 import add_v3_features  # noqa: E402
from codeghost_core.risk.history_miner import mine_change_events  # noqa: E402
from codeghost_core.risk.snapshot_dataset import SnapshotDatasetBuilder  # noqa: E402

log = logging.getLogger("build")


def build(repo_dir: Path, name: str, cache: Path, horizon: float = 180, step: float = 90) -> None:
    head = subprocess.run(["git", "-C", str(repo_dir), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    target = cache / f"{name.replace('/', '__')}_{head[:10]}.pkl"
    if target.exists():
        return
    t0 = time.time()
    events = mine_change_events(repo_dir)
    df = SnapshotDatasetBuilder(horizon, step).build(repo_dir, name, events)
    if df.empty:
        log.warning("%s: no snapshots (too little history or no product Python files)", name)
        return
    df["repo_head"] = head
    add_v3_features(df, repo_dir, events).to_pickle(target)
    log.info("%s: %d events, %d rows, positive rate %.3f, %.0fs", name, len(events), len(df), df["label"].mean(), time.time() - t0)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repos-dir", type=Path, required=True)
    ap.add_argument("--names", nargs="+", required=True, help="owner/name; the clone is <repos-dir>/<name>")
    ap.add_argument("--cache", type=Path, default=ROOT / "codeghost_core" / "data" / "risk_v3")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    args.cache.mkdir(parents=True, exist_ok=True)
    for name in args.names:
        d = args.repos_dir / name.split("/")[1]
        if not (d / ".git").exists():
            log.warning("skip %s: no clone", name)
            continue
        try:
            build(d, name, args.cache)
        except Exception as exc:                       # one odd repository must not stop the rest
            log.warning("%s failed: %s", name, exc)


if __name__ == "__main__":
    main()
