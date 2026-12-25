"""
evaluate.py
===========
Held-out evaluation of account-only scoring against ring detection.

Protocol
--------
- seed 0           fits the account model (unsupervised, labels unused)
- seeds 1-10       development: the only seeds used to choose thresholds
- seeds 101-120    held out: scored once, reported as they come out

Every method gets its threshold the same way: the best F1 on the development
seeds over a fixed grid, with ties going to the higher threshold.
"""

from __future__ import annotations

import os
from concurrent.futures import ProcessPoolExecutor
from functools import partial
from pathlib import Path
from typing import Any

import pandas as pd

from src.detection.anomaly_detection import AnomalyDetectionPipeline
from src.detection.cluster_detection import AbuseClusterDetector
from src.simulation import World, simulate

TRAIN_SEED = 0
DEV_SEEDS = tuple(range(1, 11))
TEST_SEEDS = tuple(range(101, 121))
THRESHOLDS = tuple(range(0, 101, 5))
METHODS = {
    "account_only": "Account-only",
    "account_device": "Account + shared-device count",
    "ring_size": "Ring, original size-based score",
    "ring": "Ring detection",
}
# Features that already look across accounts, so they are not "account-only".
CROSS_ACCOUNT_FEATURES = ["device_reuse_score", "max_device_sharing"]


class AccountOnlyPipeline(AnomalyDetectionPipeline):
    """The anomaly pipeline without the features that compare accounts."""

    def __init__(self, config_path: str | Path = "config/config.yaml") -> None:
        super().__init__(config_path)
        build = self.feature_engineer.build_feature_matrix
        self.feature_engineer.build_feature_matrix = (  # type: ignore[method-assign]
            lambda df: build(df).drop(columns=CROSS_ACCOUNT_FEATURES)
        )


def fit_account_model(config_path: str | Path, cross_account: bool = False) -> AnomalyDetectionPipeline:
    """Fit an account model on the training seed. Labels are never read."""
    cls = AnomalyDetectionPipeline if cross_account else AccountOnlyPipeline
    model = cls(config_path)
    model.n_jobs = 1  # small worlds: thread start-up costs more than it saves
    return model.fit(simulate(TRAIN_SEED).events)


def find_rings(events: pd.DataFrame, size_based: bool = False) -> list[dict[str, Any]]:
    """Link accounts by shared IPs and devices, then score each linked group."""
    detector = AbuseClusterDetector()
    graph = detector.build_graph(events)
    clusters = [c for c in detector.detect_clusters(graph) if len(c) > 1]
    return (detector.score_clusters if size_based else detector.score_rings)(graph, clusters)


def ring_scores(rings: list[dict[str, Any]]) -> dict[str, float]:
    """Give each account the score of its group. Unlinked accounts are absent."""
    return {uid: ring["risk_score"] for ring in rings for uid in ring["members"]}


def score_world(world: World, account: AnomalyDetectionPipeline,
                account_device: AnomalyDetectionPipeline) -> pd.DataFrame:
    """Labels plus one score column per method. -1 means never flagged."""
    out = world.labels.set_index("user_id")
    out["account_only"] = account.predict(world.events).set_index("user_id")["risk_score"]
    out["account_device"] = account_device.predict(world.events).set_index("user_id")["risk_score"]
    out["ring_size"] = pd.Series(ring_scores(find_rings(world.events, size_based=True)), dtype=float)
    out["ring"] = pd.Series(ring_scores(find_rings(world.events)), dtype=float)
    return out.fillna({"ring": -1.0, "ring_size": -1.0}).reset_index().assign(seed=world.seed)


def _score_seeds(config_path: str | Path, seeds: tuple[int, ...]) -> pd.DataFrame:
    account = fit_account_model(config_path)
    account_device = fit_account_model(config_path, cross_account=True)
    return pd.concat([score_world(simulate(s), account, account_device) for s in seeds])


def score_seeds(seeds: tuple[int, ...], config_path: str | Path, workers: int | None = None) -> pd.DataFrame:
    """Score many seeds in parallel. The result does not depend on ``workers``."""
    workers = workers or min(6, os.cpu_count() or 1, len(seeds))
    if workers == 1:
        return _score_seeds(config_path, seeds).reset_index(drop=True)
    chunks = [seeds[i::workers] for i in range(workers)]
    with ProcessPoolExecutor(workers) as pool:
        parts = list(pool.map(partial(_score_seeds, config_path), chunks))
    return pd.concat(parts).sort_values(["seed", "user_id"]).reset_index(drop=True)


def metrics(scores: pd.DataFrame, method: str, threshold: float) -> dict[str, float]:
    """Account-level counts and rates, pooled over every seed in ``scores``."""
    flagged = scores[method] >= threshold
    abuse = scores["is_abuse"]
    tp, fp = int((flagged & abuse).sum()), int((flagged & ~abuse).sum())
    fn, tn = int((~flagged & abuse).sum()), int((~flagged & ~abuse).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "threshold": threshold, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(precision, 4), "recall": round(recall, 4),
        "f1": round(2 * tp / (2 * tp + fp + fn), 4) if tp + fp + fn else 0.0,
        "fpr": round(fp / (fp + tn), 4) if fp + tn else 0.0,
    }


def choose_threshold(dev: pd.DataFrame, method: str) -> int:
    """Best F1 on the development seeds; ties go to the higher threshold."""
    return max(THRESHOLDS, key=lambda t: (metrics(dev, method, t)["f1"], t))


def flagged_by_kind(scores: pd.DataFrame, method: str, threshold: float) -> dict[str, dict[str, int]]:
    """How many accounts of each kind were flagged."""
    flagged = (scores[method] >= threshold).groupby(scores["kind"]).agg(["sum", "count"])
    return {str(kind): {"flagged": int(row["sum"]), "accounts": int(row["count"])}
            for kind, row in flagged.iterrows()}
