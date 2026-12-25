"""
pipeline.py
===========
One pass from raw events to alerts: features, account anomaly scores, ring
detection, alerts. Used by the demo and by the eval's timing.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pandas as pd

from src.alerting.alert_engine import AlertEngine
from src.detection.anomaly_detection import AnomalyDetectionPipeline
from src.evaluation.evaluate import find_rings


class LocalAlertEngine(AlertEngine):
    """Alert engine that keeps alerts in memory instead of calling a webhook.

    Thresholds, deduplication and rate limiting are the real ones.
    """

    def __init__(self, config_path: str | Path) -> None:
        super().__init__(config_path)
        self.cluster_threshold = float(self.cfg["cluster_detection"]["ring_risk_threshold"])
        self.delivered: list[dict[str, Any]] = []

    def _send_webhook(self, payload: dict[str, Any]) -> bool:
        self.delivered.append(payload)
        return True


@dataclass
class Result:
    accounts: pd.DataFrame
    rings: list[dict[str, Any]]
    alerts: list[dict[str, Any]]
    ring_threshold: float


def run(events: pd.DataFrame, model: AnomalyDetectionPipeline, config_path: str | Path) -> Result:
    """Score one batch of events and raise alerts."""
    engine = LocalAlertEngine(config_path)
    accounts = model.predict(events)
    rings = find_rings(events)
    for ring in rings:
        # Percent, so the engine never mistakes a tiny score for a 0-1 one.
        if ring["risk_score"] > 1:
            engine.check_cluster_threshold(f"ring-{ring['cluster_id']}", ring["risk_score"])
    for row in accounts.itertuples():
        engine.check_risk_threshold(row.user_id, float(row.risk_score))
    return Result(accounts, rings, engine.delivered, engine.cluster_threshold)
