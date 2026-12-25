"""Tests for the synthetic worlds, ring score, eval protocol and CLI."""

import json
from pathlib import Path

import pandas as pd
import pytest
import yaml

from src import cli
from src.detection.cluster_detection import AbuseClusterDetector
from src.evaluation import evaluate as ev
from src.pipeline import run
from src.simulation import simulate

ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT / "config" / "config.yaml"
SAVED = json.loads((ROOT / "docs" / "eval_results.json").read_text())


@pytest.fixture(scope="module")
def world():
    return simulate(3)


def _events(rows):
    """rows: (user, ip, device, hour)"""
    return pd.DataFrame([
        {"user_id": u, "ip_address": ip, "device_id": d,
         "timestamp": pd.Timestamp("2024-01-01", tz="UTC") + pd.Timedelta(hours=h)}
        for u, ip, d, h in rows
    ])


def _rings(rows):
    detector = AbuseClusterDetector()
    graph = detector.build_graph(_events(rows))
    return detector.score_rings(graph, detector.detect_clusters(graph))


def test_same_seed_same_world(world):
    again = simulate(3)
    pd.testing.assert_frame_equal(world.events, again.events)
    pd.testing.assert_frame_equal(world.labels, again.labels)
    assert not simulate(4).events.equals(world.events)


def test_world_has_every_kind_and_labels_match(world):
    assert set(world.labels["kind"]) == {"solo", "family", "office", "device_ring", "careful_ring"}
    assert set(world.labels["user_id"]) == set(world.events["user_id"])
    assert world.labels["user_id"].is_unique
    abusive_kinds = set(world.labels.loc[world.labels["is_abuse"], "kind"])
    assert abusive_kinds == {"device_ring", "careful_ring"}


def test_families_and_offices_share_an_ip(world):
    for kind in ("family", "office"):
        for _, group in world.labels[world.labels["kind"] == kind].groupby("group"):
            events = world.events[world.events["user_id"].isin(group["user_id"])]
            assert events.groupby("ip_address")["user_id"].nunique().max() >= 2


def test_events_do_not_leak_the_label(world):
    assert "is_abuse" not in world.events and "kind" not in world.events
    ids = world.events["user_id"].str.cat(world.events["session_id"])
    assert not ids.str.contains("ring").any()


def test_one_shared_ip_scores_below_shared_devices():
    family = _rings([("a", "home", "a1", 0), ("b", "home", "b1", 1)])[0]
    ring = _rings([("a", "x", "d", 0), ("b", "x", "d", 1), ("a", "y", "d", 2), ("b", "y", "d", 3)])[0]
    assert family["device_share"] == 0 and family["breadth"] == 0
    assert family["risk_score"] == pytest.approx(33.33)
    assert ring["breadth"] == pytest.approx(2 / 3, abs=1e-3)
    assert ring["risk_score"] > family["risk_score"]


def test_score_rings_ignores_unlinked_accounts():
    assert _rings([("a", "1", "a1", 0), ("b", "2", "b1", 0)]) == []


def test_overlap_uses_only_events_on_the_shared_signal():
    """Other activity by the same accounts must not change how close they look."""
    shared = [("a", "x", "a1", 0), ("b", "x", "b1", 100)]
    noise = [("a", "a-home", "a2", 100), ("b", "b-home", "b2", 0)]
    assert _rings(shared)[0]["sync"] == 0
    assert _rings(shared + noise)[0]["sync"] == 0


def test_metrics_by_hand():
    scores = pd.DataFrame({"is_abuse": [True, True, False, False, False], "m": [90, 10, 80, 20, -1]})
    m = ev.metrics(scores, "m", 50)
    assert (m["tp"], m["fp"], m["fn"], m["tn"]) == (1, 1, 1, 2)
    assert m["precision"] == m["recall"] == m["f1"] == 0.5
    assert m["fpr"] == pytest.approx(1 / 3, abs=1e-4)


def test_unlinked_accounts_are_not_flagged_at_zero():
    scores = pd.DataFrame({"is_abuse": [False], "m": [-1.0]})
    assert ev.metrics(scores, "m", 0)["fp"] == 0


def test_threshold_ties_go_to_the_higher_value():
    scores = pd.DataFrame({"is_abuse": [True, False], "m": [62.0, 10.0]})
    assert ev.choose_threshold(scores, "m") == 60


def test_seeds_never_overlap():
    assert not {ev.TRAIN_SEED, *ev.DEV_SEEDS} & set(ev.TEST_SEEDS)
    assert ev.TRAIN_SEED not in ev.DEV_SEEDS


def test_account_only_model_sees_no_cross_account_feature():
    model = ev.fit_account_model(CONFIG)
    assert not set(ev.CROSS_ACCOUNT_FEATURES) & set(model.feature_cols)


def test_scores_do_not_depend_on_worker_count():
    pd.testing.assert_frame_equal(ev.score_seeds((1, 2), CONFIG, 1), ev.score_seeds((1, 2), CONFIG, 2))


def test_saved_results_reproduce():
    """Rerun the whole protocol and compare it with docs/eval_results.json."""
    dev = ev.score_seeds(ev.DEV_SEEDS, CONFIG)
    test = ev.score_seeds(ev.TEST_SEEDS, CONFIG)
    for name, saved in SAVED["methods"].items():
        cut = ev.choose_threshold(dev, name)
        assert cut == saved["chosen_threshold"]
        # Isolation-forest scores can move in the last digits across platforms.
        for key in ("precision", "recall", "f1", "fpr"):
            assert ev.metrics(test, name, cut)[key] == pytest.approx(saved["test"][key], abs=0.02)


def test_config_threshold_is_the_one_chosen_on_dev_seeds():
    cfg = yaml.safe_load(CONFIG.read_text())
    assert cfg["cluster_detection"]["ring_risk_threshold"] == SAVED["methods"]["ring"]["chosen_threshold"]


def test_pipeline_alerts_for_every_flagged_ring_without_network(world, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)

    def no_network(*args, **kwargs):
        raise AssertionError("the local pipeline must not call the webhook")

    monkeypatch.setattr("src.alerting.alert_engine.requests.post", no_network)
    result = run(world.events, ev.fit_account_model(CONFIG), CONFIG)
    flagged = {f"ring-{r['cluster_id']}" for r in result.rings if r["risk_score"] >= result.ring_threshold}
    alerted = {a["details"]["cluster_id"] for a in result.alerts if a["alert_type"] == "cluster_high_risk"}
    assert flagged and alerted == flagged


def test_demo_command(capsys, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["demo", "--json", "out/demo.json"]) == 0
    text = capsys.readouterr().out
    assert "Synthetic data" in text and "Ring detection" in text and "Alerts:" in text
    saved = json.loads((tmp_path / "out" / "demo.json").read_text())
    assert len(saved["accounts"]) == 640


def test_timing_reports_a_real_run(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    t = cli.time_run(CONFIG, repeats=1)
    assert t["events"] > 0 and t["seconds"] > 0 and t["events_per_second"] > 0
