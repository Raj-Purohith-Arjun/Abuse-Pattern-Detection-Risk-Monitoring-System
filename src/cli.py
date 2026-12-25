"""Command line: ``abuse-detection demo`` and ``abuse-detection eval``."""

from __future__ import annotations

import argparse
import json
import logging
import os
import platform
import statistics
import time
from pathlib import Path
from typing import Any

from src.evaluation import evaluate as ev
from src.pipeline import run
from src.simulation import simulate

DEFAULT_CONFIG = Path(__file__).resolve().parent.parent / "config" / "config.yaml"
DEMO_SEED = 7


def demo(args: argparse.Namespace) -> dict[str, Any]:
    world = simulate(args.seed)
    truth = world.labels.set_index("user_id")
    n_abuse = int(truth["is_abuse"].sum())
    print(f"Synthetic data, seed {args.seed}: {len(world.events):,} events, {len(truth)} accounts, "
          f"{n_abuse} of them in {truth.loc[truth['is_abuse'], 'group'].nunique()} abuse rings\n")

    model = ev.fit_account_model(args.config)
    result = run(world.events, model, args.config)
    score = result.accounts.set_index("user_id")["risk_score"]

    print(f"Features and anomaly scores: {len(model.feature_cols)} features per account")
    print(f"  mean account score, ring members {score[truth['is_abuse']].mean():.1f}, "
          f"normal accounts {score[~truth['is_abuse']].mean():.1f}\n")

    flagged = [r for r in result.rings if r["risk_score"] >= result.ring_threshold]
    print(f"Ring detection: {len(result.rings)} linked groups, "
          f"{len(flagged)} at or above {result.ring_threshold:g}")
    print(f"  {'group':<9}{'score':>6}{'size':>6}{'devices':>9}{'breadth':>9}{'sync':>7}  truth")
    for ring in flagged:
        kinds = ", ".join(sorted(truth.loc[ring["members"], "group"].unique()))
        verdict = "ABUSE" if truth.loc[ring["members"], "is_abuse"].any() else "false alarm"
        print(f"  ring-{ring['cluster_id']:<4}{ring['risk_score']:>6.1f}{ring['size']:>6}"
              f"{ring['device_share']:>9.2f}{ring['breadth']:>9.2f}{ring['sync']:>7.2f}  {verdict} ({kinds})")
    caught = {u for r in flagged for u in r["members"]}
    print(f"  {sum(truth.loc[u, 'is_abuse'] for u in caught)} of {n_abuse} ring accounts caught, "
          f"{sum(not truth.loc[u, 'is_abuse'] for u in caught)} normal accounts flagged\n")

    print(f"Alerts: {len(result.alerts)} raised (kept local, nothing is sent)")
    for alert in result.alerts[:5]:
        print("  " + json.dumps(alert["details"]))
    if len(result.alerts) > 5:
        print(f"  and {len(result.alerts) - 5} more")

    return {
        "seed": args.seed,
        "events": len(world.events),
        "accounts": [{"id": uid, "kind": row["kind"], "group": row["group"],
                      "account_score": round(float(score[uid]), 1)} for uid, row in truth.iterrows()],
        "groups": result.rings,
        "threshold": result.ring_threshold,
    }


def time_run(config: Path, repeats: int = 5) -> dict[str, Any]:
    """Median wall time of features, scores, rings and alerts on one held-out world."""
    model = ev.fit_account_model(config)
    events = simulate(ev.TEST_SEEDS[0]).events
    seconds = []
    for _ in range(repeats):
        start = time.perf_counter()
        run(events, model, config)
        seconds.append(time.perf_counter() - start)
    median = statistics.median(seconds)
    return {"events": len(events), "seconds": round(median, 3), "events_per_second": round(len(events) / median),
            "repeats": repeats, "machine": f"{platform.system()} {platform.machine()}, one process"}


def evaluate(args: argparse.Namespace) -> dict[str, Any]:
    dev = ev.score_seeds(ev.DEV_SEEDS, args.config, args.workers)
    test = ev.score_seeds(ev.TEST_SEEDS, args.config, args.workers)
    out: dict[str, Any] = {
        "data": "synthetic",
        "seeds": {"train": ev.TRAIN_SEED, "dev": list(ev.DEV_SEEDS), "test": list(ev.TEST_SEEDS)},
        "accounts": len(test), "abusive_accounts": int(test["is_abuse"].sum()), "methods": {},
    }
    print(f"SYNTHETIC DATA. Held-out seeds {ev.TEST_SEEDS[0]}-{ev.TEST_SEEDS[-1]}: {len(test):,} accounts, "
          f"{out['abusive_accounts']} in abuse rings. Thresholds from seeds {ev.DEV_SEEDS[0]}-{ev.DEV_SEEDS[-1]}.\n")
    print(f"{'method':<34}{'cut':>5}{'precision':>11}{'recall':>8}{'F1':>7}{'FPR':>7}")
    for name, label in ev.METHODS.items():
        cut = ev.choose_threshold(dev, name)
        m = ev.metrics(test, name, cut)
        out["methods"][name] = {
            "label": label, "chosen_threshold": cut, "test": m,
            "by_kind": ev.flagged_by_kind(test, name, cut),
            "test_sweep": [ev.metrics(test, name, t) for t in ev.THRESHOLDS],
        }
        print(f"{label:<34}{cut:>5}{m['precision']:>11.1%}{m['recall']:>8.1%}{m['f1']:>7.3f}{m['fpr']:>7.1%}")

    print("\nAccounts flagged, by kind")
    kinds = ["solo", "family", "office", "device_ring", "careful_ring"]
    print(f"{'':<34}" + "".join(f"{k:>14}" for k in kinds))
    for method in out["methods"].values():
        cells = [method["by_kind"][k] for k in kinds]
        print(f"{method['label']:<34}" + "".join(f"{c['flagged']}/{c['accounts']}".rjust(14) for c in cells))

    out["timing"] = t = time_run(args.config)
    print(f"\nTiming: {t['events']:,} events in {t['seconds']} s, {t['events_per_second']:,} events per second "
          f"(median of {t['repeats']}, {t['machine']}; model already fitted)")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="abuse-detection", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, func, text in (("demo", demo, "run the pipeline on one synthetic week"),
                             ("eval", evaluate, "score held-out seeds and time one run")):
        p = commands.add_parser(name, help=text)
        p.set_defaults(func=func)
        p.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
        p.add_argument("--json", type=Path, help="also write the full result to this file")
        if name == "demo":
            p.add_argument("--seed", type=int, default=DEMO_SEED)
        else:
            p.add_argument("--workers", type=int, default=min(6, os.cpu_count() or 1))
    args = parser.parse_args(argv)
    if not args.config.exists():
        parser.error(f"config not found: {args.config} (pass --config)")
    logging.basicConfig(level=logging.ERROR)

    result = args.func(args)
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(result, indent=1) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
