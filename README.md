# Abuse Pattern Detection

Finds abuse rings: groups of accounts that each look normal but share devices, networks and timing.
It scores accounts one by one, links the ones that share infrastructure, scores each linked group, and raises alerts.

**All results here are on synthetic data.** Nothing has been tested on real users.

## Run it

```bash
git clone https://github.com/Raj-Purohith-Arjun/Abuse-Pattern-Detection-Risk-Monitoring-System.git
cd Abuse-Pattern-Detection-Risk-Monitoring-System
docker compose run --rm app          # the demo
docker compose run --rm app eval     # the evaluation
```

Or with Python 3.11+: `pip install -e .`, then `abuse-detection demo` or `abuse-detection eval`.
The demo generates one seeded week of events, runs the whole pipeline and prints the rings it found, its false alarms and the alerts. Alerts stay local.

## Results (synthetic data)

20 held-out seeds, 12,751 accounts, 945 of them in abuse rings. Counts are per account.

| Method | Precision | Recall | F1 | False-positive rate |
|---|---|---|---|---|
| Account-only | 10.1% | 46.5% | 0.166 | 33.1% |
| Account + shared-device count | 39.3% | 38.1% | 0.387 | 4.7% |
| Ring, original size-based score | 19.5% | 39.5% | 0.261 | 13.0% |
| **Ring detection** | **67.5%** | **75.9%** | **0.714** | **2.9%** |

Accounts flagged by ring detection, by kind:

| Rings sharing devices | Rings sharing only IPs | Families | Offices | Everyone else |
|---|---|---|---|---|
| 624 of 634 | 93 of 311 | 325 of 3,195 | 21 of 2,011 | 0 of 6,600 |

- **Protocol:** seed 0 fits the account model, seeds 1-10 choose each threshold (best F1), seeds 101-120 are scored once. The ring score was designed on seeds 1-10 too.
- **Speed:** 17,279 events in 0.111 s, about 155,000 events per second. Median of 5 in-memory runs on an Apple M5 Pro, model already fitted. Not a service benchmark.
- **Full output:** [docs/eval_results.json](docs/eval_results.json), including every threshold.

## How it works

1. **Features** ([`src/features`](src/features)): activity rate, IP entropy, session speed and past enforcement per account.
2. **Account score** ([`anomaly_detection.py`](src/detection/anomaly_detection.py)): isolation forest blended with z-scores, 0-100.
3. **Rings** ([`cluster_detection.py`](src/detection/cluster_detection.py)): accounts that share an IP or device are linked. A group's score is the mean of three signals: pairs sharing a device, how many different things each pair shares, and how close in time they were active.
4. **Alerts** ([`alert_engine.py`](src/alerting/alert_engine.py)): thresholds, deduplication, rate limit and webhook delivery with retries. The demo swaps the webhook for a local list.

The repo also has threshold calibration tools, dashboard specs, and a PostgreSQL schema with analysis queries in [`sql/`](sql). The pipeline does not read from or write to a database. [ARCHITECTURE.md](ARCHITECTURE.md) is a design plan, not a description of what runs.

## Limits

- The same project wrote the synthetic data and the detector, so real results will differ and are likely to be worse.
- Families that share a tablet are the main false alarm. Rings that share only IPs are mostly missed.
- Groups are connected components: public Wi-Fi or a mobile carrier IP would merge strangers into one group. The data does not include that case.
- It runs in batches, in memory, on one machine.

## Tests

```bash
pip install -e . pytest && python -m pytest
```

MIT License.
