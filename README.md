<div align="center">

# Abuse Pattern Detection

Finds groups of fake accounts that each look normal alone.

[![Website: live](https://img.shields.io/badge/website-live-b5121f)](https://raj-purohith-arjun.github.io/portfolio/abuse-detection/)
[![CI](https://github.com/Raj-Purohith-Arjun/Abuse-Pattern-Detection-Risk-Monitoring-System/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Raj-Purohith-Arjun/Abuse-Pattern-Detection-Risk-Monitoring-System/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab)](setup.py)
[![License: MIT](https://img.shields.io/badge/license-MIT-555555)](LICENSE)

<img src="docs/img/investigation-board.jpg" width="760" alt="A cork board with sixteen illustrated account cards. Red string joins twelve of them into three groups, one for each phone they share. The other four each have their own phone and no string.">

<sub>Illustrative example. The people are made up.</sub>

</div>

## The problem

Twelve accounts each leave a nice review for the same blender.
Read one at a time, every review looks normal.
Side by side, the twelve accounts share just three phones, so they are probably not twelve people.

## Quickstart

```bash
git clone https://github.com/Raj-Purohith-Arjun/Abuse-Pattern-Detection-Risk-Monitoring-System.git
cd Abuse-Pattern-Detection-Risk-Monitoring-System
```

With Docker:

```bash
docker compose run --rm app          # the demo
docker compose run --rm app eval     # the evaluation
```

Or with Python 3.11+:

```bash
pip install -e .
abuse-detection demo
abuse-detection eval
```

The demo makes one week of synthetic events, runs the whole pipeline and prints what it found, mistakes included. Alerts stay local. Shortened output:

```text
Synthetic data, seed 7: 17,242 events, 640 accounts, 47 of them in 6 abuse rings

Ring detection: 51 linked groups, 10 at or above 25
  group     score  size  devices  breadth   sync  truth
  ring-8     67.1     8     1.00     0.55   0.46  ABUSE (device_ring-3)
  ring-29    60.8     4     1.00     0.50   0.32  false alarm (family-9)
  ring-7     55.8     9     0.58     0.51   0.58  ABUSE (device_ring-1)
  ...
  39 of 47 ring accounts caught, 36 normal accounts flagged

Alerts: 10 raised (kept local, nothing is sent)
```

## How it works

```mermaid
flowchart LR
    E[Events] --> F[Account features]
    F --> S[Account score]
    E --> L[Link accounts that<br>share an IP or device]
    L --> R[Score each group]
    S --> A[Alerts]
    R --> A
```

1. **Account features:** activity rate, IP entropy, session speed and past enforcement. [`feature_engineering.py`](src/features/feature_engineering.py)
2. **Account score:** an isolation forest blended with z-scores, from 0 to 100. [`anomaly_detection.py`](src/detection/anomaly_detection.py)
3. **Link accounts:** accounts that share an IP or device join the same group. [`cluster_detection.py`](src/detection/cluster_detection.py)
4. **Score each group:** the mean of three signals: pairs sharing a device, how many different things each pair shares, and how close in time they were active. [`cluster_detection.py`](src/detection/cluster_detection.py)
5. **Alerts:** thresholds, deduplication, a rate limit and webhook delivery with retries. The demo swaps the webhook for a local list. [`alert_engine.py`](src/alerting/alert_engine.py)

[`pipeline.py`](src/pipeline.py) runs all five steps.

## Results on synthetic data

Ring detection caught 717 of the 945 abusive accounts and wrongly flagged 346 of the 11,806 normal ones; nothing has been tested on real users.

| Method | Precision | Recall | F1 | False-positive rate |
|---|---|---|---|---|
| Account-only | 10.1% | 46.5% | 0.166 | 33.1% |
| Account + shared-device count | 39.3% | 38.1% | 0.387 | 4.7% |
| Ring, original size-based score | 19.5% | 39.5% | 0.261 | 13.0% |
| **Ring detection** | **67.5%** | **75.9%** | **0.714** | **2.9%** |

20 held-out seeds, 12,751 accounts, 945 of them in abuse rings. Counts are per account.

Accounts flagged by ring detection, by kind:

| Kind of account | Flagged | Should be flagged? |
|---|---|---|
| Rings sharing devices | 624 of 634 | Yes |
| Rings sharing only IPs | 93 of 311 | Yes |
| Families | 325 of 3,195 | No |
| Offices | 21 of 2,011 | No |
| Everyone else | 0 of 6,600 | No |

<details>
<summary><b>How it was tested</b></summary>

- **Seeds:** seed 0 fits the account model. Seeds 1-10 choose each threshold (best F1). Seeds 101-120 are scored once.
- **Design:** the ring score was designed on seeds 1-10 too.
- **Speed:** 17,279 events in 0.111 s, about 155,000 events per second. Median of 5 in-memory runs on an Apple M5 Pro, model already fitted. Not a service benchmark.
- **Full output:** [`docs/eval_results.json`](docs/eval_results.json), including every threshold.
- **Code:** [`simulation.py`](src/simulation.py) makes the data. [`evaluate.py`](src/evaluation/evaluate.py) scores it.

</details>

## Use it from Python

Run this from the repo folder after `pip install -e .`:

```python
from src.evaluation.evaluate import find_rings
from src.simulation import simulate

events = simulate(seed=7).events  # one made-up week
for group in find_rings(events)[:3]:
    print(group["risk_score"], group["size"], group["members"][:3])
```

```text
67.13 8 ['u0015', 'u0198', 'u0265']
60.8 4 ['u0179', 'u0410', 'u0529']
55.8 9 ['u0085', 'u0129', 'u0152']
```

`find_rings` takes a pandas DataFrame with `user_id`, `ip_address`, `device_id` and `timestamp` columns. The second group here is a family, not a ring.

## Limits

- The same project wrote the synthetic data and the detector, so real results will differ and are likely to be worse.
- Families that share a tablet are the main false alarm. Rings that share only IPs are mostly missed.
- Groups are connected components: public Wi-Fi or a mobile carrier IP would merge strangers into one group. The data does not include that case.
- It runs in batches, in memory, on one machine. It does not read from or write to a database.

<details>
<summary><b>Folder guide</b></summary>

| Path | What is in it |
|---|---|
| [`src/`](src) | The pipeline, the command line and the synthetic data |
| [`src/features/`](src/features) | Account features |
| [`src/detection/`](src/detection) | Account scores, linking and group scores |
| [`src/alerting/`](src/alerting) | Alerts |
| [`src/evaluation/`](src/evaluation) | The held-out evaluation |
| [`src/calibration/`](src/calibration) | Threshold calibration tools |
| [`src/dashboard/`](src/dashboard) | Dashboard specs |
| [`config/`](config) | Settings and thresholds |
| [`sql/`](sql) | PostgreSQL schema and analysis queries, not used by the pipeline |
| [`tests/`](tests) | Tests |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | A design plan, not a description of what runs |

</details>

## Tests

```bash
pip install -e . pytest && python -m pytest
```

## License

[MIT](LICENSE)
