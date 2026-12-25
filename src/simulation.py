"""
simulation.py
=============
Seeded synthetic events with ground-truth labels, for the demo and the eval.

Every world mixes five kinds of account:

- ``solo``         normal, own device and own IPs
- ``family``       normal, 3-5 people behind one home IP; some share a tablet
- ``office``       normal, 10-30 people behind one office IP; some use a kiosk
- ``device_ring``  abuse, accounts run from a small pool of shared devices and IPs
- ``careful_ring`` abuse, one device per account, only the IP pool is shared

Activity volume, actions and past enforcement are drawn the same way for
abusive and normal accounts, so an account's own behaviour carries little
signal beyond how tightly its events are packed in time. A careful ring is
meant to be hard: on the network it looks like a family or a small office.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd

START = pd.Timestamp("2024-01-01", tz="UTC")
DAYS = 7
ACTIONS = ["login", "search", "view", "purchase", "logout"]
RING_KINDS = ("device_ring", "careful_ring")


@dataclass
class World:
    """One synthetic week. ``labels`` has user_id, kind, group and is_abuse."""

    seed: int
    events: pd.DataFrame
    labels: pd.DataFrame


def simulate(
    seed: int,
    n_solo: int = 330,
    n_families: int = 40,
    n_offices: int = 5,
    n_device_rings: int = 4,
    n_careful_rings: int = 2,
) -> World:
    """Generate one labelled world. The same seed always gives the same events."""
    rng = np.random.default_rng(seed)
    frames: list[pd.DataFrame] = []
    labels: list[dict] = []
    used_ips: set[str] = set()

    def ip() -> str:
        while True:
            value = "10." + ".".join(str(n) for n in rng.integers(1, 255, 3))
            if value not in used_ips:
                used_ips.add(value)
                return value

    def account(
        kind: str,
        group: str,
        shared_devices: list[str],
        shared_ips: list[str],
        p_shared_ip: float,
        p_shared_device: float,
        active_days: np.ndarray,
    ) -> None:
        uid = f"u{len(labels):04d}"
        own_ips = [ip() for _ in range(rng.integers(1, 4))]
        # Log-normal volume: most accounts are quiet, a few are heavy users.
        n = int(np.clip(rng.lognormal(3.2, 0.5), 6, 150))
        n_sessions = max(1, n // int(rng.integers(5, 11)))
        session = np.sort(rng.integers(0, n_sessions, n))
        day = rng.choice(active_days, n_sessions)
        session_start = day * 86400 + rng.uniform(7, 24, n_sessions) * 3600
        offset = session_start[session] + rng.uniform(0, 25 * 60, n)
        # A session stays on one network and one device.
        on_ip = rng.random(n_sessions) < p_shared_ip
        on_device = rng.random(n_sessions) < p_shared_device
        ips = [rng.choice(shared_ips) if s else rng.choice(own_ips) for s in on_ip]
        devices = [
            rng.choice(shared_devices) if s else f"{uid}-phone"
            for s in on_device
        ]
        frames.append(pd.DataFrame({
            "user_id": uid,
            "ip_address": np.array(ips)[session],
            "device_id": np.array(devices)[session],
            "session_id": [f"{uid}-s{s}" for s in session],
            "action": rng.choice(ACTIONS, n),
            "timestamp": START + pd.to_timedelta(offset.round(3), unit="s"),
            "enforced": (rng.random(n) < 0.02).astype(int),
        }))
        labels.append({"user_id": uid, "kind": kind, "group": group,
                       "is_abuse": kind in RING_KINDS})

    week = np.arange(DAYS)

    for i in range(n_solo):
        account("solo", f"solo-{i}", [], [], 0.0, 0.0, week)

    for i in range(n_families):
        home = [ip()]
        tablet = [f"family{i}-tablet"]
        shares_tablet = rng.random() < 0.3
        for _ in range(rng.integers(3, 6)):
            account("family", f"family-{i}", tablet, home, 0.7,
                    0.2 if shares_tablet else 0.0, week)

    for i in range(n_offices):
        office = [ip()]
        kiosk = [f"office{i}-kiosk"]
        has_kiosk = rng.random() < 0.4
        for _ in range(rng.integers(10, 31)):
            account("office", f"office-{i}", kiosk, office, 0.6,
                    0.1 if has_kiosk else 0.0, week[:5])

    for kind, count in (("device_ring", n_device_rings), ("careful_ring", n_careful_rings)):
        for i in range(count):
            size = rng.integers(4, 13)
            pool_ips = [ip() for _ in range(rng.integers(2, 4))]
            pool_devices = [f"{kind}{i}-dev{k}" for k in range(rng.integers(1, 4))]
            first_day = rng.integers(0, DAYS - 2)
            days = np.arange(first_day, first_day + 3)
            p_device = rng.uniform(0.4, 0.9) if kind == "device_ring" else 0.0
            for _ in range(size):
                account(kind, f"{kind}-{i}", pool_devices, pool_ips,
                        rng.uniform(0.5, 0.9), p_device, days)

    label_df = pd.DataFrame(labels)
    # Shuffle ids so neither order nor name gives the label away.
    ids = label_df["user_id"].to_numpy()
    renamed = dict(zip(ids, rng.permutation(ids)))
    events = pd.concat(frames, ignore_index=True)
    events["user_id"] = events["user_id"].map(renamed)
    events["session_id"] = events["user_id"] + "-" + events["session_id"].str.split("-").str[1]
    phones = {f"{old}-phone": f"{new}-phone" for old, new in renamed.items()}
    events["device_id"] = events["device_id"].replace(phones)
    label_df["user_id"] = label_df["user_id"].map(renamed)

    return World(
        seed=seed,
        events=events.sort_values("timestamp", kind="stable").reset_index(drop=True),
        labels=label_df.sort_values("user_id").reset_index(drop=True),
    )
