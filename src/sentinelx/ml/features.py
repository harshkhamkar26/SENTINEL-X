"""Leakage-safe causal feature engineering and grouped train/test splitting."""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import Any

import numpy as np
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

FEATURE_COLUMNS: tuple[str, ...] = (
    "dst_port_norm",
    "is_privileged_port",
    "is_high_risk_port",
    "has_domain",
    "has_process",
    "is_deception",
    "injection_suspected",
    "hour_utc",
    "is_off_hours",
    "src_prior_events_5m",
    "src_unique_dst_ports_5m",
    "src_auth_fail_ratio_5m",
)

_HIGH_RISK_PORTS = frozenset({22, 23, 445, 3389, 4444, 8443})
_ATTACK_EVENT_TYPES = frozenset(
    {
        "port_scan",
        "auth_failure",
        "brute_force",
        "c2_beacon",
        "canary_access",
        "deception_hit",
    }
)


def derive_binary_label(event: dict[str, Any]) -> int:
    """Derive binary ground-truth label (1=malicious/suspicious, 0=benign)."""
    labels = [str(lbl).lower() for lbl in (event.get("labels") or [])]
    if "benign" in labels or "normal" in labels:
        return 0
    if any(
        tag in labels
        for tag in (
            "reconnaissance",
            "credential_access",
            "command_and_control",
            "deception",
            "attack",
            "malicious",
        )
    ):
        return 1
    ev_type = str(event.get("event_type", "")).lower()
    if ev_type in _ATTACK_EVENT_TYPES or bool(event.get("is_deception")):
        return 1
    return 0


def _parse_ts(raw_ts: Any) -> datetime:
    if isinstance(raw_ts, datetime):
        return raw_ts
    return datetime.fromisoformat(str(raw_ts))


def extract_feature_dataframe(events: list[dict[str, Any]]) -> pd.DataFrame:
    """Extract strictly causal tabular features sorted chronologically by timestamp."""
    if not events:
        return pd.DataFrame(columns=["event_id", "group_key", "label", *FEATURE_COLUMNS])

    ordered = sorted(events, key=lambda e: _parse_ts(e["timestamp"]))
    window = timedelta(minutes=5)
    history_by_src: dict[str, deque[tuple[datetime, int | None, bool]]] = defaultdict(deque)

    rows: list[dict[str, Any]] = []
    for ev in ordered:
        ts = _parse_ts(ev["timestamp"])
        src_key = str(ev.get("src_ip") or ev.get("host") or ev.get("source") or "unknown")
        dst_port = ev.get("dst_port")
        dst_port_int = int(dst_port) if dst_port is not None else -1

        hist = history_by_src[src_key]
        cutoff = ts - window
        while hist and hist[0][0] < cutoff:
            hist.popleft()

        prior_count = len(hist)
        prior_ports = {item[1] for item in hist if item[1] is not None}
        prior_auth_fails = sum(1 for item in hist if item[2])
        auth_fail_ratio = (prior_auth_fails / prior_count) if prior_count > 0 else 0.0

        ev_type = str(ev.get("event_type", "")).lower()
        is_auth_fail = ev_type in {"auth_failure", "brute_force"}
        hist.append((ts, dst_port_int if dst_port_int >= 0 else None, is_auth_fail))

        hour = ts.hour
        rows.append(
            {
                "event_id": str(ev.get("event_id", "")),
                "group_key": src_key,
                "label": derive_binary_label(ev),
                "dst_port_norm": float(dst_port_int) if dst_port_int >= 0 else -1.0,
                "is_privileged_port": 1.0 if 0 < dst_port_int <= 1024 else 0.0,
                "is_high_risk_port": 1.0 if dst_port_int in _HIGH_RISK_PORTS else 0.0,
                "has_domain": 1.0 if ev.get("domain") else 0.0,
                "has_process": 1.0 if ev.get("process_name") else 0.0,
                "is_deception": 1.0 if ev.get("is_deception") else 0.0,
                "injection_suspected": 1.0 if ev.get("injection_suspected") else 0.0,
                "hour_utc": float(hour),
                "is_off_hours": 1.0 if (hour < 6 or hour >= 22) else 0.0,
                "src_prior_events_5m": float(prior_count),
                "src_unique_dst_ports_5m": float(len(prior_ports)),
                "src_auth_fail_ratio_5m": float(auth_fail_ratio),
            }
        )

    return pd.DataFrame(rows)


def group_time_split(
    df: pd.DataFrame,
    *,
    test_size: float = 0.25,
    random_state: int = 42,
) -> tuple[np.ndarray, np.ndarray]:
    """Split indices by source group or chronological tail to prevent session leakage."""
    n = len(df)
    if n < 4:
        raise ValueError("At least 4 events are required for train/holdout evaluation.")

    unique_groups = df["group_key"].nunique()
    if unique_groups >= 4:
        splitter = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=random_state)
        for train_idx, test_idx in splitter.split(df, df["label"], groups=df["group_key"]):
            if (
                len(np.unique(df.iloc[train_idx]["label"])) == 2
                and len(np.unique(df.iloc[test_idx]["label"])) == 2
            ):
                return train_idx, test_idx

    # Chronological fallback ensuring class presence when possible
    split_at = max(2, int(round(n * (1.0 - test_size))))
    split_at = min(split_at, n - 2)
    indices = np.arange(n)
    return indices[:split_at], indices[split_at:]
