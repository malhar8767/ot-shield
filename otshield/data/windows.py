"""Conversation grouping, sliding-window tensor construction, and RF stats."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

import numpy as np

from otshield.config import CLASS_TO_ID

COMMON_FCS = [1, 2, 3, 4, 5, 6, 15, 16, 22, 23]
WRITE_FCS = {5, 6, 15, 16, 22, 23}
READ_FCS = {1, 2, 3, 4}


def conversation_key(adu: dict[str, Any], plc_port: int = 502) -> tuple[str, str] | None:
    """Return canonical (client_ip, server_ip) conversation pair."""
    if adu["dst_port"] == plc_port:
        return (adu["src_ip"], adu["dst_ip"])
    if adu["src_port"] == plc_port:
        return (adu["dst_ip"], adu["src_ip"])
    return None


def adu_numeric_vector(adu: dict[str, Any], iat_ms: float) -> np.ndarray:
    """Build 8-dim leak-free numeric feature vector for one ADU."""
    flags = adu["tcp_flags"]
    return np.array(
        [
            float(adu["direction"]),
            float(np.log1p(max(0.0, iat_ms))),
            float(adu["payload_len"]) / 260.0,
            float(adu["is_exception"]),
            float(flags.get("SYN", 0)),
            float(flags.get("FIN", 0)),
            float(flags.get("RST", 0)),
            float(flags.get("PSH", 0)),
        ],
        dtype=np.float32,
    )


def extract_window_stats(
    win_bytes: np.ndarray,
    win_num: np.ndarray,
    win_fcs: np.ndarray,
    win_units: np.ndarray | None = None,
) -> np.ndarray:
    """Compute fixed-length tabular statistics for the RandomForest baseline."""
    feats: list[float] = []
    # Summary stats across the 8 numeric features (8 * 4 = 32)
    feats.extend(win_num.mean(axis=0).tolist())
    feats.extend(win_num.std(axis=0).tolist())
    feats.extend(win_num.min(axis=0).tolist())
    feats.extend(win_num.max(axis=0).tolist())

    n_pkts = float(len(win_fcs))
    fc_list = win_fcs.tolist()
    write_rate = sum(1 for fc in fc_list if fc in WRITE_FCS) / n_pkts
    read_rate = sum(1 for fc in fc_list if fc in READ_FCS) / n_pkts
    odd_rate = sum(1 for fc in fc_list if fc not in COMMON_FCS) / n_pkts
    unique_fcs = float(len(set(fc_list)))
    unique_units = float(len(set(win_units.tolist()))) if win_units is not None else 1.0
    exc_rate = float(win_num[:, 3].mean())

    feats.extend([write_rate, read_rate, odd_rate, unique_fcs, unique_units, exc_rate])

    # Normalized histogram of common function codes + "other" (11 dims)
    fc_counts = Counter(fc_list)
    for fc in COMMON_FCS:
        feats.append(fc_counts.get(fc, 0) / n_pkts)
    feats.append(odd_rate)

    # Payload byte stats excluding zeroed tx_id bytes 0..1 (2 dims)
    payload_slice = win_bytes[:, 2:].astype(np.float32)
    feats.append(float(payload_slice.mean()))
    feats.append(float(payload_slice.std()))

    return np.array(feats, dtype=np.float32)


def build_single_window(
    adus: list[dict[str, Any]],
    plc_port: int = 502,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """Convert a sequence of N ADUs in one conversation into model inputs + RF stats."""
    n = len(adus)
    raw_len = len(adus[0]["raw_bytes"])
    win_bytes = np.zeros((n, raw_len), dtype=np.uint8)
    win_num = np.zeros((n, 8), dtype=np.float32)
    win_fcs = np.zeros((n,), dtype=np.int32)
    win_units = np.zeros((n,), dtype=np.int32)

    prev_ts: float | None = None
    for i, adu in enumerate(adus):
        iat_ms = 0.0 if prev_ts is None else max(0.0, (adu["ts"] - prev_ts) * 1000.0)
        prev_ts = adu["ts"]
        win_bytes[i] = adu["raw_bytes"]
        win_num[i] = adu_numeric_vector(adu, iat_ms)
        win_fcs[i] = int(adu["fc"])
        win_units[i] = int(adu.get("unit_id", 1))

    stats = extract_window_stats(win_bytes, win_num, win_fcs, win_units)
    return win_bytes, win_num, win_fcs, stats


def build_windows(
    adus: list[dict[str, Any]],
    labels: list[str],
    *,
    window_size: int = 32,
    stride: int = 8,
    malicious_ratio: float = 0.25,
    plc_port: int = 502,
) -> dict[str, np.ndarray]:
    """Group ADUs by (client, server), sort by time, and slice overlapping windows."""
    convs: dict[tuple[str, str], list[tuple[dict[str, Any], str]]] = defaultdict(list)
    for adu, lbl in zip(adus, labels):
        key = conversation_key(adu, plc_port=plc_port)
        if key is not None:
            convs[key].append((adu, lbl))

    x_bytes_list: list[np.ndarray] = []
    x_num_list: list[np.ndarray] = []
    x_fc_list: list[np.ndarray] = []
    x_stats_list: list[np.ndarray] = []
    y_list: list[int] = []

    for _key, items in convs.items():
        items.sort(key=lambda pair: pair[0]["ts"])
        if len(items) < window_size:
            continue
        for start in range(0, len(items) - window_size + 1, stride):
            chunk = items[start : start + window_size]
            chunk_adus = [p[0] for p in chunk]
            chunk_lbls = [p[1] for p in chunk]

            mal_lbls = [l for l in chunk_lbls if l != "benign"]
            if len(mal_lbls) / float(window_size) >= malicious_ratio:
                win_label_str = Counter(mal_lbls).most_common(1)[0][0]
            else:
                win_label_str = "benign"

            wb, wn, wf, ws = build_single_window(chunk_adus, plc_port=plc_port)
            x_bytes_list.append(wb)
            x_num_list.append(wn)
            x_fc_list.append(wf)
            x_stats_list.append(ws)
            y_list.append(CLASS_TO_ID[win_label_str])

    if not y_list:
        return {
            "X_bytes": np.zeros((0, window_size, 64), dtype=np.uint8),
            "X_num": np.zeros((0, window_size, 8), dtype=np.float32),
            "X_fc": np.zeros((0, window_size), dtype=np.int32),
            "X_stats": np.zeros((0, 51), dtype=np.float32),
            "y": np.zeros((0,), dtype=np.int64),
        }

    return {
        "X_bytes": np.stack(x_bytes_list),
        "X_num": np.stack(x_num_list),
        "X_fc": np.stack(x_fc_list),
        "X_stats": np.stack(x_stats_list),
        "y": np.array(y_list, dtype=np.int64),
    }
