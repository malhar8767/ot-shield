"""Ground-truth packet labeling for testbed captures and Coimbra ICS PCAPs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def load_attack_log(log_path: str | Path) -> list[dict[str, Any]]:
    path = Path(log_path)
    if not path.exists():
        return []
    entries: list[dict[str, Any]] = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            entries.append(json.loads(line))
    return entries


def label_testbed_adus(
    adus: list[dict[str, Any]],
    attack_entries: list[dict[str, Any]],
    pad_sec: float = 0.5,
) -> list[str]:
    """Label each ADU from attack_log.jsonl using (time window + attacker IP)."""
    labels: list[str] = []
    for adu in adus:
        ts = adu["ts"]
        src = adu["src_ip"]
        dst = adu["dst_ip"]
        assigned = "benign"
        for entry in attack_entries:
            atk_ip = entry.get("attacker_ip")
            if (src == atk_ip or dst == atk_ip) and (
                entry["start_ts"] - pad_sec <= ts <= entry["end_ts"] + pad_sec
            ):
                assigned = entry["attack"]
                break
        labels.append(assigned)
    return labels


def label_for_coimbra_path(pcap_path: str | Path) -> str | None:
    """Map Coimbra ICS PCAP folder/file name to an OT-Shield class, or None to skip."""
    parts = [p.lower() for p in Path(pcap_path).parts]
    joined = "/".join(parts)
    if "modbusqueryflooding" in joined or "flood" in joined:
        return "flood_dos"
    if "clean" in joined or "normal" in joined:
        return "benign"
    return None


# Coimbra ICS_PCAPS (Frazao et al.): the flooding host is 172.27.224.80; the legitimate
# client keeps polling the PLC (172.27.224.250) during the capture, so label per conversation.
COIMBRA_ATTACKER_IPS = {"172.27.224.80"}


def label_coimbra_adus(adus: list[dict[str, Any]], pcap_path: str | Path) -> list[str]:
    file_label = label_for_coimbra_path(pcap_path)
    if file_label is None or file_label == "benign":
        return ["benign"] * len(adus)
    return [
        file_label if (a["src_ip"] in COIMBRA_ATTACKER_IPS or a["dst_ip"] in COIMBRA_ATTACKER_IPS) else "benign"
        for a in adus
    ]
