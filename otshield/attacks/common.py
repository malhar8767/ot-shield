"""Shared helpers for OT-Shield attack scripts."""

from __future__ import annotations

import socket
import struct
from typing import Iterable

from otshield.config import append_jsonl, get_runtime_paths


def log_attack(attack: str, attacker_ip: str, target_ip: str, start_ts: float, end_ts: float) -> None:
    paths = get_runtime_paths()
    append_jsonl(
        paths["attack_log"],
        {
            "attack": attack,
            "attacker_ip": attacker_ip,
            "target_ip": target_ip,
            "start_ts": start_ts,
            "end_ts": end_ts,
        },
    )


def get_source_ip(target_ip: str, fallback: str = "10.0.0.66") -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((target_ip, 502))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return fallback


def build_mbap_frame(tx_id: int, unit_id: int, pdu: bytes) -> bytes:
    """Build a raw Modbus/TCP ADU (7-byte MBAP header + PDU)."""
    length = 1 + len(pdu)
    return struct.pack(">HHHB", tx_id & 0xFFFF, 0, length, unit_id & 0xFF) + pdu


def send_raw_mbap(sock: socket.socket, tx_id: int, unit_id: int, pdu: bytes) -> bytes:
    frame = build_mbap_frame(tx_id, unit_id, pdu)
    sock.sendall(frame)
    try:
        return sock.recv(512)
    except socket.timeout:
        return b""


def modbus_read_pdu(fc: int, start_addr: int, qty: int) -> bytes:
    return struct.pack(">BHH", fc & 0xFF, start_addr & 0xFFFF, qty & 0xFFFF)


def modbus_write_single_pdu(fc: int, addr: int, val: int) -> bytes:
    return struct.pack(">BHH", fc & 0xFF, addr & 0xFFFF, val & 0xFFFF)


def iter_ranges(max_addr: int = 120, step: int = 10) -> Iterable[tuple[int, int]]:
    for start in range(0, max_addr, step):
        yield start, step
