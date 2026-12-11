"""Modbus/TCP ADU parser shared by offline dpkt PCAP reader and live scapy sensor."""

from __future__ import annotations

import socket
import struct
from pathlib import Path
from typing import Any

import numpy as np

RAW_BYTES_LEN = 64
WRITE_OR_READ_ADDR_FCS = {1, 2, 3, 4, 5, 6, 15, 16}


def parse_modbus_payload(
    payload: bytes,
    *,
    ts: float,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    tcp_flags_int: int,
    plc_port: int = 502,
    raw_len: int = RAW_BYTES_LEN,
) -> list[dict[str, Any]]:
    """Split a TCP payload into one or more MBAP ADUs and extract leak-free packet fields."""
    if not payload or (src_port != plc_port and dst_port != plc_port):
        return []

    direction = 0 if dst_port == plc_port else 1
    fin = int(bool(tcp_flags_int & 0x01))
    syn = int(bool(tcp_flags_int & 0x02))
    rst = int(bool(tcp_flags_int & 0x04))
    psh = int(bool(tcp_flags_int & 0x08))

    adus: list[dict[str, Any]] = []
    offset = 0
    total_len = len(payload)

    while offset + 8 <= total_len:
        _tx_id, proto_id, mbap_len, unit_id = struct.unpack_from(">HHHB", payload, offset)
        # MBAP protocol_id must be 0 for Modbus/TCP, length >= 2 (unit_id + at least 1-byte fc)
        if proto_id != 0 or mbap_len < 2 or mbap_len > 260:
            break
        frame_len = 6 + mbap_len
        if offset + frame_len > total_len:
            break

        frame = payload[offset : offset + frame_len]
        pdu = frame[7:]
        raw_fc = pdu[0]
        is_exception = int(bool(raw_fc & 0x80))
        fc = raw_fc & 0x7F

        start_addr = 0
        value_qty = 0
        if direction == 0 and not is_exception and fc in WRITE_OR_READ_ADDR_FCS and len(pdu) >= 5:
            start_addr, value_qty = struct.unpack_from(">HH", pdu, 1)

        raw_arr = np.zeros(raw_len, dtype=np.uint8)
        copy_n = min(len(frame), raw_len)
        raw_arr[:copy_n] = np.frombuffer(frame[:copy_n], dtype=np.uint8)
        # NON-NEGOTIABLE: zero MBAP transaction ID bytes 0-1
        raw_arr[0] = 0
        raw_arr[1] = 0

        adus.append(
            {
                "ts": float(ts),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": int(src_port),
                "dst_port": int(dst_port),
                "direction": direction,
                "unit_id": int(unit_id),
                "payload_len": int(frame_len),
                "fc": int(fc),
                "raw_fc": int(raw_fc),
                "is_exception": is_exception,
                "start_addr": int(start_addr),
                "value_qty": int(value_qty),
                "tcp_flags": {"SYN": syn, "FIN": fin, "RST": rst, "PSH": psh},
                "raw_bytes": raw_arr,
            }
        )
        offset += frame_len

    return adus


def _extract_ip_packet(buf: bytes, linktype: int | None = None):
    import dpkt  # type: ignore

    # Ethernet (DLT_EN10MB = 1)
    if linktype in (None, 1):
        try:
            eth = dpkt.ethernet.Ethernet(buf)
            if isinstance(eth.data, dpkt.ip.IP):
                return eth.data
        except Exception:
            pass

    # Linux cooked capture SLL (DLT_LINUX_SLL = 113)
    if linktype in (None, 113):
        try:
            sll = dpkt.sll.SLL(buf)
            if isinstance(sll.data, dpkt.ip.IP):
                return sll.data
        except Exception:
            pass

    # Fallback: raw IPv4
    try:
        ip = dpkt.ip.IP(buf)
        if getattr(ip, "v", None) == 4:
            return ip
    except Exception:
        pass
    return None


def read_pcap_adus(pcap_path: str | Path, plc_port: int = 502) -> list[dict[str, Any]]:
    """Read a .pcap or .pcapng file using dpkt and return parsed Modbus ADUs."""
    import dpkt  # type: ignore

    path = Path(pcap_path)
    adus: list[dict[str, Any]] = []

    with open(path, "rb") as f:
        magic = f.read(4)
        f.seek(0)
        if magic == b"\x0a\x0d\x0d\x0a":
            reader = dpkt.pcapng.Reader(f)
            linktype = None
        else:
            reader = dpkt.pcap.Reader(f)
            linktype = reader.datalink()

        for ts, buf in reader:
            try:
                ip = _extract_ip_packet(buf, linktype=linktype)
                if ip is None or not isinstance(ip.data, dpkt.tcp.TCP):
                    continue
                tcp = ip.data
                if tcp.sport != plc_port and tcp.dport != plc_port:
                    continue
                payload = bytes(tcp.data)
                if not payload:
                    continue
                src_ip = socket.inet_ntoa(ip.src)
                dst_ip = socket.inet_ntoa(ip.dst)
                adus.extend(
                    parse_modbus_payload(
                        payload,
                        ts=float(ts),
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        src_port=int(tcp.sport),
                        dst_port=int(tcp.dport),
                        tcp_flags_int=int(tcp.flags),
                        plc_port=plc_port,
                    )
                )
            except Exception:
                continue

    return adus
