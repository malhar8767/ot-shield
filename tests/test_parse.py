"""Tests for Modbus/TCP multi-ADU MBAP parsing and byte zeroing."""

from __future__ import annotations

import struct
import unittest

from otshield.data.parse import parse_modbus_payload


def _make_mbap(tx_id: int, unit_id: int, pdu: bytes) -> bytes:
    return struct.pack(">HHHB", tx_id, 0, 1 + len(pdu), unit_id) + pdu


class TestModbusParser(unittest.TestCase):
    def test_two_adus_in_single_tcp_segment(self) -> None:
        # FC 3: Read Holding Registers (addr=0, qty=2)
        adu1 = _make_mbap(0x1234, 1, struct.pack(">BHH", 3, 0, 2))
        # FC 6: Write Single Register (addr=1, val=100)
        adu2 = _make_mbap(0xABCD, 1, struct.pack(">BHH", 6, 1, 100))
        payload = adu1 + adu2

        adus = parse_modbus_payload(
            payload,
            ts=1000.0,
            src_ip="10.0.0.10",
            dst_ip="10.0.0.20",
            src_port=45000,
            dst_port=502,
            tcp_flags_int=0x18,  # PSH+ACK
        )
        self.assertEqual(len(adus), 2)
        self.assertEqual(adus[0]["fc"], 3)
        self.assertEqual(adus[0]["start_addr"], 0)
        self.assertEqual(adus[0]["value_qty"], 2)
        self.assertEqual(adus[1]["fc"], 6)
        self.assertEqual(adus[1]["start_addr"], 1)
        self.assertEqual(adus[1]["value_qty"], 100)
        # Non-negotiable rule: transaction ID bytes 0-1 must be zeroed
        for adu in adus:
            self.assertEqual(int(adu["raw_bytes"][0]), 0)
            self.assertEqual(int(adu["raw_bytes"][1]), 0)
            self.assertEqual(adu["direction"], 0)
            self.assertEqual(adu["tcp_flags"]["PSH"], 1)

    def test_scapy_packet_if_installed(self) -> None:
        try:
            from scapy.layers.inet import IP, TCP  # type: ignore
            from scapy.packet import Raw  # type: ignore
        except ImportError:
            self.skipTest("scapy not installed in this environment")

        adu1 = _make_mbap(0x0001, 1, struct.pack(">BHH", 3, 0, 2))
        adu2 = _make_mbap(0x0002, 1, struct.pack(">BHH", 6, 1, 70))
        pkt = IP(src="10.0.0.10", dst="10.0.0.20") / TCP(sport=51234, dport=502, flags="PA") / Raw(load=adu1 + adu2)

        adus = parse_modbus_payload(
            bytes(pkt[TCP].payload),
            ts=float(pkt.time),
            src_ip=pkt[IP].src,
            dst_ip=pkt[IP].dst,
            src_port=int(pkt[TCP].sport),
            dst_port=int(pkt[TCP].dport),
            tcp_flags_int=int(pkt[TCP].flags),
        )
        self.assertEqual([a["fc"] for a in adus], [3, 6])
        self.assertEqual(int(adus[0]["raw_bytes"][0]), 0)
        self.assertEqual(int(adus[1]["raw_bytes"][1]), 0)


if __name__ == "__main__":
    unittest.main()
