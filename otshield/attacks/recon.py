"""Modbus/TCP reconnaissance attack: unit ID scan, register sweeps, odd function codes."""

from __future__ import annotations

import argparse
import socket
import struct
import time

from otshield.attacks.common import (
    get_source_ip,
    iter_ranges,
    log_attack,
    modbus_read_pdu,
    send_raw_mbap,
)


def run_recon(target_ip: str, port: int, duration: float, attacker_ip: str | None = None) -> None:
    src_ip = attacker_ip or get_source_ip(target_ip)
    start_ts = time.time()
    deadline = time.monotonic() + duration
    tx_id = 1

    odd_fcs = [0x07, 0x08, 0x0B, 0x0C, 0x11, 0x2B, 0x41, 0x5A]
    print(f"[RECON] Scanning {target_ip}:{port} from {src_ip} for {duration:.1f}s")

    try:
        while time.monotonic() < deadline:
            try:
                sock = socket.create_connection((target_ip, port), timeout=1.0)
                sock.settimeout(0.5)
            except OSError:
                time.sleep(0.2)
                continue

            try:
                # 1. Scan unit IDs 1..10
                for uid in range(1, 11):
                    if time.monotonic() >= deadline:
                        break
                    pdu = modbus_read_pdu(0x03, 0, 4)
                    send_raw_mbap(sock, tx_id, uid, pdu)
                    tx_id += 1
                    time.sleep(0.02)

                # 2. Sweep register ranges across FC 1, 2, 3, 4 on unit 1
                for fc in (1, 2, 3, 4):
                    for addr, qty in iter_ranges(max_addr=100, step=10):
                        if time.monotonic() >= deadline:
                            break
                        send_raw_mbap(sock, tx_id, 1, modbus_read_pdu(fc, addr, qty))
                        tx_id += 1
                        time.sleep(0.015)

                # 3. Probe odd/diagnostic/unsupported function codes
                for fc in odd_fcs:
                    if time.monotonic() >= deadline:
                        break
                    payload = struct.pack(">BHH", fc, 0, 1)
                    send_raw_mbap(sock, tx_id, 1, payload)
                    tx_id += 1
                    time.sleep(0.03)
            except OSError:
                # PLC dropped the connection (e.g. unknown unit ID / bad function code): reconnect, keep scanning
                time.sleep(0.05)
            finally:
                sock.close()
    finally:
        end_ts = time.time()
        log_attack("recon", src_ip, target_ip, start_ts, end_ts)
        print(f"[RECON] Finished ({end_ts - start_ts:.1f}s)")


def main() -> None:
    parser = argparse.ArgumentParser(description="OT-Shield Modbus recon attack")
    parser.add_argument("--target", default="10.0.0.20")
    parser.add_argument("--port", type=int, default=502)
    parser.add_argument("--duration", type=float, default=35.0)
    parser.add_argument("--attacker-ip", default=None)
    args = parser.parse_args()
    run_recon(args.target, args.port, args.duration, args.attacker_ip)


if __name__ == "__main__":
    main()
