"""Legitimate HMI and Engineering Workstation Modbus/TCP client."""

from __future__ import annotations

import argparse
import logging
import random
import time

from otshield.config import atomic_write_json, get_runtime_paths

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(levelname)s: %(message)s")


def _call_modbus(fn, address: int, count: int | None = None, value: int | None = None, unit_id: int = 1):
    """Call pymodbus client methods across 3.x keyword variations (slave= vs device_id=)."""
    kwargs = {}
    if count is not None:
        kwargs["count"] = count
    if value is not None:
        kwargs["value"] = value
    try:
        return fn(address, slave=unit_id, **kwargs)
    except TypeError:
        try:
            return fn(address, device_id=unit_id, **kwargs)
        except TypeError:
            return fn(address, **kwargs)


def run_client(role: str, plc_ip: str, port: int, unit_id: int) -> None:
    from pymodbus.client import ModbusTcpClient  # type: ignore

    log = logging.getLogger(role)
    paths = get_runtime_paths()
    paths["dir"].mkdir(parents=True, exist_ok=True)

    write_interval = (60.0, 120.0) if role == "hmi" else (180.0, 300.0)
    next_write = time.monotonic() + random.uniform(*write_interval)

    polls_total = 0
    polls_failed = 0
    last_stats_write = 0.0

    restore_flag = paths["dir"] / "hmi_restore.flag"
    good_low, good_high = 30, 70  # last-known-good setpoints commanded by this operator

    client = ModbusTcpClient(plc_ip, port=port, timeout=1.5)
    log.info("Starting %s polling %s:%d every 500 ms", role, plc_ip, port)

    while True:
        t0 = time.monotonic()
        if not client.connected:
            client.connect()

        poll_ok = True
        try:
            r_co = _call_modbus(client.read_coils, 0, count=2, unit_id=unit_id)
            r_hr = _call_modbus(client.read_holding_registers, 0, count=2, unit_id=unit_id)
            r_ir = _call_modbus(client.read_input_registers, 0, count=2, unit_id=unit_id)
            if r_co.isError() or r_hr.isError() or r_ir.isError():
                poll_ok = False
        except Exception as exc:
            poll_ok = False
            log.debug("Poll failed: %s", exc)
            try:
                client.close()
            except Exception:
                pass

        polls_total += 1
        if not poll_ok:
            polls_failed += 1

        if role == "hmi" and restore_flag.exists():
            try:
                restore_flag.unlink()
            except OSError:
                pass
            try:
                if not client.connected:
                    client.connect()
                _call_modbus(client.write_coil, 1, value=False, unit_id=unit_id)  # manual_mode off
                _call_modbus(client.write_coil, 0, value=False, unit_id=unit_id)  # pump off (auto takes over)
                _call_modbus(client.write_register, 0, value=good_low, unit_id=unit_id)
                _call_modbus(client.write_register, 1, value=good_high, unit_id=unit_id)
                log.warning("OT-Shield restore: auto mode, setpoints (%d, %d)", good_low, good_high)
            except Exception as exc:
                log.warning("Restore failed: %s", exc)

        now_mono = time.monotonic()
        if now_mono >= next_write:
            next_write = now_mono + random.uniform(*write_interval)
            new_low = random.randint(20, 40)
            new_high = random.randint(60, 80)
            try:
                if not client.connected:
                    client.connect()
                _call_modbus(client.write_register, 0, value=new_low, unit_id=unit_id)
                _call_modbus(client.write_register, 1, value=new_high, unit_id=unit_id)
                good_low, good_high = new_low, new_high
                log.info("Legit setpoint write: low_sp=%d, high_sp=%d", new_low, new_high)
            except Exception as exc:
                log.warning("Setpoint write failed: %s", exc)

        if role == "hmi" and (now_mono - last_stats_write >= 1.0):
            last_stats_write = now_mono
            atomic_write_json(
                paths["hmi_stats"],
                {
                    "ts": time.time(),
                    "polls_total": polls_total,
                    "polls_failed": polls_failed,
                    "fail_pct": round(100.0 * polls_failed / max(1, polls_total), 2),
                },
            )

        elapsed = time.monotonic() - t0
        time.sleep(max(0.05, 0.5 - elapsed))


def main() -> None:
    parser = argparse.ArgumentParser(description="OT-Shield HMI / Engineering Workstation client")
    parser.add_argument("--role", choices=["hmi", "eng_ws"], default="hmi")
    parser.add_argument("--plc-ip", default="10.0.0.20")
    parser.add_argument("--port", type=int, default=502)
    parser.add_argument("--unit-id", type=int, default=1)
    args = parser.parse_args()
    run_client(args.role, args.plc_ip, args.port, args.unit_id)


if __name__ == "__main__":
    main()
