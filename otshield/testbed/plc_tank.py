"""Simulated Modbus/TCP water-tank PLC (pymodbus 3.x async server)."""

from __future__ import annotations

import argparse
import asyncio
import logging
import time
from pathlib import Path

from otshield.config import atomic_write_json, get_runtime_paths

logging.basicConfig(level=logging.INFO, format="%(asctime)s [PLC] %(levelname)s: %(message)s")
log = logging.getLogger("plc_tank")


def _build_datastore(unit_id: int = 1):
    """Create pymodbus 3.x datastore compatible across minor versions."""
    from pymodbus.datastore import ModbusSequentialDataBlock, ModbusServerContext  # type: ignore

    # Support both ModbusSlaveContext (3.0-3.9) and ModbusDeviceContext (3.10+)
    try:
        from pymodbus.datastore import ModbusDeviceContext as SlaveCtx  # type: ignore
    except ImportError:
        from pymodbus.datastore import ModbusSlaveContext as SlaveCtx  # type: ignore

    store = SlaveCtx(
        di=ModbusSequentialDataBlock(0, [0] * 100),
        co=ModbusSequentialDataBlock(0, [0] * 100),
        hr=ModbusSequentialDataBlock(0, [0] * 100),
        ir=ModbusSequentialDataBlock(0, [0] * 100),
    )
    # Initialize default setpoints using the same context API used by Modbus requests
    store.setValues(1, 0, [0, 0])       # coil0=pump_on, coil1=manual_mode
    store.setValues(3, 0, [30, 70])     # hr0=low_sp, hr1=high_sp
    store.setValues(4, 0, [500, 0])     # ir0=level*10, ir1=alarm

    # Support both `slaves=` and `devices=` keyword across pymodbus 3.x
    try:
        return ModbusServerContext(slaves={unit_id: store}, single=False), store
    except TypeError:
        return ModbusServerContext(devices={unit_id: store}, single=False), store


async def physics_loop(store, unit_id: int, state_path: Path, reset_flag: Path) -> None:
    """Update tank level every 100 ms and write state.json every 200 ms."""
    level = 50.0
    dt = 0.1
    last_state_write = 0.0
    in_overflow = False
    overflow_count = 0

    while True:
        t0 = time.monotonic()

        if reset_flag.exists():
            try:
                reset_flag.unlink()
            except OSError:
                pass
            level = 50.0
            in_overflow = False
            overflow_count = 0
            store.setValues(1, 0, [0, 0])
            store.setValues(3, 0, [30, 70])
            store.setValues(4, 0, [500, 0])
            log.info("PLC state reset to level=50.0, auto mode, setpoints=(30, 70)")

        coils = store.getValues(1, 0, count=2)
        hrs = store.getValues(3, 0, count=2)
        pump_on = int(bool(coils[0]))
        manual_mode = int(bool(coils[1]))
        low_sp = int(hrs[0])
        high_sp = int(hrs[1])

        if not manual_mode:
            if level < low_sp:
                pump_on = 1
            elif level > high_sp:
                pump_on = 0
            store.setValues(1, 0, [pump_on])

        # Plant dynamics: pump adds +6%/s, drain removes -2%/s
        level += (6.0 * pump_on - 2.0) * dt
        level = max(0.0, min(110.0, level))

        alarm = 1 if level > 100.0 else 0
        if alarm and not in_overflow:
            in_overflow = True
            overflow_count += 1
            log.warning("OVERFLOW! Tank level=%.2f%% (count=%d)", level, overflow_count)
        elif not alarm and in_overflow:
            in_overflow = False

        store.setValues(4, 0, [int(round(level * 10)), alarm])

        now = time.time()
        if now - last_state_write >= 0.2:
            last_state_write = now
            atomic_write_json(
                state_path,
                {
                    "ts": now,
                    "level": round(level, 2),
                    "pump_on": bool(pump_on),
                    "manual_mode": bool(manual_mode),
                    "low_sp": low_sp,
                    "high_sp": high_sp,
                    "alarm": bool(alarm),
                    "overflow": bool(alarm),
                    "overflow_count": overflow_count,
                },
            )

        elapsed = time.monotonic() - t0
        await asyncio.sleep(max(0.01, dt - elapsed))


async def run_plc(host: str, port: int, unit_id: int) -> None:
    from pymodbus.server import StartAsyncTcpServer  # type: ignore

    paths = get_runtime_paths()
    paths["dir"].mkdir(parents=True, exist_ok=True)
    reset_flag = paths["dir"] / "reset_plc.flag"

    context, store = _build_datastore(unit_id=unit_id)
    log.info("Starting Modbus/TCP Water-Tank PLC on %s:%d (unit=%d)", host, port, unit_id)

    physics_task = asyncio.create_task(physics_loop(store, unit_id, paths["state"], reset_flag))
    try:
        await StartAsyncTcpServer(context=context, address=(host, port))
    finally:
        physics_task.cancel()


def main() -> None:
    parser = argparse.ArgumentParser(description="OT-Shield simulated water-tank PLC")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=502)
    parser.add_argument("--unit-id", type=int, default=1)
    args = parser.parse_args()
    asyncio.run(run_plc(args.host, args.port, args.unit_id))


if __name__ == "__main__":
    main()
