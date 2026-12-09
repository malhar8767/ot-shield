"""Verify installed Python dependencies and pymodbus 3.x API symbols."""

from __future__ import annotations

import importlib
import sys


def check_pkg(name: str) -> str:
    try:
        mod = importlib.import_module(name)
        return getattr(mod, "__version__", "installed (no __version__)")
    except Exception as exc:
        return f"MISSING ({exc})"


def probe_pymodbus() -> dict[str, object]:
    info: dict[str, object] = {}
    try:
        import pymodbus  # noqa: F401
        info["pymodbus_version"] = getattr(pymodbus, "__version__", "unknown")
    except Exception as exc:
        info["error"] = str(exc)
        return info

    # Probe server & datastore symbols across pymodbus 3.x minor versions
    candidates = [
        ("pymodbus.server", "StartAsyncTcpServer"),
        ("pymodbus.datastore", "ModbusServerContext"),
        ("pymodbus.datastore", "ModbusSlaveContext"),
        ("pymodbus.datastore", "ModbusDeviceContext"),
        ("pymodbus.datastore", "ModbusSequentialDataBlock"),
        ("pymodbus.client", "AsyncModbusTcpClient"),
        ("pymodbus.client", "ModbusTcpClient"),
    ]
    available: dict[str, bool] = {}
    for mod_name, sym in candidates:
        try:
            mod = importlib.import_module(mod_name)
            available[f"{mod_name}.{sym}"] = hasattr(mod, sym)
        except Exception:
            available[f"{mod_name}.{sym}"] = False
    info["symbols"] = available
    return info


def main() -> int:
    print(f"Python: {sys.version.split()[0]}")
    for pkg in ("pymodbus", "torch", "scapy", "dpkt", "pandas", "pyarrow", "sklearn", "streamlit", "yaml"):
        print(f"  {pkg:12s}: {check_pkg(pkg)}")

    print("\npymodbus 3.x API probe:")
    pm = probe_pymodbus()
    for k, v in pm.items():
        if isinstance(v, dict):
            for sk, sv in v.items():
                print(f"  {sk}: {'YES' if sv else 'no'}")
        else:
            print(f"  {k}: {v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
