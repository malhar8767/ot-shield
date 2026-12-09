"""Launch the OT-Shield Mininet testbed, PLC, HMI, eng_ws, and optional scrubber."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time

from otshield.config import REPO_ROOT, get_runtime_paths, load_config
from otshield.testbed.topology import build_and_start_topology


def start_plant_processes(net, cfg: dict, with_scrubber: bool = True) -> None:
    paths = get_runtime_paths()
    paths["dir"].mkdir(parents=True, exist_ok=True)
    py = sys.executable
    plc_ip = cfg["network"]["hosts"]["plc1"]["ip"]

    plc1 = net.get("plc1")
    hmi = net.get("hmi")
    eng_ws = net.get("eng_ws")
    scrubber = net.get("scrubber")

    env_prefix = f"PYTHONPATH={REPO_ROOT}"
    plc1.cmd(f"{env_prefix} {py} -m otshield.testbed.plc_tank > {paths['dir']}/plc.log 2>&1 &")
    time.sleep(1.5)

    if with_scrubber:
        scrubber.cmd(f"{env_prefix} {py} -m otshield.scrubber.proxy > {paths['dir']}/scrubber.log 2>&1 &")
        time.sleep(0.5)

    hmi.cmd(f"{env_prefix} {py} -m otshield.testbed.hmi --role hmi --plc-ip {plc_ip} > {paths['dir']}/hmi.log 2>&1 &")
    eng_ws.cmd(f"{env_prefix} {py} -m otshield.testbed.hmi --role eng_ws --plc-ip {plc_ip} > {paths['dir']}/eng_ws.log 2>&1 &")
    print(f"[OT-Shield] Plant processes started. Logs in {paths['dir']}/*.log")


def stop_plant_processes(net) -> None:
    for name in ("plc1", "hmi", "eng_ws", "scrubber", "attacker"):
        try:
            host = net.get(name)
            host.cmd("pkill -f 'otshield\\.' || true")
        except Exception:
            pass


def main() -> None:
    parser = argparse.ArgumentParser(description="Run OT-Shield Mininet testbed")
    parser.add_argument("--no-cli", action="store_true", help="Do not open Mininet CLI (wait until Ctrl+C)")
    parser.add_argument("--no-scrubber", action="store_true", help="Do not start scrubber proxy on scrubber host")
    args = parser.parse_args()

    if os.geteuid() != 0:
        print("Run with sudo (Mininet requires root).")
        raise SystemExit(1)

    from mininet.cli import CLI  # type: ignore

    cfg = load_config()
    net, _ = build_and_start_topology(cfg)
    try:
        start_plant_processes(net, cfg, with_scrubber=not args.no_scrubber)
        if args.no_cli:
            print("[OT-Shield] Testbed running (--no-cli). Press Ctrl+C to stop.")
            while True:
                time.sleep(1.0)
        else:
            CLI(net)
    except KeyboardInterrupt:
        pass
    finally:
        print("[OT-Shield] Stopping testbed and cleaning up...")
        stop_plant_processes(net)
        net.stop()
        subprocess.run(["mn", "-c"], check=False)


if __name__ == "__main__":
    main()
