"""Automated Mininet data collection: produces 3 separate labelled PCAP runs."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

from otshield.config import REPO_ROOT, get_runtime_paths, load_config
from otshield.testbed.topology import build_and_start_topology
from scripts.run_testbed import start_plant_processes, stop_plant_processes


def _reset_plc(paths: dict[str, Path]) -> None:
    (paths["dir"] / "reset_plc.flag").write_text("reset", encoding="utf-8")
    time.sleep(0.5)


def run_collection(fast: bool = False) -> None:
    if os.geteuid() != 0:
        print("Run with sudo.")
        raise SystemExit(1)

    cfg = load_config()
    paths = get_runtime_paths()
    paths["dir"].mkdir(parents=True, exist_ok=True)
    # Clear stale attack log so labels match these fresh captures
    if paths["attack_log"].exists():
        paths["attack_log"].unlink()

    out_dir = REPO_ROOT / "data" / "raw" / "testbed"
    out_dir.mkdir(parents=True, exist_ok=True)

    # Timings (full ~40 min across 3 runs vs --fast ~4 min smoke test)
    initial_benign = 60.0 if fast else 360.0
    gap_benign = 15.0 if fast else 50.0
    attack_dur = 15.0 if fast else 30.0

    net, topo = build_and_start_topology(cfg)
    mirror_iface = topo["mirror_iface"]
    plc_ip = cfg["network"]["hosts"]["plc1"]["ip"]
    py = sys.executable

    try:
        start_plant_processes(net, cfg, with_scrubber=False)
        attacker = net.get("attacker")

        for run_idx in (1, 2, 3, 4):  # run1+run2 train, run4 val, run3 test
            pcap_path = out_dir / f"run{run_idx}.pcap"
            print(f"\n=== Starting capture run{run_idx} -> {pcap_path} ===")
            tcpdump = subprocess.Popen(
                ["tcpdump", "-i", mirror_iface, "-w", str(pcap_path), "-U", "tcp", "port", "502"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            time.sleep(1.0)

            try:
                benign_wait = initial_benign if run_idx == 1 else 3 * gap_benign
                print(f"[run{run_idx}] Benign baseline ({benign_wait:.0f}s)...")
                time.sleep(benign_wait)

                for atk_name, mod_name in (
                    ("recon", "otshield.attacks.recon"),
                    ("unauthorized_write", "otshield.attacks.write"),
                    ("flood_dos", "otshield.attacks.flood"),
                ):
                    print(f"[run{run_idx}] Launching {atk_name} ({attack_dur:.0f}s)...")
                    attacker.cmd(
                        f"PYTHONPATH={REPO_ROOT} {py} -m {mod_name} --target {plc_ip} --duration {attack_dur}"
                    )
                    if atk_name == "unauthorized_write":
                        _reset_plc(paths)
                    print(f"[run{run_idx}] Benign gap ({gap_benign:.0f}s)...")
                    time.sleep(gap_benign)
            finally:
                tcpdump.terminate()
                tcpdump.wait(timeout=5)
                print(f"=== Saved {pcap_path} ({pcap_path.stat().st_size} bytes) ===")
    finally:
        if paths["attack_log"].exists():
            # Keep ground-truth labels next to the captures (/tmp is wiped on reboot)
            (out_dir / "attack_log.jsonl").write_bytes(paths["attack_log"].read_bytes())
        stop_plant_processes(net)
        net.stop()
        subprocess.run(["mn", "-c"], check=False)


def main() -> None:
    parser = argparse.ArgumentParser(description="Collect labelled Modbus/TCP PCAP runs")
    parser.add_argument("--fast", action="store_true", help="Short timings (~4 min) for smoke testing")
    args = parser.parse_args()
    run_collection(fast=args.fast)


if __name__ == "__main__":
    main()
