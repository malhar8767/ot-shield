"""Testbed smoke test (no defence): plant runs, traffic is mirrored, write attack overflows the tank.

    sudo PYTHONPATH=. .venv/bin/python scripts/smoke_testbed.py
"""

from __future__ import annotations

import os
import subprocess
import sys
import time

from otshield.config import REPO_ROOT, get_runtime_paths, load_config, read_json
from otshield.testbed.topology import build_and_start_topology
from scripts.run_testbed import start_plant_processes, stop_plant_processes


def main() -> None:
    if os.geteuid() != 0:
        raise SystemExit("Run as root.")
    cfg = load_config()
    paths = get_runtime_paths()
    net, topo = build_and_start_topology(cfg)
    try:
        print(net.ping([net.get(h) for h in ("hmi", "plc1", "eng_ws", "scrubber", "attacker")]))
        start_plant_processes(net, cfg, with_scrubber=False)
        cap = subprocess.Popen(
            ["timeout", "10", "tcpdump", "-i", topo["mirror_iface"], "-nn", "-c", "200", "tcp port 502"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
        levels = []
        for _ in range(20):
            time.sleep(0.5)
            levels.append((read_json(paths["state"], {}) or {}).get("level"))
        print("benign levels:", levels)
        out = cap.communicate()[0].splitlines()
        print(f"mirrored Modbus packets in 10 s: {len(out)}; sample: {out[:2]}")
        print("hmi_stats:", read_json(paths["hmi_stats"]))

        (paths["dir"] / "reset_plc.flag").write_text("reset")
        time.sleep(1)
        plc_ip = cfg["network"]["hosts"]["plc1"]["ip"]
        att = net.get("attacker").popen(
            [sys.executable, "-m", "otshield.attacks.write", "--target", plc_ip, "--duration", "18"],
            env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
        )
        mx = 0.0
        while att.poll() is None:
            st = read_json(paths["state"], {}) or {}
            mx = max(mx, st.get("level", 0))
            time.sleep(0.3)
        st = read_json(paths["state"], {}) or {}
        print(f"write attack (no defence): max level={mx:.1f} overflow_count={st.get('overflow_count')}")
        print("RESULT:", "OVERFLOW (expected)" if mx > 100 else "NO OVERFLOW (unexpected)")
    finally:
        stop_plant_processes(net)
        net.stop()
        subprocess.run(["mn", "-c"], capture_output=True)


if __name__ == "__main__":
    main()
