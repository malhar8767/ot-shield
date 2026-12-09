"""End-to-end experiments: ALERT_ONLY vs BLOCK_HOST vs OTSHIELD.

For each policy: write and flood attacks N times each (+ one benign run under OTSHIELD).
Records time_to_detect, time_to_mitigate, max tank level, overflow, % HMI polls failed,
and false mitigations in the benign run -> reports/e2e.md (mean ± std).

    sudo PYTHONPATH=. .venv/bin/python scripts/e2e.py --runs 3
"""

from __future__ import annotations

import argparse
import math
import os
import subprocess
import sys
import time
from collections import Counter

import numpy as np

from otshield.config import REPO_ROOT, get_runtime_paths, load_config, read_json, read_jsonl
from otshield.mitigate import openflow
from otshield.testbed.topology import build_and_start_topology
from scripts.run_testbed import start_plant_processes, stop_plant_processes

ATTACKS = (("unauthorized_write", "otshield.attacks.write"), ("flood_dos", "otshield.attacks.flood"))
POLICIES = ("ALERT_ONLY", "BLOCK_HOST", "OTSHIELD")


def since(path, t0):
    return [r for r in read_jsonl(path) if float(r.get("ts", 0)) >= t0]


def fmt(vals):
    v = [x for x in vals if x is not None and not math.isnan(x)]
    if not v:
        return "n/a"
    return f"{np.mean(v):.2f} ± {np.std(v):.2f}" + ("" if len(v) == len(vals) else f" ({len(v)}/{len(vals)})")


def reset(paths):
    openflow.release_all()
    (paths["dir"] / "reset_plc.flag").write_text("reset")
    (paths["dir"] / "hmi_restore.flag").unlink(missing_ok=True)
    time.sleep(3.0)


def run_attack(attacker, mod, plc_ip, attack_sec, paths, attacker_ip):
    reset(paths)
    hmi0 = read_json(paths["hmi_stats"], {}) or {}
    t0 = time.time()
    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT)}
    proc = attacker.popen([sys.executable, "-m", mod, "--target", plc_ip, "--duration", str(attack_sec)], env=env)
    max_level = 0.0
    deadline = time.time() + attack_sec + 20
    while proc.poll() is None and time.time() < deadline:
        max_level = max(max_level, float((read_json(paths["state"], {}) or {}).get("level", 0.0)))
        time.sleep(0.2)
    proc.kill()
    for _ in range(10):  # 2 s tail
        max_level = max(max_level, float((read_json(paths["state"], {}) or {}).get("level", 0.0)))
        time.sleep(0.2)
    hmi1 = read_json(paths["hmi_stats"], {}) or {}
    tot = max(1, hmi1.get("polls_total", 0) - hmi0.get("polls_total", 0))
    fail = max(0, hmi1.get("polls_failed", 0) - hmi0.get("polls_failed", 0))
    starts = [r["start_ts"] for r in since(paths["attack_log"], t0)]
    t_start = starts[-1] if starts else t0
    alerts = [a for a in since(paths["alerts"], t0) if a["src"] == attacker_ip]
    mits = [m for m in since(paths["mitigations"], t0) if m["ip"] == attacker_ip and m["action"] in ("TIER2", "TIER3")]
    return {
        "ttd": alerts[0]["ts"] - t_start if alerts else float("nan"),
        "ttm": mits[0]["ts"] - t_start if mits else float("nan"),
        "max_level": max_level,
        "overflow": max_level > 100.0,
        "hmi_fail": 100.0 * fail / tot,
        # class that triggered the enforcing mitigation; without one (ALERT_ONLY), the majority in the first second
        "pred": mits[0]["reason"].split()[0] if mits else (
            Counter(a["cls"] for a in alerts if a["ts"] - alerts[0]["ts"] < 1).most_common(1)[0][0] if alerts else "-"
        ),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--attack-sec", type=float, default=30.0)
    ap.add_argument("--benign-sec", type=float, default=600.0)
    ap.add_argument("--policies", default=",".join(POLICIES))
    args = ap.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("Run as root (Mininet).")

    cfg = load_config()
    paths = get_runtime_paths()
    paths["dir"].mkdir(parents=True, exist_ok=True)
    hosts = cfg["network"]["hosts"]
    plc_ip, attacker_ip = hosts["plc1"]["ip"], hosts["attacker"]["ip"]
    net, topo = build_and_start_topology(cfg)
    attacker = net.get("attacker")
    rows, benign = [], None
    try:
        start_plant_processes(net, cfg, with_scrubber=True)
        time.sleep(5)
        for policy in args.policies.split(","):
            print(f"\n======== {policy} ========", flush=True)
            sensor = subprocess.Popen(
                [sys.executable, "-m", "otshield.live.sensor", "--iface", topo["mirror_iface"], "--mode", policy],
                env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
                stdout=open(paths["dir"] / f"sensor_{policy}.log", "w"),
                stderr=subprocess.STDOUT,
            )
            time.sleep(8)
            try:
                for atk, mod in ATTACKS:
                    res = []
                    for r in range(args.runs):
                        out = run_attack(attacker, mod, plc_ip, args.attack_sec, paths, attacker_ip)
                        print(f"[{policy}] {atk} run {r + 1}: {out}", flush=True)
                        res.append(out)
                    rows.append((policy, atk, res))
                if policy == "OTSHIELD" and args.benign_sec > 0:
                    print(f"[OTSHIELD] benign run {args.benign_sec:.0f}s", flush=True)
                    reset(paths)
                    t0 = time.time()
                    time.sleep(args.benign_sec)
                    mits = since(paths["mitigations"], t0)
                    al = since(paths["alerts"], t0)
                    benign = {
                        "alerts": len(al),
                        "tier1": sum(m["action"] == "TIER1" for m in mits),
                        "enforced": sum(m["action"] in ("TIER2", "TIER3") for m in mits),
                        "minutes": args.benign_sec / 60,
                    }
            finally:
                sensor.terminate()
                sensor.wait(10)
    finally:
        stop_plant_processes(net)
        net.stop()
        subprocess.run(["mn", "-c"], capture_output=True)

    lines = [
        "# OT-Shield end-to-end results",
        "",
        f"{args.runs} runs per cell, {args.attack_sec:.0f} s attacks, mean ± std. "
        "Times are measured from attack start. Overflow = tank level > 100 %.",
        "",
        "| Policy | Attack | Detected as | Time to detect (s) | Time to mitigate (s) | Max level (%) | Overflow | HMI polls failed (%) |",
        "|---|---|---|---:|---:|---:|---:|---:|",
    ]
    for policy, atk, res in rows:
        preds = ",".join(sorted({r["pred"] for r in res}))
        lines.append(
            f"| {policy} | {atk} | {preds} | {fmt([r['ttd'] for r in res])} | {fmt([r['ttm'] for r in res])} | "
            f"{fmt([r['max_level'] for r in res])} | {sum(r['overflow'] for r in res)}/{len(res)} | "
            f"{fmt([r['hmi_fail'] for r in res])} |"
        )
    if benign:
        lines += [
            "",
            f"**Benign run under OTSHIELD ({benign['minutes']:.0f} min, HMI + eng_ws traffic only):** "
            f"{benign['alerts']} alerts, {benign['tier1']} TIER1 watch actions, "
            f"**{benign['enforced']} false enforcing mitigations (TIER2/3)**.",
        ]
    out = REPO_ROOT / "reports" / "e2e.md"
    out.parent.mkdir(exist_ok=True)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
