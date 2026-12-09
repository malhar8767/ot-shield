"""One-click OT-Shield: testbed + scrubber + live sensor + dashboard, driven from dashboard buttons.

Started by scripts/start_otshield.sh (Windows: "Start OT-Shield.bat"). Runs as root.
The dashboard drops command files into /tmp/otshield/control/:
  attack_write | attack_flood | attack_recon | reset | mode_OTSHIELD | mode_ALERT_ONLY | stop
and this process executes them inside Mininet. Status -> /tmp/otshield/control_state.json.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import time
import urllib.request

from otshield.config import REPO_ROOT, append_jsonl, atomic_write_json, get_runtime_paths, load_config
from otshield.mitigate import openflow
from otshield.testbed.topology import build_and_start_topology
from scripts.run_testbed import start_plant_processes, stop_plant_processes

ATTACKS = {"write": ("otshield.attacks.write", 30), "flood": ("otshield.attacks.flood", 20),
           "recon": ("otshield.attacks.recon", 20)}
PY = sys.executable
ENV = {**os.environ, "PYTHONPATH": str(REPO_ROOT)}


def log(msg: str) -> None:
    print(time.strftime("%H:%M:%S"), msg, flush=True)


class Controller:
    def __init__(self) -> None:
        self.paths = get_runtime_paths()
        self.ctl_dir = self.paths["dir"] / "control"
        self.mode = "OTSHIELD"
        self.sensor: subprocess.Popen | None = None
        self.dash: subprocess.Popen | None = None
        self.webui: subprocess.Popen | None = None
        self.attack: subprocess.Popen | None = None
        self.attack_kind: str | None = None
        self.attack_until = 0.0
        self.last_event = "Starting..."

    # -- status -------------------------------------------------------------------
    def publish(self, ready: bool = True) -> None:
        running = self.attack is not None and self.attack.poll() is None
        atomic_write_json(self.paths["dir"] / "control_state.json", {
            "ts": time.time(), "ready": ready, "mode": self.mode,
            "attack": self.attack_kind if running else None,
            "attack_until": self.attack_until if running else None,
            "last_event": self.last_event,
        })

    def event(self, text: str, kind: str = "info") -> None:
        self.last_event = text
        append_jsonl(self.paths["dir"] / "events.jsonl", {"ts": time.time(), "kind": kind, "text": text})

    # -- processes ------------------------------------------------------------------
    def start_sensor(self) -> None:
        self.stop_sensor()
        self.sensor = subprocess.Popen(
            [PY, "-m", "otshield.live.sensor", "--iface", self.topo["mirror_iface"], "--mode", self.mode],
            env=ENV, stdout=open(self.paths["dir"] / "sensor.log", "a"), stderr=subprocess.STDOUT,
        )
        log(f"sensor started in {self.mode} mode")

    def stop_sensor(self) -> None:
        if self.sensor and self.sensor.poll() is None:
            self.sensor.terminate()
            try:
                self.sensor.wait(5)
            except subprocess.TimeoutExpired:
                self.sensor.kill()
        self.sensor = None

    def start_dashboard(self) -> None:
        self.dash = subprocess.Popen(
            [PY, "-m", "streamlit", "run", str(REPO_ROOT / "otshield" / "dashboard" / "app.py"),
             "--server.port", "8501", "--server.headless", "true", "--browser.gatherUsageStats", "false"],
            cwd=str(REPO_ROOT), env=ENV, stdout=open(self.paths["dir"] / "dashboard.log", "a"),
            stderr=subprocess.STDOUT,
        )
        for _ in range(60):
            try:
                urllib.request.urlopen("http://localhost:8501", timeout=1)
                break
            except OSError:
                time.sleep(0.5)
        log("analyst dashboard ready: http://localhost:8501")

    def start_webui(self) -> None:
        self.webui = subprocess.Popen(
            [PY, "-m", "otshield.webui.server", "--port", "8080"], cwd=str(REPO_ROOT), env=ENV,
            stdout=open(self.paths["dir"] / "webui.log", "a"), stderr=subprocess.STDOUT,
        )
        for _ in range(40):
            try:
                urllib.request.urlopen("http://localhost:8080/api/state", timeout=1)
                break
            except OSError:
                time.sleep(0.25)
        log("DEMO UI ready: http://localhost:8080")
        win_cmd = "/mnt/c/Windows/System32/cmd.exe"
        if os.path.exists(win_cmd) and not os.environ.get("OTSHIELD_NO_BROWSER"):  # WSL: open the Windows browser
            subprocess.Popen([win_cmd, "/c", "start", "http://localhost:8080"], cwd="/mnt/c",
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def stop_attack(self) -> None:
        if self.attack and self.attack.poll() is None:
            self.attack.kill()
        self.attack, self.attack_kind = None, None

    # -- commands -------------------------------------------------------------------
    def reset_plant(self) -> None:
        self.stop_attack()
        openflow.release_all()  # logs RELEASE -> the sensor resets its per-host policy state
        (self.paths["dir"] / "hmi_restore.flag").unlink(missing_ok=True)
        (self.paths["dir"] / "reset_plc.flag").write_text("reset")
        for key in ("alerts", "scrubber_log"):
            self.paths[key].write_text("")

    def handle(self, cmd: str) -> bool:
        log(f"command: {cmd}")
        if cmd == "stop":
            return False
        if cmd.startswith("attack_"):
            kind = cmd.split("_", 1)[1]
            if kind not in ATTACKS:
                return True
            if self.attack and self.attack.poll() is None:
                self.event(f"Ignored: {self.attack_kind} attack still running")
                return True
            mod, dur = ATTACKS[kind]
            self.attack = self.net.get("attacker").popen(
                [PY, "-m", mod, "--target", self.plc_ip, "--duration", str(dur)], env=ENV)
            self.attack_kind, self.attack_until = kind, time.time() + dur
            self.event(f"Attacker (10.0.0.66) launched a {kind} attack ({dur} s)", "attack")
        elif cmd == "reset":
            self.reset_plant()
            self.event("Plant reset: level 50 %, auto mode, all OpenFlow mitigations removed", "good")
        elif cmd.startswith("mode_"):
            mode = cmd.split("_", 1)[1]
            if mode in ("OTSHIELD", "ALERT_ONLY", "BLOCK_HOST"):
                self.mode = mode
                self.reset_plant()
                self.start_sensor()
                self.event(f"Defence {'ON (OT-Shield tiered response)' if mode == 'OTSHIELD' else 'OFF (alerts only)' if mode == 'ALERT_ONLY' else 'BLOCK_HOST baseline'}; plant reset", "good" if mode == "OTSHIELD" else "alert")
        return True

    # -- main -----------------------------------------------------------------------
    def run(self) -> None:
        d = self.paths["dir"]
        shutil.rmtree(d, ignore_errors=True)
        self.ctl_dir.mkdir(parents=True, exist_ok=True)
        self.publish(ready=False)
        cfg = load_config()
        self.plc_ip = cfg["network"]["hosts"]["plc1"]["ip"]
        self.net, self.topo = build_and_start_topology(cfg)
        try:
            start_plant_processes(self.net, cfg, with_scrubber=True)
            self.start_sensor()
            self.start_dashboard()
            self.start_webui()
            self.event("OT-Shield ready: plant running, AI sensor watching, defence ON", "good")
            log("OT-Shield is running. Use the dashboard; close this window or run 'Stop OT-Shield' to quit.")
            alive = True
            while alive:
                for f in sorted(self.ctl_dir.iterdir(), key=lambda p: p.stat().st_mtime):
                    cmd = f.name
                    f.unlink(missing_ok=True)
                    alive = self.handle(cmd) and alive
                if self.sensor and self.sensor.poll() is not None:
                    log("sensor exited - restarting")
                    self.start_sensor()
                self.publish()
                time.sleep(0.3)
        finally:
            log("Shutting down...")
            self.publish(ready=False)
            self.stop_attack()
            self.stop_sensor()
            for proc in (self.dash, self.webui):
                if proc and proc.poll() is None:
                    proc.terminate()
            stop_plant_processes(self.net)
            self.net.stop()
            subprocess.run(["mn", "-c"], capture_output=True)
            log("Stopped.")


def main() -> None:
    if os.geteuid() != 0:
        raise SystemExit("Run as root (Mininet).")
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt))
    try:
        Controller().run()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
