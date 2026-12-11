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

from otshield.config import REPO_ROOT, append_jsonl, atomic_write_json, get_runtime_paths, load_config, read_json
from otshield.mitigate import openflow
from otshield.report import incident as incident_report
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
        self.incident: dict | None = None  # open incident (attack running or settling)
        self.pre: list = []  # rolling 10 s of PLC samples before an attack
        self.last_report: str | None = None
        self.settle_sec = 8.0

    # -- status -------------------------------------------------------------------
    def publish(self, ready: bool = True) -> None:
        running = self.attack is not None and self.attack.poll() is None
        atomic_write_json(self.paths["dir"] / "control_state.json", {
            "ts": time.time(), "ready": ready, "mode": self.mode,
            "attack": self.attack_kind if running else None,
            "attack_until": self.attack_until if running else None,
            "last_event": self.last_event,
            "incident": ({"id": self.incident["id"], "phase": "settling" if self.incident.get("end") else "active",
                          "report_at": (self.incident.get("end") or 0) + self.settle_sec}
                         if self.incident else None),
            "last_report": self.last_report,
        })

    def event(self, text: str, kind: str = "info") -> None:
        self.last_event = text
        append_jsonl(self.paths["dir"] / "events.jsonl", {"ts": time.time(), "kind": kind, "text": text})

    # -- incidents ------------------------------------------------------------------
    def sample(self) -> None:
        st = read_json(self.paths["state"], {}) or {}
        if not st:
            return
        row = [round(time.time(), 2), st.get("level", 0.0), int(bool(st.get("pump_on"))),
               int(bool(st.get("manual_mode"))), st.get("low_sp", 30), st.get("high_sp", 70)]
        if self.incident:
            self.incident["samples"].append(row)
        else:
            self.pre.append(row)
            self.pre = [r for r in self.pre if r[0] > time.time() - 10]

    def open_incident(self, kind: str, dur: float) -> None:
        now = time.time()
        self.incident = {
            "id": time.strftime("INC-%Y%m%d-%H%M%S-") + kind, "kind": kind, "mode": self.mode,
            "attacker_ip": self.attacker_ip, "target_ip": self.plc_ip, "start": now, "end": None,
            "samples": list(self.pre), "hmi_before": read_json(self.paths["hmi_stats"], {}),
            "sensor_before": read_json(self.paths["sensor_stats"], {}), "aborted": False,
        }

    def _flows(self) -> str:
        res = subprocess.run(["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", self.topo["switch"]],
                             capture_output=True, text=True)
        keep = []
        for line in res.stdout.splitlines():
            if "cookie=0x0," in line or "OFPST_FLOW" in line or not line.strip():
                continue
            keep.append(" ".join(p for p in line.split() if not p.startswith(("duration=", "idle_age=", "hard_age="))))
        return "\n".join(keep)

    def close_incident(self, aborted: bool = False) -> None:
        inc, self.incident = self.incident, None
        if not inc:
            return
        now = time.time()
        inc["end"] = inc["end"] or now
        inc["settle_end"] = now
        inc["aborted"] = inc["aborted"] or aborted
        inc["hmi_after"] = read_json(self.paths["hmi_stats"], {})
        inc["sensor_after"] = read_json(self.paths["sensor_stats"], {})
        try:
            inc["flows"] = self._flows()
            r = incident_report.build(inc, self.paths)
            out = incident_report.save(r)
            self.last_report = r["id"]
            v = r["verdict"]
            plain = ("caught and stopped" if v.startswith("DETECTED AND CONTAINED") else
                     "harm was done: pressure went over the safe limit" if v.startswith("IMPACT") else
                     "the attack was missed" if v.startswith("NOT DETECTED") else "caught, no blocking needed")
            self.event(f"Incident report {r['id']} is ready: {plain}", "report")
            log(f"incident report written: {out}")
        except Exception as exc:  # never let reporting break the demo
            log(f"incident report failed: {exc!r}")
            self.event(f"The incident report could not be written: {exc}", "alert")

    def tick_incident(self) -> None:
        inc = self.incident
        if not inc:
            return
        if inc["end"] is None and not (self.attack and self.attack.poll() is None):
            inc["end"] = time.time()
            self.attack_kind = None
            name = {"write": "Pump take-over", "flood": "Message flood", "recon": "Spying scan"}.get(inc["kind"], inc["kind"].capitalize())
            self.event(f"{name} attack finished. Collecting evidence for the incident report ({self.settle_sec:.0f} s)", "info")
        elif inc["end"] is not None and time.time() - inc["end"] >= self.settle_sec:
            self.close_incident()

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
        if self.incident:  # report on what happened before the logs are cleared
            self.close_incident(aborted=self.incident["end"] is None)
        self.stop_attack()
        self.pre = []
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
                self.event(f"Please wait: a {self.attack_kind} attack is still running")
                return True
            if self.incident:  # previous incident still settling: report it now
                self.close_incident()
            # every attack starts from a clean plant, so each incident report covers exactly one attack
            self.reset_plant()
            time.sleep(0.6)  # PLC applies the reset flag within 100 ms; let the HMI see normal values
            mod, dur = ATTACKS[kind]
            self.open_incident(kind, dur)
            self.attack = self.net.get("attacker").popen(
                [PY, "-m", mod, "--target", self.plc_ip, "--duration", str(dur)], env=ENV)
            self.attack_kind, self.attack_until = kind, time.time() + dur
            what = {"write": "a pump take-over", "flood": "a message flood", "recon": "a spying scan"}.get(kind, f"a {kind}")
            self.event(f"The hacker (10.0.0.66) launched {what} attack ({dur} s)", "attack")
        elif cmd == "reset":
            self.reset_plant()
            self.event("Plant reset: pressure back to 50 % of the safe limit, automatic control, safety cut-off at 70 %, all blocks removed", "good")
        elif cmd.startswith("mode_"):
            mode = cmd.split("_", 1)[1]
            if mode in ("OTSHIELD", "ALERT_ONLY", "BLOCK_HOST"):
                self.mode = mode
                self.reset_plant()
                self.start_sensor()
                self.event(f"Defence {'ON (OT-Shield blocks attacks automatically)' if mode == 'OTSHIELD' else 'OFF (the AI only raises alarms)' if mode == 'ALERT_ONLY' else 'in simple block-everything mode'}; plant reset", "good" if mode == "OTSHIELD" else "alert")
        return True

    # -- main -----------------------------------------------------------------------
    def run(self) -> None:
        d = self.paths["dir"]
        shutil.rmtree(d, ignore_errors=True)
        self.ctl_dir.mkdir(parents=True, exist_ok=True)
        self.publish(ready=False)
        cfg = load_config()
        self.plc_ip = cfg["network"]["hosts"]["plc1"]["ip"]
        self.attacker_ip = cfg["network"]["hosts"]["attacker"]["ip"]
        self.net, self.topo = build_and_start_topology(cfg)
        try:
            start_plant_processes(self.net, cfg, with_scrubber=True)
            self.start_sensor()
            self.start_dashboard()
            self.start_webui()
            self.event("OT-Shield is ready: the pump station is running, the AI sensor is watching, defence is ON", "good")
            log("OT-Shield is running. Demo UI: http://localhost:8080 ; close this window or run 'Stop OT-Shield' to quit.")
            alive = True
            while alive:
                for f in sorted(self.ctl_dir.iterdir(), key=lambda p: p.stat().st_mtime):
                    cmd = f.name
                    f.unlink(missing_ok=True)
                    alive = self.handle(cmd) and alive
                if self.sensor and self.sensor.poll() is not None:
                    log("sensor exited - restarting")
                    self.start_sensor()
                self.sample()
                self.tick_incident()
                self.publish()
                time.sleep(0.25)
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
