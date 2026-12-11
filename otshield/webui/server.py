"""OT-Shield demo UI backend: serves webui/index.html and a JSON API (stdlib only).

GET  /api/state          -> plant, defence, attack, mitigations, events, tank history, KPIs
POST /api/cmd/<command>  -> attack_write|attack_flood|attack_recon|reset|mode_OTSHIELD|mode_ALERT_ONLY|stop
POST /api/release/<ip>   -> remove OpenFlow mitigation for one host
GET  /api/reports        -> list of incident reports (newest first)
GET  /reports/<id>.html  -> full printable incident report
"""

from __future__ import annotations

import argparse
import json
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import re

from otshield.config import get_runtime_paths, read_json, read_jsonl
from otshield.plant_view import SCENARIO, describe
from otshield.report import incident as incident_report

HERE = Path(__file__).resolve().parent
ALLOWED_CMDS = {"attack_write", "attack_flood", "attack_recon", "reset", "mode_OTSHIELD", "mode_ALERT_ONLY", "stop"}
HOSTS = {"10.0.0.10": "Operator screen", "10.0.0.20": "Pump controller", "10.0.0.30": "Engineer's computer",
         "10.0.0.50": "Safety filter", "10.0.0.66": "Hacker"}
CLS_TEXT = {"unauthorized_write": "fake commands", "flood_dos": "a message flood", "recon": "a spying scan"}
TIER_TEXT = {
    "TIER1": "Watching closely (Tier 1): looks suspicious, still allowed through",
    "TIER2": "Filtering (Tier 2): sent through the safety filter, questions answered, commands blocked",
    "TIER3": "Blocked (Tier 3): cut off at the network switch, nothing gets through",
    "RELEASE": "unblocked",
}

paths = get_runtime_paths()
history: deque = deque(maxlen=360)  # 3 min at 2 Hz
_lock = threading.Lock()


def _sampler() -> None:
    last_ts = None
    while True:
        st = read_json(paths["state"], {}) or {}
        if st.get("ts") and st["ts"] != last_ts:
            last_ts = st["ts"]
            with _lock:
                history.append([round(st["ts"], 2), st.get("level", 0), st.get("low_sp", 30), st.get("high_sp", 70)])
        time.sleep(0.5)


def _events(alerts: list[dict], mits: list[dict], ctl_events: list[dict]) -> list[dict]:
    ev = [{"ts": e["ts"], "kind": e.get("kind", "info"), "text": e["text"]} for e in ctl_events]
    last_seen: dict = {}
    for a in alerts:  # one line per host every 8 s (or on a new class) - the sensor fires every 8 packets
        key = a["src"]
        prev = last_seen.get(key)
        if prev and a["ts"] - prev[0] < 8 and (a["cls"] == prev[1] or a["cls"] == "recon"):
            continue
        last_seen[key] = (a["ts"], a["cls"])
        ev.append({"ts": a["ts"], "kind": "alert",
                   "text": f"AI caught {CLS_TEXT.get(a['cls'], a['cls'])} from the {HOSTS.get(a['src'], a['src']).lower()} "
                           f"({a['src']}): {a['p'] * 100:.0f} % sure, decided in {a.get('latency_ms', 0):.0f} ms"})
    for m in mits:
        if m.get("reason") == "release_all":
            continue
        ev.append({"ts": m["ts"], "kind": m["action"].lower(),
                   "text": f"{HOSTS.get(m['ip'], m['ip'])} ({m['ip']}): {TIER_TEXT.get(m['action'], m['action'])}"})
    ev.sort(key=lambda e: e["ts"])
    return ev[-40:]


def build_state() -> dict:
    st = read_json(paths["state"], {}) or {}
    ctl = read_json(paths["dir"] / "control_state.json", {}) or {}
    alerts = read_jsonl(paths["alerts"], limit=3000)
    mits = read_jsonl(paths["mitigations"], limit=500)
    scrub = read_jsonl(paths["scrubber_log"], limit=5000)
    sensor = read_json(paths["sensor_stats"], {}) or {}
    hmi = read_json(paths["hmi_stats"], {}) or {}
    ctl_events = read_jsonl(paths["dir"] / "events.jsonl", limit=100)

    active: dict[str, str] = {}
    for m in mits:
        if m["action"] == "RELEASE":
            active.pop(m["ip"], None)
        elif m["action"] in ("TIER1", "TIER2", "TIER3"):
            active[m["ip"]] = m["action"]
    now = time.time()
    with _lock:
        hist = list(history)
    lat = [a.get("latency_ms", 0) for a in alerts[-50:]]
    return {
        "now": now,
        "controller": bool(ctl.get("ready")) and now - float(ctl.get("ts", 0)) < 5,
        "mode": ctl.get("mode", "OTSHIELD"),
        "attack": ctl.get("attack"),
        "attack_left": max(0, int(float(ctl.get("attack_until") or 0) - now)) if ctl.get("attack") else 0,
        "pipeline": describe(st),
        "scenario": SCENARIO,
        "sensor": {"packets": sensor.get("packets", 0), "adus": sensor.get("adus", 0), "windows": sensor.get("windows", 0),
                   "alive": now - float(sensor.get("ts", 0)) < 5},
        "last_alert": ({k: alerts[-1].get(k) for k in ("ts", "src", "dst", "cls", "p", "probs", "latency_ms", "tier")}
                       if alerts else None),
        "model": {"feed": sensor.get("feed", []), "convs": sensor.get("conv_view", {}),
                  "isolated": sensor.get("isolated", []), "mode": sensor.get("mode")},
        "incident": ctl.get("incident"),
        "last_report": ctl.get("last_report"),
        "plant": {
            "level": st.get("level", 0), "pump_on": st.get("pump_on", False), "manual": st.get("manual_mode", False),
            "low_sp": st.get("low_sp", 30), "high_sp": st.get("high_sp", 70),
            "overflow": st.get("overflow", False), "overflow_count": st.get("overflow_count", 0),
            "fresh": now - float(st.get("ts", 0)) < 3,
        },
        "mitigations": active,
        "events": _events(alerts, mits, ctl_events),
        "history": hist,
        "kpi": {
            "alerts": len(alerts),
            "blocked_writes": sum(1 for s in scrub if s.get("verdict") == "blocked"),
            "forwarded_reads": sum(1 for s in scrub if s.get("verdict") == "forwarded"),
            "latency_ms": round(sum(lat) / len(lat), 1) if lat else None,
            "windows": sensor.get("windows", 0),
            "hmi_polls": hmi.get("polls_total", 0),
            "hmi_fail_pct": hmi.get("fail_pct", 0),
        },
        "recent_attack_traffic": any(now - a["ts"] < 2.5 for a in alerts[-20:]),
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args) -> None:  # log button presses only, not the 2 Hz polling
        if self.command == "POST":
            print(time.strftime("%H:%M:%S"), self.client_address[0], fmt % args, flush=True)

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path.startswith("/api/state"):
            self._send(200, json.dumps(build_state()).encode(), "application/json")
        elif self.path.startswith("/api/reports"):
            self._send(200, json.dumps(incident_report.list_reports()).encode(), "application/json")
        elif m := re.fullmatch(r"/reports/(INC-[0-9]{8}-[0-9]{6}-[a-z]+)\.(html|json)", self.path):
            f = incident_report.REPORT_DIR / f"{m.group(1)}.{m.group(2)}"
            if f.exists():
                self._send(200, f.read_bytes(), "text/html; charset=utf-8" if m.group(2) == "html" else "application/json")
            else:
                self._send(404, b"report not found", "text/plain")
        elif self.path in ("/", "/index.html"):
            self._send(200, (HERE / "index.html").read_bytes(), "text/html; charset=utf-8")
        else:
            self._send(404, b"not found", "text/plain")

    def do_POST(self) -> None:
        parts = self.path.strip("/").split("/")
        if len(parts) == 3 and parts[:2] == ["api", "cmd"] and parts[2] in ALLOWED_CMDS:
            d = paths["dir"] / "control"
            d.mkdir(parents=True, exist_ok=True)
            (d / parts[2]).write_text(str(time.time()))
            self._send(200, b'{"ok":true}', "application/json")
        elif len(parts) == 3 and parts[:2] == ["api", "release"] and parts[2] in HOSTS:
            from otshield.mitigate import openflow

            openflow.release(parts[2])
            self._send(200, b'{"ok":true}', "application/json")
        else:
            self._send(400, b'{"ok":false}', "application/json")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8080)
    args = ap.parse_args()
    threading.Thread(target=_sampler, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
