"""Record real OT-Shield runs for the static Vercel showcase (replay of captured telemetry).

Drives the running system (Start OT-Shield) through defence OFF/ON x write/flood/recon, samples
/api/state at 2 Hz, and saves showcase/replay.json + copies the generated incident reports.
Usage (system must be running):  python scripts/record_showcase.py
"""

from __future__ import annotations

import json
import shutil
import time
import urllib.request
from pathlib import Path

B = "http://localhost:8080"
ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "showcase"
DROP = ("history", "scenario")


def get(path: str):
    with urllib.request.urlopen(B + path, timeout=5) as r:
        return json.loads(r.read())


def post(path: str) -> None:
    urllib.request.urlopen(urllib.request.Request(B + path, method="POST"), timeout=5).read()


def frame() -> dict:
    s = get("/api/state")
    for k in DROP:
        s.pop(k, None)
    s["events"] = s["events"][-25:]
    return s


def record_for(sec: float) -> list[dict]:
    out, t_end = [], time.time() + sec
    while time.time() < t_end:
        t0 = time.time()
        out.append(frame())
        time.sleep(max(0.0, 0.5 - (time.time() - t0)))
    return out


def run_attack(kind: str) -> dict:
    before = get("/api/state").get("last_report")
    post(f"/api/cmd/attack_{kind}")
    frames, t0 = [], time.time()
    while True:
        f = frame()
        frames.append(f)
        if f.get("last_report") and f["last_report"] != before and not f.get("incident") and time.time() - t0 > 5:
            break
        if time.time() - t0 > 90:
            raise RuntimeError(f"{kind}: no report after 90 s")
        time.sleep(0.5)
    frames += record_for(2.0)
    return {"report": frames[-1]["last_report"], "frames": frames}


def main() -> None:
    data: dict = {"recorded": time.time(), "idle": {}, "scenarios": {}}
    for mode in ("ALERT_ONLY", "OTSHIELD"):
        post(f"/api/cmd/mode_{mode}")
        time.sleep(7)
        print(mode, "idle ...", flush=True)
        data["idle"][mode] = record_for(30.5)
        for kind in ("write", "flood", "recon"):
            print(mode, kind, "...", flush=True)
            data["scenarios"][f"{mode}_{kind}"] = run_attack(kind)
            print("  ->", data["scenarios"][f"{mode}_{kind}"]["report"], len(data["scenarios"][f"{mode}_{kind}"]["frames"]), "frames", flush=True)
    reports = {r["id"]: r for r in get("/api/reports")}
    data["reports"] = [reports[s["report"]] for s in data["scenarios"].values()]
    post("/api/cmd/mode_OTSHIELD")
    OUT.mkdir(exist_ok=True)
    (OUT / "reports").mkdir(exist_ok=True)
    for r in data["reports"]:
        shutil.copy(ROOT / "reports" / "incidents" / f"{r['id']}.html", OUT / "reports" / f"{r['id']}.html")
    (OUT / "replay.json").write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
    print("saved", OUT / "replay.json", round((OUT / "replay.json").stat().st_size / 1e6, 2), "MB")


if __name__ == "__main__":
    main()
