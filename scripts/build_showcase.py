"""Build the static Vercel showcase in showcase/ from the live demo UI + recorded replay data.

Run scripts/record_showcase.py first (with the system running), then:  python scripts/build_showcase.py
Deploy:  npx vercel deploy showcase --prod
"""

from __future__ import annotations

import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "showcase"

RIBBON = """<div style="background:#2a1f05;border-bottom:1px solid #6b4a07;color:#f6d58a;font:13.5px/1.45 'Segoe UI',system-ui,sans-serif;padding:9px 16px;text-align:center">
<b>Recorded replay.</b> The live OT-Shield system (Mininet + Open vSwitch, Modbus PLC simulation, AI sensor) runs locally under WSL.
This page replays telemetry captured from real runs. Every attack button plays a real recorded incident and opens its real
auto-generated incident report.</div>
"""


def main() -> None:
    html = (ROOT / "otshield" / "webui" / "index.html").read_text(encoding="utf-8")
    reps = {
        "Everything on this page is live.": "Recorded replay of real runs.",
        '"live · AI sensor running"': '"replay · recorded real run"',
        "<body>\n": "<body>\n" + RIBBON,
        "<script>\nconst $ = ": '<script src="replay.js"></script>\n<script>\nconst $ = ',
        ' · analyst view: <a href="http://localhost:8501" target="_blank">localhost:8501</a>': " · showcase build (recorded replay)",
        "<title>OT-Shield: Petrol Pipeline Cyber Defence (live demo)</title>": "<title>OT-Shield: Petrol Pipeline Cyber Defence (recorded replay)</title>",
    }
    for a, b in reps.items():
        assert a in html, f"marker not found: {a[:50]}"
        html = html.replace(a, b, 1)
    OUT.mkdir(exist_ok=True)
    (OUT / "index.html").write_text(html, encoding="utf-8")
    shutil.copy(ROOT / "showcase_src" / "replay.js", OUT / "replay.js")
    assert (OUT / "replay.json").exists(), "run scripts/record_showcase.py first"
    print("built", OUT, sorted(p.name for p in OUT.iterdir()))


if __name__ == "__main__":
    main()
