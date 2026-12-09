"""OT-Shield Streamlit live monitoring & mitigation dashboard (1s refresh)."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pandas as pd
import streamlit as st

from otshield.config import get_runtime_paths
from otshield.mitigate.openflow import release

st.set_page_config(page_title="OT-Shield SOC Dashboard", page_icon="🛡️", layout="wide")

TIER_INT_TO_NAME = {0: "NONE", 1: "TIER1", 2: "TIER2", 3: "TIER3"}
TIER_COLORS = {
    "NONE": "#22c55e",
    "TIER1": "#f59e0b",
    "TIER2": "#f97316",
    "TIER3": "#ef4444",
}


def _tier_label(val) -> str:
    if isinstance(val, int):
        return TIER_INT_TO_NAME.get(val, "TIER1")
    if isinstance(val, str) and val in TIER_COLORS:
        return val
    return "NONE"


def _read_json(path: Path, default):
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _read_jsonl(path: Path, limit: int | None = None) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        rows.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
    except Exception:
        return []
    return rows[-limit:] if limit else rows


paths = get_runtime_paths()
state = _read_json(paths["state"], {})
alerts = _read_jsonl(paths["alerts"], limit=200)
mitigations = _read_jsonl(paths["mitigations"], limit=200)
scrubber_logs = _read_jsonl(paths["scrubber_log"], limit=500)

# Track rolling 5-minute tank level history in session state
if "history" not in st.session_state:
    st.session_state.history = []

if state and "ts" in state:
    hist = st.session_state.history
    if not hist or hist[-1]["ts"] != state["ts"]:
        hist.append(
            {
                "ts": state["ts"],
                "time": pd.to_datetime(state["ts"], unit="s"),
                "level": float(state.get("level", 0.0)),
                "low_sp": float(state.get("low_sp", 30.0)),
                "high_sp": float(state.get("high_sp", 70.0)),
                "overflow_limit": 100.0,
            }
        )
    cutoff = time.time() - 300.0
    st.session_state.history = [h for h in hist if h["ts"] >= cutoff]

# Compute active mitigations from mitigations.jsonl (latest action per IP != RELEASE)
active_mitigations: dict[str, dict] = {}
for m in mitigations:
    ip = m.get("ip")
    if not ip:
        continue
    action = m.get("action", "")
    if action == "RELEASE":
        active_mitigations.pop(ip, None)
    elif action in ("TIER1", "TIER2", "TIER3"):
        active_mitigations[ip] = m

blocked_writes = [s for s in scrubber_logs if s.get("verdict") == "blocked"]

st.title("🛡️ OT-Shield — Industrial Modbus IDS & SDN Defence")

# KPI Row
level_val = state.get("level", 0.0)
pump_str = "ON" if state.get("pump_on") else "OFF"
mode_str = "MANUAL" if state.get("manual_mode") else "AUTO"
overflow_cnt = int(state.get("overflow_count", 0))
recent_alerts = [a for a in alerts if time.time() - a.get("ts", 0) <= 60.0]

c1, c2, c3, c4, c5, c6, c7 = st.columns(7)
c1.metric("Tank Level", f"{level_val:.1f}%", delta="OVERFLOW" if state.get("overflow") else None, delta_color="inverse")
c2.metric("Pump", pump_str)
c3.metric("Mode", mode_str)
c4.metric("Alerts (60s)", len(recent_alerts))
c5.metric("Active Mitigations", len(active_mitigations))
c6.metric("Overflow Count", overflow_cnt)
c7.metric("Blocked Writes", len(blocked_writes))

st.divider()
left_col, right_col = st.columns([1.4, 1.0])

with left_col:
    st.subheader("Water Tank Level (Last 5 Minutes)")
    if st.session_state.history:
        df_hist = pd.DataFrame(st.session_state.history).set_index("time")
        st.line_chart(
            df_hist[["level", "low_sp", "high_sp", "overflow_limit"]],
            color=["#38bdf8", "#22c55e", "#f59e0b", "#ef4444"],
            height=300,
        )
    else:
        st.info("Waiting for PLC telemetry in /tmp/otshield/state.json...")

    st.subheader("Latest Alerts (20)")
    latest_alerts = list(reversed(alerts[-20:]))
    if latest_alerts:
        df_alerts = pd.DataFrame(
            [
                {
                    "Time": time.strftime("%H:%M:%S", time.localtime(a["ts"])),
                    "Source": a.get("src", ""),
                    "Target": a.get("dst", ""),
                    "Class": a.get("cls", ""),
                    "Confidence": f"{float(a.get('p', 0.0)):.2%}",
                    "Tier": _tier_label(a.get("tier")),
                    "Latency (ms)": a.get("latency_ms", 0.0),
                }
                for a in latest_alerts
            ]
        )

        def _style_tier(val: str) -> str:
            bg = TIER_COLORS.get(val, "#334155")
            return f"background-color: {bg}; color: #0f172a; font-weight: 700;"

        styled = df_alerts.style.map(_style_tier, subset=["Tier"])
        st.dataframe(styled, use_container_width=True, hide_index=True, height=320)
    else:
        st.success("No attacks detected.")

with right_col:
    st.subheader("Active Mitigations")
    if active_mitigations:
        for ip, info in active_mitigations.items():
            tier = _tier_label(info.get("action"))
            color = TIER_COLORS.get(tier, "#64748b")
            with st.container(border=True):
                st.markdown(
                    f"**Host:** `{ip}` &nbsp; <span style='background:{color};color:#0f172a;"
                    f"padding:2px 8px;border-radius:4px;font-weight:700'>{tier}</span>",
                    unsafe_allow_html=True,
                )
                st.caption(f"Reason: {info.get('reason', 'n/a')}")
                if st.button(f"Release {ip}", key=f"rel_{ip}"):
                    release(ip)
                    st.toast(f"Released {ip}")
                    st.rerun()
    else:
        st.info("No hosts currently mitigated.")

    st.subheader("Scrubber Activity (Latest 10)")
    if scrubber_logs:
        df_scrub = pd.DataFrame(
            [
                {
                    "Time": time.strftime("%H:%M:%S", time.localtime(s["ts"])),
                    "Client": s.get("client", ""),
                    "FC": s.get("fc", ""),
                    "Verdict": s.get("verdict", ""),
                    "Addr": s.get("addr", ""),
                }
                for s in reversed(scrubber_logs[-10:])
            ]
        )
        st.dataframe(df_scrub, use_container_width=True, hide_index=True, height=220)
    else:
        st.caption("No write frames intercepted by scrubber yet.")

time.sleep(1.0)
st.rerun()
