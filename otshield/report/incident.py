"""Post-attack incident report: evidence from the runtime logs -> JSON + standalone printable HTML.

Called by scripts/run_all.py when an attack finishes (plus a few seconds to let the process settle).
Everything in the report is measured from the live run: PLC state samples, sensor alerts (model
output), OpenFlow mitigation log, the switch flow table, scrubber verdicts and HMI poll counters.
"""

from __future__ import annotations

import html
import json
import statistics
import time
from pathlib import Path
from typing import Any

from otshield.config import REPO_ROOT, read_jsonl
from otshield.plant_view import SCENARIO, bar

REPORT_DIR = REPO_ROOT / "reports" / "incidents"

EXPECTED_CLS = {"write": "unauthorized_write", "flood": "flood_dos", "recon": "recon"}
CLS_TEXT = {"benign": "benign", "recon": "reconnaissance", "unauthorized_write": "unauthorized write",
            "flood_dos": "flood / denial of service"}
ATTACK_INFO = {
    "write": {
        "title": "Unauthorized Modbus write - booster pump forced on, high-pressure trip disabled",
        "what": ("Every 200 ms the attacker sends three Modbus write commands to the pump-station PLC: "
                 "FC5 coil 1 = ON (manual override, which bypasses automatic pressure control), "
                 "FC5 coil 0 = ON (booster pump forced to run) and FC6 holding register 1 = 100 "
                 "(high-pressure trip raised from 70 % to 100 % of MAOP). With the pump forced on and the trip "
                 "disabled, line pressure keeps rising past MAOP."),
        "mitre": [("T0855", "Unauthorized Command Message"), ("T0836", "Modify Parameter"),
                  ("T0831", "Manipulation of Control"), ("T0879", "Damage to Property (intended impact)")],
        "consequence": ("Pipeline overpressure above MAOP: risk of pipe rupture, petrol spill, fire and "
                        "environmental damage; emergency shutdown of the line."),
    },
    "flood": {
        "title": "Modbus flood - denial of service against the pump-station PLC",
        "what": ("The attacker opens connections to the PLC and sends Modbus read requests as fast as it can "
                 "(thousands per second) to exhaust the PLC and the control network, so the operator HMI "
                 "loses visibility or control."),
        "mitre": [("T0814", "Denial of Service"), ("T0815", "Denial of View (intended impact)")],
        "consequence": ("Operators lose sight of line pressure and pump state; a real abnormal condition "
                        "could go unnoticed."),
    },
    "recon": {
        "title": "Reconnaissance - Modbus unit-ID, register and function-code sweep",
        "what": ("The attacker scans unit IDs, register ranges and unusual function codes to map the PLC: "
                 "the classic first step before a targeted manipulation attack."),
        "mitre": [("T0846", "Remote System Discovery"), ("T0888", "Remote System Information Discovery")],
        "consequence": ("No direct physical effect, but it reveals which registers control the pump and "
                        "the trip setpoint, preparing a later write attack."),
    },
}
TIER_TEXT = {
    "TIER1": "TIER 1 - watch: host flagged, traffic still forwarded, analyst notified",
    "TIER2": "TIER 2 - steer: OpenFlow rewrites the host's Modbus traffic to the scrubber (reads allowed, writes blocked)",
    "TIER3": "TIER 3 - isolate: OpenFlow drop rules discard every IP and ARP packet from the host",
    "RELEASE": "Mitigation released",
}
MODE_TEXT = {"OTSHIELD": "Defence ON (OT-Shield tiered response)", "ALERT_ONLY": "Defence OFF (detect and alert only)",
             "BLOCK_HOST": "Baseline: block host on first alert"}
FC_TEXT = {1: "FC1 read coils", 2: "FC2 read discrete inputs", 3: "FC3 read holding registers",
           4: "FC4 read input registers", 5: "FC5 write single coil", 6: "FC6 write single register",
           15: "FC15 write multiple coils", 16: "FC16 write multiple registers"}


def _pct(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    return s[min(len(s) - 1, int(round(q * (len(s) - 1))))]


def build(inc: dict[str, Any], paths: dict[str, Path]) -> dict[str, Any]:
    """inc: id, kind, mode, attacker_ip, target_ip, start, end, settle_end, aborted, samples, hmi_before,
    hmi_after, sensor_before, sensor_after, flows (ovs dump text)."""
    t0, t_end, t_close = inc["start"], inc["end"], inc.get("settle_end", inc["end"])
    atk = inc["attacker_ip"]
    in_win = lambda r: t0 - 1 <= r.get("ts", 0) <= t_close + 0.5  # noqa: E731
    alerts = [a for a in read_jsonl(paths["alerts"]) if in_win(a)]
    mits = [m for m in read_jsonl(paths["mitigations"]) if in_win(m) and m.get("reason") != "release_all"]
    scrub = [s for s in read_jsonl(paths["scrubber_log"]) if in_win(s)]

    atk_alerts = [a for a in alerts if a["src"] == atk]
    other_alerts = [a for a in alerts if a["src"] != atk]
    expected = EXPECTED_CLS[inc["kind"]]
    atk_mits = [m for m in mits if m["ip"] == atk]
    enforce = next((m for m in atk_mits if m["action"] in ("TIER2", "TIER3")), None)
    # Classification is judged on what the model saw BEFORE containment. After TIER 2 the attacker talks to the
    # scrubber, which answers its writes with Modbus exceptions; that exchange is (correctly) still flagged,
    # but it looks like probing, so the model often labels it reconnaissance.
    pre = [a for a in atk_alerts if enforce is None or a["ts"] <= enforce["ts"] + 0.05]
    post = [a for a in atk_alerts if a not in pre]
    count = lambda rows: {c: sum(1 for a in rows if a["cls"] == c) for c in sorted({a["cls"] for a in rows})}  # noqa: E731
    cls_counts, post_counts = count(pre), count(post)
    top_cls = max(cls_counts, key=cls_counts.get) if cls_counts else None
    lat = [a.get("latency_ms", 0.0) for a in atk_alerts]
    conf = [a.get("p", 0.0) for a in pre]
    first = atk_alerts[0] if atk_alerts else None
    max_tier = max((m["action"] for m in atk_mits if m["action"].startswith("TIER")), default=None)

    # process impact from PLC samples [ts, pct, pump, manual, low_sp, high_sp]
    S = inc.get("samples", [])
    during = [s for s in S if t0 <= s[0] <= t_close]
    peak = max((s[1] for s in during), default=0.0)
    above_maop = above_trip = 0.0
    for a, b in zip(during, during[1:]):
        dt = b[0] - a[0]
        if a[1] > 100:
            above_maop += dt
        if a[1] > 70:
            above_trip += dt
    pump_forced = any(s[3] for s in during)
    max_trip = max((s[5] for s in during), default=70)
    overpressure = peak > 100
    final = S[-1] if S else None
    baseline = [s[1] for s in S if s[0] < t0] or [s[1] for s in during[:3]]  # plant is reset just before each attack

    hb, ha = inc.get("hmi_before") or {}, inc.get("hmi_after") or {}
    polls = max(0, ha.get("polls_total", 0) - hb.get("polls_total", 0))
    failed = max(0, ha.get("polls_failed", 0) - hb.get("polls_failed", 0))
    sb, sa = inc.get("sensor_before") or {}, inc.get("sensor_after") or {}
    windows = max(0, sa.get("windows", 0) - sb.get("windows", 0))
    packets = max(0, sa.get("packets", 0) - sb.get("packets", 0))

    s_atk = [s for s in scrub if s.get("client") == atk]
    blocked = [s for s in s_atk if s.get("verdict") == "blocked"]
    fwd = [s for s in s_atk if s.get("verdict") == "forwarded"]
    fc_counts: dict[str, int] = {}
    for s in s_atk:
        k = f"{FC_TEXT.get(s.get('fc'), 'FC' + str(s.get('fc')))} - {s.get('verdict')}"
        fc_counts[k] = fc_counts.get(k, 0) + 1

    defended = inc["mode"] != "ALERT_ONLY"
    if inc["kind"] == "write":
        contained = not overpressure
    elif inc["kind"] == "flood":
        contained = enforce is not None or (polls and failed / polls < 0.05)
    else:
        contained = enforce is not None or not defended
    if overpressure:
        verdict, vclass = "IMPACT - pipeline overpressure", "critical"
    elif not atk_alerts:
        verdict, vclass = "NOT DETECTED", "critical"
    elif defended and enforce:
        verdict, vclass = f"DETECTED AND CONTAINED ({enforce['action'].replace('TIER', 'TIER ')})", "good"
    elif defended:
        verdict, vclass = "DETECTED - no enforcement needed / not reached", "warning"
    else:
        verdict, vclass = "DETECTED - NOT BLOCKED (defence OFF)", "serious" if contained else "critical"

    rel = lambda ts: round(ts - t0, 2) if ts is not None else None  # noqa: E731
    r = {
        "id": inc["id"],
        "generated": time.time(),
        "kind": inc["kind"],
        "aborted": inc.get("aborted", False),
        "scenario": SCENARIO,
        "attack": {**ATTACK_INFO[inc["kind"]], "attacker_ip": atk, "target_ip": inc["target_ip"],
                   "start": t0, "end": t_end, "duration_s": round(t_end - t0, 1)},
        "mode": inc["mode"],
        "mode_text": MODE_TEXT.get(inc["mode"], inc["mode"]),
        "verdict": verdict,
        "verdict_class": vclass,
        "detection": {
            "detected": bool(atk_alerts),
            "time_to_detect_s": rel(first["ts"]) if first else None,
            "first_class": first["cls"] if first else None,
            "first_confidence": first["p"] if first else None,
            "first_probs": first.get("probs") if first else None,
            "alerts": len(atk_alerts),
            "class_counts": cls_counts,
            "expected_class": expected,
            "top_class": top_cls,
            "accuracy_pct": round(100.0 * cls_counts.get(expected, 0) / len(pre), 1) if pre else 0.0,
            "alerts_before_containment": len(pre),
            "alerts_after_containment": len(post),
            "class_counts_after": post_counts,
            "mean_confidence": round(statistics.mean(conf), 4) if conf else None,
            "latency_ms_mean": round(statistics.mean(lat), 1) if lat else None,
            "latency_ms_p95": round(_pct(lat, 0.95), 1) if lat else None,
            "windows_analysed": windows,
            "packets_seen": packets,
            "false_alerts_other_hosts": len(other_alerts),
        },
        "response": {
            "actions": [{"t": rel(m["ts"]), "action": m["action"], "ip": m["ip"],
                         "text": TIER_TEXT.get(m["action"], m["action"]), "reason": m.get("reason", "")}
                        for m in mits],
            "time_to_mitigate_s": rel(enforce["ts"]) if enforce else None,
            "max_tier": max_tier,
            "flows": inc.get("flows", ""),
            "hmi_restore": inc["kind"] == "write" and enforce is not None,
        },
        "scrubber": {"blocked": len(blocked), "forwarded": len(fwd), "by_fc": fc_counts},
        "process": {
            "baseline_pct": round(statistics.mean(baseline), 1) if baseline else None,
            "peak_pct": round(peak, 1), "peak_bar": bar(peak),
            "overpressure": overpressure,
            "seconds_above_maop": round(above_maop, 1),
            "seconds_above_normal_trip": round(above_trip, 1),
            "pump_forced_manual": pump_forced,
            "max_trip_setpoint_pct": max_trip,
            "trip_tampered": max_trip > 70,
            "final": {"pct": final[1], "bar": bar(final[1]), "pump_on": bool(final[2]), "manual": bool(final[3]),
                      "trip_pct": final[5]} if final else None,
            "samples": [[round(s[0] - t0, 2), s[1]] for s in S],
            "detect_t": rel(first["ts"]) if first else None,
            "mitigate_t": rel(enforce["ts"]) if enforce else None,
        },
        "availability": {"hmi_polls": polls, "hmi_failed": failed,
                         "hmi_success_pct": round(100.0 * (polls - failed) / polls, 1) if polls else None},
        "evidence": {"alerts": atk_alerts[:12], "other_alerts": other_alerts[:5]},
    }
    r["summary"] = _summary(r)
    r["recommendations"] = _recommendations(r)
    return r


def _summary(r: dict) -> list[str]:
    d, p, a, rs = r["detection"], r["process"], r["attack"], r["response"]
    out = [f"At {time.strftime('%H:%M:%S', time.localtime(a['start']))} host {a['attacker_ip']} launched a "
           f"{a['duration_s']:.0f}-second {r['kind']} attack against the pump-station PLC ({a['target_ip']}) "
           f"while the system was in mode: {r['mode_text']}."]
    if d["detected"]:
        out.append(f"The AI sensor (Hybrid CNN + Transformer) raised its first alert {d['time_to_detect_s']:.2f} s after "
                   f"the attack started, classifying it as {CLS_TEXT.get(d['first_class'], d['first_class'])} with "
                   f"{d['first_confidence'] * 100:.0f} % confidence. Before containment it raised {d['alerts_before_containment']} "
                   f"alerts, {d['accuracy_pct']:.0f} % of them with the correct class ({CLS_TEXT[d['expected_class']]}). "
                   f"Mean model latency {d['latency_ms_mean']} ms per window.")
        if d["alerts_after_containment"]:
            out.append(f"After containment the attacker kept trying: {d['alerts_after_containment']} more alerts were raised "
                       f"on its traffic to the scrubber / switch (blocked requests answered with Modbus exceptions look like "
                       f"probing, so most are labelled reconnaissance). The host stayed flagged throughout.")
    else:
        out.append("The AI sensor did not raise any alert for the attacker during this incident.")
    if rs["time_to_mitigate_s"] is not None:
        out.append(f"OT-Shield enforced {rs['max_tier'].replace('TIER', 'TIER ')} on the attacker "
                   f"{rs['time_to_mitigate_s']:.2f} s after the attack started by pushing OpenFlow rules to switch s1.")
        if r["scrubber"]["blocked"]:
            out.append(f"The Modbus scrubber blocked {r['scrubber']['blocked']} write commands and answered "
                       f"{r['scrubber']['forwarded']} read requests.")
    elif r["mode"] == "ALERT_ONLY":
        out.append("Defence was OFF, so no OpenFlow rule was installed: the attacker's commands reached the PLC.")
    if r["kind"] == "write":
        if p["overpressure"]:
            out.append(f"Physical impact: line pressure reached {p['peak_pct']} % of MAOP ({p['peak_bar']} bar) and "
                       f"stayed above MAOP for {p['seconds_above_maop']} s: in a real pipeline this is a rupture "
                       f"and petrol-spill risk.")
        else:
            out.append(f"No physical impact: peak line pressure {p['peak_pct']} % of MAOP ({p['peak_bar']} bar), "
                       f"below the {r['scenario']['maop_bar']:.0f} bar MAOP.")
    av = r["availability"]
    if av["hmi_success_pct"] is not None:
        out.append(f"The operator HMI completed {av['hmi_success_pct']} % of its {av['hmi_polls']} polls during the "
                   f"incident, so legitimate operations continued.")
    if r["aborted"]:
        out.append("Note: the attack was stopped early by a reset or a mode change.")
    return out


def _recommendations(r: dict) -> list[str]:
    rec = []
    if r["mode"] == "ALERT_ONLY":
        rec.append("Switch defence ON: in this run the attack was detected but nothing stopped it.")
    if r["kind"] == "write":
        rec += ["Restrict Modbus write function codes (FC5/6/15/16) to the engineering workstation only, enforced at the switch.",
                "Add an independent mechanical / safety-instrumented high-pressure trip (pressure relief + SIS) that network commands cannot override.",
                "Alarm on any change of the high-pressure trip setpoint or the manual-override coil."]
    elif r["kind"] == "flood":
        rec += ["Rate-limit Modbus/TCP per source at the switch (OpenFlow meters).",
                "Keep a dedicated, prioritised path for HMI polling traffic."]
    else:
        rec += ["Treat reconnaissance as an early warning: keep the source under TIER 1 watch and review its history.",
                "Disable unused Modbus unit IDs and function codes on the PLC."]
    rec.append("Review the source host 10.0.0.66: how did an unknown device join the control network? Check switch-port security / NAC.")
    return rec


# ------------------------------------------------------------------------------------------- HTML
def _esc(x: Any) -> str:
    return html.escape(str(x))


def _chart(p: dict, dur: float) -> str:
    S = p["samples"]
    if len(S) < 2:
        return "<p class='muted'>Not enough samples.</p>"
    W, H, L, R, T, B = 760, 260, 46, 14, 14, 34
    x0, x1 = S[0][0], S[-1][0]
    ymax = 115
    sx = lambda t: L + (W - L - R) * (t - x0) / max(1e-6, x1 - x0)  # noqa: E731
    sy = lambda v: T + (H - T - B) * (1 - min(ymax, v) / ymax)  # noqa: E731
    g = [f'<svg viewBox="0 0 {W} {H}" width="100%" role="img" aria-label="Line pressure during the incident">']
    g.append(f'<rect x="{sx(0):.1f}" y="{T}" width="{sx(dur) - sx(0):.1f}" height="{H - T - B}" fill="#fdecec"/>')
    g.append(f'<text x="{sx(0) + 4:.1f}" y="{T + 12}" font-size="11" fill="#9b2c2c">attack active</text>')
    for v in (0, 25, 50, 75, 100):
        col, dash = ("#c0392b", ' stroke-dasharray="5 4"') if v == 100 else ("#e3e6ee", "")
        g.append(f'<line x1="{L}" x2="{W - R}" y1="{sy(v):.1f}" y2="{sy(v):.1f}" stroke="{col}" stroke-width="1"{dash}/>')
        g.append(f'<text x="{L - 6}" y="{sy(v) + 4:.1f}" font-size="11" fill="#5b6478" text-anchor="end">{v}%</text>')
    g.append(f'<text x="{W - R}" y="{sy(100) - 5:.1f}" font-size="11" fill="#c0392b" text-anchor="end">MAOP {SCENARIO["maop_bar"]:.0f} bar</text>')
    g.append(f'<line x1="{L}" x2="{W - R}" y1="{sy(70):.1f}" y2="{sy(70):.1f}" stroke="#b7791f" stroke-dasharray="3 4"/>')
    g.append(f'<text x="{W - R}" y="{sy(70) - 5:.1f}" font-size="11" fill="#8a5a12" text-anchor="end">normal trip 70 %</text>')
    for t, label, col in ((p["detect_t"], "AI alert", "#b7791f"), (p["mitigate_t"], "OpenFlow mitigation", "#2f855a")):
        if t is not None:
            g.append(f'<line x1="{sx(t):.1f}" x2="{sx(t):.1f}" y1="{T}" y2="{H - B}" stroke="{col}" stroke-width="2"/>')
            g.append(f'<text x="{sx(t) + 4:.1f}" y="{H - B - 6 if label == "AI alert" else H - B - 20}" font-size="11" fill="{col}">{label} +{t:.2f} s</text>')
    pts = " ".join(f"{sx(t):.1f},{sy(v):.1f}" for t, v in S)
    g.append(f'<polyline points="{pts}" fill="none" stroke="#1f5fbf" stroke-width="2" stroke-linejoin="round"/>')
    for t in range(int(x0) - int(x0) % 10, int(x1) + 1, 10):
        if x0 <= t <= x1:
            g.append(f'<text x="{sx(t):.1f}" y="{H - B + 16}" font-size="11" fill="#5b6478" text-anchor="middle">{t:+d}s</text>')
    g.append(f'<text x="{(L + W) / 2}" y="{H - 2}" font-size="11" fill="#5b6478" text-anchor="middle">seconds from attack start</text>')
    g.append("</svg>")
    return "".join(g)


def _bars(d: dict[str, float], total: float | None = None) -> str:
    if not d:
        return "<p class='muted'>None.</p>"
    total = total or max(d.values()) or 1
    rows = []
    for k, v in sorted(d.items(), key=lambda kv: -kv[1]):
        rows.append(f"<div class='bar'><span class='bl'>{_esc(k)}</span><span class='bt'><i style='width:{100 * v / total:.1f}%'></i></span>"
                    f"<span class='bv'>{v if isinstance(v, int) else f'{v * 100:.1f} %'}</span></div>")
    return "".join(rows)


def render_html(r: dict) -> str:
    d, p, rs, a, sc, av = r["detection"], r["process"], r["response"], r["attack"], r["scrubber"], r["availability"]
    ts = lambda t: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t))  # noqa: E731
    fmt = lambda v, u="": "n/a" if v is None else f"{v}{u}"  # noqa: E731
    kpis = [
        ("Verdict", r["verdict"], r["verdict_class"]),
        ("Time to detect", fmt(d["time_to_detect_s"], " s"), ""),
        ("Time to mitigate", fmt(rs["time_to_mitigate_s"], " s"), ""),
        ("Peak line pressure", f"{p['peak_pct']} % MAOP ({p['peak_bar']} bar)", "critical" if p["overpressure"] else ""),
        ("Writes blocked", sc["blocked"], ""),
        ("HMI availability", fmt(av["hmi_success_pct"], " %"), ""),
    ]
    alerts_rows = "".join(
        f"<tr><td>+{x['ts'] - a['start']:.2f} s</td><td>{_esc(CLS_TEXT.get(x['cls'], x['cls']))}</td><td>{x['p'] * 100:.1f} %</td>"
        f"<td>{' · '.join(f'{_esc(k)} {v * 100:.0f}%' for k, v in (x.get('probs') or {}).items())}</td>"
        f"<td>{x.get('latency_ms', 0):.1f} ms</td><td>{'TIER ' + str(x['tier']) if x.get('tier') else '-'}</td></tr>" for x in r["evidence"]["alerts"])
    act_rows = "".join(f"<tr><td>+{m['t']:.2f} s</td><td><b>{_esc(m['action'])}</b></td><td>{_esc(m['ip'])}</td>"
                       f"<td>{_esc(m['text'])}</td><td class='muted'>{_esc(m['reason'])}</td></tr>" for m in rs["actions"])
    fin = p["final"] or {}
    probs = d["first_probs"] or {}
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{_esc(r['id'])} - OT-Shield incident report</title>
<style>
body{{font:14px/1.5 "Segoe UI",system-ui,sans-serif;color:#1d2433;margin:0;background:#f4f6fa}}
.page{{max-width:980px;margin:0 auto;background:#fff;padding:36px 44px;box-shadow:0 0 0 1px #e3e6ee}}
h1{{font-size:24px;margin:0 0 4px}} h2{{font-size:16px;margin:28px 0 10px;padding-bottom:6px;border-bottom:2px solid #e3e6ee}}
.muted{{color:#5b6478}} .meta{{display:flex;flex-wrap:wrap;gap:6px 22px;color:#5b6478;font-size:13px;margin:8px 0 18px}}
.kpis{{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}} .kpi{{border:1px solid #e3e6ee;border-radius:10px;padding:10px 12px}}
.kpi .l{{font-size:12px;color:#5b6478}} .kpi .v{{font-size:17px;font-weight:700}}
.good{{border-left:5px solid #2f855a}} .warning{{border-left:5px solid #b7791f}} .serious{{border-left:5px solid #dd6b20}} .critical{{border-left:5px solid #c0392b}}
.kpi.critical .v{{color:#c0392b}} .kpi.good .v{{color:#2f855a}}
table{{border-collapse:collapse;width:100%;font-size:12.5px}} th,td{{text-align:left;padding:6px 8px;border-bottom:1px solid #eef0f5;vertical-align:top}} th{{background:#f7f8fb;font-weight:600}}
.bar{{display:grid;grid-template-columns:240px 1fr 70px;gap:10px;align-items:center;margin:4px 0;font-size:13px}}
.bt{{background:#eef0f5;border-radius:4px;height:12px;overflow:hidden}} .bt i{{display:block;height:100%;background:#1f5fbf;border-radius:0 4px 4px 0}}
.bv{{text-align:right;font-variant-numeric:tabular-nums}}
pre{{background:#0f172a;color:#dbe4f5;padding:12px;border-radius:8px;font-size:11.5px;overflow-x:auto;white-space:pre-wrap}}
.two{{display:grid;grid-template-columns:1fr 1fr;gap:18px}} ul{{margin:6px 0;padding-left:20px}} li{{margin:3px 0}}
.tag{{display:inline-block;background:#eef2fb;border:1px solid #d6def0;border-radius:6px;padding:1px 7px;margin:2px 4px 2px 0;font-size:12px}}
.print{{position:fixed;right:20px;top:16px;background:#1f5fbf;color:#fff;border:0;border-radius:8px;padding:8px 14px;cursor:pointer}}
@media print{{.print{{display:none}} body{{background:#fff}} .page{{box-shadow:none;padding:0}}}}
</style></head><body><button class="print" onclick="print()">Print / Save as PDF</button><div class="page">
<div class="muted" style="font-size:12px;letter-spacing:1px">OT-SHIELD INCIDENT REPORT · {_esc(r['scenario']['name'])}</div>
<h1>{_esc(r['id'])}: {_esc(a['title'])}</h1>
<div class="meta"><span>Start: <b>{ts(a['start'])}</b></span><span>Duration: <b>{a['duration_s']} s</b></span>
<span>Attacker: <b>{_esc(a['attacker_ip'])}</b></span><span>Target: <b>PLC {_esc(a['target_ip'])}</b></span>
<span>Mode: <b>{_esc(r['mode_text'])}</b></span><span>Generated: {ts(r['generated'])}</span></div>
<div class="kpis">{''.join(f"<div class='kpi {c}'><div class='l'>{_esc(l)}</div><div class='v'>{_esc(v)}</div></div>" for l, v, c in kpis)}</div>

<h2>1. Executive summary</h2><ul>{''.join(f'<li>{_esc(s)}</li>' for s in r['summary'])}</ul>

<h2>2. What the attacker did</h2><p>{_esc(a['what'])}</p>
<p><b>Potential consequence on a real pipeline:</b> {_esc(a['consequence'])}</p>
<p><b>MITRE ATT&amp;CK for ICS:</b> {''.join(f"<span class='tag'>{_esc(i)} {_esc(n)}</span>" for i, n in a['mitre'])}</p>

<h2>3. Physical process: line pressure during the incident</h2>
{_chart(p, a['duration_s'])}
<table><tr><th>Measure</th><th>Value</th><th>Meaning</th></tr>
<tr><td>Pressure at attack start</td><td>{fmt(p['baseline_pct'], ' % MAOP')}</td><td>normal automatic control between pump start 30 % and trip 70 %</td></tr>
<tr><td>Peak pressure</td><td><b>{p['peak_pct']} % ({p['peak_bar']} bar)</b></td><td>MAOP = {r['scenario']['maop_bar']:.0f} bar (100 %)</td></tr>
<tr><td>Time above MAOP</td><td>{p['seconds_above_maop']} s</td><td>{'overpressure: rupture / spill risk' if p['overpressure'] else 'never exceeded'}</td></tr>
<tr><td>Manual override forced</td><td>{'YES' if p['pump_forced_manual'] else 'no'}</td><td>automatic pressure control bypassed by a network command</td></tr>
<tr><td>High-pressure trip setpoint</td><td>max {p['max_trip_setpoint_pct']} %</td><td>{'tampered (normal 70 %)' if p['trip_tampered'] else 'unchanged'}</td></tr>
<tr><td>State at report time</td><td>{fmt(fin.get('pct'), ' %')} · pump {'ON' if fin.get('pump_on') else 'OFF'} · {'MANUAL' if fin.get('manual') else 'AUTO'} · trip {fin.get('trip_pct', 'n/a')} %</td><td>{'HMI restored last-known-good setpoints' if rs['hmi_restore'] else ''}</td></tr></table>

<h2>4. Detection: AI sensor (Hybrid CNN + Transformer)</h2>
<div class="two"><div><table>
<tr><td>Detected</td><td><b>{'YES' if d['detected'] else 'NO'}</b></td></tr>
<tr><td>Time to first alert</td><td>{fmt(d['time_to_detect_s'], ' s')}</td></tr>
<tr><td>First classification</td><td>{_esc(CLS_TEXT.get(d['first_class'], d['first_class']))} ({fmt(d['first_confidence'])})</td></tr>
<tr><td>Alerts before containment</td><td>{d['alerts_before_containment']}</td></tr>
<tr><td>... with the correct class</td><td><b>{d['accuracy_pct']} %</b> ({_esc(CLS_TEXT[d['expected_class']])})</td></tr>
<tr><td>Alerts after containment</td><td>{d['alerts_after_containment']} (attacker still trying; see note)</td></tr>
<tr><td>Mean confidence</td><td>{fmt(d['mean_confidence'])}</td></tr>
<tr><td>Model latency mean / p95</td><td>{fmt(d['latency_ms_mean'], ' ms')} / {fmt(d['latency_ms_p95'], ' ms')}</td></tr>
<tr><td>Windows analysed (all hosts)</td><td>{d['windows_analysed']}</td></tr>
<tr><td>Alerts on other hosts</td><td>{d['false_alerts_other_hosts']}</td></tr></table>
<p class="muted">How it works: every 8 new Modbus packets of a conversation the sensor takes the last 32 packets
(header bytes only; IPs, ports and transaction IDs are never used), and the model outputs a probability for each class.
An alert fires when P(attack) &ge; 0.5.</p></div>
<div><b>First alert: class probabilities</b>{_bars(probs, 1.0)}<br><b>Alerts before containment, by predicted class</b>{_bars(d['class_counts'])}
<br><b>Alerts after containment, by predicted class</b>{_bars(d['class_counts_after'])}
<p class="muted" style="font-size:12px">After containment the attacker's requests are answered with Modbus exceptions by the
scrubber (or dropped); the model keeps flagging this as attack traffic, usually as reconnaissance-like probing.</p></div></div>

<h2>5. Response: OpenFlow mitigation</h2>
<table><tr><th>Time</th><th>Action</th><th>Host</th><th>Meaning</th><th>Reason</th></tr>{act_rows or "<tr><td colspan=5 class='muted'>No mitigation actions.</td></tr>"}</table>
<p><b>Flow rules on switch s1 at report time</b> (OT-Shield rules only):</p><pre>{_esc(rs['flows'] or 'none')}</pre>

<h2>6. Modbus scrubber</h2>
<p>Writes blocked: <b>{sc['blocked']}</b> · reads forwarded: <b>{sc['forwarded']}</b>. Blocked requests receive a Modbus exception
(0x01 illegal function) so the attacker's tool sees failures while legitimate reads still work.</p>{_bars(sc['by_fc'])}

<h2>7. Availability of legitimate operations</h2>
<p>Operator HMI (10.0.0.10) polls during the incident: <b>{av['hmi_polls']}</b>, failed: <b>{av['hmi_failed']}</b>
({fmt(av['hmi_success_pct'], ' % success')}). The HMI is allow-listed and never isolated.</p>

<h2>8. Evidence: first alerts</h2>
<table><tr><th>Time</th><th>Class</th><th>P(attack)</th><th>Class probabilities</th><th>Latency</th><th>Tier</th></tr>{alerts_rows or "<tr><td colspan=6 class='muted'>No alerts.</td></tr>"}</table>

<h2>9. Recommendations</h2><ul>{''.join(f'<li>{_esc(x)}</li>' for x in r['recommendations'])}</ul>
<p class="muted" style="margin-top:26px;font-size:12px">Testbed: Mininet + Open vSwitch (OpenFlow 1.3), simulated Modbus/TCP
pump-station PLC. The pipeline is a simplified first-order line-pack model (pressure rises while the booster pump
delivers more than the terminal offtake). All figures above were measured live during this incident.</p>
</div></body></html>"""


def save(r: dict) -> Path:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    (REPORT_DIR / f"{r['id']}.json").write_text(json.dumps(r, indent=1, default=str), encoding="utf-8")
    out = REPORT_DIR / f"{r['id']}.html"
    out.write_text(render_html(r), encoding="utf-8")
    return out


def list_reports(limit: int = 30) -> list[dict]:
    if not REPORT_DIR.exists():
        return []
    rows = []
    for f in sorted(REPORT_DIR.glob("INC-*.json"), reverse=True)[:limit]:
        try:
            r = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        rows.append({"id": r["id"], "kind": r["kind"], "mode": r["mode"], "verdict": r["verdict"],
                     "verdict_class": r["verdict_class"], "start": r["attack"]["start"],
                     "ttd": r["detection"]["time_to_detect_s"], "ttm": r["response"]["time_to_mitigate_s"],
                     "peak_pct": r["process"]["peak_pct"], "blocked": r["scrubber"]["blocked"],
                     "summary": r["summary"], "attacker": r["attack"]["attacker_ip"],
                     "title": r["attack"]["title"], "duration": r["attack"]["duration_s"], "hmi": r["availability"]["hmi_success_pct"],
                     "accuracy": r["detection"]["accuracy_pct"], "alerts": r["detection"]["alerts"]})
    return rows
