"""OpenFlow 1.3 mitigation actions pushed to OVS with ovs-ofctl (root namespace)."""

from __future__ import annotations

import ipaddress
import subprocess
import time
from typing import Any

from otshield.config import append_jsonl, atomic_write_json, get_runtime_paths, read_json

OF = ["ovs-ofctl", "-O", "OpenFlow13"]


def _topo() -> dict[str, Any]:
    topo = read_json(get_runtime_paths()["topology"])
    if not topo:
        raise RuntimeError("topology.json missing - is the testbed running?")
    return topo


def cookie_for(ip: str) -> str:
    return hex(int(ipaddress.IPv4Address(ip)))


def _ofctl(*args: str) -> None:
    res = subprocess.run([*OF, *args], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"ovs-ofctl {' '.join(args)} failed: {res.stderr.strip()}")


def _log(action: str, ip: str, **extra: Any) -> None:
    append_jsonl(get_runtime_paths()["mitigations"], {"ts": time.time(), "action": action, "ip": ip, **extra})


def tier3_isolate(ip: str, reason: str = "") -> None:
    topo = _topo()
    sw, ck = topo["switch"], cookie_for(ip)
    _ofctl("add-flow", sw, f"priority=200,cookie={ck},ip,nw_src={ip},actions=drop")
    _ofctl("add-flow", sw, f"priority=200,cookie={ck},arp,arp_spa={ip},actions=drop")
    _log("TIER3", ip, reason=reason)


def tier2_steer(ip: str, reason: str = "") -> None:
    topo = _topo()
    sw, ck = topo["switch"], cookie_for(ip)
    hosts = topo["hosts"]
    plc, scr = hosts["plc1"], hosts["scrubber"]
    suspect = topo["ip_to_host"].get(ip)
    if suspect is None:
        raise RuntimeError(f"Unknown host {ip} - cannot compute its switch port")
    _ofctl(
        "add-flow",
        sw,
        f"priority=150,cookie={ck},tcp,nw_src={ip},nw_dst={plc['ip']},tp_dst=502,"
        f"actions=set_field:{scr['mac']}->eth_dst,set_field:{scr['ip']}->ip_dst,output:{scr['ofport']}",
    )
    _ofctl(
        "add-flow",
        sw,
        f"priority=150,cookie={ck},tcp,nw_src={scr['ip']},tp_src=502,nw_dst={ip},"
        f"actions=set_field:{plc['mac']}->eth_src,set_field:{plc['ip']}->ip_src,output:{suspect['ofport']}",
    )
    path = get_runtime_paths()["scrubber_map"]
    smap = read_json(path, {}) or {}
    smap[ip] = plc["ip"]
    atomic_write_json(path, smap)
    _log("TIER2", ip, reason=reason)


def tier1_watch(ip: str, reason: str = "") -> None:
    _log("TIER1", ip, reason=reason)


def release(ip: str, log: bool = True) -> None:
    """Remove all flows for `ip`. log=False for internal tier changes (a logged RELEASE resets the sensor's policy state)."""
    topo = _topo()
    _ofctl("del-flows", topo["switch"], f"cookie={cookie_for(ip)}/-1")
    path = get_runtime_paths()["scrubber_map"]
    smap = read_json(path, {}) or {}
    if smap.pop(ip, None) is not None:
        atomic_write_json(path, smap)
    if log:
        _log("RELEASE", ip)


def release_all() -> None:
    """Remove every mitigation flow (keeps the priority-0 NORMAL flow)."""
    topo = _topo()
    for ip in list(topo["ip_to_host"]):
        subprocess.run([*OF, "del-flows", topo["switch"], f"cookie={cookie_for(ip)}/-1"], capture_output=True)
    atomic_write_json(get_runtime_paths()["scrubber_map"], {})
    for ip in topo["ip_to_host"]:
        _log("RELEASE", ip, reason="release_all")


def active_mitigations() -> dict[str, str]:
    """Return {ip: 'TIER2'|'TIER3'} from the live flow table."""
    topo = _topo()
    res = subprocess.run([*OF, "dump-flows", topo["switch"]], capture_output=True, text=True)
    out: dict[str, str] = {}
    by_cookie = {cookie_for(ip): ip for ip in topo["ip_to_host"]}
    for line in res.stdout.splitlines():
        for ck, ip in by_cookie.items():
            if f"cookie={ck}," in line:
                if "priority=200" in line:
                    out[ip] = "TIER3"
                elif "priority=150" in line and out.get(ip) != "TIER3":
                    out[ip] = "TIER2"
    return out
