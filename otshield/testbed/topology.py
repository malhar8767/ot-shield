"""Mininet + Open vSwitch topology for OT-Shield with OVS traffic mirroring."""

from __future__ import annotations

import subprocess
import time
from typing import Any

from otshield.config import atomic_write_json, get_runtime_paths, load_config


def _run(cmd: list[str], check: bool = True) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True, check=check)
    return res.stdout.strip()


def _get_ofport(iface_name: str) -> int:
    for _ in range(10):
        out = _run(["ovs-vsctl", "get", "Interface", iface_name, "ofport"], check=False)
        if out.isdigit() and int(out) > 0:
            return int(out)
        time.sleep(0.2)
    raise RuntimeError(f"Could not resolve OVS ofport for {iface_name!r}")


def _switch_iface_for_host(host: Any) -> str:
    intf = host.defaultIntf()
    link = intf.link
    if link is None:
        raise RuntimeError(f"Host {host.name} has no link")
    if link.intf1 == intf:
        return link.intf2.name
    return link.intf1.name


def build_and_start_topology(cfg: dict[str, Any] | None = None):
    """Create, start, and configure the OVS OpenFlow 1.3 topology with ids_tap mirroring."""
    from mininet.net import Mininet  # type: ignore
    from mininet.node import OVSSwitch  # type: ignore

    cfg = cfg or load_config()
    net_cfg = cfg["network"]
    hosts_cfg = net_cfg["hosts"]
    sw_name = net_cfg.get("switch_name", "s1")

    paths = get_runtime_paths()
    paths["dir"].mkdir(parents=True, exist_ok=True)

    net = Mininet(switch=OVSSwitch, controller=None, autoSetMacs=False)
    s1 = net.addSwitch(sw_name, protocols="OpenFlow13", failMode="secure")

    host_objs: dict[str, Any] = {}
    for name, hinfo in hosts_cfg.items():
        ip = hinfo.get("ip")
        mac = hinfo.get("mac")
        if ip:
            host = net.addHost(name, ip=f"{ip}/24", mac=mac)
        else:
            host = net.addHost(name, ip=None, mac=mac)
        net.addLink(host, s1)
        host_objs[name] = host

    net.start()

    # Disable TX checksum offload so OVS set_field rewrites (TIER2 steering) yield valid TCP checksums
    for host in host_objs.values():
        host.cmd(f"ethtool -K {host.defaultIntf().name} tx off >/dev/null 2>&1 || true")

    # Clear IP from ids_tap explicitly so it acts purely as a passive mirror sink
    ids_tap = host_objs["ids_tap"]
    ids_tap.cmd(f"ip addr flush dev {ids_tap.defaultIntf().name}")
    ids_tap.cmd(f"ip link set {ids_tap.defaultIntf().name} up promisc on")

    # Ensure fail-mode secure and install base NORMAL flow for learning-switch behavior
    _run(["ovs-vsctl", "set-fail-mode", sw_name, "secure"])
    _run(["ovs-ofctl", "-O", "OpenFlow13", "del-flows", sw_name])
    _run(["ovs-ofctl", "-O", "OpenFlow13", "add-flow", sw_name, "priority=0,actions=NORMAL"])

    # Configure OVS port mirror: select-all -> output to ids_tap switch port
    tap_sw_iface = _switch_iface_for_host(ids_tap)
    _run(["ovs-vsctl", "clear", "Bridge", sw_name, "mirrors"], check=False)
    _run(
        [
            "ovs-vsctl",
            "--",
            "--id=@p",
            "get",
            "Port",
            tap_sw_iface,
            "--",
            "--id=@m",
            "create",
            "Mirror",
            "name=ids-mirror",
            "select-all=true",
            "output-port=@p",
            "--",
            "set",
            "Bridge",
            sw_name,
            "mirrors=@m",
        ]
    )
    _run(["ip", "link", "set", tap_sw_iface, "up", "promisc", "on"], check=False)

    # Record OVS port numbers, MACs, and IPs for openflow.py and live sensor
    topo_meta: dict[str, Any] = {
        "switch": sw_name,
        "mirror_iface": tap_sw_iface,
        "hosts": {},
        "ip_to_host": {},
    }
    for name, host in host_objs.items():
        sw_iface = _switch_iface_for_host(host)
        ofport = _get_ofport(sw_iface)
        ip = hosts_cfg[name].get("ip")
        mac = host.MAC()
        topo_meta["hosts"][name] = {
            "ip": ip,
            "mac": mac,
            "sw_iface": sw_iface,
            "ofport": ofport,
        }
        if ip:
            topo_meta["ip_to_host"][ip] = {
                "name": name,
                "mac": mac,
                "ofport": ofport,
                "sw_iface": sw_iface,
            }

    atomic_write_json(paths["topology"], topo_meta)
    print(f"[OT-Shield] Topology ready. Sniff mirror interface in root namespace: {tap_sw_iface}")
    for name, info in topo_meta["hosts"].items():
        print(f"  {name:10s} ip={str(info['ip']):12s} mac={info['mac']} port={info['ofport']} ({info['sw_iface']})")
    return net, topo_meta
