"""Glue between sensor alerts, the tiered policy and OpenFlow actions (root namespace)."""

from __future__ import annotations

import logging
import time

from otshield.config import get_runtime_paths, load_config
from otshield.mitigate import openflow
from otshield.mitigate.policy import TIER1, TIER2, TIER3, TIER_NAMES, PolicyConfig, PolicyEngine

log = logging.getLogger("mitigator")


def _policy_cfg(mode: str) -> PolicyConfig:
    m = load_config()["mitigation"]
    return PolicyConfig(
        mode=mode,
        allowlist=frozenset(m["allowlisted_ips"]),
        debounce_sec=float(m["debounce_sec"]),
        recon_escalate_count=int(m["recon_escalate_count"]),
        tier2_fallback_to_tier3=bool(m.get("tier2_fallback_to_tier3", False)),
    )


class Mitigator:
    def __init__(self, mode: str = "OTSHIELD", dry_run: bool = False):
        self.mode = mode
        self.dry_run = dry_run
        self.engine = PolicyEngine(_policy_cfg(mode))
        self.protected = frozenset(load_config()["mitigation"].get("protected_ips", []))

    def tier_of(self, ip: str) -> int:
        return self.engine.tier_of(ip)

    def handle_alert(self, alert: dict) -> int | None:
        if alert["src"] in self.protected:
            return None  # e.g. the scrubber relaying a steered attacker's reads to the PLC
        tier = self.engine.on_alert(alert, time.time())
        if tier is None:
            return None
        ip = alert["src"]
        reason = f"{alert['cls']} p={alert['p']:.2f}"
        log.warning("%s -> %s (%s)", ip, TIER_NAMES[tier], reason)
        if self.dry_run:
            return tier
        try:
            if tier == TIER1:
                openflow.tier1_watch(ip, reason)
            elif tier == TIER2:
                openflow.tier2_steer(ip, reason)
            elif tier == TIER3:
                if self.engine.cfg.mode == "OTSHIELD":
                    openflow.release(ip, log=False)  # drop any TIER2 steering first, then isolate
                openflow.tier3_isolate(ip, reason)
            if tier >= TIER2 and alert["cls"] == "unauthorized_write":
                # Incident response: ask the operator HMI to restore last-known-good setpoints/mode.
                get_runtime_paths()["dir"].joinpath("hmi_restore.flag").write_text(reason)
        except Exception as exc:  # never kill the sensor because of a failed flow push
            log.error("mitigation for %s failed: %s", ip, exc)
        return tier

    def release(self, ip: str) -> None:
        self.engine.reset(ip)
        if not self.dry_run:
            openflow.release(ip)


_DEFAULT: Mitigator | None = None


def init(mode: str = "OTSHIELD", dry_run: bool = False) -> Mitigator:
    global _DEFAULT
    _DEFAULT = Mitigator(mode, dry_run)
    return _DEFAULT


def handle_alert(alert: dict) -> int | None:
    global _DEFAULT
    if _DEFAULT is None:
        _DEFAULT = Mitigator()
    return _DEFAULT.handle_alert(alert)
