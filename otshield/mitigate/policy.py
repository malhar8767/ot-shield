"""Tiered mitigation policy (pure logic, no I/O) - unit tested in tests/test_policy.py.

Tiers: NONE(0) < TIER1 watch(1) < TIER2 scrub(2) < TIER3 isolate(3).
Rules (OTSHIELD mode):
  p < 0.5                                   -> NONE
  0.5 <= p < 0.8                            -> TIER1
  p >= 0.8 and cls == unauthorized_write    -> TIER2
  p >= 0.8 and cls == flood_dos             -> TIER3
  cls == recon                              -> TIER1, TIER2 after N consecutive recon alerts
  allowlisted host (HMI)                    -> capped at TIER1
  only escalate, never auto-downgrade; 2 s debounce per host (enforcing escalations bypass it).
Baseline modes for experiments: ALERT_ONLY (never act), BLOCK_HOST (any alert -> TIER3, no allowlist).
"""

from __future__ import annotations

from dataclasses import dataclass, field

NONE, TIER1, TIER2, TIER3 = 0, 1, 2, 3
TIER_NAMES = {NONE: "NONE", TIER1: "TIER1", TIER2: "TIER2", TIER3: "TIER3"}
MODES = ("OTSHIELD", "BLOCK_HOST", "ALERT_ONLY")


@dataclass
class HostState:
    tier: int = NONE
    last_alert_ts: float = -1e18
    recon_count: int = 0


@dataclass
class PolicyConfig:
    mode: str = "OTSHIELD"
    allowlist: frozenset[str] = frozenset({"10.0.0.10"})
    debounce_sec: float = 2.0
    recon_escalate_count: int = 3
    tier2_fallback_to_tier3: bool = False
    p_alert: float = 0.5
    p_high: float = 0.8


def raw_tier(cls: str, p: float, recon_count: int, cfg: PolicyConfig) -> int:
    """Tier implied by a single alert, before allowlist / escalation-only rules."""
    if p < cfg.p_alert or cls == "benign":
        return NONE
    if cls == "recon":
        return TIER2 if recon_count >= cfg.recon_escalate_count else TIER1
    if p < cfg.p_high:
        return TIER1
    if cls == "unauthorized_write":
        return TIER3 if cfg.tier2_fallback_to_tier3 else TIER2
    if cls == "flood_dos":
        return TIER3
    return TIER1


def decide(alert: dict, state: HostState, now: float, cfg: PolicyConfig) -> int | None:
    """Update `state` in place. Return the new tier if an escalation should be enforced, else None."""
    cls = alert["cls"]
    p = float(alert["p"])
    src = alert["src"]

    if cfg.mode == "ALERT_ONLY" or p < cfg.p_alert:
        return None
    if cfg.mode == "BLOCK_HOST":
        if state.tier >= TIER3:
            return None
        state.tier = TIER3
        state.last_alert_ts = now
        return TIER3

    # OTSHIELD
    within_debounce = (now - state.last_alert_ts) < cfg.debounce_sec
    if cls == "recon":
        if not within_debounce:
            state.recon_count += 1
    else:
        state.recon_count = 0

    target = raw_tier(cls, p, state.recon_count, cfg)
    if src in cfg.allowlist:
        target = min(target, TIER1)

    if target <= state.tier:
        if not within_debounce:
            state.last_alert_ts = now
        return None
    # Enforcing escalations (TIER2/3) are never delayed; watch-level ones respect the debounce.
    if within_debounce and target < TIER2:
        return None
    state.tier = target
    state.last_alert_ts = now
    return target


@dataclass
class PolicyEngine:
    cfg: PolicyConfig = field(default_factory=PolicyConfig)
    hosts: dict[str, HostState] = field(default_factory=dict)

    def on_alert(self, alert: dict, now: float) -> int | None:
        st = self.hosts.setdefault(alert["src"], HostState())
        return decide(alert, st, now, self.cfg)

    def tier_of(self, ip: str) -> int:
        st = self.hosts.get(ip)
        return st.tier if st else NONE

    def reset(self, ip: str) -> None:
        self.hosts.pop(ip, None)
