from otshield.mitigate.policy import (
    NONE,
    TIER1,
    TIER2,
    TIER3,
    HostState,
    PolicyConfig,
    PolicyEngine,
    decide,
)

ATK = "10.0.0.66"
HMI = "10.0.0.10"


def a(cls, p, src=ATK):
    return {"cls": cls, "p": p, "src": src}


def test_low_confidence_is_none():
    st = HostState()
    assert decide(a("flood_dos", 0.4), st, 0.0, PolicyConfig()) is None
    assert st.tier == NONE


def test_mid_confidence_is_tier1():
    st = HostState()
    assert decide(a("unauthorized_write", 0.6), st, 0.0, PolicyConfig()) == TIER1


def test_high_write_is_tier2_and_flood_tier3():
    assert decide(a("unauthorized_write", 0.95), HostState(), 0.0, PolicyConfig()) == TIER2
    assert decide(a("flood_dos", 0.95), HostState(), 0.0, PolicyConfig()) == TIER3


def test_tier2_fallback_to_tier3():
    cfg = PolicyConfig(tier2_fallback_to_tier3=True)
    assert decide(a("unauthorized_write", 0.95), HostState(), 0.0, cfg) == TIER3


def test_recon_escalates_after_three_alerts_outside_debounce():
    eng = PolicyEngine()
    assert eng.on_alert(a("recon", 0.99), 0.0) == TIER1
    assert eng.on_alert(a("recon", 0.99), 0.5) is None  # inside debounce, not counted
    assert eng.on_alert(a("recon", 0.99), 2.1) is None  # count=2
    assert eng.on_alert(a("recon", 0.99), 4.2) == TIER2  # count=3
    assert eng.tier_of(ATK) == TIER2


def test_recon_count_resets_on_other_class():
    eng = PolicyEngine()
    eng.on_alert(a("recon", 0.99), 0.0)
    eng.on_alert(a("recon", 0.99), 3.0)
    eng.on_alert(a("unauthorized_write", 0.6), 6.0)  # breaks the streak
    assert eng.on_alert(a("recon", 0.99), 9.0) is None
    assert eng.tier_of(ATK) == TIER1


def test_hmi_allowlisted_capped_at_tier1():
    eng = PolicyEngine()
    assert eng.on_alert(a("flood_dos", 0.99, HMI), 0.0) == TIER1
    assert eng.on_alert(a("unauthorized_write", 0.99, HMI), 5.0) is None
    assert eng.tier_of(HMI) == TIER1


def test_never_downgrades():
    eng = PolicyEngine()
    assert eng.on_alert(a("flood_dos", 0.99), 0.0) == TIER3
    assert eng.on_alert(a("unauthorized_write", 0.99), 10.0) is None
    assert eng.tier_of(ATK) == TIER3


def test_enforcement_escalation_bypasses_debounce():
    eng = PolicyEngine()
    assert eng.on_alert(a("unauthorized_write", 0.6), 0.0) == TIER1
    assert eng.on_alert(a("unauthorized_write", 0.95), 0.3) == TIER2


def test_watch_escalation_respects_debounce():
    eng = PolicyEngine()
    eng.hosts[ATK] = HostState(tier=NONE, last_alert_ts=0.0)
    assert eng.on_alert(a("unauthorized_write", 0.6), 1.0) is None
    assert eng.on_alert(a("unauthorized_write", 0.6), 2.5) == TIER1


def test_alert_only_mode_never_acts():
    eng = PolicyEngine(PolicyConfig(mode="ALERT_ONLY"))
    assert eng.on_alert(a("flood_dos", 0.99), 0.0) is None


def test_block_host_mode_blocks_everything_including_hmi():
    eng = PolicyEngine(PolicyConfig(mode="BLOCK_HOST"))
    assert eng.on_alert(a("recon", 0.55, HMI), 0.0) == TIER3
    assert eng.on_alert(a("recon", 0.55, HMI), 9.0) is None
