from otshield.mitigate.mitigator import Mitigator
from otshield.mitigate.policy import TIER3


def test_protected_infrastructure_is_never_mitigated():
    m = Mitigator("OTSHIELD", dry_run=True)
    for _ in range(5):
        assert m.handle_alert({"src": "10.0.0.50", "cls": "recon", "p": 1.0}) is None
    assert m.handle_alert({"src": "10.0.0.20", "cls": "flood_dos", "p": 1.0}) is None


def test_attacker_still_isolated():
    m = Mitigator("OTSHIELD", dry_run=True)
    assert m.handle_alert({"src": "10.0.0.66", "cls": "flood_dos", "p": 1.0}) == TIER3
