"""Manually release all OpenFlow mitigations for a host:  sudo python scripts/release.py 10.0.0.66 | all"""

import sys

from otshield.mitigate import openflow

if len(sys.argv) != 2:
    raise SystemExit("usage: release.py <ip>|all")
if sys.argv[1] == "all":
    openflow.release_all()
    print("released all mitigation flows")
else:
    openflow.release(sys.argv[1])
    print(f"released {sys.argv[1]}")
