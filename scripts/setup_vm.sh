#!/usr/bin/env bash
# Ubuntu 22.04/24.04 (VM or WSL2 with the openvswitch kernel module). Run from the repo root.
set -euo pipefail

echo "=== [OT-Shield] Installing system packages ==="
sudo apt-get update
sudo apt-get install -y mininet openvswitch-switch tcpdump python3-venv python3-pip git tmux iputils-ping
sudo modprobe openvswitch || true
sudo /usr/share/openvswitch/scripts/ovs-ctl start --system-id=random || sudo service openvswitch-switch start

echo "=== [OT-Shield] Python venv (system-site-packages so the apt 'mininet' module is importable) ==="
python3 -m venv --system-site-packages .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install torch --index-url https://download.pytorch.org/whl/cpu
python -m pip install -r requirements.txt
python -m pip install -e .

mkdir -p data/raw/testbed data/raw/coimbra data/processed models reports /tmp/otshield
echo "=== Done. Activate with: source .venv/bin/activate ==="
