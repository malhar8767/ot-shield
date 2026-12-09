#!/usr/bin/env bash
# Start the whole OT-Shield demo (called by "Start OT-Shield.bat", or run as root on Linux).
set -uo pipefail
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -x "$REPO_DIR/.venv/bin/python" ]]; then PY="$REPO_DIR/.venv/bin/python"; else PY="${VENV:-/opt/otshield-venv}/bin/python"; fi

echo "[OT-Shield] preparing Open vSwitch..."
modprobe openvswitch 2>/dev/null || true
/usr/share/openvswitch/scripts/ovs-ctl start --system-id=random >/dev/null 2>&1 || service openvswitch-switch start >/dev/null 2>&1
mn -c >/dev/null 2>&1 || true

cd "$REPO_DIR"
echo "[OT-Shield] starting testbed, sensor and demo UI (browser opens http://localhost:8080 in ~20 s)..."
PYTHONPATH=. "$PY" -u scripts/run_all.py 2>&1 | grep --line-buffered -v -E '^\*\*\*|^(s1|c0|h[0-9]) ?$'
