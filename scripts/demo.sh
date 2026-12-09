#!/usr/bin/env bash
# OT-Shield live demo: tmux with testbed CLI | sensor | dashboard.  Run as root (or with sudo).
#   MODE=OTSHIELD|ALERT_ONLY|BLOCK_HOST  bash scripts/demo.sh
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SESSION="otshield"
MODE="${MODE:-OTSHIELD}"
if [[ -x "$REPO_DIR/.venv/bin/python" ]]; then VENV="$REPO_DIR/.venv"; else VENV="${VENV:-/opt/otshield-venv}"; fi
PY="$VENV/bin/python"
SUDO=""; [[ $EUID -ne 0 ]] && SUDO="sudo"

$SUDO mn -c >/dev/null 2>&1 || true
$SUDO rm -rf /tmp/otshield && mkdir -p /tmp/otshield
tmux kill-session -t "$SESSION" 2>/dev/null || true

# Pane 0: Mininet testbed + CLI.  Attack from here, e.g.:
#   mininet> attacker PYTHONPATH=. python -m otshield.attacks.write --duration 30
tmux new-session -d -s "$SESSION" -c "$REPO_DIR" \
  "$SUDO env PYTHONPATH=. $PY scripts/run_testbed.py; bash"
# Pane 1: live sensor + mitigator (waits for topology.json)
tmux split-window -h -t "$SESSION:0" -c "$REPO_DIR" \
  "until [ -f /tmp/otshield/topology.json ]; do sleep 1; done; sleep 3; $SUDO env PYTHONPATH=. $PY -m otshield.live.sensor --mode $MODE; bash"
# Pane 2: dashboard on http://localhost:8501
tmux split-window -v -t "$SESSION:0.1" -c "$REPO_DIR" \
  "$SUDO env PYTHONPATH=. $VENV/bin/streamlit run otshield/dashboard/app.py --server.port 8501 --server.headless true; bash"

tmux select-layout -t "$SESSION:0" main-vertical
tmux select-pane -t "$SESSION:0.0"
tmux attach -t "$SESSION"
