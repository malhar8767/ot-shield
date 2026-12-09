#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SESSION="otshield"
PYTHON_BIN="${REPO_DIR}/.venv/bin/python"
STREAMLIT_BIN="${REPO_DIR}/.venv/bin/streamlit"

if [[ ! -x "$PYTHON_BIN" ]]; then
  PYTHON_BIN="python3"
fi
if [[ ! -x "$STREAMLIT_BIN" ]]; then
  STREAMLIT_BIN="streamlit"
fi

rm -rf /tmp/otshield
mkdir -p /tmp/otshield

tmux kill-session -t "$SESSION" 2>/dev/null || true

# Pane 0: Mininet testbed CLI (must run as root)
tmux new-session -d -s "$SESSION" -c "$REPO_DIR" \
  "sudo PYTHONPATH=. $PYTHON_BIN scripts/run_testbed.py"

# Pane 1: Live IDS + SDN mitigator (wait briefly for topology.json)
tmux split-window -h -t "$SESSION:0" -c "$REPO_DIR" \
  "sleep 5; sudo PYTHONPATH=. $PYTHON_BIN -m otshield.live.sensor"

# Pane 2: Streamlit dashboard
tmux split-window -v -t "$SESSION:0.1" -c "$REPO_DIR" \
  "PYTHONPATH=. $STREAMLIT_BIN run otshield/dashboard/app.py --server.port 8501"

tmux select-layout -t "$SESSION:0" main-vertical
tmux attach -t "$SESSION"
