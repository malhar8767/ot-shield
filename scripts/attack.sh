#!/usr/bin/env bash
# Launch an attack from the Mininet CLI:   mininet> attacker bash scripts/attack.sh write 30 &
#   kinds: recon | write | flood       Reset the plant:   mininet> sh touch /tmp/otshield/reset_plc.flag
set -euo pipefail
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -x "$REPO_DIR/.venv/bin/python" ]]; then PY="$REPO_DIR/.venv/bin/python"; else PY="${VENV:-/opt/otshield-venv}/bin/python"; fi
KIND="${1:?usage: attack.sh recon|write|flood [duration_s]}"
DUR="${2:-30}"
cd "$REPO_DIR"
PYTHONPATH=. exec "$PY" -m "otshield.attacks.$KIND" --target 10.0.0.20 --duration "$DUR"
