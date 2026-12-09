@echo off
echo Stopping OT-Shield...
wsl -d Ubuntu -u root -- bash -c "mkdir -p /tmp/otshield/control && touch /tmp/otshield/control/stop"
ping -n 9 127.0.0.1 >nul
wsl -d Ubuntu -u root -- bash -c "pkill -f otshield; pkill -f streamlit; mn -c >/dev/null 2>&1; echo done"
