@echo off
title OT-Shield (keep this window open)
echo ============================================================
echo   OT-Shield - Modbus IDS + SDN defence demo
echo   Starting testbed, sensor and dashboard inside WSL...
echo   The dashboard opens in your browser: http://localhost:8501
echo   Keep this window open. To stop: use "Stop OT-Shield" in the
echo   dashboard sidebar, run "Stop OT-Shield.bat", or close this window.
echo ============================================================
wsl -d Ubuntu -u root -- bash /opt/ot-shield/scripts/start_otshield.sh
echo.
echo OT-Shield stopped.
pause
