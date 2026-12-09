@echo off
title OT-Shield (keep this window open)
echo ============================================================
echo   OT-Shield - Modbus IDS + SDN defence demo
echo   Starting testbed, sensor and demo UI inside WSL...
echo   The demo UI opens in your browser: http://localhost:8080
echo   (analyst view: http://localhost:8501)
echo   Keep this window open. To stop: run "Stop OT-Shield.bat"
echo   or close this window.
echo ============================================================
wsl -d Ubuntu -u root -- bash /opt/ot-shield/scripts/start_otshield.sh
echo.
echo OT-Shield stopped.
pause
