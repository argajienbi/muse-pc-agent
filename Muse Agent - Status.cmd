@echo off
REM ============================================================
REM  Muse PC Agent - Status / Health Check
REM  Shows whether the MCP server, Admin Dashboard, Watchdog,
REM  and tunnel are alive. Stays open until you press a key.
REM ============================================================
setlocal
cd /d "%~dp0"
title Muse PC Agent - Status

echo.
echo  ========================================================
echo   Muse PC Agent  -  Health ^& Status Check
echo  ========================================================
echo.

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start.ps1" -Status -Mode tailscale

echo.
echo  --------------------------------------------------------
echo   Quick Links
echo  --------------------------------------------------------
echo   Admin Dashboard : http://127.0.0.1:8768  (admin-token.txt)
echo   MCP Health      : http://127.0.0.1:8767/health
echo   Logs Folder     : %~dp0logs\
echo.
echo  --------------------------------------------------------
echo   Quick Actions
echo  --------------------------------------------------------
echo   - Start / Restart : Double-click "Muse Agent - Start.cmd"
echo   - Stop All        : Double-click "Muse Agent - Stop.cmd"
echo  --------------------------------------------------------
echo.
echo  Press any key to close this window...
pause >nul
endlocal
