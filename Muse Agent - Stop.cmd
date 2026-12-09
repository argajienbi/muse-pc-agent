@echo off
REM ============================================================
REM  Muse PC Agent - Stop
REM  Stops the MCP server, the watchdog and the tunnel.
REM ============================================================
setlocal
cd /d "%~dp0"
title Muse PC Agent - Stop

echo.
echo  ==============================================
echo   Muse PC Agent  -  Stop
echo  ==============================================
echo.

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start.ps1" -Stop -Mode tailscale

echo.
echo  Server stopped. The public URL is no longer reachable.
echo.
powershell -NoProfile -Command "Start-Sleep -Seconds 3"
endlocal
