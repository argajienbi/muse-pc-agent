@echo off
REM ============================================================
REM  Muse PC Agent - Start / Restart
REM  Double-click this file to start the MCP server + tunnel.
REM  Default mode: Tailscale (PERMANENT URL, private serve by default).
REM  The public MCP URL is copied to the clipboard.
REM ============================================================
setlocal
cd /d "%~dp0"
title Muse PC Agent

echo.
echo  ==============================================
echo   Muse PC Agent  -  Start / Restart
echo  ==============================================
echo.

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start.ps1" -Mode tailscale

echo.
echo  ------------------------------------------------

if not exist "%~dp0public-url.txt" goto :nourl

echo  MCP URL (also copied to clipboard):
echo.
for /f "usebackq delims=" %%U in ("%~dp0public-url.txt") do (
    echo  %%U
    echo|set /p="%%U" > "%TEMP%\muse_clip_tmp.txt"
    clip < "%TEMP%\muse_clip_tmp.txt"
    del /q "%TEMP%\muse_clip_tmp.txt" >nul 2>&1
)
echo.
echo  This URL is PERMANENT - it never changes.
echo  Only update the API key in Muse if you regenerate the token.
echo.
echo  Next steps in Muse:
echo     1. Connect once with the MCP URL above + the token in secret-token.txt as API key
echo     2. Endpoint: https://^<host-pc^>.ts.net/mcp  (Authorization: Bearer ^<token^>)
echo     3. Verify with list-tools, then call-tool agent_bootstrap
echo     See README section 5 for details.
goto :done

:nourl
echo  [!] No URL produced. Check logs\watchdog.log

:done
echo.
echo  Local Admin Dashboard (localhost only):
echo     http://127.0.0.1:8768  (login with admin-token.txt)
echo  ------------------------------------------------
echo.
echo  Press any key to close this window.
pause >nul
endlocal
