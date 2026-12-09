param([switch]$Install, [switch]$Uninstall)

# Register the Muse PC Agent to start automatically when the user logs in.
#
# Uses the Startup folder (no admin rights needed, unlike Task Scheduler or
# a Windows service). Runs inside the interactive desktop session, which is
# required for the GUI automation tools.

$ErrorActionPreference = "Continue"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Startup = [Environment]::GetFolderPath("Startup")
$Shortcut = Join-Path $Startup "Muse PC Agent.lnk"

$shell = New-Object -ComObject WScript.Shell

function Remove-Shortcut {
    if (Test-Path $Shortcut) {
        Remove-Item $Shortcut -Force
        Write-Output "removed: $Shortcut"
        return $true
    }
    Write-Output "not present: $Shortcut"
    return $false
}

if ($Uninstall) {
    Remove-Shortcut | Out-Null
    Write-Output "===SUMMARY==="
    Write-Output "Autostart: REMOVED"
    Write-Output "============="
    exit 0
}

if (-not $Install) {
    Write-Output "Usage: install-autostart.ps1 -Install | -Uninstall"
    Write-Output ""
    Write-Output "Current state:"
    Write-Output "  Startup shortcut exists: $(Test-Path $Shortcut)"
    Write-Output "  Path: $Shortcut"
    exit 0
}

$sc = $shell.CreateShortcut($Shortcut)
$sc.TargetPath = "powershell.exe"
$sc.Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$Root\start.ps1`""
$sc.WorkingDirectory = $Root
$sc.Description = "Muse PC Agent - MCP server + Local Admin Dashboard"
$sc.IconLocation = "$Root\Muse Agent - Start.cmd,0"
$sc.WindowStyle = 7   # minimized
$sc.Save()

Write-Output "===SUMMARY==="
Write-Output "Autostart: INSTALLED"
Write-Output "Shortcut: $Shortcut"
Write-Output "Command: $($sc.Arguments)"
Write-Output "Starts at: user logon (Startup folder, no admin needed)"
Write-Output "============="
