param(
    [Parameter(Mandatory = $true)][ValidateSet("Start", "Stop", "Status")][string]$Action
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Desktop = [Environment]::GetFolderPath("Desktop")
$StartMenu = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs"

$shell = New-Object -ComObject WScript.Shell

function New-Shortcut {
    param($Path, $Target, $Icon, $Desc, $WorkDir)
    $sc = $shell.CreateShortcut($Path)
    $sc.TargetPath = $Target
    $sc.WorkingDirectory = $WorkDir
    $sc.Description = $Desc
    $sc.IconLocation = $Icon
    $sc.WindowStyle = 1
    $sc.Save()
    Write-Output "created: $Path"
}

$icons = @{
    Start  = "$Root\Muse Agent - Start.cmd,0"
    Stop   = "$Root\Muse Agent - Stop.cmd,0"
    Status = "$Root\Muse Agent - Status.cmd,0"
}

$targets = @{
    Start  = "$Root\Muse Agent - Start.cmd"
    Stop   = "$Root\Muse Agent - Stop.cmd"
    Status = "$Root\Muse Agent - Status.cmd"
}

$descs = @{
    Start  = "Start Muse PC Agent (MCP server + Tailscale Funnel, permanent URL). Copies the MCP URL to the clipboard."
    Stop   = "Stop Muse PC Agent (MCP server + watchdog + tunnel)."
    Status = "Check Muse PC Agent status and health."
}

New-Shortcut -Path (Join-Path $Desktop "Muse Agent - $Action.lnk") `
             -Target $targets[$Action] -Icon $icons[$Action] -Desc $descs[$Action] -WorkDir $Root

New-Shortcut -Path (Join-Path $StartMenu "Muse Agent - $Action.lnk") `
             -Target $targets[$Action] -Icon $icons[$Action] -Desc $descs[$Action] -WorkDir $Root

Write-Output "===SUMMARY==="
Write-Output "Desktop: $Desktop"
Write-Output "StartMenu: $StartMenu"
Write-Output "Created: Muse Agent - $Action.lnk (Desktop + Start Menu)"
Write-Output "============="
