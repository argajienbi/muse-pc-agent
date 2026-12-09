# =============================================================================
#  Muse PC Agent - First-Time Setup (Windows)
#
#  Run once after downloading/cloning:
#      powershell -ExecutionPolicy Bypass -File .\setup.ps1
# =============================================================================

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

Write-Output "=== Muse PC Agent Setup ==="

# 1. Verify Python
$py = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $py) {
    Write-Error "Python 3.11+ not found in PATH. Install Python from https://www.python.org/downloads/ first."
    exit 1
}
$ver = & $py -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
Write-Output "[1/5] Using Python $ver ($py)"

# 2. Create isolated .venv
$venvPy = Join-Path $Root ".venv\Scripts\python.exe"
if (-not (Test-Path $venvPy)) {
    Write-Output "[2/5] Creating virtual environment (.venv)..."
    & $py -m venv .venv
} else {
    Write-Output "[2/5] Virtual environment (.venv) already exists."
}

# 3. Install pinned dependencies
Write-Output "[3/5] Installing pinned dependencies from requirements.txt..."
& $venvPy -m pip install --upgrade pip -q
& $venvPy -m pip install -r (Join-Path $Root "requirements.txt") -q

# 4. Generate conservative config.json if missing (never overwrite existing config)
$cfgPath = Join-Path $Root "config.json"
$createdFreshConfig = $false
if (-not (Test-Path $cfgPath)) {
    & $venvPy -c "import config; config.ensure_exists()"
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Failed to initialize config.json."
        exit 1
    }
    $createdFreshConfig = $true
    Write-Output "[4/5] Created conservative config.json (default_policy=deny, scope=project, tunnel.expose=private)."
} else {
    Write-Output "[4/5] config.json already exists (kept intact)."
}

# Explicit opt-in for public Tailscale Funnel (interactive fresh install only; default = private)
if ($createdFreshConfig) {
    $isInteractive = $false
    try {
        $isInteractive = [Environment]::UserInteractive -and (-not [Console]::IsInputRedirected)
    } catch {
        $isInteractive = $false
    }
    if ($isInteractive) {
        Write-Output ""
        Write-Output "=== Optional Public Exposure (Tailscale Funnel) ==="
        Write-Output "By default, tunnel.expose is set to 'private' (Tailscale Serve, tailnet-only)."
        Write-Output "WARNING: Enabling public Funnel exposes MCP service (127.0.0.1:8767) on public HTTPS."
        Write-Output "         Anyone outside your tailnet who reaches your Funnel URL can attempt requests (token-gated)."
        Write-Output "         You can disable it anytime in Dashboard -> Settings (Tunnel Expose = private) or 'tailscale funnel --https=443 off'."
        $ans = Read-Host "Enable public Tailscale Funnel now? [y/N]"
        if ($ans -match '^(y|yes)$') {
            & $venvPy -c "import config; config.set_value('tunnel.expose', 'public')"
            Write-Output "  -> Public Tailscale Funnel enabled (tunnel.expose=public)."
        } else {
            Write-Output "  -> Kept private Tailscale mode (tunnel.expose=private)."
        }
    }
}

# 5. Generate MCP & Admin tokens (user-only ACL)
Write-Output "[5/5] Ensuring secret tokens exist..."
if (-not (Test-Path (Join-Path $Root "secret-token.txt"))) {
    & (Join-Path $Root "new-token.ps1") | Select-String -NotMatch "^Token:"
}
if (-not (Test-Path (Join-Path $Root "admin-token.txt"))) {
    & (Join-Path $Root "new-token.ps1") -Admin | Select-String -NotMatch "^Token:"
}

Write-Output ""
Write-Output "=== Setup Complete! ==="
Write-Output "Workspace Onboarding (Least-Privilege Default):"
Write-Output "  - No workspace folders are approved yet (allowed_projects = [])."
Write-Output "  - Project-scoped file, Git, and shell operations are restricted until you add folder(s)"
Write-Output "    in Dashboard -> Security -> Profiles & Scope."
Write-Output ""
Write-Output "Next steps:"
Write-Output "  1. Start the agent:"
Write-Output "       powershell -ExecutionPolicy Bypass -File .\start.ps1 -Mode tailscale"
Write-Output "     (or -Mode cloudflare for temporary URL, or -Mode none for local-only)"
Write-Output "  2. Open Local Admin Dashboard:"
Write-Output "       http://127.0.0.1:8768  (login using token in admin-token.txt)"
Write-Output "  3. Add your project folder(s) under Security -> Profiles & Scope."
Write-Output "  4. Connect Muse to the MCP URL (see README section 5): endpoint https://<host-pc>.ts.net/mcp with the token in secret-token.txt as the API key (Authorization: Bearer)."
