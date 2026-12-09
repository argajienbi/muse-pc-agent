#!/usr/bin/env bash
# =============================================================================
#  Muse PC Agent - First-Time Setup (Linux)
#
#  Run once after cloning/downloading:
#      chmod +x setup.sh start.sh new-token.sh && ./setup.sh
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

echo "=== Muse PC Agent Setup (Linux) ==="

# 1. Verify Python 3.11+ & venv module
if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 not found. Install Python 3.11+ first." >&2
  exit 1
fi

PY_OK="$(python3 -c 'import sys; print(1 if sys.version_info >= (3, 11) else 0)')"
PY_VER="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")')"
if [[ "$PY_OK" != "1" ]]; then
  echo "ERROR: Python 3.11+ is required (found $PY_VER)." >&2
  exit 1
fi
echo "[1/5] Using Python $PY_VER ($(command -v python3))"

if ! python3 -m venv --help >/dev/null 2>&1 || ! python3 -m ensurepip --version >/dev/null 2>&1; then
  PY_MM="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
  echo "ERROR: python3-venv / ensurepip module is missing for Python $PY_MM." >&2
  echo "       On Ubuntu/Debian/Mint run: sudo apt update && sudo apt install -y python${PY_MM}-venv" >&2
  exit 1
fi

# 2. Create isolated .venv
VENV_PY="$ROOT/.venv/bin/python"
if [[ ! -x "$VENV_PY" ]]; then
  echo "[2/5] Creating virtual environment (.venv)..."
  if ! python3 -m venv "$ROOT/.venv"; then
    rm -rf "$ROOT/.venv"
    echo "ERROR: Failed to create .venv." >&2
    exit 1
  fi
else
  echo "[2/5] Virtual environment (.venv) already exists."
fi

# 3. Install pinned dependencies and verify mcp==1.x
echo "[3/5] Installing pinned dependencies from requirements.txt..."
"$VENV_PY" -m pip install --upgrade pip -q
"$VENV_PY" -m pip install -r "$ROOT/requirements.txt" -q

MCP_MAJOR="$("$VENV_PY" -c 'from importlib.metadata import version; v=version("mcp"); print(v.split(".")[0])' 2>/dev/null || echo "0")"
MCP_VER="$("$VENV_PY" -c 'from importlib.metadata import version; print(version("mcp"))' 2>/dev/null || echo "unknown")"
if [[ "$MCP_MAJOR" != "1" ]]; then
  echo "ERROR: .venv has mcp==$MCP_VER (expected 1.x). Aborting." >&2
  exit 1
fi
echo "      Verified mcp==$MCP_VER"

# 4. Generate OS-aware conservative config.json if missing (never overwrite existing config)
CREATED_FRESH_CONFIG=0
if [[ ! -f "$ROOT/config.json" ]]; then
  "$VENV_PY" -c 'import config; config.ensure_exists()'
  CREATED_FRESH_CONFIG=1
  echo "[4/5] Created conservative Linux-ready config.json (default_policy=deny, scope=project, tunnel.expose=private)."
else
  echo "[4/5] config.json already exists (kept intact)."
fi

# Explicit opt-in for public Tailscale Funnel (interactive fresh install only; default = private)
if [[ "$CREATED_FRESH_CONFIG" == "1" && -t 0 ]]; then
  echo ""
  echo "=== Optional Public Exposure (Tailscale Funnel) ==="
  echo "By default, tunnel.expose is set to 'private' (Tailscale Serve, tailnet-only)."
  echo "WARNING: Enabling public Funnel exposes MCP service (127.0.0.1:8767) on public HTTPS."
  echo "         Anyone outside your tailnet who reaches your Funnel URL can attempt requests (token-gated)."
  echo "         You can disable it anytime in Dashboard -> Settings (Tunnel Expose = private) or 'tailscale funnel --https=443 off'."
  read -r -p "Enable public Tailscale Funnel now? [y/N] " FUNNEL_ANS || FUNNEL_ANS=""
  if [[ "$FUNNEL_ANS" =~ ^[Yy]([Ee][Ss])?$ ]]; then
    "$VENV_PY" -c "import config; config.set_value('tunnel.expose', 'public')"
    echo "  -> Public Tailscale Funnel enabled (tunnel.expose=public)."
  else
    echo "  -> Kept private Tailscale mode (tunnel.expose=private)."
  fi
fi

# 5. Generate MCP & Admin tokens (0600) and mark scripts executable
echo "[5/5] Ensuring secret tokens exist (chmod 600)..."
chmod +x "$ROOT/setup.sh" "$ROOT/start.sh" "$ROOT/new-token.sh"
if [[ ! -f "$ROOT/secret-token.txt" ]]; then
  "$ROOT/new-token.sh" | grep -v '^Token:' || true
fi
if [[ ! -f "$ROOT/admin-token.txt" ]]; then
  "$ROOT/new-token.sh" --admin | grep -v '^Token:' || true
fi

echo ""
echo "--- Optional Linux Tools Check ---"
MISSING_GUI=()
for cmd in tailscale cloudflared wmctrl xdotool scrot grim xclip wl-copy notify-send; do
  if command -v "$cmd" >/dev/null 2>&1; then
    printf "  [OK]      %s (%s)\n" "$cmd" "$(command -v "$cmd")"
  else
    printf "  [missing] %s\n" "$cmd"
    if [[ "$cmd" == "wmctrl" || "$cmd" == "xdotool" || "$cmd" == "scrot" || "$cmd" == "xclip" ]]; then
      MISSING_GUI+=("$cmd")
    fi
  fi
done
if [[ ${#MISSING_GUI[@]} -gt 0 ]]; then
  echo ""
  echo "Tip (X11 Desktop GUI/Window/Screenshot tools):"
  echo "  sudo apt install -y wmctrl xdotool scrot xclip libnotify-bin python3-tk"
  echo "(For Wayland desktops, also install: grim wl-clipboard)"
fi

echo ""
echo "=== Setup Complete! ==="
echo "Workspace Onboarding (Least-Privilege Default):"
echo "  - No workspace folders are approved yet (allowed_projects = [])."
echo "  - Project-scoped file, Git, and shell operations are restricted until you add folder(s)"
echo "    in Dashboard -> Security -> Profiles & Scope."
echo ""
echo "Next steps:"
echo "  1. Start the agent:"
echo "       ./start.sh --mode tailscale"
echo "     (or --mode cloudflare for a quick URL, or --mode none for local-only)"
echo "  2. Open Local Admin Dashboard:"
echo "       http://127.0.0.1:8768  (login using token in admin-token.txt)"
echo "     If running on a headless/remote Linux server, forward the port via SSH:"
echo "       ssh -L 18768:127.0.0.1:8768 user@your-linux-host"
echo "       and open http://127.0.0.1:18768 in your local browser."
echo "  3. Add your project folder(s) under Security -> Profiles & Scope."
echo "  4. Connect Muse to the MCP URL (see README section 5): endpoint https://<host-pc>.ts.net/mcp with the token in secret-token.txt as the API key (Authorization: Bearer)."
