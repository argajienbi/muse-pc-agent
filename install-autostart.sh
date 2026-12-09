#!/usr/bin/env bash
# =============================================================================
#  Muse PC Agent - Non-Destructive Linux Autostart Installer (systemd / XDG)
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

VENV_PY="$ROOT/.venv/bin/python"
if [[ ! -x "$VENV_PY" ]]; then
  VENV_PY="$(command -v python3 || true)"
fi

ACTION=""
ENABLE_LINGER=0

usage() {
  cat <<'EOF'
Usage: ./install-autostart.sh [--enable | --disable | --status] [--linger]

Options:
  --enable    Install & enable user login autostart (does not kill or duplicate active services)
  --disable   Disable & remove login autostart unit/desktop entry (NEVER stops active services or deletes data)
  --status    Show read-only autostart status (backend, path, enabled, linger)
  --linger    Explicitly run `loginctl enable-linger "$USER"` (administrator opt-in for headless boot survival)
  -h, --help  Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --enable)
      ACTION="enable"
      shift
      ;;
    --disable)
      ACTION="disable"
      shift
      ;;
    --status)
      ACTION="status"
      shift
      ;;
    --linger)
      ENABLE_LINGER=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ -z "$ACTION" && "$ENABLE_LINGER" -eq 0 ]]; then
  ACTION="status"
fi

if [[ -z "$VENV_PY" ]]; then
  echo "ERROR: Python interpreter not found (.venv/bin/python or python3)." >&2
  exit 1
fi

run_status() {
  "$VENV_PY" -c '
import json, sys
from pathlib import Path
import platform_os as pos
st = pos.autostart_status(Path(sys.argv[1]))
print(json.dumps(st, indent=2))
' "$ROOT"
}

if [[ "$ACTION" == "enable" ]]; then
  "$VENV_PY" -c '
import json, sys
from pathlib import Path
import platform_os as pos
res = pos.set_autostart(Path(sys.argv[1]), True)
print(json.dumps(res, indent=2))
sys.exit(0 if res.get("ok") else 1)
' "$ROOT"
  echo "NOTE: User-level systemd linger is opt-in. Pass --linger if you want user services to start on boot before interactive login."
elif [[ "$ACTION" == "disable" ]]; then
  "$VENV_PY" -c '
import json, sys
from pathlib import Path
import platform_os as pos
res = pos.set_autostart(Path(sys.argv[1]), False)
print(json.dumps(res, indent=2))
sys.exit(0 if res.get("ok") else 1)
' "$ROOT"
elif [[ "$ACTION" == "status" ]]; then
  run_status
fi

if [[ "$ENABLE_LINGER" -eq 1 ]]; then
  if ! command -v loginctl >/dev/null 2>&1; then
    echo "ERROR: loginctl is not available on this host." >&2
    exit 1
  fi
  TARGET_USER="${USER:-$(id -un)}"
  echo "Enabling systemd linger for user: $TARGET_USER"
  loginctl enable-linger "$TARGET_USER"
fi
