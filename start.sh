#!/usr/bin/env bash
# =============================================================================
#  Muse PC Agent - Start / Restart / Status / Stop (Linux)
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

VENV_PY="$ROOT/.venv/bin/python"
if [[ ! -x "$VENV_PY" ]]; then
  VENV_PY="$(command -v python3 || true)"
fi

MODE=""
EXPOSE=""
PORT=""
HTTPS_PORT=""
FORCE_OVERWRITE=""
ADMIN_PORT=""
ADMIN_ENABLED=""
ACTION="start"
DOCTOR_JSON=0
BUNDLE_OUTPUT=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode|-m)
      MODE="${2:-}"
      shift 2
      ;;
    --expose|-e)
      EXPOSE="${2:-}"
      shift 2
      ;;
    --port|-p)
      PORT="${2:-}"
      shift 2
      ;;
    --https-port)
      HTTPS_PORT="${2:-}"
      shift 2
      ;;
    --admin-port)
      ADMIN_PORT="${2:-}"
      shift 2
      ;;
    --status)
      ACTION="status"
      shift
      ;;
    --doctor)
      ACTION="doctor"
      shift
      ;;
    --bundle)
      ACTION="bundle"
      shift
      ;;
    --output)
      BUNDLE_OUTPUT="${2:-}"
      shift 2
      ;;
    --json)
      DOCTOR_JSON=1
      shift
      ;;
    --stop)
      ACTION="stop"
      shift
      ;;
    -h|--help)
      echo "Usage: ./start.sh [--mode tailscale|cloudflare|none] [--expose public|private] [--port 8767] [--https-port 443|8443|10000] [--admin-port 8768] [--status] [--doctor [--json]] [--bundle [--output path]] [--stop]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [[ "$ACTION" == "doctor" ]]; then
  if [[ -z "$VENV_PY" ]]; then
    echo "ERROR: Python interpreter not found (.venv/bin/python or python3)." >&2
    exit 1
  fi
  DOC_ARGS=("$ROOT/doctor.py" "--base-dir" "$ROOT")
  if [[ "$DOCTOR_JSON" -eq 1 ]]; then
    DOC_ARGS+=("--json")
  fi
  "$VENV_PY" "${DOC_ARGS[@]}"
  exit $?
fi

if [[ "$ACTION" == "bundle" ]]; then
  if [[ -z "$VENV_PY" ]]; then
    echo "ERROR: Python interpreter not found (.venv/bin/python or python3)." >&2
    exit 1
  fi
  DOC_ARGS=("$ROOT/doctor.py" "--base-dir" "$ROOT" "--bundle")
  if [[ -n "$BUNDLE_OUTPUT" ]]; then
    DOC_ARGS+=("--output" "$BUNDLE_OUTPUT")
  fi
  "$VENV_PY" "${DOC_ARGS[@]}"
  exit $?
fi

# Load defaults from config.json when flags omitted
read_cfg_defaults() {
  if [[ -n "$VENV_PY" && -f "$ROOT/config.py" ]]; then
    "$VENV_PY" -c '
import config as cfg
c = cfg.load()
print(c["server"]["port"])
print(c["admin"]["port"])
print("1" if c["admin"].get("enabled", True) else "0")
print(c["tunnel"]["mode"])
print(c["tunnel"]["expose"])
print(c["tunnel"].get("https_port", 443))
print("1" if c["tunnel"].get("force_overwrite", False) else "0")
' 2>/dev/null || printf "8767\n8768\n1\ntailscale\npublic\n443\n0\n"
  else
    printf "8767\n8768\n1\ntailscale\npublic\n443\n0\n"
  fi
}

mapfile -t CFG_LINES < <(read_cfg_defaults)
PORT="${PORT:-${CFG_LINES[0]:-8767}}"
ADMIN_PORT="${ADMIN_PORT:-${CFG_LINES[1]:-8768}}"
ADMIN_ENABLED="${ADMIN_ENABLED:-${CFG_LINES[2]:-1}}"
MODE="${MODE:-${CFG_LINES[3]:-tailscale}}"
EXPOSE="${EXPOSE:-${CFG_LINES[4]:-public}}"
HTTPS_PORT="${HTTPS_PORT:-${CFG_LINES[5]:-443}}"
FORCE_OVERWRITE="${FORCE_OVERWRITE:-${CFG_LINES[6]:-0}}"

case "$HTTPS_PORT" in
  443|8443|10000) ;;
  *)
    echo "ERROR: Invalid tunnel.https_port '$HTTPS_PORT' (must be 443, 8443, or 10000)." >&2
    exit 1
    ;;
esac

stop_processes() {
  # Stop matching processes scoped to this project directory without touching Tailscale
  local pids=()
  while IFS= read -r line; do
    [[ -n "$line" ]] && pids+=("$line")
  done < <(pgrep -f "$ROOT/(watchdog|server|admin)\.py" 2>/dev/null || true)
  while IFS= read -r line; do
    [[ -n "$line" ]] && pids+=("$line")
  done < <(pgrep -f "cloudflared tunnel.*localhost:$PORT" 2>/dev/null || true)

  if [[ ${#pids[@]} -gt 0 ]]; then
    kill -TERM "${pids[@]}" 2>/dev/null || true
    local i alive
    for _ in $(seq 1 20); do
      alive=0
      for p in "${pids[@]}"; do
        if kill -0 "$p" 2>/dev/null; then
          alive=1
          break
        fi
      done
      [[ "$alive" -eq 0 ]] && break
      sleep 0.2
    done
    local survivors=()
    for p in "${pids[@]}"; do
      if kill -0 "$p" 2>/dev/null; then
        survivors+=("$p")
      fi
    done
    if [[ ${#survivors[@]} -gt 0 ]]; then
      kill -KILL "${survivors[@]}" 2>/dev/null || true
    fi
  fi
}

stop_all() {
  stop_processes

  if [[ -n "$VENV_PY" && -f "$ROOT/tailscale_manager.py" ]] && command -v tailscale >/dev/null 2>&1; then
    "$VENV_PY" "$ROOT/tailscale_manager.py" --teardown --https-port "$HTTPS_PORT" --target-port "$PORT" >/dev/null 2>&1 || true
  fi
}

probe_http() {
  local url="$1"
  local timeout="${2:-2}"
  "$VENV_PY" -c '
import sys, urllib.request
try:
    with urllib.request.urlopen(sys.argv[1], timeout=float(sys.argv[2])) as r:
        print(r.read().decode("utf-8", "replace"))
        sys.exit(0 if r.status < 400 else 1)
except Exception:
    sys.exit(1)
' "$url" "$timeout" 2>/dev/null
}

show_status() {
  local node_name="LinuxPCAgent"
  if [[ -n "$VENV_PY" && -f "$ROOT/config.py" ]]; then
    node_name="$("$VENV_PY" -c 'import config as cfg; print(cfg.get_node_name())' 2>/dev/null || echo "LinuxPCAgent")"
  fi

  local hb_info="MISSING / DEAD"
  if [[ -f "$ROOT/logs/heartbeat.json" ]]; then
    hb_info="$("$VENV_PY" -c '
import json, sys
from datetime import datetime
try:
    hb = json.loads(open(sys.argv[1], encoding="utf-8").read())
    ts = hb.get("timestamp", "")
    age = int((datetime.now() - datetime.fromisoformat(ts)).total_seconds())
    alive = "ALIVE" if age <= 90 else "DEAD / STALE"
    print(f"{alive} (last beat {ts}, {age}s ago)")
except Exception:
    print("DEAD / UNPARSEABLE")
' "$ROOT/logs/heartbeat.json" 2>/dev/null || echo "UNKNOWN")"
  fi

  local local_ok="FAIL"
  local tools_cnt="?"
  if resp="$(probe_http "http://127.0.0.1:$PORT/health" 2)"; then
    tools_cnt="$("$VENV_PY" -c 'import json,sys; print(json.loads(sys.argv[1]).get("tools_visible", json.loads(sys.argv[1]).get("tools","?")))' "$resp" 2>/dev/null || echo "?")"
    local_ok="OK (tools=$tools_cnt)"
  fi

  local admin_ok="FAIL"
  if probe_http "http://127.0.0.1:$ADMIN_PORT/health" 2 >/dev/null; then
    admin_ok="OK (http://127.0.0.1:$ADMIN_PORT)"
  fi

  local pub_url="(none)"
  local pub_health="(skipped)"
  if [[ -f "$ROOT/public-url.txt" ]]; then
    pub_url="$(tr -d '\r\n' < "$ROOT/public-url.txt" 2>/dev/null || echo "(none)")"
    local pub_origin=""
    pub_origin="$("$VENV_PY" -c '
import sys
from urllib.parse import urlsplit
p = urlsplit(sys.argv[1])
if p.scheme in ("http", "https") and p.hostname:
    h = f"[{p.hostname}]" if ":" in p.hostname else p.hostname
    print(f"{p.scheme}://{h}" + (f":{p.port}" if p.port else ""))
' "$pub_url" 2>/dev/null || true)"
    if [[ -n "$pub_origin" ]]; then
      if probe_http "$pub_origin/health" 4 >/dev/null; then
        pub_health="OK ($pub_origin/health)"
      else
        pub_health="FAIL ($pub_origin/health)"
      fi
    fi
  fi

  echo "===SUMMARY==="
  echo "NodeName: $node_name"
  echo "Watchdog: $hb_info"
  echo "Mode: $MODE ($EXPOSE)  Port: $PORT  HTTPS_Port: $HTTPS_PORT"
  echo "LocalHealth: $local_ok"
  echo "AdminHealth: $admin_ok"
  echo "PublicURL: $pub_url"
  echo "PublicHealth: $pub_health"
  echo "Dashboard: http://127.0.0.1:$ADMIN_PORT (admin-token.txt)"
  echo "============="
}

copy_clipboard() {
  local text="$1"
  local disp="${DISPLAY:-}"
  local way="${WAYLAND_DISPLAY:-}"
  if [[ -z "$disp" && -z "$way" && -S "/tmp/.X11-unix/X0" ]]; then
    disp=":0"
  fi
  if [[ -n "$way" ]] && command -v wl-copy >/dev/null 2>&1; then
    printf '%s' "$text" | WAYLAND_DISPLAY="$way" wl-copy 2>/dev/null && return 0
  fi
  if [[ -n "$disp" ]] && command -v xclip >/dev/null 2>&1; then
    printf '%s' "$text" | DISPLAY="$disp" xclip -selection clipboard 2>/dev/null && return 0
  fi
  if [[ -n "$disp" ]] && command -v xsel >/dev/null 2>&1; then
    printf '%s' "$text" | DISPLAY="$disp" xsel -b 2>/dev/null && return 0
  fi
  return 1
}

if [[ "$ACTION" == "stop" ]]; then
  stop_all
  echo "Muse PC Agent stopped cleanly."
  exit 0
fi

if [[ "$ACTION" == "status" ]]; then
  show_status
  exit 0
fi

# Preflight check
if [[ ! -x "$ROOT/.venv/bin/python" ]]; then
  echo "ERROR: .venv not found. Run ./setup.sh first." >&2
  exit 1
fi
MCP_MAJOR="$("$VENV_PY" -c 'from importlib.metadata import version; print(version("mcp").split(".")[0])' 2>/dev/null || echo "0")"
if [[ "$MCP_MAJOR" != "1" ]]; then
  echo "ERROR: .venv mcp package must be 1.x (found major=$MCP_MAJOR). Re-run ./setup.sh." >&2
  exit 1
fi

if [[ "$MODE" == "tailscale" ]] && command -v tailscale >/dev/null 2>&1; then
  APPLY_ARGS=(--apply --https-port "$HTTPS_PORT" --target-port "$PORT" --expose "$EXPOSE")
  if [[ "$FORCE_OVERWRITE" == "1" ]]; then
    APPLY_ARGS+=(--force-overwrite)
  fi
  if ! APPLY_OUT="$("$VENV_PY" "$ROOT/tailscale_manager.py" "${APPLY_ARGS[@]}" 2>&1)"; then
    echo "ERROR: Tailscale pre-flight conflict or apply failed on HTTPS port $HTTPS_PORT:" >&2
    echo "$APPLY_OUT" >&2
    exit 1
  fi
fi

mkdir -p "$ROOT/logs"
stop_processes

TOKEN=""
if [[ -f "$ROOT/secret-token.txt" ]]; then
  TOKEN="$(tr -d '\r\n' < "$ROOT/secret-token.txt")"
fi

# Write logs/runtime.json BEFORE spawning watchdog
"$VENV_PY" -c '
import json, sys
from pathlib import Path
rt = {
    "mode": sys.argv[1],
    "expose": sys.argv[2],
    "https_port": int(sys.argv[3]),
    "force_overwrite": sys.argv[4] == "1",
    "target": int(sys.argv[5]),
    "token": sys.argv[6],
    "port": int(sys.argv[5]),
    "admin_enabled": sys.argv[7] == "1",
    "admin_port": int(sys.argv[8]),
}
Path(sys.argv[9]).write_text(json.dumps(rt, indent=2) + "\n", encoding="utf-8")
' "$MODE" "$EXPOSE" "$HTTPS_PORT" "$FORCE_OVERWRITE" "$PORT" "$TOKEN" "$ADMIN_ENABLED" "$ADMIN_PORT" "$ROOT/logs/runtime.json"

nohup "$VENV_PY" "$ROOT/watchdog.py" >> "$ROOT/logs/watchdog.out.log" 2>> "$ROOT/logs/watchdog.err.log" < /dev/null &
WD_PID=$!

# Wait for MCP /health (up to 15s)
MCP_READY=0
for _ in $(seq 1 30); do
  if probe_http "http://127.0.0.1:$PORT/health" 1 >/dev/null; then
    MCP_READY=1
    break
  fi
  sleep 0.5
done

# Wait briefly for Admin /health
if [[ "$ADMIN_ENABLED" == "1" ]]; then
  for _ in $(seq 1 15); do
    if probe_http "http://127.0.0.1:$ADMIN_PORT/health" 1 >/dev/null; then
      break
    fi
    sleep 0.4
  done
fi

PUB_BASE=""
if [[ "$MODE" == "tailscale" ]] && command -v tailscale >/dev/null 2>&1; then
  PUB_BASE="$("$VENV_PY" "$ROOT/tailscale_manager.py" --public-url --https-port "$HTTPS_PORT" --target-port "$PORT" --expose "$EXPOSE" 2>/dev/null || true)"
elif [[ "$MODE" == "cloudflare" ]]; then
  for _ in $(seq 1 25); do
    for lf in "$ROOT/logs/tunnel.log" "$ROOT/logs/tunnel.err.log"; do
      if [[ -f "$lf" ]]; then
        hit="$(grep -Eo 'https://[a-zA-Z0-9-]+\.trycloudflare\.com' "$lf" | tail -n1 || true)"
        if [[ -n "$hit" ]]; then
          PUB_BASE="$hit"
          break 2
        fi
      fi
    done
    sleep 0.6
  done
fi

if [[ -n "$PUB_BASE" ]]; then
  if [[ -n "$TOKEN" ]]; then
    MCP_URL="$PUB_BASE/$TOKEN/mcp"
  else
    MCP_URL="$PUB_BASE/mcp"
  fi
  printf '%s' "$MCP_URL" > "$ROOT/public-url.txt"
  CLIP_NOTE="Not copied (no clipboard tool/display)"
  if copy_clipboard "$MCP_URL"; then
    CLIP_NOTE="MCP URL copied"
  fi
else
  MCP_URL="http://127.0.0.1:$PORT/${TOKEN:+$TOKEN/}mcp"
  CLIP_NOTE="N/A"
fi

# Update logs/state.json with watchdog_pid & base metadata
"$VENV_PY" -c '
import json, sys
from datetime import datetime
from pathlib import Path
p = Path(sys.argv[1])
st = {}
if p.exists():
    try:
        st = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        st = {}
st.update({
    "watchdog_pid": int(sys.argv[2]),
    "mode": sys.argv[3],
    "port": int(sys.argv[4]),
    "admin_port": int(sys.argv[5]),
    "started_at": datetime.now().isoformat(timespec="seconds"),
})
p.write_text(json.dumps(st, indent=2) + "\n", encoding="utf-8")
' "$ROOT/logs/state.json" "$WD_PID" "$MODE" "$PORT" "$ADMIN_PORT"

echo "===SUMMARY==="
echo "Mode: $MODE ($EXPOSE)"
echo "Watchdog: running  PID=$WD_PID"
echo "MCP_Server: $([[ "$MCP_READY" -eq 1 ]] && echo "running" || echo "starting")  port=$PORT"
if [[ "$ADMIN_ENABLED" == "1" ]]; then
  echo "Admin_UI: http://127.0.0.1:$ADMIN_PORT (localhost only)"
fi
echo "PublicURL: ${PUB_BASE:-(none)}"
echo "MCP_Endpoint: $MCP_URL"
if [[ -n "$PUB_BASE" ]]; then
  echo "Health: $PUB_BASE/health"
else
  echo "Health: http://127.0.0.1:$PORT/health"
fi
echo "Auth: $([[ -n "$TOKEN" ]] && echo "token required" || echo "open")"
echo "Clipboard: $CLIP_NOTE"
echo "StateFile: $ROOT/logs/state.json"
echo "============="
