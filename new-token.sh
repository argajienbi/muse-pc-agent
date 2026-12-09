#!/usr/bin/env bash
# Generate a shared secret for the MCP endpoint (secret-token.txt)
# or the local admin dashboard (--admin -> admin-token.txt).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FORCE=0
ADMIN=0
LENGTH=32

while [[ $# -gt 0 ]]; do
  case "$1" in
    --force|-f)
      FORCE=1
      shift
      ;;
    --admin|-a)
      ADMIN=1
      shift
      ;;
    --length|-l)
      LENGTH="${2:-32}"
      shift 2
      ;;
    -h|--help)
      echo "Usage: ./new-token.sh [--force] [--admin] [--length N]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [[ "$ADMIN" -eq 1 ]]; then
  TOKEN_FILE="$ROOT/admin-token.txt"
else
  TOKEN_FILE="$ROOT/secret-token.txt"
fi

if [[ -f "$TOKEN_FILE" && "$FORCE" -ne 1 ]]; then
  echo "Token already exists: $TOKEN_FILE"
  echo "Use --force to regenerate (you will have to update the API key in Muse)."
  exit 0
fi

PY_BIN="python3"
if [[ -x "$ROOT/.venv/bin/python" ]]; then
  PY_BIN="$ROOT/.venv/bin/python"
fi

TOKEN="$("$PY_BIN" -c 'import secrets, sys; print(secrets.token_urlsafe(int(sys.argv[1])), end="")' "$LENGTH")"
printf '%s' "$TOKEN" > "$TOKEN_FILE"
chmod 600 "$TOKEN_FILE"

echo "===SUMMARY==="
echo "TokenFile: $TOKEN_FILE"
echo "TokenLength: ${#TOKEN}"
echo "Token: $TOKEN"
echo "Next: restart the agent so it picks up the token"
echo "      $ROOT/start.sh"
echo "============="
