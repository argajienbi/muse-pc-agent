#!/usr/bin/env bash
# =============================================================================
#  Muse PC Agent - Verified Linux Installer / Updater (T-028)
#
#  Pins installation to a stable GitHub Release tag (or explicit --tag / GPA_TAG),
#  verifies SHA256SUMS.txt before extracting, preserves existing config/tokens,
#  and backs up user state with automatic recovery on failure.
# =============================================================================
set -euo pipefail

TAG="${GPA_TAG:-}"
TARGET_DIR="${GPA_DIR:-$HOME/muse-pc-agent}"
API_BASE="${GPA_API_BASE:-https://api.github.com/repos/argajienbi/muse-pc-agent}"
DOWNLOAD_BASE="${GPA_DOWNLOAD_BASE:-https://github.com/argajienbi/muse-pc-agent/releases/download}"
SKIP_SETUP=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tag) TAG="${2:-}"; shift 2 ;;
    --dir) TARGET_DIR="${2:-}"; shift 2 ;;
    --api-base) API_BASE="${2:-}"; shift 2 ;;
    --download-base) DOWNLOAD_BASE="${2:-}"; shift 2 ;;
    --skip-setup) SKIP_SETUP=1; shift ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

TAG_REGEX='^v[0-9]+\.[0-9]+\.[0-9]+(-(rc|alpha|beta)\.[0-9]+)?$'

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 is required for verified release resolution." >&2
  exit 1
fi

assert_safe_url() {
  local url="$1"
  local base="$2"
  python3 - "$url" "$base" <<'PY'
import sys, urllib.parse
u, b = sys.argv[1], sys.argv[2].rstrip("/")
p = urllib.parse.urlsplit(u)
if p.scheme != "https" and p.hostname not in ("127.0.0.1", "localhost"):
    raise SystemExit(f"Refusing non-HTTPS download URL: {u}")
if not u.startswith(b):
    raise SystemExit(f"URL {u} does not match expected base {b}")
PY
}

http_get() {
  local url="$1"
  local out="$2"
  local base="$3"
  assert_safe_url "$url" "$base"
  local part="${out}.part"
  rm -f "$part"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$part"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$part" "$url"
  else
    echo "ERROR: Neither curl nor wget is installed." >&2
    exit 1
  fi
  if [[ ! -s "$part" ]]; then
    echo "ERROR: Downloaded file is empty or incomplete: $url" >&2
    rm -f "$part"
    exit 1
  fi
  mv -f "$part" "$out"
}

compute_sha256() {
  local f="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$f" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$f" | awk '{print tolower($1)}'
  else
    python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$f"
  fi
}

verify_sha256_manifest() {
  local manifest="$1"
  local filepath="$2"
  local expected_name="$3"
  local actual_hash
  actual_hash="$(compute_sha256 "$filepath")"
  python3 - "$manifest" "$expected_name" "$actual_hash" <<'PY'
import re, sys
manifest_path, expected_name, actual_hash = sys.argv[1], sys.argv[2], sys.argv[3].lower()
if "/" in expected_name or "\\" in expected_name or ".." in expected_name:
    raise SystemExit(f"Unsafe filename rejected: {expected_name}")
seen = {}
with open(manifest_path, encoding="utf-8") as fh:
    for raw in fh:
        line = raw.strip()
        if not line:
            continue
        m = re.match(r"^([0-9a-fA-F]{64})\s+\*?([^\s/\\]+)$", line)
        if not m:
            raise SystemExit(f"Malformed SHA256SUMS.txt entry: {line}")
        digest, fname = m.group(1).lower(), m.group(2)
        if fname == "SHA256SUMS.txt":
            raise SystemExit("Invalid manifest: SHA256SUMS.txt must not reference itself.")
        if fname in seen:
            raise SystemExit(f"Duplicate filename in SHA256SUMS.txt: {fname}")
        seen[fname] = digest
if expected_name not in seen:
    raise SystemExit(f"Missing entry '{expected_name}' in SHA256SUMS.txt")
if actual_hash != seen[expected_name]:
    raise SystemExit(f"SHA-256 mismatch for {expected_name}: expected {seen[expected_name]}, got {actual_hash}")
print(actual_hash)
PY
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

if [[ -z "$TAG" ]]; then
  REL_JSON="$TMP_DIR/releases.json"
  http_get "${API_BASE%/}/releases" "$REL_JSON" "$API_BASE"
  TAG="$(python3 - "$REL_JSON" <<'PY'
import json, re, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
if isinstance(data, dict):
    data = [data]
for rel in data:
    if rel.get("draft") or rel.get("prerelease"):
        continue
    t = str(rel.get("tag_name") or "")
    if re.match(r"^v\d+\.\d+\.\d+$", t):
        print(t)
        raise SystemExit(0)
raise SystemExit("No stable release found.")
PY
)"
else
  if [[ ! "$TAG" =~ $TAG_REGEX ]]; then
    echo "ERROR: Invalid release tag format '$TAG' (expected vX.Y.Z)." >&2
    exit 1
  fi
  REL_JSON="$TMP_DIR/release_tag.json"
  http_get "${API_BASE%/}/releases/tags/${TAG}" "$REL_JSON" "$API_BASE"
  python3 - "$REL_JSON" "$TAG" <<'PY'
import json, sys
rel = json.load(open(sys.argv[1], encoding="utf-8"))
req = sys.argv[2]
if rel.get("draft"):
    raise SystemExit(f"Release {req} is a draft and cannot be installed.")
if str(rel.get("tag_name") or "") != req:
    raise SystemExit(f"Metadata tag_name mismatch: {rel.get('tag_name')} != {req}")
PY
fi

ARCHIVE_NAME="muse-pc-agent-${TAG}.tar.gz"
REL_DL_BASE="${DOWNLOAD_BASE%/}/${TAG}"

echo "=== Muse PC Agent Verified Installer (Linux) ==="
echo "Target version : $TAG"
echo "Target folder  : $TARGET_DIR"

SUMS_PATH="$TMP_DIR/SHA256SUMS.txt"
TAR_PATH="$TMP_DIR/${ARCHIVE_NAME}"

echo "[1/4] Downloading SHA256SUMS.txt and ${ARCHIVE_NAME} from release ${TAG}..."
http_get "${REL_DL_BASE}/SHA256SUMS.txt" "$SUMS_PATH" "$REL_DL_BASE"
http_get "${REL_DL_BASE}/${ARCHIVE_NAME}" "$TAR_PATH" "$REL_DL_BASE"

echo "[2/4] Verifying SHA-256 checksum..."
VERIFIED_HASH="$(verify_sha256_manifest "$SUMS_PATH" "$TAR_PATH" "$ARCHIVE_NAME")"
echo "      Verified ${ARCHIVE_NAME} (${VERIFIED_HASH})"

echo "[3/4] Extracting verified release archive..."
EXTRACT_DIR="$TMP_DIR/extract"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$TAR_PATH" -C "$EXTRACT_DIR"
SRC_DIR="$(find "$EXTRACT_DIR" -mindepth 1 -maxdepth 1 -type d | head -n1)"
if [[ -z "$SRC_DIR" ]]; then
  echo "ERROR: Extracted archive did not contain a root directory." >&2
  exit 1
fi

USER_DATA_FILES=(
  config.json secret-token.txt admin-token.txt admin-totp.txt
  memory.md AGENT_RULES.md prompts.json tasks.json profiles.json mcp_servers.json
)

if [[ -d "$TARGET_DIR" ]]; then
  STAMP="$(date +%Y%m%d_%H%M%S)"
  BACKUP_DIR="$TARGET_DIR/.upgrade_backup_${STAMP}"
  mkdir -p "$BACKUP_DIR"
  for uf in "${USER_DATA_FILES[@]}"; do
    if [[ -f "$TARGET_DIR/$uf" ]]; then
      cp -p "$TARGET_DIR/$uf" "$BACKUP_DIR/$uf"
    fi
  done
  echo "      Backed up existing user config/tokens to $BACKUP_DIR"
  restore_backup() {
    echo "WARNING: Upgrade failed; restoring user files from $BACKUP_DIR..." >&2
    for uf in "${USER_DATA_FILES[@]}"; do
      if [[ -f "$BACKUP_DIR/$uf" ]]; then
        cp -p "$BACKUP_DIR/$uf" "$TARGET_DIR/$uf"
      fi
    done
  }
  trap 'restore_backup; rm -rf "$TMP_DIR"' ERR
  rsync_exclude=()
  for uf in "${USER_DATA_FILES[@]}"; do
    if [[ -e "$TARGET_DIR/$uf" ]]; then
      rsync_exclude+=("$uf")
    fi
  done
  (
    cd "$SRC_DIR"
    for item in * .[!.]* ..?*; do
      [[ -e "$item" ]] || continue
      skip=0
      for ex in "${rsync_exclude[@]:-}"; do
        if [[ "$item" == "$ex" ]]; then
          skip=1
          break
        fi
      done
      if [[ "$skip" == "0" ]]; then
        cp -a "$item" "$TARGET_DIR/"
      fi
    done
  )
  trap 'rm -rf "$TMP_DIR"' EXIT
else
  mkdir -p "$(dirname "$TARGET_DIR")"
  mv "$SRC_DIR" "$TARGET_DIR"
fi

if [[ "$SKIP_SETUP" == "0" ]]; then
  echo "[4/4] Running setup.sh..."
  cd "$TARGET_DIR"
  chmod +x setup.sh start.sh new-token.sh
  ./setup.sh
else
  echo "[4/4] Setup skipped (--skip-setup)."
fi
