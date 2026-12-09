"""
Thread-safe configuration loader/writer for Muse PC Agent (F-001 / F-002).

Single source of truth: ``config.json`` in the project root.
- Cached by file mtime for zero-overhead hot-reload.
- Deep-merged with DEFAULT_CONFIG so newly added keys always have safe defaults.
- Atomic writes via temporary file + os.replace.
- Enforces non-negotiable security invariants:
    * admin.host MUST stay "127.0.0.1" (never exposed publicly)
    * admin.port MUST NOT collide with server.port or tunnel.target_port
- Phase 0: Schema v2 migration, Safe Recovery Mode, conservative first-install defaults.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shutil
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import platform_os as pos

BASE_DIR = Path(__file__).resolve().parent
CONFIG_FILE = BASE_DIR / "config.json"

# Schema version - increment when breaking changes require migration
SCHEMA_VERSION = 2


def get_app_version() -> str:
    vp = BASE_DIR / "VERSION"
    try:
        return vp.read_text(encoding="utf-8").strip() or "1.2.1"
    except OSError:
        return "1.2.1"


APP_VERSION = get_app_version()

# Phase 0: Conservative first-install defaults (Schema v2)
# Fresh installs get deny-by-default, project-scoped access, approval required
DEFAULT_CONFIG: dict[str, Any] = {
    "version": SCHEMA_VERSION,
    "server": {
        "name": "",
        "host": "127.0.0.1",
        "port": 8767,
        "session_idle_timeout": 1800,
        "max_output_chars": 50000,
        "stateless_http": True,
        "keep_alive_timeout": 120,
        "sync_command_soft_timeout": 12,
        "max_concurrent_jobs": 8,
        "max_job_log_bytes": 5242880,
        "max_write_bytes": 10485760,
    },
    "tunnel": {
        "mode": "tailscale",  # tailscale | cloudflare | none
        "target_port": 8767,
        "expose": "private",  # public (Funnel, explicit opt-in) | private (Tailscale Serve)
        "https_port": 443,  # 443 | 8443 | 10000
        "force_overwrite": False,  # never overwrite conflicting Tailscale mappings without opt-in
    },
    "auth": {
        "enabled": True,
        "token_file": "secret-token.txt",
    },
    "admin": {
        "enabled": True,
        "host": "127.0.0.1",  # NON-NEGOTIABLE: localhost only
        "port": 8768,
        "token_file": "admin-token.txt",
        "session_minutes": 120,
        "totp": False,
    },
    "security": {
        # Phase 0: Conservative first-install defaults (Schema v2)
        "default_policy": "deny",           # deny-by-default for unknown tools
        "tool_policy": {},                  # empty = use registry defaults
        "path_allowlist": [],               # empty = not enforced unless configured
        "path_denylist": pos.default_path_denylist(),
        "command_denylist_regex": pos.default_command_denylist_regex(),
        "rate_limit": {
            "per_minute": 60,
            "per_hour": 300,
            "per_day": 2000,
        },
        "require_approval": True,           # approval required for mutating tools
        "approval_timeout_seconds": 8,      # Phase 0: 8-second cap
        "undo_enabled": True,
        "undo_max_snapshots": 20,
        "access_scope": {
            "mode": "project",              # Phase 0: project-scoped (fail-closed)
            "allowed_projects": [],         # empty = blocks file/shell until configured
            "allowed_apps": [],             # empty = blocks app/GUI until configured
            "restrict_global_gui": True,
        },
    },
    "features": {
        "clipboard_history": True,
        "snapshot_gallery": True,
        "shots_max_files": 50,
        "prompt_library": True,
        "scheduled_tasks": True,
        "memory_file": "memory.md",
        "agent_persona": "coding",
        "obsidian_vault_dir": "",
        "obsidian_export_dir": "",
        "tool_cache": True,
        "template_placeholders": {},
        "notifications": {
            "provider": "windows",  # none | ntfy | windows | telegram
            "topic": "",
        },
    },
    "logging": {
        "audit_max_bytes": 10485760,
        "record_tool_args": True,
        "record_tool_results": False,
        "record_duration": True,
    },
}

_lock = threading.RLock()
_cached_mtime: float | None = None
_cached_data: dict[str, Any] | None = None
_last_migration_report: dict[str, Any] | None = None


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, val in override.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], val)
        else:
            merged[key] = copy.deepcopy(val)
    return merged


def _validate(cfg: dict[str, Any]) -> dict[str, Any]:
    """Enforce non-negotiable security & port invariants."""
    admin = cfg.setdefault("admin", {})
    server = cfg.setdefault("server", {})
    tunnel = cfg.setdefault("tunnel", {})

    # Admin dashboard must NEVER bind externally.
    admin["host"] = "127.0.0.1"

    raw_srv_name = server.get("name", "")
    clean_srv_name = "".join(
        ch for ch in str(raw_srv_name or "").strip() if ch not in "\r\n\t" and ord(ch) >= 32
    )[:64]
    server["name"] = clean_srv_name

    server_port = int(server.get("port", 8767))
    target_port = int(tunnel.get("target_port", server_port))
    admin_port = int(admin.get("port", 8768))

    if admin_port == server_port or admin_port == target_port:
        raise ValueError(
            f"admin.port ({admin_port}) cannot equal server.port ({server_port}) "
            f"or tunnel.target_port ({target_port})"
        )

    server["port"] = server_port
    tunnel["target_port"] = target_port
    admin["port"] = admin_port

    try:
        soft_t = int(server.get("sync_command_soft_timeout", 12))
    except (TypeError, ValueError):
        soft_t = 12
    server["sync_command_soft_timeout"] = max(1, min(soft_t, 60))

    try:
        max_jobs = int(server.get("max_concurrent_jobs", 8))
    except (TypeError, ValueError):
        max_jobs = 8
    server["max_concurrent_jobs"] = max(1, min(max_jobs, 64))

    try:
        max_log_b = int(server.get("max_job_log_bytes", 5242880))
    except (TypeError, ValueError):
        max_log_b = 5242880
    server["max_job_log_bytes"] = max(65536, min(max_log_b, 52428800))

    raw_write_b = server.get("max_write_bytes", 10485760)
    if isinstance(raw_write_b, bool):
        max_write_b = 10485760
    else:
        try:
            max_write_b = int(raw_write_b)
        except (TypeError, ValueError):
            max_write_b = 10485760
    server["max_write_bytes"] = max(65536, min(max_write_b, 52428800))

    if tunnel.get("mode") not in ("tailscale", "cloudflare", "none"):
        tunnel["mode"] = "tailscale"
    if tunnel.get("expose") not in ("public", "private"):
        tunnel["expose"] = "public"

    raw_https = tunnel.get("https_port", 443)
    if isinstance(raw_https, bool):
        raise ValueError("tunnel.https_port must be one of 443, 8443, 10000")
    try:
        https_port = int(raw_https)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"tunnel.https_port must be one of 443, 8443, 10000 (got {raw_https!r})") from exc
    if https_port not in (443, 8443, 10000):
        raise ValueError(f"tunnel.https_port must be one of 443, 8443, 10000 (got {https_port})")
    tunnel["https_port"] = https_port
    tunnel["force_overwrite"] = bool(tunnel.get("force_overwrite", False))

    scope = cfg.setdefault("security", {}).setdefault("access_scope", {})
    mode = scope.get("mode")
    if mode not in ("full", "project", "app", "combined"):
        # Fail-closed: invalid mode defaults to most restrictive (project)
        scope["mode"] = "project"
        if mode is not None:
            # Log warning for invalid mode (in production this would go to audit log)
            pass

    features = cfg.setdefault("features", {})
    raw_tp = features.get("template_placeholders")
    if isinstance(raw_tp, dict):
        features["template_placeholders"] = {
            str(k): str(v)
            for k, v in raw_tp.items()
            if isinstance(k, str) and isinstance(v, str)
        }
    else:
        features["template_placeholders"] = {}

    return cfg


def _migrate_v1_to_v2(
    raw: dict[str, Any],
    source_path: Path | None = None,
    *,
    create_backup: bool = True,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """
    Phase 0: Migrate v1 config to v2 with conservative defaults.

    Returns (migrated_config, migration_report)
    migration_report contains:
        - backup_path: path to pre-migration backup
        - added_defaults: list of new default keys added
        - merged_denylists: path_denylist/command_denylist merged additively
        - removed_derived: keys removed (e.g., token_present)
        - requires_consent: True if migration changes security posture
    """
    report = {
        "backup_path": "",
        "added_defaults": [],
        "merged_denylists": {"path_denylist": [], "command_denylist_regex": []},
        "removed_derived": [],
        "requires_consent": False,
        "warnings": [],
    }

    # Create pre-migration backup only when performing/saving an actual migration
    if create_backup:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        src = source_path or CONFIG_FILE
        backup_path = src.with_name(f"config.json.backup_v1_{timestamp}")
        try:
            if src.exists():
                shutil.copy2(src, backup_path)
                report["backup_path"] = str(backup_path)
        except OSError:
            report["warnings"].append("Failed to create pre-migration backup")

    # Start with user's config as base
    merged = copy.deepcopy(raw)

    # Capture user's original denylists for report
    user_path_denylist = list(merged.get("security", {}).get("path_denylist", []))
    user_command_denylist = list(merged.get("security", {}).get("command_denylist_regex", []))

    # Security settings that should get conservative v2 defaults (overwrite v1 values)
    CONSERVATIVE_SECURITY_DEFAULTS = {
        "default_policy": "deny",
        "require_approval": True,
        "access_scope": {
            "mode": "project",
            "allowed_projects": [],
            "allowed_apps": [],
            "restrict_global_gui": True,
        },
    }

    # Apply v2 defaults for missing keys (additive for denylists)
    # For security settings, apply conservative v2 defaults (overwrite v1 values)
    def apply_defaults(base: dict, defaults: dict, path: str = ""):
        for key, val in defaults.items():
            full_path = f"{path}.{key}" if path else key
            if key not in base:
                base[key] = copy.deepcopy(val)
                report["added_defaults"].append(full_path)
            elif isinstance(val, dict) and isinstance(base.get(key), dict):
                # For security section, apply conservative defaults for specific keys
                if path == "security" and key in CONSERVATIVE_SECURITY_DEFAULTS:
                    # These security settings should get conservative v2 defaults
                    base[key] = copy.deepcopy(CONSERVATIVE_SECURITY_DEFAULTS[key])
                    report["added_defaults"].append(full_path)
                    continue
                apply_defaults(base[key], val, full_path)
            elif isinstance(val, list) and isinstance(base.get(key), list):
                # Additive merge for denylists
                if key in ("path_denylist", "command_denylist_regex"):
                    existing = set(base[key])
                    for item in val:
                        if item not in existing:
                            base[key].append(item)
                            report["merged_denylists"][key].append(item)
                # For other lists, preserve user's list (don't overwrite)
            elif path == "security" and key in CONSERVATIVE_SECURITY_DEFAULTS:
                # Scalar security settings that should get conservative defaults
                base[key] = copy.deepcopy(CONSERVATIVE_SECURITY_DEFAULTS[key])
                report["added_defaults"].append(full_path)
            # For other scalars, preserve user's value (don't overwrite)

    apply_defaults(merged, DEFAULT_CONFIG)

    # Report user's original denylist items as part of the merged result
    for item in user_path_denylist:
        if item not in report["merged_denylists"]["path_denylist"]:
            report["merged_denylists"]["path_denylist"].append(item)
    for item in user_command_denylist:
        if item not in report["merged_denylists"]["command_denylist_regex"]:
            report["merged_denylists"]["command_denylist_regex"].append(item)

    apply_defaults(merged, DEFAULT_CONFIG)

    # Remove derived configuration metadata (token_present, etc.)
    derived_keys = ["token_present"]
    for section in ("auth", "admin"):
        if section in merged and isinstance(merged[section], dict):
            for k in derived_keys:
                if k in merged[section]:
                    del merged[section][k]
                    report["removed_derived"].append(f"{section}.{k}")

    # Force version to v2
    merged["version"] = SCHEMA_VERSION

    # Migration requires consent if it changes security posture
    report["requires_consent"] = True

    return merged, report


def _enter_safe_recovery_mode(error: Exception, source_path: Path | None = None) -> dict[str, Any]:
    """
    Phase 0: Safe Recovery Mode for corrupt config files.

    Preserves corrupt config as .corrupt.<ts>, loads minimal fail-closed config.
    """
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    src = source_path or CONFIG_FILE
    corrupt_path = src.with_name(f"config.json.corrupt.{timestamp}")

    try:
        if src.exists():
            shutil.copy2(src, corrupt_path)
    except OSError:
        pass

    # Minimal fail-closed config: deny-by-default, no external access
    recovery_config = copy.deepcopy(DEFAULT_CONFIG)
    recovery_config["_recovery_mode"] = True
    recovery_config["_recovery_error"] = str(error)
    recovery_config["_recovery_corrupt_path"] = str(corrupt_path)
    recovery_config["_recovery_timestamp"] = datetime.now().isoformat()

    # Override to maximum restriction
    recovery_config["security"]["default_policy"] = "deny"
    recovery_config["security"]["require_approval"] = True
    recovery_config["security"]["access_scope"]["mode"] = "project"
    recovery_config["security"]["access_scope"]["allowed_projects"] = []
    recovery_config["security"]["access_scope"]["allowed_apps"] = []
    recovery_config["security"]["tool_policy"] = {}
    recovery_config["tunnel"]["mode"] = "none"
    recovery_config["admin"]["enabled"] = False

    return recovery_config


def ensure_exists(path: Path = CONFIG_FILE) -> Path:
    """Create config.json with defaults if missing."""
    with _lock:
        if not path.exists():
            save(copy.deepcopy(DEFAULT_CONFIG), path=path)
        return path


def _load_json_safe(path: Path, source_path: Path | None = None) -> dict[str, Any]:
    """Safely load and parse JSON config file, returning empty dict on error."""
    try:
        if path.exists():
            loaded = json.loads(path.read_text(encoding="utf-8-sig"))
            if isinstance(loaded, dict):
                return loaded
    except (OSError, ValueError) as e:
        # Phase 0: Corrupt non-main config -> Safe Recovery Mode
        return _enter_safe_recovery_mode(e, source_path=source_path or path)
    return {}


def load(path: Path = CONFIG_FILE, *, force: bool = False) -> dict[str, Any]:
    """Load config.json with mtime caching, v1->v2 migration (with consent), and Safe Recovery Mode."""
    global _cached_mtime, _cached_data
    with _lock:
        if path != CONFIG_FILE:
            raw = _load_json_safe(path, source_path=path)
            return _validate(_deep_merge(DEFAULT_CONFIG, raw))

        try:
            mtime = path.stat().st_mtime
        except OSError:
            mtime = None

        if not force and _cached_data is not None and mtime == _cached_mtime:
            return copy.deepcopy(_cached_data)

        raw: dict[str, Any] = {}
        if mtime is not None:
            try:
                loaded = json.loads(path.read_text(encoding="utf-8-sig"))
                if isinstance(loaded, dict):
                    raw = loaded
            except (OSError, ValueError) as e:
                # Phase 0: Corrupt config -> Safe Recovery Mode
                recovery_config = _enter_safe_recovery_mode(e)
                _cached_mtime = mtime
                _cached_data = recovery_config
                return copy.deepcopy(recovery_config)

        # Phase 0: Migration v1 -> v2 (with consent)
        raw_version = raw.get("version", 1)
        if raw_version < SCHEMA_VERSION:
            global _last_migration_report
            # Check if migration was explicitly declined
            if raw.get("_migration_declined", False):
                # Migration declined - keep v1 config as-is with minimal validation
                merged = _validate(_deep_merge(DEFAULT_CONFIG, raw))
                _cached_mtime = mtime
                _cached_data = merged
                return copy.deepcopy(merged)

            # Check if migration consent has been given
            migration_consent = raw.get("_migration_consent", False)
            if not migration_consent:
                # Migration pending consent - store report but don't migrate yet
                # Store original v1 config for later migration
                if "_migration_original_v1" not in raw:
                    raw["_migration_original_v1"] = copy.deepcopy(raw)
                # Preserve user's v1 config with minimal validation (fail-closed for security)
                merged = _validate(_deep_merge(DEFAULT_CONFIG, raw))
                # Force fail-closed security settings while pending
                merged["security"]["default_policy"] = "deny"
                merged["security"]["require_approval"] = True
                merged["security"]["access_scope"]["mode"] = "project"
                merged["security"]["access_scope"]["allowed_projects"] = []
                merged["security"]["access_scope"]["allowed_apps"] = []
                merged["_migration_pending"] = True
                _, migration_report = _migrate_v1_to_v2(raw.get("_migration_original_v1", raw), create_backup=False)
                _last_migration_report = migration_report
                _cached_mtime = mtime
                _cached_data = merged
                return copy.deepcopy(merged)
            else:
                # Consent given - perform migration using ORIGINAL v1 config and persist to disk
                original_v1 = raw.get("_migration_original_v1", raw)
                raw, migration_report = _migrate_v1_to_v2(original_v1, source_path=path)
                _last_migration_report = migration_report
                # Save migrated config to disk atomically
                try:
                    tmp = path.with_suffix(".json.tmp")
                    tmp.write_text(json.dumps(raw, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                    os.replace(tmp, path)
                    mtime = path.stat().st_mtime
                except OSError:
                    pass

        merged = _validate(_deep_merge(DEFAULT_CONFIG, raw))
        _cached_mtime = mtime
        _cached_data = merged
        return copy.deepcopy(merged)


def save(cfg: dict[str, Any], path: Path = CONFIG_FILE) -> dict[str, Any]:
    """Validate and atomically write config.json. Strips derived config metadata."""
    global _cached_mtime, _cached_data
    with _lock:
        # Strip derived configuration metadata before saving
        clean_cfg = copy.deepcopy(cfg)
        for section in ("auth", "admin"):
            if section in clean_cfg and isinstance(clean_cfg[section], dict):
                clean_cfg[section].pop("token_present", None)

        # Preserve user's list values for known sections during merge
        # This prevents losing user-configured lists like allowed_projects during migration
        def merge_preserving_lists(base: dict, override: dict) -> dict:
            result = copy.deepcopy(base)
            for key, val in override.items():
                if key not in result:
                    result[key] = copy.deepcopy(val)
                elif isinstance(val, dict) and isinstance(result.get(key), dict):
                    result[key] = merge_preserving_lists(result[key], val)
                elif isinstance(val, list) and isinstance(result.get(key), list):
                    # For lists in security/access_scope, preserve user's list
                    # (only denylists are additive; allowlists/project lists are user-defined)
                    result[key] = copy.deepcopy(val)
                else:
                    result[key] = copy.deepcopy(val)
            return result

        validated = _validate(merge_preserving_lists(DEFAULT_CONFIG, clean_cfg))
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(validated, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, path)
        if path == CONFIG_FILE:
            _cached_mtime = path.stat().st_mtime
            _cached_data = validated
        return copy.deepcopy(validated)


def get(dotted_key: str, default: Any = None, path: Path = CONFIG_FILE) -> Any:
    """Read a nested key using dot notation, e.g. ``get('admin.port')``."""
    cur: Any = load(path)
    for part in dotted_key.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return default
    return cur


def set_value(dotted_key: str, value: Any, path: Path = CONFIG_FILE) -> dict[str, Any]:
    """Update a nested key using dot notation and persist atomically."""
    with _lock:
        cfg = load(path, force=True)
        parts = dotted_key.split(".")
        cur = cfg
        for part in parts[:-1]:
            if not isinstance(cur.get(part), dict):
                cur[part] = {}
            cur = cur[part]
        cur[parts[-1]] = value
        return save(cfg, path=path)


def get_redacted(path: Path = CONFIG_FILE) -> dict[str, Any]:
    """Return config safe for API responses (no raw token values). Does not mutate stored config."""
    cfg = copy.deepcopy(load(path))
    # Token files only hold filenames, never raw secrets, but mark status explicitly.
    auth_file = BASE_DIR / str(cfg.get("auth", {}).get("token_file", "secret-token.txt"))
    admin_file = BASE_DIR / str(cfg.get("admin", {}).get("token_file", "admin-token.txt"))
    cfg.setdefault("auth", {})["token_present"] = auth_file.exists() and bool(auth_file.read_text(encoding="utf-8-sig").strip())
    cfg.setdefault("admin", {})["token_present"] = admin_file.exists() and bool(admin_file.read_text(encoding="utf-8-sig").strip())
    return cfg


def get_migration_report() -> dict[str, Any] | None:
    """Return the last migration report (for admin API)."""
    global _last_migration_report
    return _last_migration_report


def is_recovery_mode() -> bool:
    """Check if currently in Safe Recovery Mode."""
    cfg = load()
    return cfg.get("_recovery_mode", False)


def get_recovery_info() -> dict[str, Any] | None:
    """Return recovery mode info if in Safe Recovery Mode."""
    cfg = load()
    if not cfg.get("_recovery_mode"):
        return None
    return {
        "error": cfg.get("_recovery_error"),
        "corrupt_path": cfg.get("_recovery_corrupt_path"),
        "timestamp": cfg.get("_recovery_timestamp"),
    }


def get_node_name(config_data: dict[str, Any] | None = None) -> str:
    """Return configured `server.name` or OS-specific default (`WindowsPCAgent` / `LinuxPCAgent`)."""
    c = config_data if config_data is not None else load()
    raw = str((c.get("server") or {}).get("name", "") or "").strip()
    if raw:
        clean = "".join(ch for ch in raw if ch not in "\r\n\t" and ord(ch) >= 32)[:64]
        if clean:
            return clean
    return pos.default_server_name()


_SENSITIVE_KEY_RE = re.compile(
    r"(token|secret|password|passwd|api_?key|hmac|private_?key|credential|auth_key|bearer)",
    re.IGNORECASE,
)
_SENSITIVE_VAL_RE = re.compile(
    r"(TEST_[A-Z_]*CANARY[^\s\"']*|ghp_[A-Za-z0-9]{10,}|sk-[A-Za-z0-9]{10,}|token=[^&\s]+)",
    re.IGNORECASE,
)


def _is_sensitive_key(key_path: str) -> bool:
    return bool(_SENSITIVE_KEY_RE.search(key_path or ""))


def _redact_preview_value(key_path: str, val: Any) -> Any:
    if _is_sensitive_key(key_path):
        return "[REDACTED]"
    if isinstance(val, dict):
        return {k: _redact_preview_value(f"{key_path}.{k}" if key_path else str(k), v) for k, v in val.items()}
    if isinstance(val, list):
        return [_redact_preview_value(key_path, item) for item in val]
    if isinstance(val, str):
        return _SENSITIVE_VAL_RE.sub("[REDACTED]", val)
    return val


def _flatten_config(d: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in d.items():
        if str(k).startswith("_migration"):
            continue
        p = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict):
            out.update(_flatten_config(v, p))
        else:
            out[p] = v
    return out


def get_migration_preview(path: Path | None = None) -> dict[str, Any]:
    """Generate a redacted, fingerprint-pinned preview of v1->v2 migration without mutating disk."""
    target = path if path is not None else CONFIG_FILE
    raw: dict[str, Any] = {}
    if target.exists():
        raw = json.loads(target.read_text(encoding="utf-8-sig"))
    original_v1 = raw.get("_migration_original_v1") if isinstance(raw.get("_migration_original_v1"), dict) else raw
    clean_orig = {k: v for k, v in original_v1.items() if not str(k).startswith("_migration")}
    fp_payload = json.dumps(clean_orig, sort_keys=True, ensure_ascii=False)
    source_fingerprint = hashlib.sha256(fp_payload.encode("utf-8")).hexdigest()[:16]

    migrated, report = _migrate_v1_to_v2(original_v1, source_path=target, create_backup=False)
    before_flat = _flatten_config(clean_orig)
    after_flat = _flatten_config(migrated)

    changed: list[dict[str, Any]] = []
    preserved: list[dict[str, Any]] = []
    added: list[dict[str, Any]] = []
    removed: list[str] = list(report.get("removed_derived") or [])

    for k in sorted(after_flat.keys()):
        if k not in before_flat:
            added.append({"field": k, "value": _redact_preview_value(k, after_flat[k])})
        elif before_flat[k] != after_flat[k]:
            if _is_sensitive_key(k):
                changed.append({"field": k, "old": "[REDACTED]", "new": "[REDACTED]"})
            else:
                changed.append({
                    "field": k,
                    "old": _redact_preview_value(k, before_flat[k]),
                    "new": _redact_preview_value(k, after_flat[k]),
                })
        else:
            status = "Preserved (redacted)" if _is_sensitive_key(k) else "Preserved"
            preserved.append({"field": k, "status": status})

    for k in sorted(before_flat.keys()):
        if k not in after_flat and k not in removed:
            removed.append(k)

    security_impact: list[str] = []
    for item in changed:
        f = item["field"]
        if f == "security.default_policy":
            security_impact.append(f"Default tool policy changes from '{item['old']}' to '{item['new']}' (fail-closed).")
        elif f == "security.require_approval":
            security_impact.append(f"Mutating tool approval changes from {item['old']} to {item['new']}.")
        elif f == "security.access_scope.mode":
            security_impact.append(f"Access Scope changes from '{item['old']}' to '{item['new']}'.")
        elif f == "security.access_scope.allowed_projects":
            security_impact.append("Approved project folders reset to [] until configured.")
        elif f == "security.access_scope.restrict_global_gui":
            security_impact.append(f"Global GUI restriction changes to {item['new']}.")
        elif f == "tunnel.expose":
            security_impact.append(f"Tunnel exposure changes from '{item['old']}' to '{item['new']}'.")

    return {
        "from_version": int(original_v1.get("version", 1)),
        "to_version": SCHEMA_VERSION,
        "source_fingerprint": source_fingerprint,
        "changed": changed,
        "preserved": preserved,
        "added": added,
        "removed": removed,
        "security_impact": security_impact,
        "backup_info": f"Pre-migration backup will be written alongside {target.name} (config.json.backup_v1_<timestamp>).",
    }