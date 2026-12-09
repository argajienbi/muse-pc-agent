"""
Security & Control Engine for Muse PC Agent (Fase 2: F-201 .. F-209).

Provides:
  - F-201: Per-tool policy (`allow` / `ask` / `deny`) + tool catalog metadata
  - F-202 & F-209: Canonical path allowlist/denylist + hard-protected secret files
  - F-203: Command regex denylist + stdout/stderr secret redaction
  - F-204: Cross-process Approval Workflow backed by `approvals/pending.json`
  - F-205: Thread-safe sliding-window rate limiter (minute / hour / day)
  - F-206: Undo Stack (`undo/index.json` + snapshots) with 1-click restore
  - F-207: RFC 6238 TOTP (pure stdlib HMAC-SHA1, zero extra dependencies)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import stat
import struct
import tempfile
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any

import config as cfg
import platform_os as pos
import tool_registry as tr

BASE_DIR = Path(__file__).resolve().parent
LOGS_DIR = BASE_DIR / "logs"
ACTION_LOG = LOGS_DIR / "actions.log"
APPROVALS_DIR = BASE_DIR / "approvals"
APPROVALS_FILE = APPROVALS_DIR / "pending.json"
UNDO_DIR = BASE_DIR / "undo"
UNDO_INDEX_FILE = UNDO_DIR / "index.json"
TOTP_FILE = BASE_DIR / "admin-totp.txt"

MAX_UNDO_SNAPSHOT_BYTES = 50 * 1024 * 1024  # 50 MB safety cap per snapshot

# Hard-protected filenames that the agent may NEVER read, overwrite, move, or delete.
HARD_PROTECTED_FILENAMES = {
    "secret-token.txt",
    "admin-token.txt",
    "admin-totp.txt",
}

# Phase 0 Package 2: Three-layer protected paths
# Layer 1: Canonical application runtime directory protection (anchored to BASE_DIR)
# These are the canonical config/state files that must never be mutated via ordinary file tools.
# Raw reads of sensitive configs are also blocked via MCP; use redacted APIs instead.
_CANONICAL_PROTECTED_RELATIVE = {
    "config.json",
    "config.example.json",
    "tasks.json",
    "profiles.json",
    "prompts.json",
    "templates.json",
    "secret-token.txt",
    "admin-token.txt",
    "admin-totp.txt",
    "AGENT_RULES.md",
    "GEMINI.md",
    "public-url.txt",
    "approvals/pending.json",
    "approvals/pending.json.tmp",
    "undo/index.json",
    "logs/actions.log",
    "logs/watchdog.log",
    "logs/server.out.log",
    "logs/server.err.log",
    "logs/admin.out.log",
    "logs/admin.err.log",
    "logs/tunnel.log",
    "logs/tunnel.err.log",
    "logs/jobs.json",
}

# Layer 2: Global secret pattern protection (anywhere on filesystem)
# Pre-compiled regex patterns for exact matching (case-insensitive)
_SECRET_PATTERNS_RELATIVE: tuple[re.Pattern, ...] = (
    re.compile(r"^\.env$", re.IGNORECASE),
    re.compile(r"^\.env\.local$", re.IGNORECASE),
    re.compile(r"^\.env\.[^.]+\.local$", re.IGNORECASE),  # .env.*.local (e.g., .env.production.local)
    re.compile(r"^.*\.pem$", re.IGNORECASE),
    re.compile(r"^.*\.key$", re.IGNORECASE),
    re.compile(r"^.*\.crt$", re.IGNORECASE),
    re.compile(r"^.*\.cert$", re.IGNORECASE),
    re.compile(r"^.*\.pfx$", re.IGNORECASE),
    re.compile(r"^.*\.p12$", re.IGNORECASE),
    re.compile(r"^id_rsa$", re.IGNORECASE),
    re.compile(r"^id_ed25519$", re.IGNORECASE),
    re.compile(r"^id_ecdsa$", re.IGNORECASE),
    re.compile(r"^.*\.kdbx$", re.IGNORECASE),
    re.compile(r"^.*\.1password$", re.IGNORECASE),
    re.compile(r"^.*\.bitwarden$", re.IGNORECASE),
    re.compile(r"^credentials$", re.IGNORECASE),
    re.compile(r"^credential$", re.IGNORECASE),
    re.compile(r"^secrets$", re.IGNORECASE),
    re.compile(r"^secret$", re.IGNORECASE),
)

# Layer 3: Dangerous path segments that indicate escape attempts
_DANGEROUS_PATH_SEGMENTS = {
    "..",
    "$recycle.bin",
    "recycler",
    "system volume information",
    "appdata",
    "localappdata",
    "programdata",
    "windows",
    "system32",
    "syswow64",
    "boot",
    "efi",
    "recovery",
}

# Junction/symlink/ADS detection cache
_PATH_RESOLUTION_CACHE: dict[str, tuple[Path, bool]] = {}
_PATH_CACHE_LOCK = threading.RLock()
_MAX_PATH_CACHE_SIZE = 1000

# Back-compat exports for existing code - pulled from authoritative ToolRegistry
TOOL_CATALOG: list[dict[str, Any]] = [
    {"name": t.name, "category": t.category, "read_only": t.read_only_hint}
    for t in tr.ToolRegistry.list_all()
]
TOOL_META_BY_NAME: dict[str, dict[str, Any]] = {t.name: {"read_only": t.read_only_hint} for t in tr.ToolRegistry.list_all()}

_rate_lock = threading.RLock()
_call_timestamps: deque[float] = deque()
_file_lock = threading.RLock()


# ---------------------------------------------------------------------------
# Audit & atomic JSON helpers
# ---------------------------------------------------------------------------


def audit_log(action: str, detail: str) -> None:
    stamp = datetime.now().isoformat(timespec="seconds")
    try:
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        with ACTION_LOG.open("a", encoding="utf-8") as fh:
            fh.write(f"[{stamp}] {action} :: {detail}\n")
    except OSError:
        pass


def _read_json_retry(path: Path, default: Any) -> Any:
    for _ in range(6):
        if not path.exists():
            return default
        try:
            return json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            time.sleep(0.05)
    return default


def _write_json_atomic(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    tmp.write_text(payload, encoding="utf-8")
    last_err: Exception | None = None
    for _ in range(8):
        try:
            os.replace(tmp, path)
            return
        except OSError as exc:
            last_err = exc
            time.sleep(0.05)
    try:
        tmp.unlink(missing_ok=True)
    except OSError:
        pass
    if last_err:
        raise last_err


# ---------------------------------------------------------------------------
# F-201: Tool policy (Phase 0: fail-closed via Authoritative Tool Registry)
# ---------------------------------------------------------------------------


def effective_policy(tool_name: str, config_data: dict[str, Any] | None = None) -> str:
    """
    Return effective policy ('allow' | 'ask' | 'deny') for a tool.

    Phase 0: Fail-closed — any tool not in the Authoritative Tool Registry
    evaluates to 'deny'. Unknown, corrupted-policy, or undiscovered tools
    never fall back to 'allow'. External MCP tools default to deny until
    explicitly reviewed and allowed.
    """
    c = config_data if config_data is not None else cfg.load()
    sec = c.get("security", {})
    overrides = sec.get("tool_policy") or {}

    # Fail-closed: tool MUST be registered in the Authoritative Registry
    spec = tr.ToolRegistry.get(tool_name)
    if spec is None:
        # Unknown/unregistered tool -> deny (fail-closed)
        return "deny"

    # Explicit per-tool override takes precedence
    if tool_name in overrides and overrides[tool_name] in ("allow", "ask", "deny"):
        return str(overrides[tool_name])

    default_pol = str(sec.get("default_policy", "deny")).lower()  # Phase 0: default deny
    if default_pol not in ("allow", "ask", "deny"):
        default_pol = "deny"

    # Read-only tools respect default policy but never escalate to ask/allow implicitly
    if spec.risk_tier == tr.RiskTier.READ_ONLY:
        return default_pol

    # Phase 0: External MCP tools default to deny until explicitly reviewed
    if spec.source == "external_mcp":
        # External tools require explicit "allow" override to be accessible
        return "deny"

    # Mutating/destructive tools: require_approval escalates allow->ask
    if sec.get("require_approval") and default_pol == "allow":
        return "ask"

    return default_pol


# ---------------------------------------------------------------------------
# F-602: Access Scope Engine (full / project / app / combined)
# ---------------------------------------------------------------------------

_APP_ALIASES: dict[str, tuple[str, ...]] = {
    "code": ("code", "visual studio code", "vscode"),
    "vscode": ("code", "visual studio code", "vscode"),
    "chrome": ("chrome", "google chrome"),
    "edge": ("msedge", "edge", "microsoft edge"),
    "msedge": ("msedge", "edge", "microsoft edge"),
    "notepad": ("notepad",),
    "obsidian": ("obsidian",),
    "explorer": ("explorer", "file explorer"),
    "word": ("winword", "word", "microsoft word"),
    "excel": ("excel", "microsoft excel"),
    "powerpoint": ("powerpnt", "powerpoint", "microsoft powerpoint"),
    "terminal": (
        "windowsterminal",
        "terminal",
        "powershell",
        "cmd",
        "bash",
        "gnome-terminal",
        "konsole",
        "xfce4-terminal",
        "alacritty",
        "kitty",
    ),
}

_FILE_AND_GIT_TOOLS = {
    "read_file",
    "write_file",
    "write_template_file",
    "edit_file",
    "list_directory",
    "search_files",
    "delete_path",
    "move_path",
    "read_image",
    "git_status",
    "git_diff",
    "git_branch",
    "git_commit",
}
_SHELL_TOOLS = {"run_command", "start_job"}
_WINDOW_TITLE_TOOLS = {
    "focus_window",
    "close_window",
    "wait_for_window",
    "resize_move_window",
    "set_window_state",
}
_ACTIVE_INPUT_TOOLS = {
    "mouse_move",
    "mouse_click",
    "mouse_drag",
    "mouse_scroll",
    "type_text",
    "press_key",
}
_UIA_TOOLS = {"inspect_ui", "click_element"}

# Phase 0: Tools that bypass Access Scope are now defined by registry scope_kind == NONE
# (read-only metadata tools that don't touch filesystem, shell, apps, GUI, or network).
# This replaces the old _ALWAYS_OK_META_TOOLS hardcoded bypass.
def _tool_bypasses_access_scope(tool_name: str) -> bool:
    """Check if a tool's scope_kind is NONE (no Access Scope enforcement needed)."""
    spec = tr.ToolRegistry.get(tool_name)
    return spec is not None and spec.scope_kind == tr.ScopeKind.NONE

_DRIVE_PATH_RE = re.compile(r"""(?<![A-Za-z0-9_])[A-Za-z]:(?:\\|/(?!/))[^\s"'`|;&<>]*""")


def get_access_scope(config_data: dict[str, Any] | None = None) -> dict[str, Any]:
    c = config_data if config_data is not None else cfg.load()
    scope = (c.get("security", {}) or {}).get("access_scope") or {}
    mode = str(scope.get("mode", "project")).lower()  # Phase 0: default 'project' (fail-closed)
    if mode not in ("full", "project", "app", "combined"):
        mode = "project"
    projects = [str(p).strip() for p in (scope.get("allowed_projects") or []) if str(p).strip()]
    apps = [str(a).strip() for a in (scope.get("allowed_apps") or []) if str(a).strip()]
    restrict_gui = bool(scope.get("restrict_global_gui", True))
    return {
        "mode": mode,
        "allowed_projects": projects,
        "allowed_apps": apps,
        "restrict_global_gui": restrict_gui,
    }


def _expand_app_tokens(entry: str) -> set[str]:
    clean = Path(entry.strip().strip('"')).stem.lower()
    raw = entry.strip().lower()
    tokens = {clean, raw}
    if clean in _APP_ALIASES:
        tokens.update(_APP_ALIASES[clean])
    return {t for t in tokens if t}


def app_is_allowed(candidate: str, allowed_apps: list[str]) -> bool:
    cand_low = (candidate or "").strip().lower()
    if not cand_low:
        return False
    cand_stem = Path(cand_low.strip('"')).stem.lower()
    for entry in allowed_apps:
        tokens = _expand_app_tokens(entry)
        if cand_stem in tokens or any(tok in cand_low for tok in tokens):
            return True
    return False


def _active_window_title() -> str:
    return pos.active_window_title()


def _path_in_projects(raw_path: str, allowed_projects: list[str]) -> bool:
    if not raw_path or not str(raw_path).strip():
        return False
    target = _norm_path(raw_path)
    return any(_is_within(target, _norm_path(root)) for root in allowed_projects)


def _command_stays_in_projects(command: str, allowed_projects: list[str]) -> tuple[bool, str]:
    """Prevent obvious path escape in shell commands when restricted to project folders."""
    # Check explicit absolute Windows drive paths referenced in the command
    for match in _DRIVE_PATH_RE.findall(command):
        cleaned = match.rstrip(".,;:)]}")
        if not _path_in_projects(cleaned, allowed_projects):
            return False, f"ERROR: Command references path outside allowed_projects: {cleaned}"
    # Block parent directory traversal escapes and home/env-root escapes
    if re.search(r"(^|[\s\"'\\/;])(\.\.[\\/]){1,}", command) or re.search(r"(?i)\b(cd|sl|set-location|pushd)\s+\.\.", command):
        return False, "ERROR: Parent directory traversal ('..') is blocked in project scope mode."
    if re.search(r"(?i)(\$home|\$env:userprofile|%userprofile%)", command):
        return False, "ERROR: Home directory variables are blocked in project scope mode."
    if not pos.IS_WINDOWS:
        if re.search(r"(?:^|[\s\"'=:])~(?:/|$|\s)", command) or "${HOME}" in command:
            return False, "ERROR: Home directory (~ or ${HOME}) is blocked in project scope mode."
        for m in re.finditer(r"(?:^|[\s\"'=:])(/(?:[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*)?)", command):
            idx = m.start(1)
            if idx >= 2 and command[idx - 2 : idx] == ":/":
                continue
            if idx + 1 < len(command) and command[idx + 1] == "/":
                continue
            cleaned = m.group(1).rstrip(".,;:)]}")
            if cleaned == "/dev/null":
                continue
            if not _path_in_projects(cleaned, allowed_projects):
                return False, f"ERROR: Command references path outside allowed_projects: {cleaned}"
    return True, ""


def check_access_scope(tool_name: str, arguments: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
    """Enforce F-602 Access Scope (`full` | `project` | `app` | `combined`).

    Returns `(allowed, error_message, possibly_adjusted_arguments)`.
    """
    scope = get_access_scope()
    mode = scope["mode"]
    if mode == "full":
        return True, "", arguments

    projects = scope["allowed_projects"]
    apps = scope["allowed_apps"]
    restrict_gui = scope["restrict_global_gui"]
    args = dict(arguments or {})

    # Fail-closed checks when scope is active but lists are empty
    if mode in ("project", "combined") and not projects:
        audit_log("scope_blocked", f"tool={tool_name} mode={mode} reason=no_allowed_projects")
        return False, f"ERROR: Access scope is '{mode}' but no allowed_projects folders are configured in Dashboard.", args
    if mode in ("app", "combined") and not apps:
        audit_log("scope_blocked", f"tool={tool_name} mode={mode} reason=no_allowed_apps")
        return False, f"ERROR: Access scope is '{mode}' but no allowed_apps are configured in Dashboard.", args

    if _tool_bypasses_access_scope(tool_name):
        return True, "", args

    # --- Project scope rules ---
    project_active = mode in ("project", "combined")
    app_active = mode in ("app", "combined")

    if tool_name in _FILE_AND_GIT_TOOLS:
        if not project_active:
            audit_log("scope_blocked", f"tool={tool_name} mode={mode} reason=file_blocked_in_app_mode")
            return False, f"ERROR: '{tool_name}' is blocked in 'app' scope mode. Switch to 'project', 'combined', or 'full'.", args
        path_fields = (
            ("source", "destination")
            if tool_name == "move_path"
            else (("root",) if tool_name == "search_files" else (("repo_path",) if tool_name.startswith("git_") else ("path",)))
        )
        for fld in path_fields:
            raw = str(args.get(fld, "")).strip()
            if not raw or raw == ".":
                raw = projects[0]
                args[fld] = raw
            if not _path_in_projects(raw, projects):
                audit_log("scope_blocked", f"tool={tool_name} mode={mode} path={raw}")
                return False, f"ERROR: Path '{raw}' is outside allowed_projects ({projects}).", args
        return True, "", args

    if tool_name in _SHELL_TOOLS:
        if not project_active:
            audit_log("scope_blocked", f"tool={tool_name} mode={mode} reason=shell_blocked_in_app_mode")
            return False, f"ERROR: '{tool_name}' is blocked in 'app' scope mode. Switch to 'project', 'combined', or 'full'.", args
        cwd = str(args.get("cwd") or "").strip()
        if not cwd:
            args["cwd"] = projects[0]
        elif not _path_in_projects(cwd, projects):
            audit_log("scope_blocked", f"tool={tool_name} mode={mode} cwd={cwd}")
            return False, f"ERROR: Working directory '{cwd}' is outside allowed_projects ({projects}).", args
        ok_cmd, msg_cmd = _command_stays_in_projects(str(args.get("command", "")), projects)
        if not ok_cmd:
            audit_log("scope_blocked", f"tool={tool_name} mode={mode} reason=cmd_path_escape")
            return False, msg_cmd, args
        return True, "", args

    # --- App / GUI scope rules ---
    if tool_name == "open_application":
        if not app_active:
            audit_log("scope_blocked", f"tool={tool_name} mode={mode} reason=app_not_enabled")
            return False, f"ERROR: 'open_application' is blocked in '{mode}' scope mode.", args
        target = str(args.get("target", "")).strip()
        if not app_is_allowed(target, apps):
            audit_log("scope_blocked", f"tool={tool_name} mode={mode} target={target!r}")
            return False, f"ERROR: Application '{target}' is not in allowed_apps ({apps}).", args
        return True, "", args

    if tool_name in _WINDOW_TITLE_TOOLS:
        if not app_active:
            if restrict_gui:
                audit_log("scope_blocked", f"tool={tool_name} mode={mode} reason=gui_restricted")
                return False, f"ERROR: '{tool_name}' is blocked in '{mode}' scope mode.", args
            return True, "", args
        tf = str(args.get("title_filter", "")).strip()
        if not app_is_allowed(tf, apps):
            audit_log("scope_blocked", f"tool={tool_name} mode={mode} title={tf!r}")
            return False, f"ERROR: Window '{tf}' is not in allowed_apps ({apps}).", args
        return True, "", args

    if tool_name in _UIA_TOOLS:
        if not app_active:
            if restrict_gui:
                audit_log("scope_blocked", f"tool={tool_name} mode={mode} reason=gui_restricted")
                return False, f"ERROR: '{tool_name}' is blocked in '{mode}' scope mode.", args
            return True, "", args
        wt = str(args.get("window_title", "")).strip() or _active_window_title()
        if not app_is_allowed(wt, apps):
            audit_log("scope_blocked", f"tool={tool_name} mode={mode} window={wt!r}")
            return False, f"ERROR: UI target window '{wt}' is not in allowed_apps ({apps}).", args
        return True, "", args

    if tool_name == "take_screenshot":
        if not app_active:
            if restrict_gui:
                audit_log("scope_blocked", f"tool={tool_name} mode={mode} reason=gui_restricted")
                return False, f"ERROR: 'take_screenshot' is blocked in '{mode}' scope mode (restrict_global_gui=true).", args
            return True, "", args
        wt = str(args.get("window_title", "")).strip()
        if wt:
            if not app_is_allowed(wt, apps):
                audit_log("scope_blocked", f"tool={tool_name} mode={mode} window={wt!r}")
                return False, f"ERROR: Screenshot window '{wt}' is not in allowed_apps ({apps}).", args
        elif restrict_gui:
            active = _active_window_title()
            if not app_is_allowed(active, apps):
                audit_log("scope_blocked", f"tool={tool_name} mode={mode} active={active!r}")
                return False, f"ERROR: Active window '{active}' is not in allowed_apps ({apps}). Pass an allowed window_title or focus an allowed app.", args
        return True, "", args

    if tool_name in _ACTIVE_INPUT_TOOLS:
        if not app_active:
            if restrict_gui:
                audit_log("scope_blocked", f"tool={tool_name} mode={mode} reason=gui_restricted")
                return False, f"ERROR: '{tool_name}' is blocked in '{mode}' scope mode.", args
            return True, "", args
        active = _active_window_title()
        if not app_is_allowed(active, apps):
            audit_log("scope_blocked", f"tool={tool_name} mode={mode} active={active!r}")
            return False, f"ERROR: Input blocked — active window '{active}' is not in allowed_apps ({apps}). Focus an allowed app first.", args
        return True, "", args

    if tool_name == "list_windows":
        return True, "", args

    if tool_name.startswith("browser_"):
        if app_active and not any(app_is_allowed(b, apps) for b in ("chrome", "edge", "browser", "playwright")):
            audit_log("scope_blocked", f"tool={tool_name} mode={mode} reason=browser_not_in_allowed_apps")
            return False, f"ERROR: Browser tools require 'chrome' or 'browser' in allowed_apps ({apps}).", args
        return True, "", args

    if tool_name in ("kill_process", "lock_screen", "set_volume"):
        if restrict_gui:
            audit_log("scope_blocked", f"tool={tool_name} mode={mode} reason=system_restricted")
            return False, f"ERROR: System tool '{tool_name}' is blocked in '{mode}' scope mode.", args

    return True, "", args


# ---------------------------------------------------------------------------
# F-202 & F-209: Path allowlist & denylist
# ---------------------------------------------------------------------------


def _norm_path(p: str | Path, *, resolve: bool = True) -> Path:
    """
    Normalize a path.

    Args:
        p: The path to normalize.
        resolve: If True, resolve symlinks/junctions. If False, only normalize
                 the path without following symlinks (use for symlink detection).
    """
    path = Path(p).expanduser()
    normalized = Path(os.path.normpath(str(path)))
    if resolve:
        return normalized.resolve(strict=False)
    return normalized


def _is_within(target: Path, parent: Path) -> bool:
    t_str = os.path.normcase(str(target))
    p_str = os.path.normcase(str(parent))
    if t_str == p_str:
        return True
    if not p_str.endswith(os.sep):
        p_str += os.sep
    return t_str.startswith(p_str)


def _iter_path_prefixes(path: Path):
    """Yield every absolute prefix of `path`, from the root down to the full path.

    Used to inspect each path component for symlinks/junctions without following
    them, so a reparse point hidden in a parent directory cannot be missed.
    """
    abs_path = path if path.is_absolute() else Path.cwd() / path
    parts = abs_path.parts
    if not parts:
        return
    # parts[0] is the drive root on Windows (e.g. "C:\\") or "/" on POSIX.
    current = Path(parts[0])
    yield current
    for part in parts[1:]:
        current = current / part
        yield current


def _is_reparse_point(st) -> bool:
    """True if a stat result describes a symlink, junction, or reparse point."""
    try:
        if stat.S_ISLNK(st.st_mode):
            return True
    except Exception:
        pass
    # Windows exposes junctions/mount points as reparse points in file attributes;
    # stat.S_ISLNK alone does not always report them as links.
    try:
        if getattr(st, "st_file_attributes", 0) & 0x00000400:  # FILE_ATTRIBUTE_REPARSE_POINT
            return True
    except Exception:
        pass
    return False


def _resolve_final_path(raw: str | Path) -> tuple[Path, bool]:
    """
    Resolve path to its final target, detecting symlinks, junctions, and NTFS reparse points.
    Returns (resolved_path, is_suspicious) where is_suspicious indicates the path
    traverses a reparse point or symlink that could be an escape attempt, including
    broken symlinks whose target cannot be verified.
    """
    # First normalize WITHOUT resolving symlinks to detect them
    target = _norm_path(raw, resolve=False)
    with _PATH_CACHE_LOCK:
        cached = _PATH_RESOLUTION_CACHE.get(str(target))
        if cached:
            return cached

    is_suspicious = False

    # Walk every path component and inspect it with lstat (no symlink following).
    # This catches symlinks/junctions hidden in parent directories (nested escapes)
    # and broken reparse points whose target does not exist.
    try:
        for prefix in _iter_path_prefixes(target):
            try:
                st = os.lstat(prefix)
            except FileNotFoundError:
                # Remaining suffix does not exist yet: stop walking.
                break
            except OSError:
                # Cannot stat a component: fail closed.
                is_suspicious = True
                break
            if _is_reparse_point(st):
                is_suspicious = True
                # A reparse point whose target cannot be reached is broken: deny.
                try:
                    os.stat(prefix)  # follows symlinks/junctions
                except OSError:
                    is_suspicious = True
    except Exception:
        is_suspicious = True

    # Now resolve to find the final target
    try:
        resolved = target.resolve(strict=False)
    except (OSError, RuntimeError):
        resolved = target
        is_suspicious = True

    # Check if resolution changed the path (symlink/junction traversed anywhere)
    try:
        if os.path.normcase(str(resolved)) != os.path.normcase(str(target)):
            is_suspicious = True
    except Exception:
        pass

    # Check for ADS (alternate data streams) - only on Windows
    if pos.IS_WINDOWS and ":" in target.name:
        # filename:stream indicates ADS access attempt
        is_suspicious = True

    with _PATH_CACHE_LOCK:
        _PATH_RESOLUTION_CACHE[str(target)] = (resolved, is_suspicious)
        if len(_PATH_RESOLUTION_CACHE) > _MAX_PATH_CACHE_SIZE:
            # Simple LRU: remove oldest half
            items = list(_PATH_RESOLUTION_CACHE.items())
            _PATH_RESOLUTION_CACHE.clear()
            for k, v in items[len(items)//2:]:
                _PATH_RESOLUTION_CACHE[k] = v

    return resolved, is_suspicious


def _allowed_projects_from_config(config_data: dict[str, Any] | None = None) -> list[Path]:
    """Return the configured allowed_projects as resolved absolute Paths.

    Only `config_data` is consulted (no silent cfg.load() fallback) so that a
    missing/empty scope fails closed: with no allowed projects, every symlink,
    junction, and ADS is blocked by check_path_access.
    """
    projects: list[Path] = []
    if config_data:
        scope = (config_data.get("security", {}) or {}).get("access_scope", {}) or {}
        for p in (scope.get("allowed_projects") or []):
            if not p:
                continue
            try:
                projects.append(Path(p).resolve())
            except (OSError, ValueError):
                # A configured project that cannot be resolved is ignored rather
                # than silently widening the attack surface.
                continue
    return projects


def _check_canonical_runtime_protection(target: Path, tool_name: str) -> tuple[bool, str]:
    """Layer 1: Block access to canonical application runtime config/state files."""
    try:
        rel = target.relative_to(BASE_DIR)
    except ValueError:
        return True, ""  # Outside BASE_DIR, not our concern

    rel_str = str(rel).replace("\\", "/")
    rel_lower = rel_str.lower()

    # Check exact filename matches
    if target.name.lower() in _CANONICAL_PROTECTED_RELATIVE:
        audit_log("path_blocked", f"tool={tool_name} reason=canonical_runtime path={target}")
        return False, f"ERROR: Access denied — '{target.name}' is a protected application runtime file."

    # Check if path is within protected directories (approvals/, undo/, logs/)
    protected_dirs = {"approvals", "undo", "logs"}
    for part in rel.parts:
        if part.lower() in protected_dirs:
            audit_log("path_blocked", f"tool={tool_name} reason=canonical_runtime_dir path={target}")
            return False, f"ERROR: Access denied — '{part}' is a protected application runtime directory."

    return True, ""


def _check_global_secret_patterns(target: Path, tool_name: str) -> tuple[bool, str]:
    """Layer 2: Block access to global secret file patterns anywhere on filesystem."""
    name = target.name

    # Check against pre-compiled regex patterns (case-insensitive)
    for pattern in _SECRET_PATTERNS_RELATIVE:
        if pattern.search(name):
            audit_log("path_blocked", f"tool={tool_name} reason=global_secret_pattern path={target}")
            return False, f"ERROR: Access denied — '{target.name}' matches a protected secret file pattern."

    # Check parent directory for .ssh, .gnupg, .aws, etc.
    sensitive_parent_dirs = {".ssh", ".gnupg", ".aws", ".config", "credentials"}
    for part in target.parts:
        if part.lower() in sensitive_parent_dirs:
            audit_log("path_blocked", f"tool={tool_name} reason=sensitive_parent_dir path={target}")
            return False, f"ERROR: Access denied — path is within a sensitive directory ('{part}')."

    return True, ""


def _check_bidirectional_containment(target: Path, tool_name: str, is_destructive: bool = False, raw_path: str = "") -> tuple[bool, str]:
    """
    Layer 3: Bidirectional containment checks.
    - Blocks symlink/junction/ADS escapes
    - Blocks parent directory traversal (..) in raw path
    - For destructive operations (delete/move), blocks recursive operations on parent
      directories that contain protected paths
    """
    # Check for suspicious path resolution (symlink/junction/ADS)
    resolved, is_suspicious = _resolve_final_path(target)
    if is_suspicious:
        audit_log("path_blocked", f"tool={tool_name} reason=escape_attempt path={target} resolved={resolved}")
        return False, f"ERROR: Access denied — path resolution traverses a symlink, junction, or alternate data stream."

    # Check for parent directory traversal in raw path (before Path normalization)
    if raw_path:
        # Check for .. traversal patterns
        if re.search(r"(^|[\\/])(\.\.)([\\/]|$)", raw_path):
            audit_log("path_blocked", f"tool={tool_name} reason=parent_traversal path={raw_path}")
            return False, f"ERROR: Access denied — parent directory traversal ('..') is blocked."

    # Check for dangerous path segments (skip system temp directories only for lexical path)
    sys_temp = Path(tempfile.gettempdir()).resolve()
    try:
        target_resolved = target.resolve()
        in_sys_temp = _is_within(target_resolved, sys_temp)
    except Exception:
        in_sys_temp = False
        target_resolved = target

    # Check dangerous segments in LEXICAL path (temp dir exception applies)
    for part in target.parts:
        if part.lower() in _DANGEROUS_PATH_SEGMENTS:
            if in_sys_temp and part.lower() in {"appdata", "localappdata", "temp", "tmp"}:
                continue
            audit_log("path_blocked", f"tool={tool_name} reason=dangerous_segment path={target}")
            return False, f"ERROR: Access denied — path contains dangerous segment '{part}'."

    # Also check dangerous segments in RESOLVED path (no temp dir exception)
    # This prevents symlink escape from temp dir to protected locations
    try:
        resolved_parts = target_resolved.parts
        for part in resolved_parts:
            if part.lower() in _DANGEROUS_PATH_SEGMENTS:
                audit_log("path_blocked", f"tool={tool_name} reason=resolved_dangerous_segment path={target} resolved={target_resolved}")
                return False, f"ERROR: Access denied — resolved path contains dangerous segment '{part}'."
    except Exception:
        pass

    # For destructive operations, check if any parent contains protected paths
    if is_destructive:
        c = cfg.load()
        sec_cfg = c.get("security", {})
        for prot in _CANONICAL_PROTECTED_RELATIVE:
            prot_path = BASE_DIR / prot
            try:
                # Only block if the protected path actually exists
                if prot_path.exists() and (_is_within(prot_path, target) or prot_path == target):
                    audit_log("path_blocked", f"tool={tool_name} reason=parent_contains_protected path={target} protected={prot_path}")
                    return False, f"ERROR: Recursive operation on '{target}' would affect protected application file '{prot}'."
            except Exception:
                pass
        for entry in sec_cfg.get("path_denylist") or []:
            entry_s = str(entry).strip()
            if not entry_s:
                continue
            ep = Path(entry_s)
            if ep.is_absolute():
                try:
                    if ep.exists() and (_is_within(ep, target) or ep == target):
                        audit_log("path_blocked", f"tool={tool_name} reason=parent_contains_denylist path={target} denylist={ep}")
                        return False, f"ERROR: Recursive operation on '{target}' would affect denylisted path '{ep}'."
                except Exception:
                    pass

    return True, ""


def _check_memory_vault_confinement(target: Path, tool_name: str, config_data: dict[str, Any] | None = None) -> tuple[bool, str]:
    """
    Confinement guards for configured memory paths and approved vault locations.
    - Memory paths must be within allowed_projects (or explicit safe Markdown locations)
    - Approved vault location cannot overlap with application runtime directory (BASE_DIR)
    """
    c = config_data if config_data is not None else cfg.load()
    features = c.get("features", {})

    # Check memory path confinement
    memory_dir = features.get("memory_file")
    if memory_dir:
        mem_path = Path(memory_dir).expanduser().resolve(strict=False)
        try:
            if _is_within(target, mem_path) or target == mem_path:
                # Memory file access - verify it's a Markdown file in allowed location
                if tool_name in ("memory_read", "memory_write"):
                    if not target.suffix.lower() in (".md", ".markdown", ".txt"):
                        audit_log("path_blocked", f"tool={tool_name} reason=memory_not_markdown path={target}")
                        return False, f"ERROR: Memory files must be Markdown (.md/.markdown/.txt)."
                # Also check that memory dir doesn't overlap with BASE_DIR
                if _is_within(mem_path, BASE_DIR) or _is_within(BASE_DIR, mem_path):
                    audit_log("path_blocked", f"tool={tool_name} reason=memory_overlaps_runtime path={target}")
                    return False, f"ERROR: Configured memory path overlaps with application runtime directory."
        except Exception:
            pass

    # Check vault location confinement
    vault_dir = features.get("obsidian_vault_dir")
    if vault_dir:
        vault_path = Path(vault_dir).expanduser().resolve(strict=False)
        # Vault must not overlap with BASE_DIR
        if _is_within(vault_path, BASE_DIR) or _is_within(BASE_DIR, vault_path):
            audit_log("path_blocked", f"tool={tool_name} reason=vault_overlaps_runtime path={target}")
            return False, f"ERROR: Approved Obsidian vault location overlaps with application runtime directory."

    return True, ""


def check_path_access(raw_path: str, *, tool_name: str = "file", config_data: dict[str, Any] | None = None) -> tuple[bool, str]:
    """
    Validate path against three-layer protection + memory/vault confinement.

    Layer 1: Canonical runtime protection (BASE_DIR anchored config/state files)
    Layer 2: Global secret patterns (.env, private keys, certificates, etc.)
    Layer 3: Bidirectional containment (symlink/junction/ADS escapes, recursive parent checks)
    Confinement: Memory path & approved vault location overlap validation

    Returns (allowed, error_message).
    """
    if not raw_path or not str(raw_path).strip():
        return False, "ERROR: empty path is not allowed."

    # ---- Layer 3a: symlink/junction/ADS on the RAW path, before any resolution ----
    # Inspect the raw/unresolved path first so symlink information is not destroyed
    # by Path.resolve() before we can detect an escape attempt.
    allowed_projects = _allowed_projects_from_config(config_data)
    raw_path_obj = Path(raw_path).expanduser()
    resolved_raw, is_suspicious_raw = _resolve_final_path(raw_path_obj)

    if is_suspicious_raw:
        # Broken / unreachable reparse point: fail closed before any further checks.
        try:
            raw_path_obj.resolve(strict=True)
        except (OSError, RuntimeError):
            audit_log("path_blocked", f"tool={tool_name} reason=broken_reparse path={raw_path}")
            return False, "ERROR: Access denied — path traverses a broken symlink or unreachable junction."
        # Reachable symlink/junction: its final target must live within allowed projects.
        if allowed_projects:
            resolved_path = Path(resolved_raw).resolve()
            is_allowed = any(_is_within(resolved_path, proj) or resolved_path == proj for proj in allowed_projects)
            if not is_allowed:
                audit_log("path_blocked", f"tool={tool_name} reason=escape_attempt path={raw_path} resolved={resolved_raw}")
                return False, "ERROR: Access denied — path resolution traverses a symlink, junction, or alternate data stream to outside allowed paths."
        else:
            # No allowed projects configured: block every symlink/junction/ADS for safety.
            audit_log("path_blocked", f"tool={tool_name} reason=escape_attempt path={raw_path}")
            return False, "ERROR: Access denied — path resolution traverses a symlink, junction, or alternate data stream."

    target = _norm_path(raw_path)

    # Determine if this is a destructive operation (for Layer 3 bidirectional checks)
    destructive_tools = {"delete_path", "move_path"}
    is_destructive = tool_name in destructive_tools

    # Layer 1: Canonical application runtime protection
    ok, msg = _check_canonical_runtime_protection(target, tool_name)
    if not ok:
        return False, msg

    # Layer 2: Global secret pattern protection
    ok, msg = _check_global_secret_patterns(target, tool_name)
    if not ok:
        return False, msg

    # Layer 3: Bidirectional containment (parent containment + raw path traversal).
    # Symlink/junction/ADS escape detection was already performed above on the raw path.
    ok, msg = _check_bidirectional_containment(target, tool_name, is_destructive, raw_path)
    if not ok:
        return False, msg

    # Confinement: Memory path & approved vault location overlap validation
    ok, msg = _check_memory_vault_confinement(target, tool_name, config_data)
    if not ok:
        return False, msg

    # Existing denylist/allowlist checks (config-driven)
    c = config_data if config_data is not None else cfg.load()
    sec = c.get("security", {})

    # Denylist check (absolute prefixes OR path segment / filename matches)
    for entry in sec.get("path_denylist") or []:
        entry_s = str(entry).strip()
        if not entry_s:
            continue
        ep = Path(entry_s)
        if ep.is_absolute():
            if _is_within(target, _norm_path(ep)):
                audit_log("path_blocked", f"tool={tool_name} reason=denylist({entry_s}) path={target}")
                return False, f"ERROR: Access denied — path is blocked by denylist ({entry_s}): {target}"
        else:
            parts_lower = [part.lower() for part in target.parts]
            needle = entry_s.lower().strip("\\/")
            if needle in parts_lower or target.name.lower() == needle:
                audit_log("path_blocked", f"tool={tool_name} reason=denylist({entry_s}) path={target}")
                return False, f"ERROR: Access denied — path matches protected segment '{entry_s}': {target}"

    # Allowlist check (enforced whenever non-empty)
    allowlist = [str(x).strip() for x in (sec.get("path_allowlist") or []) if str(x).strip()]
    if allowlist:
        allowed = any(_is_within(target, _norm_path(root)) for root in allowlist)
        if not allowed:
            audit_log("path_blocked", f"tool={tool_name} reason=outside_allowlist path={target}")
            return (
                False,
                f"ERROR: Access denied — '{target}' is outside configured path_allowlist ({allowlist}).",
            )

    return True, ""


def is_hidden_secret_name(filename: str) -> bool:
    return filename.lower() in HARD_PROTECTED_FILENAMES


# ---------------------------------------------------------------------------
# F-203: Command regex denylist & output secret sanitization
# ---------------------------------------------------------------------------


def check_command(command: str) -> tuple[bool, str]:
    c = cfg.load()
    patterns = (c.get("security", {}) or {}).get("command_denylist_regex") or []
    for pat in patterns:
        pat_s = str(pat).strip()
        if not pat_s:
            continue
        try:
            if re.search(pat_s, command):
                audit_log("command_blocked", f"pattern={pat_s!r} cmd={command[:160]!r}")
                return (
                    False,
                    f"ERROR: Command blocked by security denylist pattern: {pat_s}",
                )
        except re.error:
            continue
    return True, ""


SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----)?"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b"),
    re.compile(r"\bsk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{20,})\b"),
)


def _active_agent_secrets() -> list[tuple[str, str]]:
    secrets_list: list[tuple[str, str]] = []
    env_tok = os.environ.get("MUSE_AGENT_TOKEN", "").strip()
    if env_tok:
        secrets_list.append(("MUSE_AGENT_TOKEN", env_tok))
    for fname in HARD_PROTECTED_FILENAMES:
        fp = BASE_DIR / fname
        if fp.exists():
            try:
                val = fp.read_text(encoding="utf-8-sig").strip()
                if len(val) >= 8:
                    secrets_list.append((fname, val))
            except OSError:
                pass
    return secrets_list


def detect_secret_reason(text: str) -> str | None:
    """Return a non-sensitive description if `text` contains active tokens or credential patterns."""
    if not text:
        return None
    for label, sec_val in _active_agent_secrets():
        if sec_val in text:
            return f"active secret from '{label}'"
    for pat in SECRET_PATTERNS:
        if pat.search(text):
            return "credential or API token pattern"
    return None


def sanitize_output(text: str) -> str:
    """Redact MCP/admin/TOTP secrets and common API/key patterns from text output."""
    if not text:
        return text
    cleaned = text
    for _, sec_val in _active_agent_secrets():
        if sec_val in cleaned:
            cleaned = cleaned.replace(sec_val, "[REDACTED]")
    for pat in SECRET_PATTERNS:
        cleaned = pat.sub("[REDACTED]", cleaned)
    return cleaned


# ---------------------------------------------------------------------------
# F-205: Sliding-window rate limiter
# ---------------------------------------------------------------------------


def check_rate_limit(tool_name: str) -> tuple[bool, str]:
    c = cfg.load()
    rl = (c.get("security", {}) or {}).get("rate_limit") or {}
    per_min = int(rl.get("per_minute", 60) or 0)
    per_hr = int(rl.get("per_hour", 300) or 0)
    per_day = int(rl.get("per_day", 2000) or 0)

    now = time.time()
    with _rate_lock:
        # Prune older than 24 hours
        cutoff_day = now - 86400
        while _call_timestamps and _call_timestamps[0] < cutoff_day:
            _call_timestamps.popleft()

        if per_day > 0 and len(_call_timestamps) >= per_day:
            audit_log("rate_limited", f"tool={tool_name} window=day limit={per_day}")
            return False, f"ERROR: Rate limit exceeded ({per_day} calls/day). Try again later."

        if per_hr > 0:
            cutoff_hr = now - 3600
            cnt_hr = sum(1 for t in _call_timestamps if t >= cutoff_hr)
            if cnt_hr >= per_hr:
                audit_log("rate_limited", f"tool={tool_name} window=hour limit={per_hr}")
                return False, f"ERROR: Rate limit exceeded ({per_hr} calls/hour). Try again later."

        if per_min > 0:
            cutoff_min = now - 60
            cnt_min = sum(1 for t in _call_timestamps if t >= cutoff_min)
            if cnt_min >= per_min:
                audit_log("rate_limited", f"tool={tool_name} window=minute limit={per_min}")
                return False, f"ERROR: Rate limit exceeded ({per_min} calls/minute). Slow down."

        _call_timestamps.append(now)
    return True, ""


def reset_rate_limiter() -> None:
    """Helper for unit tests."""
    with _rate_lock:
        _call_timestamps.clear()


# ---------------------------------------------------------------------------
# F-204: Approval workflow (cross-process via approvals/pending.json)
# ---------------------------------------------------------------------------


def build_impact_preview(tool_name: str, arguments: dict[str, Any]) -> str:
    if tool_name == "delete_path":
        raw = str(arguments.get("path", ""))
        p = Path(raw).expanduser()
        if p.is_dir():
            files, total = 0, 0
            try:
                for root, _, fns in os.walk(p):
                    for fn in fns:
                        files += 1
                        try:
                            total += (Path(root) / fn).stat().st_size
                        except OSError:
                            pass
                        if files >= 2000:
                            break
            except OSError:
                pass
            return f"Will delete folder '{p}' (~{files} files, {total / 1024:.1f} KB)"
        if p.exists():
            try:
                sz = p.stat().st_size
                return f"Will delete file '{p}' ({sz} B)"
            except OSError:
                pass
        return f"Will delete path '{p}'"

    if tool_name == "write_file":
        p = Path(str(arguments.get("path", ""))).expanduser()
        content = str(arguments.get("content", ""))
        verb = "Appending to" if arguments.get("append") else ("Overwriting" if p.exists() else "Creating")
        return f"{verb} file '{p}' ({len(content)} chars)"

    if tool_name == "write_template_file":
        p = Path(str(arguments.get("path", ""))).expanduser()
        template = str(arguments.get("template", ""))
        verb = "Appending template to" if arguments.get("append") else ("Overwriting" if p.exists() else "Creating")
        return f"{verb} file '{p}' from template ({len(template)} chars)"

    if tool_name == "move_path":
        return f"Moving '{arguments.get('source', '')}' -> '{arguments.get('destination', '')}'"

    if tool_name == "run_command":
        shell = arguments.get("shell") or pos.default_shell()
        cmd = str(arguments.get("command", ""))[:180]
        return f"Running {shell}: {cmd}"

    if tool_name == "kill_process":
        return f"Terminating process PID={arguments.get('pid')} (force={arguments.get('force', True)})"

    return f"Calling tool '{tool_name}' with {len(arguments)} argument(s)"


def _prune_and_expire_approvals(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    now = time.time()
    for it in items:
        if it.get("status") == "pending" and float(it.get("expires_ts", 0)) <= now:
            it["status"] = "expired"
            it["decided_at"] = datetime.now().isoformat(timespec="seconds")
    # Keep all pending + latest 50 decided items
    pending = [i for i in items if i.get("status") == "pending"]
    decided = [i for i in items if i.get("status") != "pending"][-50:]
    return decided + pending


def list_approvals() -> list[dict[str, Any]]:
    with _file_lock:
        raw = _read_json_retry(APPROVALS_FILE, [])
        if not isinstance(raw, list):
            raw = []
        updated = _prune_and_expire_approvals(raw)
        if updated != raw:
            try:
                _write_json_atomic(APPROVALS_FILE, updated)
            except OSError:
                pass
        return list(reversed(updated))


def decide_approval(approval_id: str, decision: str) -> tuple[bool, dict[str, Any] | str]:
    decision = decision.strip().lower()
    if decision not in ("approve", "deny"):
        return False, "decision must be 'approve' or 'deny'"
    new_status = "approved" if decision == "approve" else "denied"

    with _file_lock:
        items = _read_json_retry(APPROVALS_FILE, [])
        if not isinstance(items, list):
            items = []
        items = _prune_and_expire_approvals(items)
        target = next((i for i in items if i.get("id") == approval_id), None)
        if target is None:
            return False, f"approval '{approval_id}' not found"
        if target.get("status") != "pending":
            return False, f"approval '{approval_id}' is already {target.get('status')}"
        target["status"] = new_status
        target["decided_at"] = datetime.now().isoformat(timespec="seconds")
        _write_json_atomic(APPROVALS_FILE, items)

    audit_log(f"approval_{new_status}", f"id={approval_id} tool={target.get('tool')}")
    return True, target


def _canonicalize_args(arguments: dict[str, Any]) -> str:
    """Create canonical string representation of arguments for ticket binding."""
    import json
    # Sort keys and serialize with consistent separators
    return json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sanitize_args_for_queue(arguments: dict[str, Any]) -> dict[str, Any]:
    """Sanitize arguments for safe storage in approval queue (truncate + redact)."""
    safe_args: dict[str, Any] = {}
    for k, v in arguments.items():
        s = str(v)
        # Truncate long values
        if len(s) > 600:
            s = s[:600] + f"... [{len(s)} chars]"
        # Redact secrets
        safe_args[k] = sanitize_output(s)
    return safe_args


def request_approval(tool_name: str, arguments: dict[str, Any]) -> tuple[bool, str]:
    """
    Two-phase approval with 8-second synchronous cap.

    Phase 0 changes:
    - Max 8-second synchronous wait (configurable, default 8s)
    - Returns structured pending ticket on timeout (no orphan execution)
    - Single-use approved tickets bound to canonical (tool + args) hash
    - Args/impact sanitized before writing to queue/audit
    """
    c = cfg.load()
    sec = c.get("security", {})
    timeout_sec = min(8, max(3, int(sec.get("approval_timeout_seconds", 8))))  # 3-8s, default 8s (hard cap)
    approval_id = f"apr_{int(time.time())}_{secrets.token_hex(4)}"
    now = time.time()

    # Canonical arguments for ticket binding (sorted, JSON-serialized)
    canon_args = _canonicalize_args(arguments)
    args_hash = hashlib.sha256(canon_args.encode("utf-8")).hexdigest()[:16]

    impact = build_impact_preview(tool_name, arguments)
    safe_impact = sanitize_output(impact)

    # Sanitize arguments for queue storage (truncate + redact)
    safe_args = _sanitize_args_for_queue(arguments)

    entry = {
        "id": approval_id,
        "tool": tool_name,
        "args": safe_args,
        "args_hash": args_hash,
        "impact": safe_impact,
        "status": "pending",
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "expires_ts": now + timeout_sec,
        "timeout_seconds": timeout_sec,
    }

    with _file_lock:
        items = _read_json_retry(APPROVALS_FILE, [])
        if not isinstance(items, list):
            items = []
        items = _prune_and_expire_approvals(items)
        items.append(entry)
        _write_json_atomic(APPROVALS_FILE, items)

    audit_log("approval_requested", f"id={approval_id} tool={tool_name} impact={safe_impact!r}")

    # Synchronous wait capped at timeout_sec (max 8s default)
    deadline = now + timeout_sec
    while time.time() < deadline:
        time.sleep(0.2)
        items = _read_json_retry(APPROVALS_FILE, [])
        if not isinstance(items, list):
            continue
        cur = next((i for i in items if i.get("id") == approval_id), None)
        if cur is None:
            return False, "ERROR: Approval request was removed before decision."
        st = cur.get("status")
        if st == "approved":
            # Verify args_hash matches (single-use ticket binding)
            if cur.get("args_hash") != args_hash:
                return False, "ERROR: Approval ticket invalid (arguments changed)."
            # Consume the ticket (mark as used)
            with _file_lock:
                items = _read_json_retry(APPROVALS_FILE, [])
                if isinstance(items, list):
                    for it in items:
                        if it.get("id") == approval_id and it.get("status") == "approved":
                            it["status"] = "used"
                            it["decided_at"] = datetime.now().isoformat(timespec="seconds")
                    _write_json_atomic(APPROVALS_FILE, items)
            return True, ""
        if st == "denied":
            return False, f"ERROR: Action '{tool_name}' was DENIED by user via dashboard."
        if st == "expired":
            return False, f"ERROR: Approval for '{tool_name}' timed out after {timeout_sec}s (auto-denied)."

    # Timeout: return structured pending ticket (NO orphan execution)
    with _file_lock:
        items = _read_json_retry(APPROVALS_FILE, [])
        if isinstance(items, list):
            for it in items:
                if it.get("id") == approval_id and it.get("status") == "pending":
                    it["status"] = "pending_ticket"
                    it["decided_at"] = datetime.now().isoformat(timespec="seconds")
            _write_json_atomic(APPROVALS_FILE, items)
    audit_log("approval_timeout_ticket", f"id={approval_id} tool={tool_name} timeout={timeout_sec}s")
    return False, f"PENDING_APPROVAL:{approval_id}:{timeout_sec}s"


# ---------------------------------------------------------------------------
# F-206: Undo stack (snapshots before write_file / delete_path / move_path)
# ---------------------------------------------------------------------------


def _dir_size(path: Path, cap: int = MAX_UNDO_SNAPSHOT_BYTES) -> int:
    total = 0
    for root, _, fns in os.walk(path):
        for fn in fns:
            try:
                total += (Path(root) / fn).stat().st_size
            except OSError:
                pass
            if total > cap:
                return total
    return total


def snapshot_for_undo(action: str, path_str: str, destination_str: str = "") -> str | None:
    """Capture a pre-mutation snapshot if `security.undo_enabled` is True."""
    c = cfg.load()
    sec = c.get("security", {}) or {}
    if not sec.get("undo_enabled", False):
        return None
    max_snaps = max(1, int(sec.get("undo_max_snapshots", 20)))

    src = Path(path_str).expanduser().resolve(strict=False)
    dst = Path(destination_str).expanduser().resolve(strict=False) if destination_str else None

    snap_id = f"undo_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}"
    snap_dir = UNDO_DIR / snap_id
    payload_path = snap_dir / "payload"

    existed = src.exists()
    is_dir = src.is_dir() if existed else False
    size_bytes = 0
    stored_payload = False

    if action in ("write_file", "delete_path") and existed:
        if is_dir:
            size_bytes = _dir_size(src)
            if size_bytes > MAX_UNDO_SNAPSHOT_BYTES:
                audit_log("undo_skipped", f"action={action} path={src} reason=exceeds_50mb_cap")
                return None
            snap_dir.mkdir(parents=True, exist_ok=True)
            shutil.copytree(src, payload_path)
            stored_payload = True
        else:
            try:
                size_bytes = src.stat().st_size
            except OSError:
                size_bytes = 0
            if size_bytes > MAX_UNDO_SNAPSHOT_BYTES:
                audit_log("undo_skipped", f"action={action} path={src} reason=exceeds_50mb_cap")
                return None
            snap_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, payload_path)
            stored_payload = True
    elif action == "move_path" and existed:
        # Store overwritten destination if any, plus record move coordinates.
        if dst and dst.exists():
            dst_size = _dir_size(dst) if dst.is_dir() else dst.stat().st_size
            if dst_size <= MAX_UNDO_SNAPSHOT_BYTES:
                snap_dir.mkdir(parents=True, exist_ok=True)
                if dst.is_dir():
                    shutil.copytree(dst, payload_path)
                else:
                    shutil.copy2(dst, payload_path)
                stored_payload = True
                size_bytes = dst_size

    meta = {
        "id": snap_id,
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "action": action,
        "original_path": str(src),
        "destination_path": str(dst) if dst else "",
        "existed": existed,
        "is_dir": is_dir,
        "stored_payload": stored_payload,
        "size_bytes": size_bytes,
        "restored": False,
    }

    with _file_lock:
        index = _read_json_retry(UNDO_INDEX_FILE, [])
        if not isinstance(index, list):
            index = []
        index.append(meta)
        # Prune oldest beyond max_snaps
        while len(index) > max_snaps:
            dropped = index.pop(0)
            old_dir = UNDO_DIR / str(dropped.get("id", ""))
            if old_dir.exists():
                shutil.rmtree(old_dir, ignore_errors=True)
        _write_json_atomic(UNDO_INDEX_FILE, index)

    return snap_id


def list_undo() -> list[dict[str, Any]]:
    with _file_lock:
        index = _read_json_retry(UNDO_INDEX_FILE, [])
        if not isinstance(index, list):
            return []
        return list(reversed(index))


def restore_undo(snapshot_id: str) -> tuple[bool, str]:
    with _file_lock:
        index = _read_json_retry(UNDO_INDEX_FILE, [])
        if not isinstance(index, list):
            return False, "Undo index is empty."
        item = next((i for i in index if i.get("id") == snapshot_id), None)
        if item is None:
            return False, f"Snapshot '{snapshot_id}' not found."

        action = item.get("action")
        orig = Path(item["original_path"])
        dst_str = item.get("destination_path") or ""
        snap_dir = UNDO_DIR / snapshot_id
        payload = snap_dir / "payload"

        try:
            if action == "move_path" and dst_str:
                dst = Path(dst_str)
                if dst.exists():
                    orig.parent.mkdir(parents=True, exist_ok=True)
                    shutil.move(str(dst), str(orig))
                if item.get("stored_payload") and payload.exists():
                    if payload.is_dir():
                        shutil.copytree(payload, dst, dirs_exist_ok=True)
                    else:
                        shutil.copy2(payload, dst)
                msg = f"Restored move: {dst} -> {orig}"
            elif action == "write_file" and not item.get("existed"):
                if orig.exists() and orig.is_file():
                    orig.unlink()
                msg = f"Removed newly created file: {orig}"
            else:
                if not item.get("stored_payload") or not payload.exists():
                    return False, f"Snapshot payload missing for '{snapshot_id}'."
                orig.parent.mkdir(parents=True, exist_ok=True)
                if item.get("is_dir"):
                    if orig.exists():
                        shutil.rmtree(orig)
                    shutil.copytree(payload, orig)
                else:
                    try:
                        import file_io

                        file_io.atomic_write_bytes(
                            orig,
                            payload.read_bytes(),
                            make_parents=True,
                            max_bytes=MAX_UNDO_SNAPSHOT_BYTES,
                        )
                    except ImportError:
                        shutil.copy2(payload, orig)
                msg = f"Restored '{orig}' from snapshot {snapshot_id}"
        except Exception as exc:
            return False, f"Restore failed: {exc}"

        item["restored"] = True
        item["restored_at"] = datetime.now().isoformat(timespec="seconds")
        _write_json_atomic(UNDO_INDEX_FILE, index)

    audit_log("undo_restore", f"id={snapshot_id} detail={msg}")
    return True, msg


# ---------------------------------------------------------------------------
# F-207: RFC 6238 TOTP (pure stdlib)
# ---------------------------------------------------------------------------


def totp_generate_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def totp_code(secret_b32: str, *, for_time: float | None = None, step: int = 30, digits: int = 6) -> str:
    padded = secret_b32.strip().upper().replace(" ", "")
    padded += "=" * ((8 - len(padded) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    counter = int((for_time if for_time is not None else time.time()) // step)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code_int).zfill(digits)


def totp_verify(secret_b32: str, code: str, *, window: int = 1) -> bool:
    code_clean = re.sub(r"\s+", "", str(code or ""))
    if not code_clean.isdigit() or len(code_clean) != 6:
        return False
    now = time.time()
    for delta in range(-window, window + 1):
        expected = totp_code(secret_b32, for_time=now + delta * 30)
        if hmac.compare_digest(code_clean, expected):
            return True
    return False


def totp_uri(secret_b32: str, account: str = "admin", issuer: str = "MusePCAgent") -> str:
    return f"otpauth://totp/{issuer}:{account}?secret={secret_b32}&issuer={issuer}&digits=6&period=30"


def load_totp_secret() -> str:
    if not TOTP_FILE.exists():
        return ""
    try:
        return TOTP_FILE.read_text(encoding="utf-8-sig").strip()
    except OSError:
        return ""


def save_totp_secret(secret_b32: str) -> None:
    TOTP_FILE.write_text(secret_b32.strip(), encoding="utf-8")
    pos.restrict_file_permissions(TOTP_FILE)


def clear_totp_secret() -> None:
    TOTP_FILE.unlink(missing_ok=True)