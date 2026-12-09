"""Central platform capability registry and multi-node summary for Muse PC Agent (M4 / INC-005).

Provides one authoritative capability map used identically by:
- MCP tool discovery (`PolicyFastMCP.list_tools`)
- MCP tool dispatch (`PolicyFastMCP.call_tool`)
- Context bootstrap (`tools/context_tools.py`)
- Admin Dashboard APIs (`admin.py`) and `/health`
"""

from __future__ import annotations

import importlib.util
import platform
import shutil
import socket
from pathlib import Path
from typing import Any, Callable

import config as cfg
import platform_os as pos
import tool_registry as tr

TOOL_CAPABILITY_REQUIREMENTS: dict[str, str] = {
    "inspect_ui": "uia",
    "click_element": "uia",
    "take_screenshot": "screenshot",
    "get_screen_info": "has_display",
    "list_windows": "window_management",
    "focus_window": "window_management",
    "close_window": "window_management",
    "wait_for_window": "window_management",
    "resize_move_window": "window_management",
    "set_window_state": "window_management",
    "mouse_move": "mouse_keyboard",
    "mouse_click": "mouse_keyboard",
    "mouse_drag": "mouse_keyboard",
    "mouse_scroll": "mouse_keyboard",
    "type_text": "mouse_keyboard",
    "press_key": "mouse_keyboard",
    "clipboard": "clipboard",
    "clipboard_image": "clipboard",
}


def _default_has_module(mod_name: str) -> bool:
    try:
        return importlib.util.find_spec(mod_name) is not None
    except Exception:
        return False


def detect_platform_capabilities(
    *,
    is_windows: bool | None = None,
    is_linux: bool | None = None,
    is_macos: bool | None = None,
    display_env: dict[str, str] | None = None,
    which_fn: Callable[[str], str | None] | None = None,
    has_module_fn: Callable[[str], bool] | None = None,
    autostart_backend: str | None = None,
) -> dict[str, Any]:
    """Detect active platform & desktop capabilities with optional test overrides."""
    is_win = pos.IS_WINDOWS if is_windows is None else bool(is_windows)
    is_lin = pos.IS_LINUX if is_linux is None else bool(is_linux)
    is_mac = pos.IS_MACOS if is_macos is None else bool(is_macos)
    disp = pos.detect_display_env() if display_env is None else dict(display_env)
    which = shutil.which if which_fn is None else which_fn
    has_mod = _default_has_module if has_module_fn is None else has_module_fn

    if is_win:
        os_family = "windows"
        os_label = "Windows"
    elif is_lin:
        os_family = "linux"
        os_label = "Linux"
    elif is_mac:
        os_family = "macos"
        os_label = "macOS"
    else:
        os_family = "other"
        os_label = platform.system() or "Unknown"

    display_server = str(disp.get("session_type") or ("windows" if is_win else "headless")).lower()
    has_display = True if is_win else (display_server in ("x11", "wayland") or is_mac)

    uia = bool(is_win)

    # Clipboard backend detection
    if is_win:
        clipboard = True
        clipboard_backend = "windows"
    elif is_mac:
        has_pb = bool(which("pbcopy") and which("pbpaste"))
        clipboard = has_pb
        clipboard_backend = "pbcopy" if has_pb else "none"
    else:
        if display_server == "wayland" and which("wl-copy") and which("wl-paste"):
            clipboard = True
            clipboard_backend = "wl-clipboard"
        elif has_display and which("xclip"):
            clipboard = True
            clipboard_backend = "xclip"
        elif has_display and which("xsel"):
            clipboard = True
            clipboard_backend = "xsel"
        else:
            clipboard = False
            clipboard_backend = "none"

    # Screenshot backend detection
    if is_win:
        screenshot = True
        screenshot_backend = "windows_gdi"
    elif not has_display:
        screenshot = False
        screenshot_backend = "none"
    elif display_server == "wayland" and which("grim"):
        screenshot = True
        screenshot_backend = "grim"
    elif which("scrot"):
        screenshot = True
        screenshot_backend = "scrot"
    elif has_mod("mss"):
        screenshot = True
        screenshot_backend = "mss"
    elif has_mod("PIL"):
        screenshot = True
        screenshot_backend = "pillow"
    elif has_mod("pyautogui"):
        screenshot = True
        screenshot_backend = "pyautogui"
    else:
        screenshot = False
        screenshot_backend = "none"

    # Mouse & keyboard injection
    if is_win:
        mouse_keyboard = True
    else:
        mouse_keyboard = bool(display_server == "x11" and has_mod("pyautogui"))

    # Window management
    if is_win:
        window_management = True
        window_backend = "win32"
    elif not has_display:
        window_management = False
        window_backend = "none"
    elif which("wmctrl"):
        window_management = True
        window_backend = "wmctrl"
    elif which("xdotool"):
        window_management = True
        window_backend = "xdotool"
    else:
        window_management = False
        window_backend = "none"

    browser = bool(has_mod("playwright"))

    # Desktop notifications
    if is_win:
        notifications = True
        notification_backend = "windows_toast"
    elif is_mac:
        has_osa = bool(which("osascript"))
        notifications = has_osa
        notification_backend = "osascript" if has_osa else "none"
    else:
        has_ns = bool(which("notify-send"))
        notifications = has_ns
        notification_backend = "notify-send" if has_ns else "none"

    if autostart_backend is not None:
        auto_backend = autostart_backend
    elif is_win:
        auto_backend = "windows_startup"
    else:
        auto_backend = "systemd_user" if which("systemctl") else "xdg_autostart"

    return {
        "os_family": os_family,
        "os_label": os_label,
        "display_server": display_server,
        "has_display": has_display,
        "uia": uia,
        "clipboard": clipboard,
        "clipboard_backend": clipboard_backend,
        "screenshot": screenshot,
        "screenshot_backend": screenshot_backend,
        "mouse_keyboard": mouse_keyboard,
        "window_management": window_management,
        "window_backend": window_backend,
        "browser": browser,
        "notifications": notifications,
        "notification_backend": notification_backend,
        "autostart_backend": auto_backend,
    }


def get_platform_capabilities() -> dict[str, Any]:
    """Return active host capabilities."""
    return detect_platform_capabilities()


def is_tool_available(tool_name: str, caps: dict[str, Any] | None = None) -> tuple[bool, str]:
    """Check whether `tool_name` is supported by the active platform capability map."""
    req_cap = TOOL_CAPABILITY_REQUIREMENTS.get(tool_name)
    if not req_cap:
        return True, ""
    cap_map = caps if caps is not None else get_platform_capabilities()
    if cap_map.get(req_cap, False):
        return True, ""
    os_lbl = cap_map.get("os_label", "Unknown")
    disp = cap_map.get("display_server", "unknown")
    return (
        False,
        f"Tool '{tool_name}' is unavailable on this host ({os_lbl} / {disp}: missing capability '{req_cap}').",
    )


def filter_available_builtin_names(caps: dict[str, Any] | None = None) -> list[str]:
    """Return built-in tool names from ToolRegistry supported on the capability profile."""
    cap_map = caps if caps is not None else get_platform_capabilities()
    return [
        spec.name
        for spec in tr.ToolRegistry.list_by_source("builtin")
        if is_tool_available(spec.name, cap_map)[0]
    ]


def unavailable_builtin_tools(caps: dict[str, Any] | None = None) -> dict[str, str]:
    """Return `{tool_name: reason}` for built-in tools unsupported on the capability profile."""
    cap_map = caps if caps is not None else get_platform_capabilities()
    out: dict[str, str] = {}
    for spec in tr.ToolRegistry.list_by_source("builtin"):
        ok, reason = is_tool_available(spec.name, cap_map)
        if not ok:
            out[spec.name] = reason
    return out


def build_node_summary(
    base_dir: Path,
    config_data: dict[str, Any] | None = None,
    *,
    active_jobs: int = 0,
    caps: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build unified node identity + platform + capability summary for `/health` and Dashboard."""
    c = config_data if config_data is not None else cfg.load()
    cap_map = caps if caps is not None else get_platform_capabilities()
    try:
        autostart_info = pos.autostart_status(base_dir)
    except Exception:
        autostart_info = {"enabled": False, "path": "", "backend": cap_map.get("autostart_backend", "unknown")}

    return {
        "name": cfg.get_node_name(c),
        "hostname": socket.gethostname(),
        "platform": cap_map["os_family"],
        "os_label": cap_map["os_label"],
        "display_server": cap_map["display_server"],
        "version": cfg.get_app_version(),
        "capabilities": cap_map,
        "autostart": autostart_info,
        "active_jobs": int(active_jobs),
    }
