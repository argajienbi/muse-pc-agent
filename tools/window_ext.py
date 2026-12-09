"""Smart Wait & Advanced Window Management tools (F-410, cross-platform)."""

from __future__ import annotations

import time
from typing import Literal

from mcp.types import ToolAnnotations

import platform_os as pos
import security

try:
    import pyautogui  # type: ignore
except (Exception, SystemExit):
    pyautogui = None

RO = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
RW = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)


def _find_window(title_filter: str) -> dict | None:
    needle = title_filter.lower().strip()
    for win in pos.list_windows():
        if needle in (win.get("title") or "").lower():
            return win
    return None


def _screen_size() -> tuple[int, int]:
    if pyautogui is not None:
        try:
            w, h = pyautogui.size()
            return int(w), int(h)
        except Exception:
            pass
    mons = pos.list_monitors()
    if mons:
        left, top, right, bottom = mons[0]
        return max(640, right - left), max(480, bottom - top)
    return 1920, 1080


def register(mcp) -> None:
    @mcp.tool(annotations=RO, structured_output=False)
    def wait_for_window(title_filter: str, timeout: int = 15) -> str:
        """Wait until a window whose title contains `title_filter` appears (avoids polling screenshots)."""
        timeout = max(1, min(int(timeout), 120))
        deadline = time.time() + timeout
        while time.time() < deadline:
            win = _find_window(title_filter)
            if win is not None:
                return f"OK: window appeared: {win['title']!r} (pos={win['left']},{win['top']} size={win['width']}x{win['height']})"
            time.sleep(0.4)
        return f"TIMEOUT: no window matching {title_filter!r} appeared within {timeout}s"

    @mcp.tool(annotations=RO, structured_output=False)
    def sleep_seconds(seconds: float = 1.0) -> str:
        """Pause execution for a controlled duration (0.1 to 30 seconds) to let UI transitions finish."""
        dur = max(0.1, min(float(seconds), 30.0))
        time.sleep(dur)
        return f"OK: slept {dur:.2f}s"

    @mcp.tool(annotations=RW, structured_output=False)
    def resize_move_window(
        title_filter: str,
        x: int | None = None,
        y: int | None = None,
        width: int | None = None,
        height: int | None = None,
    ) -> str:
        """Move and/or resize a top-level window matching `title_filter` (Windows & Linux X11; limited on Wayland/headless)."""
        ok, msg = pos.resize_move_window(title_filter, x=x, y=y, width=width, height=height)
        if not ok:
            return f"ERROR: {msg}"
        security.audit_log("resize_move_window", msg)
        return f"OK: {msg}"

    @mcp.tool(annotations=RW, structured_output=False)
    def set_window_state(
        title_filter: str,
        state: Literal["minimize", "maximize", "restore", "snap_left", "snap_right"],
    ) -> str:
        """Change a window's state: minimize, maximize, restore, snap_left, or snap_right (Windows & Linux X11; limited on Wayland/headless)."""
        if state in ("snap_left", "snap_right"):
            w, h = _screen_size()
            x_pos = 0 if state == "snap_left" else w // 2
            ok, msg = pos.resize_move_window(title_filter, x=x_pos, y=0, width=w // 2, height=max(200, h - 40))
        else:
            ok, msg = pos.set_window_state(title_filter, state)
        if not ok:
            return f"ERROR: {msg}"
        security.audit_log("set_window_state", f"state={state} {msg}")
        return f"OK: {msg}"
