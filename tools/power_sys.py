"""Power, battery, audio volume, and lock-screen tools (F-404, cross-platform)."""

from __future__ import annotations

import ctypes
import shutil
import subprocess
from pathlib import Path
from typing import Literal

from mcp.types import ToolAnnotations

import platform_os as pos
import security

RO = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
RW = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)

ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 0x00000001
ES_DISPLAY_REQUIRED = 0x00000002

VK_VOLUME_MUTE = 0xAD
VK_VOLUME_DOWN = 0xAE
VK_VOLUME_UP = 0xAF
KEYEVENTF_KEYUP = 0x0002

_INHIBIT_PROC: subprocess.Popen | None = None


class _SYSTEM_POWER_STATUS(ctypes.Structure):
    _fields_ = [
        ("ACLineStatus", ctypes.c_byte),
        ("BatteryFlag", ctypes.c_byte),
        ("BatteryLifePercent", ctypes.c_byte),
        ("SystemStatusFlag", ctypes.c_byte),
        ("BatteryLifeTime", ctypes.c_ulong),
        ("BatteryFullLifeTime", ctypes.c_ulong),
    ]


def _press_vk(vk: int, times: int = 1) -> None:
    u32 = ctypes.windll.user32
    for _ in range(max(1, min(times, 50))):
        u32.keybd_event(vk, 0, 0, 0)
        u32.keybd_event(vk, 0, KEYEVENTF_KEYUP, 0)


def register(mcp) -> None:
    @mcp.tool(annotations=RW, structured_output=False)
    def prevent_sleep(enabled: bool = True, keep_display_on: bool = False) -> str:
        """Prevent (or re-allow) the PC from going to sleep during long-running tasks."""
        global _INHIBIT_PROC
        security.audit_log("prevent_sleep", f"enabled={enabled} display={keep_display_on}")

        if pos.IS_WINDOWS:
            flags = ES_CONTINUOUS
            if enabled:
                flags |= ES_SYSTEM_REQUIRED
                if keep_display_on:
                    flags |= ES_DISPLAY_REQUIRED
            res = ctypes.windll.kernel32.SetThreadExecutionState(flags)
            if res == 0:
                return "ERROR: SetThreadExecutionState failed"
            return f"OK: sleep prevention {'ENABLED' if enabled else 'DISABLED'} (keep_display_on={keep_display_on})"

        if enabled:
            if _INHIBIT_PROC is not None and _INHIBIT_PROC.poll() is None:
                return f"OK: sleep prevention already ENABLED (pid={_INHIBIT_PROC.pid})"
            inhibit_bin = shutil.which("systemd-inhibit")
            if not inhibit_bin:
                return "ERROR: systemd-inhibit not found on Linux"
            what = "idle:sleep" if keep_display_on else "sleep"
            _INHIBIT_PROC = subprocess.Popen(
                [inhibit_bin, f"--what={what}", "--who=MusePCAgent", "--why=Agent task", "sleep", "infinity"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            return f"OK: sleep prevention ENABLED via systemd-inhibit (pid={_INHIBIT_PROC.pid}, what={what})"

        if _INHIBIT_PROC is not None and _INHIBIT_PROC.poll() is None:
            _INHIBIT_PROC.terminate()
            _INHIBIT_PROC = None
        return "OK: sleep prevention DISABLED"

    @mcp.tool(annotations=RO, structured_output=False)
    def get_battery_info() -> str:
        """Get laptop battery percentage, AC power status, and battery-saver state."""
        if pos.IS_WINDOWS:
            st = _SYSTEM_POWER_STATUS()
            if not ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(st)):
                return "ERROR: GetSystemPowerStatus failed"
            ac = {0: "Battery (unplugged)", 1: "AC Power (plugged in)"}.get(st.ACLineStatus, "Unknown")
            pct = f"{st.BatteryLifePercent}%" if 0 <= st.BatteryLifePercent <= 100 else "unknown"
            mins = f"{st.BatteryLifeTime // 60} min" if st.BatteryLifeTime != 0xFFFFFFFF else "n/a"
            saver = "ON" if st.SystemStatusFlag == 1 else "OFF"
            return f"power: {ac}\nbattery: {pct}\nremaining: {mins}\nbattery_saver: {saver}"

        ps_root = Path("/sys/class/power_supply")
        if not ps_root.exists():
            return "power: Unknown\nbattery: unavailable (/sys/class/power_supply missing)"
        bats = sorted(p for p in ps_root.iterdir() if p.name.startswith("BAT"))
        acs = sorted(p for p in ps_root.iterdir() if p.name.startswith(("AC", "ADP")))
        ac_online = any((ac / "online").read_text(encoding="utf-8", errors="ignore").strip() == "1" for ac in acs if (ac / "online").exists())
        if not bats:
            return f"power: {'AC Power (desktop / no battery)' if ac_online or not acs else 'Unknown'}\nbattery: none"
        bat = bats[0]
        cap = (bat / "capacity").read_text(encoding="utf-8", errors="ignore").strip() if (bat / "capacity").exists() else "unknown"
        status = (bat / "status").read_text(encoding="utf-8", errors="ignore").strip() if (bat / "status").exists() else "unknown"
        ac_label = "AC Power (plugged in)" if ac_online or status.lower() in ("charging", "full") else "Battery (unplugged)"
        return f"power: {ac_label}\nbattery: {cap}%\nstatus: {status}\ndevice: {bat.name}"

    @mcp.tool(annotations=RW, structured_output=False)
    def set_volume(action: Literal["up", "down", "mute"], steps: int = 5) -> str:
        """Control master audio volume (up, down, or toggle mute)."""
        steps = max(1, min(int(steps), 50))
        security.audit_log("set_volume", f"action={action} steps={steps}")

        if pos.IS_WINDOWS:
            if action == "mute":
                _press_vk(VK_VOLUME_MUTE, 1)
            elif action == "up":
                _press_vk(VK_VOLUME_UP, steps)
            else:
                _press_vk(VK_VOLUME_DOWN, steps)
            return f"OK: volume {action}" + (f" ({steps} steps)" if action != "mute" else "")

        pct = min(100, steps * 2)
        env = pos.gui_env()
        if shutil.which("wpctl"):
            cmd = (
                ["wpctl", "set-mute", "@DEFAULT_AUDIO_SINK@", "toggle"]
                if action == "mute"
                else ["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", f"{pct}%{'+' if action == 'up' else '-'}"]
            )
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=5, env=env)
            if p.returncode == 0:
                return f"OK: volume {action} via wpctl ({pct}%)" if action != "mute" else "OK: toggled mute via wpctl"
        if shutil.which("pactl"):
            cmd = (
                ["pactl", "set-sink-mute", "@DEFAULT_SINK@", "toggle"]
                if action == "mute"
                else ["pactl", "set-sink-volume", "@DEFAULT_SINK@", f"{'+' if action == 'up' else '-'}{pct}%"]
            )
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=5, env=env)
            if p.returncode == 0:
                return f"OK: volume {action} via pactl ({pct}%)" if action != "mute" else "OK: toggled mute via pactl"
        if shutil.which("amixer"):
            cmd = (
                ["amixer", "sset", "Master", "toggle"]
                if action == "mute"
                else ["amixer", "sset", "Master", f"{pct}%{'+' if action == 'up' else '-'}"]
            )
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=5, env=env)
            if p.returncode == 0:
                return f"OK: volume {action} via amixer ({pct}%)" if action != "mute" else "OK: toggled mute via amixer"
        return "ERROR: No supported audio tool found on Linux (wpctl, pactl, or amixer)"

    @mcp.tool(annotations=RW, structured_output=False)
    def lock_screen() -> str:
        """Lock the desktop session immediately."""
        security.audit_log("lock_screen", "LockWorkStation" if pos.IS_WINDOWS else "loginctl")
        if pos.IS_WINDOWS:
            ok = ctypes.windll.user32.LockWorkStation()
            return "OK: screen locked" if ok else "ERROR: LockWorkStation failed"

        env = pos.gui_env()
        for cmd in (
            ["loginctl", "lock-session"],
            ["cinnamon-screensaver-command", "-l"],
            ["xdg-screensaver", "lock"],
        ):
            if shutil.which(cmd[0]):
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=5, env=env)
                if p.returncode == 0:
                    return f"OK: screen locked via {cmd[0]}"
        return "ERROR: Could not lock Linux screen (tried loginctl / screensaver commands)"
