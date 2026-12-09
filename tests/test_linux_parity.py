r"""Isolated regression suite for M4 — Linux Parity & Multi-Node Support (T-015..T-017, INC-005).

Covers:
  L1 - Dynamic node identity (`server.name`, OS defaults, sanitization, restart tracking)
  L2 - Central platform capability registry (Windows, Linux X11, Linux Wayland, Linux Headless)
  L3 - Identical `list_tools()` & `call_tool()` capability enforcement (plus zero Windows regression)
  L4 - Non-destructive Linux autostart unit builder, `install-autostart.sh`, `watchdog --sync-runtime`
  L5 - Dashboard `/api/status`, `/api/tools`, `/health`, and OS-aware UI strings
  L6 - Zero production runtime delta

Run safely isolated:
    .\.venv\Scripts\python.exe -u tests/test_linux_parity.py
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import os
import re
import sys
import tempfile
from collections import deque
from contextlib import ExitStack, contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import admin
import capabilities
import config as cfg
import platform_os as pos
import security
import server as mcp_server
import tool_registry as tr
import watchdog
from mcp.server.fastmcp.exceptions import ToolError
from tools import context_tools

FAILS = 0


def check(label: str, cond: bool, detail: str = "") -> None:
    global FAILS
    mark = "PASS" if cond else "FAIL"
    print(f"[{mark}] {label}" + (f" ({detail})" if detail else ""))
    if not cond:
        FAILS += 1


def _snapshot_production_state() -> dict[str, Any]:
    state: dict[str, Any] = {}
    for pattern in ["config.json", "memory.md", "prompts.json", "undo/index.json", "logs/actions.log", "logs/runtime.json"]:
        p = ROOT / pattern
        if p.exists():
            try:
                st = p.stat()
                h = hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() and st.st_size < 1_000_000 else "large"
                state[pattern] = {"size": st.st_size, "mtime": st.st_mtime, "sha256": h}
            except OSError:
                pass
    return state


def _verify_zero_production_delta(prod_before: dict[str, Any]) -> bool:
    prod_after = _snapshot_production_state()
    for k, v in prod_before.items():
        if k not in prod_after or v != prod_after[k]:
            return False
    return True


@contextmanager
def _isolated_sandbox(tdp: Path):
    runtime_dir = tdp / "runtime"
    project_dir = tdp / "workspace"
    (runtime_dir / "logs").mkdir(parents=True, exist_ok=True)
    project_dir.mkdir(parents=True, exist_ok=True)

    cfg_f = runtime_dir / "config.json"
    fake_tok = "gpa_m4_fake_token_1234567890"
    (runtime_dir / "secret-token.txt").write_text(fake_tok, encoding="utf-8")
    (runtime_dir / "admin-token.txt").write_text("gpa_m4_admin_token_1234567890", encoding="utf-8")

    base_cfg = copy.deepcopy(cfg.DEFAULT_CONFIG)
    base_cfg["security"]["default_policy"] = "allow"
    base_cfg["security"]["require_approval"] = False
    base_cfg["security"]["access_scope"]["mode"] = "project"
    base_cfg["security"]["access_scope"]["allowed_projects"] = [str(project_dir)]
    cfg_f.write_text(json.dumps(base_cfg, indent=2) + "\n", encoding="utf-8")

    orig_load = cfg.load
    orig_save = cfg.save
    orig_get = cfg.get

    def _iso_load(path: Path | None = None, *, force: bool = False) -> dict[str, Any]:
        target = cfg_f if path is None or path == cfg.CONFIG_FILE else path
        return orig_load(target, force=force)

    def _iso_save(data: dict[str, Any], path: Path | None = None) -> dict[str, Any]:
        target = cfg_f if path is None or path == cfg.CONFIG_FILE else path
        return orig_save(data, path=target)

    def _iso_get(dotted_key: str, default: Any = None, path: Path | None = None) -> Any:
        target = cfg_f if path is None or path == cfg.CONFIG_FILE else path
        return orig_get(dotted_key, default=default, path=target)

    with ExitStack() as stack:
        stack.enter_context(mock.patch.object(cfg, "BASE_DIR", runtime_dir))
        stack.enter_context(mock.patch.object(cfg, "CONFIG_FILE", cfg_f))
        stack.enter_context(mock.patch.object(cfg, "load", side_effect=_iso_load))
        stack.enter_context(mock.patch.object(cfg, "save", side_effect=_iso_save))
        stack.enter_context(mock.patch.object(cfg, "get", side_effect=_iso_get))
        stack.enter_context(mock.patch.object(security, "BASE_DIR", runtime_dir))
        stack.enter_context(mock.patch.object(security, "LOGS_DIR", runtime_dir / "logs"))
        stack.enter_context(mock.patch.object(security, "ACTION_LOG", runtime_dir / "logs" / "actions.log"))
        stack.enter_context(mock.patch.object(security, "APPROVALS_DIR", runtime_dir / "approvals"))
        stack.enter_context(mock.patch.object(security, "APPROVALS_FILE", runtime_dir / "approvals" / "pending.json"))
        stack.enter_context(mock.patch.object(security, "UNDO_DIR", runtime_dir / "undo"))
        stack.enter_context(mock.patch.object(security, "UNDO_INDEX_FILE", runtime_dir / "undo" / "index.json"))
        stack.enter_context(mock.patch.object(security, "TOTP_FILE", runtime_dir / "admin-totp.txt"))
        stack.enter_context(mock.patch.object(security, "_call_timestamps", deque()))
        stack.enter_context(mock.patch.object(mcp_server, "BASE_DIR", runtime_dir))
        stack.enter_context(mock.patch.object(mcp_server, "ACTION_LOG", runtime_dir / "logs" / "actions.log"))
        stack.enter_context(mock.patch.object(mcp_server._mcp_bridge, "list_external_tools", side_effect=lambda *a, **k: []))
        stack.enter_context(mock.patch.object(admin, "BASE_DIR", runtime_dir))
        stack.enter_context(mock.patch.object(admin, "LOGS_DIR", runtime_dir / "logs"))
        stack.enter_context(mock.patch.object(admin, "HEARTBEAT_FILE", runtime_dir / "logs" / "heartbeat.json"))
        stack.enter_context(mock.patch.object(admin, "STATE_FILE", runtime_dir / "logs" / "state.json"))
        stack.enter_context(mock.patch.object(admin, "ACTION_LOG", runtime_dir / "logs" / "actions.log"))
        stack.enter_context(mock.patch.object(admin, "URL_FILE", runtime_dir / "public-url.txt"))
        stack.enter_context(mock.patch.object(watchdog, "BASE", runtime_dir))
        stack.enter_context(mock.patch.object(watchdog, "LOGS", runtime_dir / "logs"))
        stack.enter_context(mock.patch.object(watchdog, "RUNTIME", runtime_dir / "logs" / "runtime.json"))
        yield {
            "root": tdp,
            "runtime": runtime_dir,
            "project": project_dir,
            "config": cfg_f,
            "action_log": runtime_dir / "logs" / "actions.log",
            "fake_token": fake_tok,
        }


async def run_m4_tests() -> int:
    global FAILS
    prod_before = _snapshot_production_state()

    with tempfile.TemporaryDirectory(prefix=".gpa_m4_test_", dir=Path.home()) as td:
        tdp = Path(td)
        with _isolated_sandbox(tdp) as env:
            # === L1: Dynamic Node Identity (P4-01) ===
            print("\n=== L1: Dynamic Node Identity ===")
            with mock.patch.object(pos, "IS_WINDOWS", True), mock.patch.object(pos, "IS_LINUX", False), mock.patch.object(pos, "IS_MACOS", False):
                win_name = cfg.get_node_name({"server": {"name": ""}})
                check("L1: Blank server.name defaults to WindowsPCAgent on Windows", win_name == "WindowsPCAgent", win_name)

            with mock.patch.object(pos, "IS_WINDOWS", False), mock.patch.object(pos, "IS_LINUX", True), mock.patch.object(pos, "IS_MACOS", False):
                lin_name = cfg.get_node_name({"server": {"name": ""}})
                check("L1: Blank server.name defaults to LinuxPCAgent on Linux", lin_name == "LinuxPCAgent", lin_name)

            custom_cfg = copy.deepcopy(cfg.DEFAULT_CONFIG)
            custom_cfg["server"]["name"] = "Workstation-Lab-01\r\n"
            validated_cfg = cfg._validate(copy.deepcopy(custom_cfg))
            check(
                "L1: Custom server.name overrides default and strips control chars",
                validated_cfg["server"]["name"] == "Workstation-Lab-01"
                and cfg.get_node_name(validated_cfg) == "Workstation-Lab-01",
                validated_cfg["server"]["name"],
            )
            check("L1: server.name tracked in RESTART_REQUIRED_PATHS", "server.name" in admin.RESTART_REQUIRED_PATHS)

            # === L2: Central Platform Capability Registry (P4-02) ===
            print("\n=== L2: Central Platform Capability Registry ===")
            win_caps = capabilities.detect_platform_capabilities(
                is_windows=True, is_linux=False, is_macos=False,
                display_env={"session_type": "windows"},
                which_fn=lambda _: None,
                has_module_fn=lambda m: m == "playwright",
            )
            win_avail = capabilities.filter_available_builtin_names(win_caps)
            check(
                "L2: Windows profile supports UIA, GUI, and all 62 built-in tools",
                win_caps["uia"] and win_caps["screenshot"] and win_caps["clipboard"]
                and win_caps["mouse_keyboard"] and win_caps["window_management"]
                and len(win_avail) == 62,
                f"avail={len(win_avail)}",
            )

            lin_x11_bins = {"xclip", "scrot", "wmctrl", "notify-send", "systemctl"}
            lin_x11_mods = {"pyautogui", "playwright", "PIL"}
            x11_caps = capabilities.detect_platform_capabilities(
                is_windows=False, is_linux=True, is_macos=False,
                display_env={"session_type": "x11", "display": ":0", "wayland_display": ""},
                which_fn=lambda b: f"/usr/bin/{b}" if b in lin_x11_bins else None,
                has_module_fn=lambda m: m in lin_x11_mods,
            )
            x11_unavail = capabilities.unavailable_builtin_tools(x11_caps)
            check(
                "L2: Linux X11 disables only UIA tools while keeping GUI tools available",
                not x11_caps["uia"] and x11_caps["screenshot"] and x11_caps["clipboard"]
                and x11_caps["mouse_keyboard"] and x11_caps["window_management"]
                and set(x11_unavail.keys()) == {"inspect_ui", "click_element"},
                f"unavail={list(x11_unavail.keys())}",
            )

            way_bins = {"wl-copy", "wl-paste", "grim", "systemctl"}
            way_caps = capabilities.detect_platform_capabilities(
                is_windows=False, is_linux=True, is_macos=False,
                display_env={"session_type": "wayland", "display": "", "wayland_display": "wayland-0"},
                which_fn=lambda b: f"/usr/bin/{b}" if b in way_bins else None,
                has_module_fn=lambda m: m in {"playwright"},
            )
            check(
                "L2: Linux Wayland detects wl-clipboard + grim and disables mouse_keyboard/window_management",
                way_caps["clipboard_backend"] == "wl-clipboard"
                and way_caps["screenshot_backend"] == "grim"
                and not way_caps["mouse_keyboard"]
                and not way_caps["window_management"]
                and not way_caps["uia"],
                str(way_caps),
            )

            headless_caps = capabilities.detect_platform_capabilities(
                is_windows=False, is_linux=True, is_macos=False,
                display_env={"session_type": "headless", "display": "", "wayland_display": ""},
                which_fn=lambda b: "/usr/bin/systemctl" if b == "systemctl" else None,
                has_module_fn=lambda m: m == "playwright",
            )
            headless_avail = set(capabilities.filter_available_builtin_names(headless_caps))
            check(
                "L2: Linux Headless hides UIA + GUI tools while keeping core/browser/obsidian/git/file tools",
                not headless_caps["has_display"]
                and not headless_caps["uia"]
                and "inspect_ui" not in headless_avail
                and "take_screenshot" not in headless_avail
                and "mouse_click" not in headless_avail
                and "list_windows" not in headless_avail
                and "clipboard" not in headless_avail
                and {"read_file", "write_file", "write_template_file", "run_command", "git_status", "obsidian_list", "browser_open"}.issubset(headless_avail),
                f"headless_avail={len(headless_avail)}",
            )

            # === L3: Identical list_tools() & call_tool() Capability Enforcement ===
            print("\n=== L3: MCP list_tools() & call_tool() Enforcement ===")
            if pos.IS_WINDOWS:
                actual_win_tools = await mcp_server.mcp.list_tools()
                check(
                    "L3: Windows retains all 62 built-in tools without regression",
                    len(actual_win_tools) == 62 and {"inspect_ui", "click_element"}.issubset({t.name for t in actual_win_tools}),
                    f"count={len(actual_win_tools)}",
                )

            with mock.patch.object(capabilities, "get_platform_capabilities", return_value=x11_caps):
                lin_tools = {t.name for t in await mcp_server.mcp.list_tools()}
                check(
                    "L3: Linux X11 list_tools() hides UIA tools and keeps core/GUI tools",
                    "inspect_ui" not in lin_tools
                    and "click_element" not in lin_tools
                    and "take_screenshot" in lin_tools
                    and "read_file" in lin_tools,
                    f"visible={len(lin_tools)}",
                )
                blocked_err = ""
                try:
                    await mcp_server.mcp.call_tool("inspect_ui", {})
                except ToolError as exc:
                    blocked_err = str(exc)
                log_after = env["action_log"].read_text(encoding="utf-8") if env["action_log"].exists() else ""
                check(
                    "L3: call_tool('inspect_ui') blocked with clear capability error & audit log",
                    "missing capability 'uia'" in blocked_err and "capability_blocked" in log_after,
                    blocked_err,
                )
                domains_info = context_tools._build_capability_domains()
                check(
                    "L3: context_tools capability summary matches Linux X11 exclusions",
                    "inspect_ui" in domains_info["unavailable_tools"] and domains_info["unavailable_tool_count"] == 2,
                    str(domains_info["unavailable_tool_count"]),
                )

            with mock.patch.object(capabilities, "get_platform_capabilities", return_value=headless_caps):
                hd_tools = {t.name for t in await mcp_server.mcp.list_tools()}
                check(
                    "L3: Linux Headless list_tools() hides UIA + GUI tools identically",
                    "inspect_ui" not in hd_tools and "take_screenshot" not in hd_tools and "mouse_click" not in hd_tools,
                    f"visible={len(hd_tools)}",
                )

            # === L4: Non-Destructive Linux Autostart, systemd unit & sync-runtime ===
            print("\n=== L4: Non-Destructive Linux Autostart & Unit Integrity ===")
            spaced_base = tdp / "dir with spaces"
            spaced_base.mkdir(parents=True, exist_ok=True)
            unit_text = pos.build_linux_systemd_unit(spaced_base, python_exe=Path("/opt/my venv/bin/python"))
            check(
                "L4: systemd unit quotes paths, runs --sync-runtime, and omits system tailscaled.service",
                'WorkingDirectory="' in unit_text
                and "dir with spaces" in unit_text
                and "ExecStartPre=" in unit_text
                and "--sync-runtime" in unit_text
                and "After=network-online.target" in unit_text
                and "tailscaled.service" not in unit_text
                and "WantedBy=default.target" in unit_text,
                unit_text,
            )

            # Sync runtime.json in isolated sandbox without printing secret token
            rt_written = watchdog.sync_runtime_from_config(env["runtime"])
            rt_file = env["runtime"] / "logs" / "runtime.json"
            check(
                "L4: sync_runtime_from_config populates logs/runtime.json from config.json + token",
                rt_file.is_file() and rt_written.get("token") == env["fake_token"] and rt_written.get("https_port") == 443,
            )

            # Simulate Linux systemctl --user enable and disable (mocked, zero live systemd changes)
            fake_home = tdp / "fake_home"
            fake_systemd_dir = fake_home / ".config" / "systemd" / "user"
            fake_systemd_dir.mkdir(parents=True, exist_ok=True)
            unit_dest = fake_systemd_dir / "muse-pc-agent.service"
            unit_enabled_flag = {"enabled": False}
            recorded_cmds: list[list[str]] = []

            def _fake_run(cmd, *args, **kwargs):
                c_list = [str(x) for x in cmd]
                recorded_cmds.append(c_list)
                if c_list[:3] == ["systemctl", "--user", "show-environment"]:
                    return SimpleNamespace(returncode=0, stdout="", stderr="")
                if c_list[:3] == ["systemctl", "--user", "enable"]:
                    unit_enabled_flag["enabled"] = True
                    return SimpleNamespace(returncode=0, stdout="", stderr="")
                if c_list[:3] == ["systemctl", "--user", "disable"]:
                    unit_enabled_flag["enabled"] = False
                    return SimpleNamespace(returncode=0, stdout="", stderr="")
                if c_list[:3] == ["systemctl", "--user", "is-enabled"]:
                    return SimpleNamespace(
                        returncode=0 if unit_enabled_flag["enabled"] else 1,
                        stdout="enabled\n" if unit_enabled_flag["enabled"] else "disabled\n",
                        stderr="",
                    )
                if c_list[:3] == ["systemctl", "--user", "daemon-reload"]:
                    return SimpleNamespace(returncode=0, stdout="", stderr="")
                if c_list[0] == "loginctl":
                    return SimpleNamespace(returncode=0, stdout="no\n", stderr="")
                return SimpleNamespace(returncode=0, stdout="", stderr="")

            with (
                mock.patch.object(pos, "IS_WINDOWS", False),
                mock.patch.object(pos, "IS_LINUX", True),
                mock.patch.object(pos, "IS_MACOS", False),
                mock.patch.object(pos.Path, "home", return_value=fake_home),
                mock.patch.object(pos.shutil, "which", side_effect=lambda b: f"/usr/bin/{b}" if b in ("systemctl", "loginctl") else None),
                mock.patch.object(pos.subprocess, "run", side_effect=_fake_run),
            ):
                res_en = pos.set_autostart(env["runtime"], True)
                cfg_before_dis = env["config"].read_bytes()
                rt_before_dis = rt_file.read_bytes()
                res_dis = pos.set_autostart(env["runtime"], False)

                used_enable_now = any("--now" in c or "stop" in c for c in recorded_cmds if "systemctl" in c[0])
                used_linger = any("enable-linger" in c for c in recorded_cmds)
                check(
                    "L4: Mocked Linux enable writes unit & enables without --now or auto-linger",
                    res_en.get("ok") is True and res_en.get("enabled") is True and res_en.get("linger") == "no" and not used_linger,
                    str(res_en),
                )
                check(
                    "L4: Mocked Linux disable removes only unit file, never uses --now/stop, and preserves config/runtime",
                    res_dis.get("ok") is True
                    and res_dis.get("enabled") is False
                    and not unit_dest.exists()
                    and not used_enable_now
                    and env["config"].read_bytes() == cfg_before_dis
                    and rt_file.read_bytes() == rt_before_dis,
                    f"cmds={recorded_cmds}",
                )

            # Check install-autostart.sh and start.sh line endings & non-destructive flags
            inst_sh = ROOT / "install-autostart.sh"
            start_sh = ROOT / "start.sh"
            inst_bytes = inst_sh.read_bytes() if inst_sh.is_file() else b""
            start_bytes = start_sh.read_bytes() if start_sh.is_file() else b""
            inst_text = inst_bytes.decode("utf-8", errors="replace")
            check("L4: install-autostart.sh & start.sh use LF line endings (no CRLF)", inst_sh.is_file() and b"\r" not in inst_bytes and b"\r" not in start_bytes)
            check(
                "L4: install-autostart.sh supports --enable/--disable/--status/--linger non-destructively",
                "--enable" in inst_text and "--disable" in inst_text and "--status" in inst_text and "--linger" in inst_text and "disable --now" not in inst_text,
            )

            # === L5: Multi-Node Health / Dashboard / Static UI Parity ===
            print("\n=== L5: Dashboard & Multi-Node Parity ===")
            summary = capabilities.build_node_summary(env["runtime"], cfg.load(), active_jobs=2, caps=x11_caps)
            check(
                "L5: build_node_summary exposes name, platform, display_server, version, capabilities, autostart, active_jobs",
                all(k in summary for k in ("name", "hostname", "platform", "os_label", "display_server", "version", "capabilities", "autostart", "active_jobs"))
                and summary["active_jobs"] == 2
                and summary["platform"] == "linux",
                str(list(summary.keys())),
            )

            status_payload = admin._build_status_payload(include_public=False)
            check(
                "L5: admin._build_status_payload includes node, autostart dict, and server_name",
                isinstance(status_payload.get("node"), dict)
                and isinstance(status_payload.get("autostart"), dict)
                and "backend" in status_payload["autostart"]
                and status_payload["config_summary"].get("server_name") == status_payload["node"].get("name"),
            )

            admin_health_resp = await admin.health(SimpleNamespace())
            admin_health_data = json.loads(admin_health_resp.body.decode("utf-8"))
            check(
                "L5: admin /health exposes dynamic service name, node_name, and platform",
                admin_health_data.get("node_name") == cfg.get_node_name()
                and admin_health_data.get("service") == f"{cfg.get_node_name()}Admin"
                and admin_health_data.get("platform") == pos.os_family(),
                str(admin_health_data),
            )

            with (
                mock.patch.object(admin, "_require_auth", return_value=None),
                mock.patch.object(capabilities, "get_platform_capabilities", return_value=x11_caps),
            ):
                tools_resp = await admin.api_tools_get(SimpleNamespace())
                tools_data = json.loads(tools_resp.body.decode("utf-8"))
                by_name = {t["name"]: t for t in tools_data["tools"]}
                check(
                    "L5: /api/tools includes capability availability & marks inspect_ui unavailable on Linux",
                    by_name["inspect_ui"]["available"] is False
                    and "uia" in by_name["inspect_ui"]["unavailable_reason"]
                    and by_name["read_file"]["available"] is True
                    and tools_data["capabilities"]["os_family"] == "linux",
                )

            idx_html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
            app_js = (ROOT / "web" / "app.js").read_text(encoding="utf-8")
            i18n_js = (ROOT / "web" / "i18n.js").read_text(encoding="utf-8")
            check(
                "L5: Dashboard UI removes hardcoded Windows Autostart / (61) / 54 fallbacks and adds server.name",
                "Windows Autostart:" not in app_js
                and "?? 54" not in app_js
                and "Tools (61)" not in idx_html
                and "61 Tools" not in idx_html
                and "(61)" not in i18n_js
                and 'name="server.name"' in idx_html
                and "nodeMetaBar" in idx_html
                and "applyNodeUi" in app_js,
            )

            # === L6: Zero production delta ===
            check("L6: Zero production runtime delta", _verify_zero_production_delta(prod_before))

    print(f"\n=== M4 Linux Parity Checks Finished: FAILS={FAILS} ===")
    return FAILS


if __name__ == "__main__":
    raise SystemExit(1 if asyncio.run(run_m4_tests()) else 0)
