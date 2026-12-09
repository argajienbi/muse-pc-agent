"""Strictly read-only self-diagnostic CLI for Muse PC Agent (M5 / T-018..T-019).

Outputs structured PASS / WARN / FAIL checks across 6 categories:
  1. System
  2. Processes
  3. Networking
  4. Security
  5. GUI
  6. Endpoints

Non-destructive guarantee:
- Never writes config files, migration backups, .corrupt.* snapshots, logs, or state files.
- Never calls cfg.load() or process_supervisor.get_supervisor() (avoids side effects/threads).
- Never restarts/kills processes, mutates Tailscale Serve/Funnel, or captures screenshots/input.
- Never prints raw secret values from secret-token.txt, admin-token.txt, or admin-totp.txt.
"""

from __future__ import annotations

import argparse
import copy
import importlib.metadata
import importlib.util
import json
import os
import platform
import socket
import stat
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from unittest import mock

import capabilities
import config as cfg
import file_io
import platform_os as pos
import security
import tailscale_manager as tsm

CATEGORIES = ("System", "Processes", "Networking", "Security", "GUI", "Endpoints")
VALID_STATUSES = ("PASS", "WARN", "FAIL")
_RANK = {"PASS": 0, "WARN": 1, "FAIL": 2}
BUNDLE_ALLOWLIST_LOGS = ("server.err.log", "watchdog.log", "tunnel.log")
BUNDLE_EXCLUDED_ITEMS = (
    "secret-token.txt",
    "admin-token.txt",
    "admin-totp.txt",
    "memory.md",
    "AGENT_RULES.md",
    "prompts.json",
    "environment_variables",
    "raw_tool_arguments",
)


def _make_check(category: str, name: str, status: str, detail: str) -> dict[str, str]:
    norm_status = status if status in VALID_STATUSES else "FAIL"
    return {
        "category": category,
        "name": name,
        "status": norm_status,
        "detail": str(detail),
    }


def _read_config_readonly(base_dir: Path) -> tuple[dict[str, Any], str, str]:
    """Read and validate `config.json` without ever writing backups or `.corrupt.*` files."""
    cfg_path = Path(base_dir) / "config.json"
    if not cfg_path.exists():
        return copy.deepcopy(cfg.DEFAULT_CONFIG), "missing", "config.json not found (using schema v2 defaults)"
    try:
        raw_text = cfg_path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        return copy.deepcopy(cfg.DEFAULT_CONFIG), "corrupt", f"Unable to read config.json: {exc}"
    try:
        raw = json.loads(raw_text)
    except ValueError as exc:
        return copy.deepcopy(cfg.DEFAULT_CONFIG), "corrupt", f"Invalid JSON in config.json: {exc}"
    if not isinstance(raw, dict):
        return copy.deepcopy(cfg.DEFAULT_CONFIG), "corrupt", "config.json root must be a JSON object"
    try:
        validated = cfg._validate(cfg._deep_merge(cfg.DEFAULT_CONFIG, raw))
    except Exception as exc:
        return copy.deepcopy(cfg.DEFAULT_CONFIG), "invalid", f"Invalid config schema: {exc}"

    ver = raw.get("version", 1)
    try:
        ver_int = int(ver)
    except (TypeError, ValueError):
        ver_int = 1
    if ver_int < cfg.SCHEMA_VERSION:
        return validated, "v1", f"Schema v{ver_int} config valid (v{cfg.SCHEMA_VERSION} migration available)"
    return validated, "ok", f"config.json valid (schema v{ver_int})"


def _collect_secrets_readonly(base_dir: Path, config_data: dict[str, Any]) -> list[str]:
    """Collect active secret values strictly in memory for output scrubbing (never logged/returned)."""
    found: list[str] = []
    seen: set[str] = set()
    auth_tok = str((config_data.get("auth") or {}).get("token_file", "secret-token.txt") or "secret-token.txt")
    adm_tok = str((config_data.get("admin") or {}).get("token_file", "admin-token.txt") or "admin-token.txt")

    candidates = {
        Path(auth_tok).name,
        Path(adm_tok).name,
        "secret-token.txt",
        "admin-token.txt",
        "admin-totp.txt",
    }
    env_tok = os.environ.get("MUSE_AGENT_TOKEN", "").strip()
    if len(env_tok) >= 6:
        seen.add(env_tok)
        found.append(env_tok)

    for fname in candidates:
        fp = Path(base_dir) / fname
        if fp.is_file():
            try:
                val = fp.read_text(encoding="utf-8-sig").strip()
            except OSError:
                continue
            if len(val) >= 6 and val not in seen:
                seen.add(val)
                found.append(val)

    found.sort(key=len, reverse=True)
    return found


def _scrub_text(text: str, extra_secrets: list[str]) -> str:
    cleaned = str(text or "")
    for sec_val in extra_secrets:
        if sec_val and sec_val in cleaned:
            cleaned = cleaned.replace(sec_val, "[REDACTED]")
    return security.sanitize_output(cleaned)


def _default_tcp_probe(host: str, port: int, timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def _default_http_probe(url: str, timeout: float = 2.5) -> dict[str, Any]:
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(4096).decode("utf-8", errors="replace")
            return {"ok": resp.status < 400, "status": int(resp.status), "body": body, "error": ""}
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(1024).decode("utf-8", errors="replace")
        except Exception:
            body = ""
        return {"ok": False, "status": int(exc.code), "body": body, "error": f"HTTP {exc.code}"}
    except Exception as exc:
        return {"ok": False, "status": None, "body": "", "error": str(exc)}


def _default_perm_checker(path: Path) -> tuple[str, str]:
    if not pos.IS_WINDOWS:
        try:
            mode = stat.S_IMODE(path.stat().st_mode)
        except OSError as exc:
            return "WARN", f"Unable to stat permissions for {path.name}: {exc}"
        if (mode & 0o077) == 0:
            return "PASS", f"{path.name} mode {oct(mode)}"
        return "WARN", f"{path.name} mode {oct(mode)} is group/world-accessible (recommend chmod 600)"

    try:
        proc = subprocess.run(
            ["icacls", str(path)],
            capture_output=True,
            text=True,
            timeout=5,
            creationflags=pos.CREATE_NO_WINDOW,
        )
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        low = out.lower()
        if "everyone:" in low or "builtin\\users:" in low:
            return "WARN", f"{path.name} ACL grants broad Everyone/Users access"
        if proc.returncode == 0:
            return "PASS", f"{path.name} ACL restricted"
        return "WARN", f"Unable to inspect Windows ACL for {path.name}"
    except Exception as exc:
        return "WARN", f"Unable to inspect Windows ACL for {path.name}: {exc}"


def _default_dep_checker() -> dict[str, str | None]:
    pkgs = {
        "mcp": "mcp",
        "starlette": "starlette",
        "uvicorn": "uvicorn",
        "PyJWT": "PyJWT",
        "playwright": "playwright",
        "Pillow": "Pillow",
        "pyautogui": "pyautogui",
    }
    versions: dict[str, str | None] = {}
    for label, dist_name in pkgs.items():
        try:
            versions[label] = importlib.metadata.version(dist_name)
        except importlib.metadata.PackageNotFoundError:
            mod_name = "jwt" if dist_name == "PyJWT" else ("PIL" if dist_name == "Pillow" else dist_name)
            versions[label] = "present" if importlib.util.find_spec(mod_name) is not None else None
        except Exception:
            versions[label] = None
    return versions


def _default_ts_probe(desired_https_port: int, target_port: int, desired_expose: str) -> dict[str, Any]:
    ts_bin = tsm._find_tailscale()
    if not ts_bin:
        return {"available": False, "error": "tailscale CLI binary not found", "port_status": "error"}
    return tsm.get_live_status(
        ts_bin,
        desired_https_port=desired_https_port,
        target_port=target_port,
        desired_expose=desired_expose,
    )


def _check_system(
    base_dir: Path,
    config_data: dict[str, Any],
    *,
    dep_checker: Callable[[], dict[str, str | None]],
) -> list[dict[str, str]]:
    checks: list[dict[str, str]] = []
    base = Path(base_dir)
    node_name = cfg.get_node_name(config_data)
    ver_file = base / "VERSION"
    if ver_file.is_file():
        app_ver = ver_file.read_text(encoding="utf-8", errors="replace").strip() or "unknown"
        ver_missing = False
    else:
        app_ver = "missing"
        ver_missing = True

    py_ver = platform.python_version()
    sys_ok = (sys.version_info >= (3, 10)) and not ver_missing
    sys_status = "PASS" if sys_ok else "WARN"
    checks.append(
        _make_check(
            "System",
            "node_and_os",
            sys_status,
            f"node={node_name} os={pos.os_label()} ({platform.machine() or 'unknown'}) python={py_ver} version={app_ver}",
        )
    )

    venv_py = (base / ".venv" / "Scripts" / "python.exe") if pos.IS_WINDOWS else (base / ".venv" / "bin" / "python")
    if venv_py.is_file():
        checks.append(_make_check("System", "virtualenv", "PASS", f".venv found ({venv_py.name})"))
    else:
        checks.append(_make_check("System", "virtualenv", "WARN", f".venv Python missing at {venv_py}"))

    deps = dep_checker()
    mcp_ver = deps.get("mcp")
    core_missing = [pkg for pkg in ("starlette", "uvicorn", "PyJWT") if not deps.get(pkg)]
    if not mcp_ver:
        checks.append(_make_check("System", "dependencies", "FAIL", "Required package 'mcp' (1.x) is not installed"))
    elif mcp_ver != "present" and not str(mcp_ver).startswith("1."):
        checks.append(
            _make_check(
                "System",
                "dependencies",
                "FAIL",
                f"Incompatible mcp version {mcp_ver!r} (FastMCP requires mcp==1.x)",
            )
        )
    elif core_missing:
        checks.append(
            _make_check(
                "System",
                "dependencies",
                "FAIL",
                f"Missing required runtime package(s): {', '.join(core_missing)}",
            )
        )
    else:
        opt_summary = f"playwright={deps.get('playwright') or 'no'} pillow={deps.get('Pillow') or 'no'}"
        checks.append(
            _make_check(
                "System",
                "dependencies",
                "PASS",
                f"mcp={mcp_ver} starlette={deps.get('starlette')} uvicorn={deps.get('uvicorn')} ({opt_summary})",
            )
        )
    return checks


def _check_processes(
    base_dir: Path,
    *,
    pid_checker: Callable[[int], bool],
    now_dt: datetime | None = None,
) -> list[dict[str, str]]:
    checks: list[dict[str, str]] = []
    base = Path(base_dir)
    logs_dir = base / "logs"
    hb_path = logs_dir / "heartbeat.json"
    st_path = logs_dir / "state.json"
    jobs_path = logs_dir / "jobs.json"
    now = now_dt or datetime.now()

    hb_data: dict[str, Any] = {}
    if not hb_path.is_file():
        checks.append(_make_check("Processes", "watchdog_heartbeat", "WARN", "logs/heartbeat.json not found (agent may be stopped)"))
    else:
        try:
            hb_data = json.loads(hb_path.read_text(encoding="utf-8-sig"))
            ts_str = str(hb_data.get("timestamp", "") or "")
            age_s = int((now - datetime.fromisoformat(ts_str)).total_seconds())
            if age_s <= 90:
                checks.append(_make_check("Processes", "watchdog_heartbeat", "PASS", f"Alive ({age_s}s ago, timestamp={ts_str})"))
            else:
                checks.append(_make_check("Processes", "watchdog_heartbeat", "FAIL", f"Stale watchdog heartbeat ({age_s}s ago > 90s)"))
        except Exception as exc:
            checks.append(_make_check("Processes", "watchdog_heartbeat", "FAIL", f"Unparseable logs/heartbeat.json: {exc}"))

    st_data: dict[str, Any] = {}
    if st_path.is_file():
        try:
            parsed_st = json.loads(st_path.read_text(encoding="utf-8-sig"))
            if isinstance(parsed_st, dict):
                st_data = parsed_st
        except Exception:
            pass

    pid_map = {
        "watchdog": st_data.get("watchdog_pid"),
        "server": hb_data.get("server_pid") or st_data.get("server_pid"),
        "admin": hb_data.get("admin_pid") or st_data.get("admin_pid"),
    }
    alive_parts: list[str] = []
    dead_parts: list[str] = []
    for svc_name, raw_pid in pid_map.items():
        if raw_pid is None:
            continue
        try:
            pid_int = int(raw_pid)
        except (TypeError, ValueError):
            continue
        if pid_checker(pid_int):
            alive_parts.append(f"{svc_name}={pid_int}")
        else:
            dead_parts.append(f"{svc_name}={pid_int}")

    if alive_parts and not dead_parts:
        checks.append(_make_check("Processes", "service_pids", "PASS", f"Live PIDs: {', '.join(alive_parts)}"))
    elif dead_parts and not alive_parts:
        checks.append(_make_check("Processes", "service_pids", "WARN", f"Recorded PIDs not running: {', '.join(dead_parts)}"))
    elif dead_parts:
        checks.append(
            _make_check(
                "Processes",
                "service_pids",
                "WARN",
                f"Live ({', '.join(alive_parts)}); not running ({', '.join(dead_parts)})",
            )
        )
    else:
        checks.append(_make_check("Processes", "service_pids", "WARN", "No recorded service PIDs in logs/state.json"))

    if not jobs_path.is_file():
        checks.append(_make_check("Processes", "supervisor_jobs", "PASS", "No jobs.json history yet (0 active, 0 stale)"))
    else:
        try:
            raw_jobs = json.loads(jobs_path.read_text(encoding="utf-8-sig"))
            jobs_list = raw_jobs if isinstance(raw_jobs, list) else []
            active_jobs = [j for j in jobs_list if isinstance(j, dict) and j.get("status") in ("queued", "running")]
            stale_jobs = []
            for j in active_jobs:
                jpid = j.get("pid")
                if j.get("status") == "running" and isinstance(jpid, int) and not pid_checker(jpid):
                    stale_jobs.append(str(j.get("id", "?")))
            if stale_jobs:
                checks.append(
                    _make_check(
                        "Processes",
                        "supervisor_jobs",
                        "WARN",
                        f"total={len(jobs_list)} active={len(active_jobs)} stale_orphans={len(stale_jobs)} ({', '.join(stale_jobs[:5])})",
                    )
                )
            else:
                checks.append(
                    _make_check(
                        "Processes",
                        "supervisor_jobs",
                        "PASS",
                        f"total={len(jobs_list)} active={len(active_jobs)} stale_orphans=0",
                    )
                )
        except Exception as exc:
            checks.append(_make_check("Processes", "supervisor_jobs", "WARN", f"Unparseable logs/jobs.json: {exc}"))

    return checks


def _check_networking(
    config_data: dict[str, Any],
    *,
    tcp_probe: Callable[[str, int], bool],
    ts_probe: Callable[[int, int, str], dict[str, Any]],
) -> list[dict[str, str]]:
    checks: list[dict[str, str]] = []
    srv = config_data.get("server") or {}
    adm = config_data.get("admin") or {}
    tun = config_data.get("tunnel") or {}

    srv_port = int(srv.get("port", 8767))
    adm_port = int(adm.get("port", 8768))
    tgt_port = int(tun.get("target_port", srv_port))
    adm_enabled = bool(adm.get("enabled", True))
    mode = str(tun.get("mode", "tailscale") or "tailscale")
    expose = str(tun.get("expose", "public") or "public")
    https_port = int(tun.get("https_port", 443) or 443)

    mcp_listening = bool(tcp_probe("127.0.0.1", srv_port))
    adm_listening = bool(tcp_probe("127.0.0.1", adm_port)) if adm_enabled else False

    if adm_enabled and (adm_port == srv_port or adm_port == tgt_port):
        checks.append(
            _make_check(
                "Networking",
                "port_invariants",
                "FAIL",
                f"admin.port ({adm_port}) collides with server.port ({srv_port}) / target_port ({tgt_port})",
            )
        )
    else:
        checks.append(
            _make_check(
                "Networking",
                "port_invariants",
                "PASS" if (mcp_listening or not adm_enabled) else "WARN",
                f"127.0.0.1:{srv_port} ({'listening' if mcp_listening else 'closed'}), "
                f"127.0.0.1:{adm_port} ({'listening' if adm_listening else 'closed'})",
            )
        )

    if mode != "tailscale":
        checks.append(_make_check("Networking", "tailscale_tunnel", "PASS", f"Tunnel mode is '{mode}' (Tailscale disabled)"))
        return checks

    ts_info = ts_probe(https_port, tgt_port, expose)
    if not ts_info.get("available"):
        checks.append(
            _make_check(
                "Networking",
                "tailscale_tunnel",
                "WARN",
                f"Tailscale status unavailable: {ts_info.get('error') or 'CLI unreachable'}",
            )
        )
        return checks

    port_status = ts_info.get("port_status", "unknown")
    free_ports = ts_info.get("available_ports") or []
    if port_status == "conflict":
        cinfo = ts_info.get("conflict_detail") or {}
        existing_backend = cinfo.get("backend") or "unrelated service"
        checks.append(
            _make_check(
                "Networking",
                "tailscale_tunnel",
                "FAIL",
                f"Tailscale HTTPS port {https_port} conflict with {existing_backend!r}; free alternatives: {free_ports}",
            )
        )
    elif port_status == "agent_owned":
        checks.append(
            _make_check(
                "Networking",
                "tailscale_tunnel",
                "PASS",
                f"Verified agent mapping on HTTPS port {https_port} ({expose}) -> 127.0.0.1:{tgt_port} ({ts_info.get('public_url') or 'no URL'})",
            )
        )
    elif port_status == "free":
        checks.append(
            _make_check(
                "Networking",
                "tailscale_tunnel",
                "WARN",
                f"Configured HTTPS port {https_port} is free (tunnel not currently active)",
            )
        )
    else:
        checks.append(
            _make_check(
                "Networking",
                "tailscale_tunnel",
                "WARN",
                f"Tailscale port state '{port_status}' on HTTPS port {https_port} (free={free_ports})",
            )
        )
    return checks


def _check_security(
    base_dir: Path,
    config_data: dict[str, Any],
    cfg_state: str,
    cfg_detail: str,
    *,
    perm_checker: Callable[[Path], tuple[str, str]],
) -> list[dict[str, str]]:
    checks: list[dict[str, str]] = []
    base = Path(base_dir)

    if cfg_state == "ok":
        checks.append(_make_check("Security", "config_schema", "PASS", cfg_detail))
    elif cfg_state in ("missing", "v1"):
        checks.append(_make_check("Security", "config_schema", "WARN", cfg_detail))
    else:
        checks.append(_make_check("Security", "config_schema", "FAIL", cfg_detail))

    auth_enabled = bool((config_data.get("auth") or {}).get("enabled", True))
    adm_enabled = bool((config_data.get("admin") or {}).get("enabled", True))
    mcp_tok_name = Path(str((config_data.get("auth") or {}).get("token_file", "secret-token.txt") or "secret-token.txt")).name
    adm_tok_name = Path(str((config_data.get("admin") or {}).get("token_file", "admin-token.txt") or "admin-token.txt")).name

    token_issues: list[str] = []
    present_names: list[str] = []
    for req_flag, fname in ((auth_enabled, mcp_tok_name), (adm_enabled, adm_tok_name)):
        if not req_flag:
            continue
        fp = base / fname
        if not fp.is_file():
            token_issues.append(f"{fname} missing")
        else:
            try:
                val = fp.read_text(encoding="utf-8-sig").strip()
                if len(val) < 8:
                    token_issues.append(f"{fname} too short/empty")
                else:
                    present_names.append(fname)
            except OSError as exc:
                token_issues.append(f"{fname} unreadable ({exc})")

    if token_issues:
        checks.append(_make_check("Security", "auth_tokens", "FAIL", "; ".join(token_issues)))
    else:
        checks.append(
            _make_check(
                "Security",
                "auth_tokens",
                "PASS",
                f"Required token files present ({', '.join(present_names) or 'auth disabled'})",
            )
        )

    existing_sec_files = [
        fp
        for name in dict.fromkeys([mcp_tok_name, adm_tok_name, "admin-totp.txt"])
        if (fp := base / name).is_file()
    ]
    if not existing_sec_files:
        checks.append(_make_check("Security", "token_permissions", "WARN", "No token files on disk to verify permissions"))
    else:
        worst_perm = "PASS"
        perm_notes: list[str] = []
        for fp in existing_sec_files:
            st, msg = perm_checker(fp)
            if _RANK.get(st, 1) > _RANK.get(worst_perm, 0):
                worst_perm = st
            perm_notes.append(msg)
        checks.append(_make_check("Security", "token_permissions", worst_perm, "; ".join(perm_notes)))

    sec = config_data.get("security") or {}
    def_pol = str(sec.get("default_policy", "deny"))
    req_apr = bool(sec.get("require_approval", True))
    apr_to = int(sec.get("approval_timeout_seconds", 8) or 8)
    prof = str(sec.get("active_profile", "") or "none")
    scope_mode = str(((sec.get("access_scope") or {}).get("mode", "project")))
    pol_status = "WARN" if (req_apr and apr_to > 15) else "PASS"
    pol_note = f"profile={prof} default_policy={def_pol} require_approval={req_apr} approval_timeout={apr_to}s access_scope={scope_mode}"
    if pol_status == "WARN":
        pol_note += " (approval timeout > 15s may hit Muse gateway timeout)"
    checks.append(_make_check("Security", "policy_and_scope", pol_status, pol_note))

    with (
        mock.patch.object(security, "audit_log", lambda *a, **k: None),
        mock.patch.object(security, "BASE_DIR", base),
    ):
        ok_prot, _ = security.check_path_access(
            str(base / mcp_tok_name),
            tool_name="read_file",
            config_data=config_data,
        )
    if not ok_prot:
        checks.append(_make_check("Security", "protected_paths", "PASS", f"Protected runtime path check blocked read of '{mcp_tok_name}'"))
    else:
        checks.append(_make_check("Security", "protected_paths", "FAIL", f"Protected runtime path '{mcp_tok_name}' was NOT blocked"))

    return checks


def _check_gui(*, caps_probe: Callable[[], dict[str, Any]]) -> list[dict[str, str]]:
    caps = caps_probe()
    disp = str(caps.get("display_server", "unknown"))
    has_disp = bool(caps.get("has_display", False))
    os_lbl = str(caps.get("os_label", "Unknown"))

    checks: list[dict[str, str]] = []
    if has_disp:
        checks.append(_make_check("GUI", "display_session", "PASS", f"{os_lbl} interactive display detected (session={disp})"))
    else:
        checks.append(_make_check("GUI", "display_session", "WARN", f"{os_lbl} headless session (display={disp}); GUI tools are hidden"))

    detail = (
        f"uia={bool(caps.get('uia'))} "
        f"screenshot={caps.get('screenshot_backend', 'none')} "
        f"clipboard={caps.get('clipboard_backend', 'none')} "
        f"windows={caps.get('window_backend', 'none')} "
        f"input={bool(caps.get('mouse_keyboard'))} "
        f"browser={bool(caps.get('browser'))}"
    )
    if has_disp and (not caps.get("screenshot") or not caps.get("clipboard")):
        checks.append(_make_check("GUI", "gui_backends", "WARN", detail))
    else:
        checks.append(_make_check("GUI", "gui_backends", "PASS", detail))
    return checks


def _check_endpoints(
    base_dir: Path,
    config_data: dict[str, Any],
    *,
    http_probe: Callable[[str], dict[str, Any]],
) -> list[dict[str, str]]:
    checks: list[dict[str, str]] = []
    base = Path(base_dir)
    srv = config_data.get("server") or {}
    adm = config_data.get("admin") or {}
    auth_enabled = bool((config_data.get("auth") or {}).get("enabled", True))
    srv_port = int(srv.get("port", 8767))
    adm_port = int(adm.get("port", 8768))
    adm_enabled = bool(adm.get("enabled", True))

    mcp_res = http_probe(f"http://127.0.0.1:{srv_port}/health")
    mcp_up = bool(mcp_res.get("ok"))
    if mcp_up:
        checks.append(_make_check("Endpoints", "mcp_local_health", "PASS", f"GET 127.0.0.1:{srv_port}/health -> HTTP {mcp_res.get('status')}"))
    elif mcp_res.get("status") is None:
        checks.append(_make_check("Endpoints", "mcp_local_health", "WARN", f"Local MCP server offline on 127.0.0.1:{srv_port} ({mcp_res.get('error')})"))
    else:
        checks.append(_make_check("Endpoints", "mcp_local_health", "FAIL", f"Unexpected MCP health response: HTTP {mcp_res.get('status')}"))

    adm_up = False
    if not adm_enabled:
        checks.append(_make_check("Endpoints", "admin_local_health", "PASS", "Admin Dashboard disabled in config"))
    else:
        adm_res = http_probe(f"http://127.0.0.1:{adm_port}/health")
        adm_up = bool(adm_res.get("ok"))
        if adm_up:
            checks.append(_make_check("Endpoints", "admin_local_health", "PASS", f"GET 127.0.0.1:{adm_port}/health -> HTTP {adm_res.get('status')}"))
        elif adm_res.get("status") is None:
            checks.append(_make_check("Endpoints", "admin_local_health", "WARN", f"Admin Dashboard offline on 127.0.0.1:{adm_port} ({adm_res.get('error')})"))
        else:
            checks.append(_make_check("Endpoints", "admin_local_health", "FAIL", f"Unexpected Admin health response: HTTP {adm_res.get('status')}"))

    pub_origin = file_io._extract_public_base_url(base)
    if not pub_origin:
        checks.append(_make_check("Endpoints", "public_tunnel_health", "WARN", "public-url.txt not found or contains no public origin"))
    else:
        pub_res = http_probe(f"{pub_origin}/health")
        if pub_res.get("ok"):
            checks.append(_make_check("Endpoints", "public_tunnel_health", "PASS", f"GET {pub_origin}/health -> HTTP {pub_res.get('status')}"))
        else:
            checks.append(_make_check("Endpoints", "public_tunnel_health", "WARN", f"Public tunnel health failed ({pub_res.get('error') or pub_res.get('status')})"))

    auth_notes: list[str] = []
    auth_fail = False
    tested_any = False
    if mcp_up and auth_enabled:
        tested_any = True
        unauth_mcp = http_probe(f"http://127.0.0.1:{srv_port}/mcp")
        st_code = unauth_mcp.get("status")
        if st_code == 401:
            auth_notes.append("MCP /mcp unauth=401")
        elif st_code == 200:
            auth_fail = True
            auth_notes.append("MCP /mcp allowed unauthenticated 200")
        else:
            auth_notes.append(f"MCP /mcp status={st_code}")
    if adm_up:
        tested_any = True
        unauth_adm = http_probe(f"http://127.0.0.1:{adm_port}/api/status")
        st_code = unauth_adm.get("status")
        if st_code == 401:
            auth_notes.append("Admin /api/status unauth=401")
        elif st_code == 200:
            auth_fail = True
            auth_notes.append("Admin /api/status allowed unauthenticated 200")
        else:
            auth_notes.append(f"Admin /api/status status={st_code}")

    if auth_fail:
        checks.append(_make_check("Endpoints", "auth_health", "FAIL", "; ".join(auth_notes)))
    elif tested_any:
        checks.append(_make_check("Endpoints", "auth_health", "PASS", "; ".join(auth_notes)))
    else:
        checks.append(_make_check("Endpoints", "auth_health", "WARN", "Skipped unauthenticated auth probe (local endpoints offline)"))

    return checks


def run_doctor(
    base_dir: Path | str | None = None,
    *,
    dep_checker: Callable[[], dict[str, str | None]] | None = None,
    pid_checker: Callable[[int], bool] | None = None,
    tcp_probe: Callable[[str, int], bool] | None = None,
    http_probe: Callable[[str], dict[str, Any]] | None = None,
    ts_probe: Callable[[int, int, str], dict[str, Any]] | None = None,
    perm_checker: Callable[[Path], tuple[str, str]] | None = None,
    caps_probe: Callable[[], dict[str, Any]] | None = None,
    now_dt: datetime | None = None,
) -> dict[str, Any]:
    """Run strictly read-only self-diagnostics across 6 categories and return a structured report."""
    base = Path(base_dir).resolve() if base_dir is not None else cfg.BASE_DIR
    config_data, cfg_state, cfg_detail = _read_config_readonly(base)
    secrets_list = _collect_secrets_readonly(base, config_data)

    dep_fn = dep_checker or _default_dep_checker
    pid_fn = pid_checker or pos.pid_exists
    tcp_fn = tcp_probe or _default_tcp_probe
    http_fn = http_probe or _default_http_probe
    ts_fn = ts_probe or _default_ts_probe
    perm_fn = perm_checker or _default_perm_checker
    caps_fn = caps_probe or capabilities.get_platform_capabilities

    raw_checks: list[dict[str, str]] = []
    raw_checks.extend(_check_system(base, config_data, dep_checker=dep_fn))
    raw_checks.extend(_check_processes(base, pid_checker=pid_fn, now_dt=now_dt))
    raw_checks.extend(_check_networking(config_data, tcp_probe=tcp_fn, ts_probe=ts_fn))
    raw_checks.extend(_check_security(base, config_data, cfg_state, cfg_detail, perm_checker=perm_fn))
    raw_checks.extend(_check_gui(caps_probe=caps_fn))
    raw_checks.extend(_check_endpoints(base, config_data, http_probe=http_fn))

    checks = [
        {
            "category": item["category"],
            "name": item["name"],
            "status": item["status"],
            "detail": _scrub_text(item["detail"], secrets_list),
        }
        for item in raw_checks
    ]

    p_cnt = sum(1 for c in checks if c["status"] == "PASS")
    w_cnt = sum(1 for c in checks if c["status"] == "WARN")
    f_cnt = sum(1 for c in checks if c["status"] == "FAIL")
    overall = "FAIL" if f_cnt else ("WARN" if w_cnt else "PASS")

    return {
        "node": cfg.get_node_name(config_data),
        "platform": pos.os_family(),
        "read_only": True,
        "categories": list(CATEGORIES),
        "overall": overall,
        "summary": {
            "pass": p_cnt,
            "warn": w_cnt,
            "fail": f_cnt,
            "total": len(checks),
        },
        "checks": checks,
    }


def format_doctor_report(report: dict[str, Any]) -> str:
    """Format diagnostic report as concise human-readable text grouped by category."""
    lines = [
        f"=== Muse PC Agent Doctor ({report.get('node', 'PCAgent')} / {report.get('platform', 'unknown')}) ===",
    ]
    checks = report.get("checks") or []
    for cat in CATEGORIES:
        cat_checks = [c for c in checks if c.get("category") == cat]
        if not cat_checks:
            continue
        lines.append(f"[{cat}]")
        for c in cat_checks:
            lines.append(f"  {c['status']:4s}  {c['name']}: {c['detail']}")
    s = report.get("summary") or {}
    lines.append(
        f"Overall: {report.get('overall', 'UNKNOWN')} "
        f"(PASS={s.get('pass', 0)}, WARN={s.get('warn', 0)}, FAIL={s.get('fail', 0)}, TOTAL={s.get('total', 0)})"
    )
    return "\n".join(lines)


def _scrub_value(val: Any, extra_secrets: list[str]) -> Any:
    """Recursively scrub strings in dicts/lists using `_scrub_text`."""
    if isinstance(val, str):
        return _scrub_text(val, extra_secrets)
    if isinstance(val, list):
        return [_scrub_value(item, extra_secrets) for item in val]
    if isinstance(val, dict):
        return {str(k): _scrub_value(v, extra_secrets) for k, v in val.items()}
    return val


def _sanitize_config_for_bundle(
    base_dir: Path,
    config_data: dict[str, Any],
    extra_secrets: list[str],
) -> dict[str, Any]:
    """Return a read-only, secret-redacted config snapshot matching `get_redacted()` semantics."""
    sanitized = copy.deepcopy(config_data)
    auth_file = base_dir / Path(str((sanitized.get("auth") or {}).get("token_file", "secret-token.txt") or "secret-token.txt")).name
    admin_file = base_dir / Path(str((sanitized.get("admin") or {}).get("token_file", "admin-token.txt") or "admin-token.txt")).name
    sanitized.setdefault("auth", {})["token_present"] = (
        auth_file.is_file() and bool(auth_file.read_text(encoding="utf-8-sig").strip())
    )
    sanitized.setdefault("admin", {})["token_present"] = (
        admin_file.is_file() and bool(admin_file.read_text(encoding="utf-8-sig").strip())
    )
    return _scrub_value(sanitized, extra_secrets)


def _read_log_tail_redacted(
    log_path: Path,
    max_lines: int,
    extra_secrets: list[str],
) -> list[str]:
    """Read up to `max_lines` trailing lines from an allowlisted log file and redact secrets."""
    if max_lines <= 0 or not log_path.is_file():
        return []
    try:
        raw_lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    return [_scrub_text(line, extra_secrets) for line in raw_lines[-max_lines:]]


def build_diagnostic_bundle(
    base_dir: Path | None = None,
    *,
    max_log_lines: int = 200,
    report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a strictly allowlisted, secret-redacted diagnostic bundle without mutating `base_dir`."""
    base = Path(base_dir).resolve() if base_dir is not None else cfg.BASE_DIR
    config_data, cfg_state, _ = _read_config_readonly(base)
    secrets_list = _collect_secrets_readonly(base, config_data)
    doc_report = report if report is not None else run_doctor(base_dir=base)

    version_file = base / "VERSION"
    version_str = "unknown"
    if version_file.is_file():
        try:
            version_str = version_file.read_text(encoding="utf-8-sig").strip() or "unknown"
        except OSError:
            version_str = "unknown"

    logs_dir = base / "logs"
    logs_payload: dict[str, list[str]] = {}
    for fname in BUNDLE_ALLOWLIST_LOGS:
        logs_payload[fname] = _read_log_tail_redacted(logs_dir / fname, max_log_lines, secrets_list)

    return {
        "schema": "diagnostic-bundle-v1",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "version": _scrub_text(version_str, secrets_list),
        "os": {
            "family": pos.os_family(),
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python": platform.python_version(),
        },
        "config_state": cfg_state,
        "doctor": _scrub_value(doc_report, secrets_list),
        "config": _sanitize_config_for_bundle(base, config_data, secrets_list),
        "logs": logs_payload,
        "excluded_sensitive_files": list(BUNDLE_EXCLUDED_ITEMS),
    }


def write_diagnostic_bundle(
    base_dir: Path | None = None,
    output_path: Path | None = None,
    *,
    max_log_lines: int = 200,
    report: dict[str, Any] | None = None,
) -> tuple[Path, dict[str, Any]]:
    """Write the redacted diagnostic bundle to a local file for user review before sharing."""
    bundle = build_diagnostic_bundle(base_dir=base_dir, max_log_lines=max_log_lines, report=report)
    if output_path is None:
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out_path = Path(tempfile.gettempdir()) / f"muse-pc-agent-diagnostics-{ts}.json"
    else:
        out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    try:
        pos.restrict_file_permissions(out_path)
    except Exception:
        pass
    return out_path, bundle


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Muse PC Agent read-only self-diagnostic doctor")
    parser.add_argument("--base-dir", default="", help="Project base directory (default: repo root)")
    parser.add_argument("--json", action="store_true", help="Output JSON report instead of formatted text")
    parser.add_argument(
        "--bundle",
        action="store_true",
        help="Write a local, strictly allowlisted, secret-redacted diagnostic bundle for issue reporting",
    )
    parser.add_argument("--output", default="", help="Optional output path when using --bundle")
    args = parser.parse_args(argv)

    base = Path(args.base_dir) if args.base_dir else cfg.BASE_DIR
    report = run_doctor(base_dir=base)
    if args.bundle:
        out_arg = Path(args.output) if args.output else None
        out_path, _ = write_diagnostic_bundle(base_dir=base, output_path=out_arg, report=report)
        print(f"Diagnostic bundle written to: {out_path}")
        print("IMPORTANT: Please review this file locally before sharing or attaching it to a GitHub issue.")
        return 1 if (report.get("summary") or {}).get("fail", 0) > 0 else 0

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(format_doctor_report(report))
    return 1 if (report.get("summary") or {}).get("fail", 0) > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
