r"""
Watchdog for the Muse PC Agent.

Keeps the MCP server and the public tunnel alive:
  - restarts the MCP server if it crashes
  - restarts the tunnel if it drops
  - writes a heartbeat file so `status` can tell whether it is alive
  - executes local scheduled tasks with full security pipeline (Phase 0 P0-08)

Run detached (see start.ps1). Logs to logs\\watchdog.log.

Configuration comes from logs\\runtime.json, NOT from environment variables:
the process is spawned through WMI, which does not inherit the parent's
environment.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

import config as cfg
import platform_os as pos
import process_supervisor
import security
import tailscale_manager as tsm

BASE = Path(__file__).resolve().parent
LOGS = BASE / "logs"
SHOTS = BASE / "shots"
TASKS_FILE = BASE / "tasks.json"
LOGS.mkdir(parents=True, exist_ok=True)

LOG_FILE = LOGS / "watchdog.log"
HEARTBEAT = LOGS / "heartbeat.json"
STATE = LOGS / "watchdog-state.json"
RUNTIME = LOGS / "runtime.json"

DEFAULT_PORT = 8767
RESTART_DELAY = 5
HEARTBEAT_INTERVAL = 30
SERVER_STARTUP_GRACE_SEC = 20.0
HEALTH_FAIL_RESTART_THRESHOLD = 6

TAILSCALE_FALLBACKS = (r"C:\Program Files\Tailscale\tailscale.exe",)
CLOUDFLARED_FALLBACKS = (r"C:\Program Files (x86)\cloudflared\cloudflared.exe",)

# Set from runtime.json at startup.
PORT = DEFAULT_PORT
_STOP_REQUESTED = False

# HMAC key for task integrity (dedicated key stored in protected file)
_TASK_HMAC_KEY: bytes | None = None
_TASK_HMAC_KEY_ID: str | None = None
_TASK_HMAC_KEY_FILE = BASE / "logs" / "task-integrity.key"
_TASKS_LOCK = threading.RLock()
_KEY_ROTATION_LOCK = threading.RLock()
# For cross-process key rotation detection
_KEY_FILE_MTIME: float | None = None


def _load_or_create_integrity_key() -> tuple[bytes, str]:
    """
    Load or create the dedicated task integrity key.

    Returns (key, key_id).
    Key is stored in a protected file with restricted permissions.
    Automatically detects cross-process key rotation by checking file mtime.
    """
    global _TASK_HMAC_KEY, _TASK_HMAC_KEY_ID, _KEY_FILE_MTIME

    # Check if key file has been modified externally (cross-process rotation)
    current_mtime = None
    if _TASK_HMAC_KEY_FILE.exists():
        try:
            current_mtime = _TASK_HMAC_KEY_FILE.stat().st_mtime
        except OSError:
            pass

    if (_TASK_HMAC_KEY is not None and _TASK_HMAC_KEY_ID is not None
            and _KEY_FILE_MTIME is not None
            and current_mtime is not None
            and current_mtime <= _KEY_FILE_MTIME):
        return _TASK_HMAC_KEY, _TASK_HMAC_KEY_ID

    with _KEY_ROTATION_LOCK:
        # Double-check after acquiring lock
        if (_TASK_HMAC_KEY is not None and _TASK_HMAC_KEY_ID is not None
                and _KEY_FILE_MTIME is not None
                and current_mtime is not None
                and current_mtime <= _KEY_FILE_MTIME):
            return _TASK_HMAC_KEY, _TASK_HMAC_KEY_ID

        # Try to load existing key
        if _TASK_HMAC_KEY_FILE.exists():
            try:
                key_data = json.loads(_TASK_HMAC_KEY_FILE.read_text(encoding="utf-8"))
                key_b64 = key_data.get("key")
                key_id = key_data.get("key_id")
                created_at = key_data.get("created_at")

                if key_b64 and key_id:
                    import base64
                    key = base64.b64decode(key_b64)
                    if len(key) == 32:  # 256-bit key
                        _TASK_HMAC_KEY = key
                        _TASK_HMAC_KEY_ID = key_id
                        _KEY_FILE_MTIME = current_mtime
                        log(f"Loaded task integrity key (id={key_id}, created={created_at})")
                        return _TASK_HMAC_KEY, _TASK_HMAC_KEY_ID
            except (OSError, ValueError, KeyError) as exc:
                log(f"Failed to load integrity key: {exc}; generating new key")

        # Generate new key
        import base64
        import secrets
        new_key = secrets.token_bytes(32)
        new_key_id = f"tik_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(4)}"

        key_data = {
            "key": base64.b64encode(new_key).decode("ascii"),
            "key_id": new_key_id,
            "created_at": datetime.now().isoformat(),
        }

        # Write atomically with restricted permissions
        tmp = _TASK_HMAC_KEY_FILE.with_suffix(".tmp")
        tmp.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps(key_data, indent=2), encoding="utf-8")
        try:
            pos.restrict_file_permissions(tmp)
        except Exception:
            pass
        os.replace(tmp, _TASK_HMAC_KEY_FILE)

        _TASK_HMAC_KEY = new_key
        _TASK_HMAC_KEY_ID = new_key_id
        _KEY_FILE_MTIME = _TASK_HMAC_KEY_FILE.stat().st_mtime
        log(f"Generated new task integrity key (id={new_key_id})")
        return new_key, new_key_id


def _get_task_hmac_key() -> bytes:
    """Get the current task integrity key."""
    key, _ = _load_or_create_integrity_key()
    return key


def _get_task_hmac_key_id() -> str:
    """Get the current task integrity key ID."""
    _, key_id = _load_or_create_integrity_key()
    return key_id


def _invalidate_integrity_key() -> None:
    """Invalidate the current integrity key (e.g., on admin token rotation)."""
    global _TASK_HMAC_KEY, _TASK_HMAC_KEY_ID, _KEY_FILE_MTIME
    with _KEY_ROTATION_LOCK:
        _TASK_HMAC_KEY = None
        _TASK_HMAC_KEY_ID = None
        _KEY_FILE_MTIME = None
        # Remove the key file
        if _TASK_HMAC_KEY_FILE.exists():
            try:
                _TASK_HMAC_KEY_FILE.unlink()
                log("Invalidated task integrity key file")
            except OSError:
                pass


def _rotate_integrity_key() -> tuple[bytes, str]:
    """Rotate the integrity key to a new one."""
    global _TASK_HMAC_KEY, _TASK_HMAC_KEY_ID
    with _KEY_ROTATION_LOCK:
        # Invalidate current
        _TASK_HMAC_KEY = None
        _TASK_HMAC_KEY_ID = None
        if _TASK_HMAC_KEY_FILE.exists():
            try:
                _TASK_HMAC_KEY_FILE.unlink()
            except OSError:
                pass
        # Generate new
        return _load_or_create_integrity_key()


def _compute_task_hmac(task_spec: dict) -> str:
    """Compute HMAC over full task execution specification with key ID."""
    # Canonical spec: command, cwd, schedule_type, interval/daily_time, enabled, id
    spec = {
        "command": task_spec.get("command", ""),
        "cwd": task_spec.get("cwd", ""),
        "schedule_type": task_spec.get("schedule_type", ""),
        "interval_minutes": task_spec.get("interval_minutes"),
        "daily_time": task_spec.get("daily_time"),
        "enabled": task_spec.get("enabled", True),
        "id": task_spec.get("id", ""),
        "name": task_spec.get("name", ""),
    }
    canon = json.dumps(spec, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    key = _get_task_hmac_key()
    key_id = _get_task_hmac_key_id()
    # Include key_id in the HMAC for key rotation detection
    hmac_input = f"{key_id}:{canon}"
    return hmac.new(key, hmac_input.encode("utf-8"), hashlib.sha256).hexdigest()


def _verify_task_hmac(task_spec: dict) -> bool:
    """Verify HMAC on task specification."""
    expected = task_spec.get("hmac")
    if not expected:
        return False
    computed = _compute_task_hmac(task_spec)
    return hmac.compare_digest(expected, computed)


def _tailscale_bin() -> str | None:
    return pos.find_binary("tailscale", TAILSCALE_FALLBACKS)


def _cloudflared_bin() -> str | None:
    return pos.find_binary("cloudflared", CLOUDFLARED_FALLBACKS)


def _on_stop_signal(_signum, _frame) -> None:
    global _STOP_REQUESTED
    _STOP_REQUESTED = True


def ignore_console_signals() -> None:
    """Protect watchdog from wrapper console teardown on Windows and SIGHUP on Linux."""
    if pos.IS_WINDOWS:
        for name in ("SIGINT", "SIGBREAK", "SIGTERM"):
            sig = getattr(signal, name, None)
            if sig is None:
                continue
            try:
                signal.signal(sig, signal.SIG_IGN)
            except (OSError, ValueError):
                pass
        return

    for name in ("SIGHUP", "SIGINT"):
        sig = getattr(signal, name, None)
        if sig is not None:
            try:
                signal.signal(sig, signal.SIG_IGN)
            except (OSError, ValueError):
                pass
    try:
        signal.signal(signal.SIGTERM, _on_stop_signal)
    except (OSError, ValueError):
        pass


def log(msg: str) -> None:
    stamp = datetime.now().isoformat(timespec="seconds")
    try:
        with LOG_FILE.open("a", encoding="utf-8") as fh:
            fh.write(f"[{stamp}] {msg}\n")
    except OSError:
        pass


def port_alive(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3):
            return True
    except OSError:
        return False


def http_health_alive(port: int, timeout: float = 3.0) -> bool:
    """Return True iff local MCP /health responds HTTP 200 with status=='ok'."""
    url = f"http://127.0.0.1:{int(port)}/health"
    try:
        with urllib.request.urlopen(url, timeout=float(timeout)) as resp:
            if getattr(resp, "status", None) != 200:
                return False
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            return isinstance(data, dict) and data.get("status") == "ok"
    except (OSError, ValueError, urllib.error.URLError):
        return False


def evaluate_server_health(
    healthy: bool,
    *,
    started_at: float,
    now: float,
    unhealthy_streak: int,
    grace_sec: float = SERVER_STARTUP_GRACE_SEC,
    threshold: int = HEALTH_FAIL_RESTART_THRESHOLD,
) -> tuple[int, bool, str]:
    """Track consecutive unhealthy probes and decide when to restart a wedged server."""
    if healthy:
        return 0, False, "ok"
    if (now - started_at) < grace_sec:
        return 0, False, "startup_grace"
    new_streak = int(unhealthy_streak) + 1
    if new_streak >= int(threshold):
        return new_streak, True, "wedged_threshold_reached"
    return new_streak, False, "unhealthy_probe"


def graceful_stop_process(pid: int, *, logs_dir: Path = LOGS, wait_sec: float = 2.5) -> None:
    """Ask a managed process to shut down gracefully, falling back to force kill if stuck."""
    target_pid = int(pid)
    target_dir = Path(logs_dir)
    pids = [target_pid]
    pid_file = target_dir / "server.pid"
    if pid_file.is_file():
        try:
            real_pid = int(pid_file.read_text(encoding="utf-8").strip())
            if real_pid > 0 and real_pid not in pids:
                pids.append(real_pid)
        except (OSError, ValueError):
            pass

    alive_pids = [p for p in pids if p > 0 and pos.pid_exists(p)]
    if not alive_pids:
        return

    sentinels: list[Path] = []
    if pos.IS_WINDOWS:
        for p in alive_pids:
            sentinel = target_dir / f".graceful-stop-{p}"
            try:
                sentinel.parent.mkdir(parents=True, exist_ok=True)
                sentinel.write_text("", encoding="utf-8")
                sentinels.append(sentinel)
            except OSError:
                pass
    else:
        for p in alive_pids:
            pos.terminate_pid(p, force=False)

    deadline = time.monotonic() + max(0.2, float(wait_sec))
    while any(pos.pid_exists(p) for p in alive_pids) and time.monotonic() < deadline:
        time.sleep(0.15)

    for p in alive_pids:
        if pos.pid_exists(p):
            pos.terminate_pid(p, force=True)

    for sentinel in sentinels:
        try:
            sentinel.unlink(missing_ok=True)
        except OSError:
            pass


def read_state() -> dict:
    try:
        return json.loads(STATE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def write_state(**kw) -> None:
    data = read_state()
    data.update(kw)
    try:
        STATE.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except OSError:
        pass


def read_runtime() -> dict:
    """Read runtime.json written by start script or synced from config.json.

    WMI-spawned / systemd-spawned processes may not inherit shell environment variables,
    so runtime configuration is synchronized into logs/runtime.json.
    """
    try:
        c = cfg.load()
    except Exception:
        c = {}
    srv = (c.get("server") or {}) if isinstance(c, dict) else {}
    tun = (c.get("tunnel") or {}) if isinstance(c, dict) else {}
    adm = (c.get("admin") or {}) if isinstance(c, dict) else {}
    rt_cfg = {
        "mode": str(tun.get("mode", "tailscale") or "tailscale"),
        "expose": str(tun.get("expose", "public") or "public"),
        "https_port": tun.get("https_port", 443),
        "force_overwrite": bool(tun.get("force_overwrite", False)),
        "target": tun.get("target_port", srv.get("port", DEFAULT_PORT)),
        "token": "",
        "port": srv.get("port", DEFAULT_PORT),
        "admin_enabled": bool(adm.get("enabled", True)),
        "admin_port": adm.get("port", 8768),
    }
    try:
        data = json.loads(RUNTIME.read_text(encoding="utf-8-sig"))
        rt_cfg.update({k: v for k, v in data.items() if v is not None})
    except (OSError, ValueError):
        pass
    return rt_cfg


def sync_runtime_from_config(base_dir: Path | None = None) -> dict:
    """Refresh logs/runtime.json atomically from config.json + token file without logging secrets."""
    root = Path(base_dir).resolve() if base_dir is not None else BASE
    logs_dir = root / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    runtime_path = RUNTIME if base_dir is None else (logs_dir / "runtime.json")

    c = cfg.load(force=True)
    srv = (c.get("server") or {}) if isinstance(c, dict) else {}
    tun = (c.get("tunnel") or {}) if isinstance(c, dict) else {}
    adm = (c.get("admin") or {}) if isinstance(c, dict) else {}
    auth = (c.get("auth") or {}) if isinstance(c, dict) else {}

    token_name = str(auth.get("token_file", "secret-token.txt") or "secret-token.txt")
    token_path = root / token_name
    token_val = ""
    if bool(auth.get("enabled", True)) and token_path.is_file():
        try:
            token_val = token_path.read_text(encoding="utf-8-sig").strip()
        except OSError:
            token_val = ""

    srv_port = int(srv.get("port", DEFAULT_PORT) or DEFAULT_PORT)
    rt = {
        "mode": str(tun.get("mode", "tailscale") or "tailscale"),
        "expose": str(tun.get("expose", "public") or "public"),
        "https_port": int(tun.get("https_port", 443) or 443),
        "force_overwrite": bool(tun.get("force_overwrite", False)),
        "target": int(tun.get("target_port", srv_port) or srv_port),
        "token": token_val,
        "port": srv_port,
        "admin_enabled": bool(adm.get("enabled", True)),
        "admin_port": int(adm.get("port", 8768) or 8768),
    }
    security._write_json_atomic(runtime_path, rt)
    return rt


def spawn_server(port: int) -> subprocess.Popen:
    # Prefer the project venv: it pins `mcp` to a known-good version, so a
    # system-wide pip upgrade cannot break this agent.
    python = str(pos.venv_python(BASE, windowed=False))
    out = open(LOGS / "server.out.log", "a", encoding="utf-8")
    err = open(LOGS / "server.err.log", "a", encoding="utf-8")
    log(f"starting MCP server on port {port} (python: {python})")
    kwargs = pos.subprocess_popen_kwargs(detached=True, no_window=True)
    if not pos.IS_WINDOWS:
        kwargs["env"] = pos.gui_env()
    return subprocess.Popen(
        [python, str(BASE / "server.py"), str(port)],
        cwd=str(BASE),
        stdout=out,
        stderr=err,
        close_fds=True,
        **kwargs,
    )


def spawn_admin(port: int) -> subprocess.Popen:
    python = str(pos.venv_python(BASE, windowed=False))
    out = open(LOGS / "admin.out.log", "a", encoding="utf-8")
    err = open(LOGS / "admin.err.log", "a", encoding="utf-8")
    log(f"starting admin dashboard on 127.0.0.1:{port} (python: {python})")
    kwargs = pos.subprocess_popen_kwargs(detached=True, no_window=True)
    if not pos.IS_WINDOWS:
        kwargs["env"] = pos.gui_env()
    return subprocess.Popen(
        [python, str(BASE / "admin.py"), str(port)],
        cwd=str(BASE),
        stdout=out,
        stderr=err,
        close_fds=True,
        **kwargs,
    )


_LAST_TUNNEL_RESULT: dict | None = None


def spawn_tunnel(
    mode: str,
    target: str | int,
    port: int,
    expose: str = "public",
    https_port: int = 443,
    force_overwrite: bool = False,
) -> subprocess.Popen | None:
    """mode: 'tailscale' | 'cloudflare' | 'none'; expose: 'public' (funnel) | 'private' (serve)."""
    global _LAST_TUNNEL_RESULT
    if mode == "none":
        return None

    if mode == "tailscale":
        ts_bin = _tailscale_bin()
        if not ts_bin:
            log("tailscale executable not found")
            return None
        res = tsm.safe_apply_tunnel(
            ts_bin,
            https_port=int(https_port),
            target_port=int(target),
            expose=expose,
            force_overwrite=bool(force_overwrite),
        )
        _LAST_TUNNEL_RESULT = res
        action = res.get("action")
        if res.get("ok"):
            log(f"tailscale {action} on --https={https_port} -> 127.0.0.1:{target} ({expose})")
        else:
            log(f"tailscale {action}: {res.get('error')}")
        return None

    cf_bin = _cloudflared_bin()
    if not cf_bin:
        log("cloudflared not found")
        return None
    cmd = [
        cf_bin,
        "tunnel",
        "--no-autoupdate",
        "--url",
        f"http://localhost:{port}",
    ]
    log(f"starting cloudflared quick tunnel -> {cmd[-1]}")

    out = open(LOGS / "tunnel.log", "a", encoding="utf-8")
    err = open(LOGS / "tunnel.err.log", "a", encoding="utf-8")
    return subprocess.Popen(
        cmd,
        cwd=str(BASE),
        stdout=out,
        stderr=err,
        **pos.subprocess_popen_kwargs(detached=False, no_window=True),
    )


def tailscale_funnel_configured(
    expose: str = "public",
    https_port: int = 443,
    target_port: int | None = None,
) -> bool:
    """True only when tailscaled holds our agent-owned mapping on `https_port`."""
    ts_bin = _tailscale_bin()
    if not ts_bin:
        return False
    target = int(target_port if target_port is not None else PORT)
    try:
        return tsm.is_agent_tunnel_configured(
            ts_bin,
            https_port=int(https_port),
            target_port=target,
            expose=expose,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def run_maintenance() -> None:
    """F-302: Prune old screenshots and rotate oversized log files."""
    try:
        c = cfg.load()
        max_shots = int((c.get("features") or {}).get("shots_max_files", 50))
        max_log_bytes = int((c.get("logging") or {}).get("audit_max_bytes", 10_485_760))
    except Exception:
        max_shots = 50
        max_log_bytes = 10_485_760

    if SHOTS.exists() and max_shots > 0:
        try:
            pics = sorted(
                [p for p in SHOTS.iterdir() if p.is_file() and p.suffix.lower() in (".png", ".jpg", ".jpeg", ".webp")],
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
            for stale in pics[max_shots:]:
                stale.unlink(missing_ok=True)
        except OSError:
            pass

    if max_log_bytes > 0:
        for fname in ("actions.log", "watchdog.log", "server.out.log", "server.err.log", "admin.out.log", "admin.err.log"):
            lp = LOGS / fname
            try:
                if lp.exists() and lp.stat().st_size > max_log_bytes:
                    bak = LOGS / f"{fname}.1"
                    if bak.exists():
                        bak.unlink(missing_ok=True)
                    lp.replace(bak)
                    log(f"rotated log {fname} (> {max_log_bytes} bytes)")
            except OSError:
                pass


_RUNNING_TASK_IDS: set[str] = set()


def execute_task_with_security(task_spec: dict, *, skip_hmac: bool = False) -> tuple[int, str]:
    """
    Unified task execution with full security pipeline.

    Used by both the scheduler and the Dashboard manual run.
    Returns (exit_code, output_tail).

    Args:
        task_spec: Task specification dict with command, cwd, id, name, etc.
        skip_hmac: If True, skip HMAC verification (for newly created tasks before persistence).
                   Should be False for tasks loaded from tasks.json.

    Raises:
        ValueError: If any security check fails (HMAC, policy, denylist, path, scope, etc.)
    """
    tid = str(task_spec.get("id", ""))
    cmd = str(task_spec.get("command", "")).strip()
    cwd = str(task_spec.get("cwd") or BASE)
    task_name = str(task_spec.get("name", tid))

    if not cmd:
        raise ValueError("Empty command")

    # HMAC integrity verification (skip for newly created tasks)
    if not skip_hmac and not _verify_task_hmac(task_spec):
        security.audit_log("task_blocked", f"id={tid} name={task_name} reason=hmac_invalid")
        log(f"task '{task_name}' blocked: HMAC verification failed")
        raise ValueError("HMAC verification failed")

    # Check active security policy (read_only blocks execution)
    c = cfg.load()
    active_profile = str(c.get("security", {}).get("active_profile", "") or "")
    if active_profile == "read_only":
        security.audit_log("task_blocked", f"id={tid} name={task_name} reason=read_only_mode")
        log(f"task '{task_name}' blocked: read_only mode active")
        raise ValueError("Execution blocked: read_only mode active")

    # Command validation (denylist)
    ok_cmd, reason_cmd = security.check_command(cmd)
    if not ok_cmd:
        security.audit_log("task_blocked", f"id={tid} name={task_name} reason=command_denied detail={reason_cmd}")
        log(f"task '{task_name}' blocked: {reason_cmd}")
        raise ValueError(reason_cmd)

    # Working directory path security
    ok_path, reason_path = security.check_path_access(cwd, tool_name="task_scheduler")
    if not ok_path:
        security.audit_log("task_blocked", f"id={tid} name={task_name} reason=path_denied cwd={cwd}")
        log(f"task '{task_name}' blocked: {reason_path}")
        raise ValueError(reason_path)

    # Access Scope enforcement
    scope_ok, scope_msg, _ = security.check_access_scope("run_command", {"command": cmd, "cwd": cwd})
    if not scope_ok:
        security.audit_log("task_blocked", f"id={tid} name={task_name} reason=access_scope cwd={cwd}")
        log(f"task '{task_name}' blocked: {scope_msg}")
        raise ValueError(scope_msg)

    # Safe working directory default (outside BASE if not explicitly set)
    if not task_spec.get("cwd"):
        cwd = str(BASE / "tasks_workdir")
        Path(cwd).mkdir(parents=True, exist_ok=True)
    effective_cwd = cwd if Path(cwd).is_dir() else str(BASE)

    # Execute via shared Process Supervisor with subprocess env isolation (no inherited secrets)
    safe_env = pos.filter_subprocess_env()
    rc = -1
    out_tail = ""
    try:
        sup = process_supervisor.get_supervisor()
        meta = sup.start_job(
            cmd,
            cwd=effective_cwd,
            label=f"task:{task_name[:45]}",
            hard_timeout=300,
            check_security=False,
            env=safe_env,
        )
        snap = sup.wait_job_sync(meta["id"], timeout=305.0)
        if not snap:
            rc = -1
            out_tail = security.sanitize_output("ERROR: Process Supervisor returned empty job snapshot")
        elif snap.get("status") == "timed_out":
            rc = -2
            out_tail = security.sanitize_output("ERROR: Task timed out after 300 seconds")
        else:
            raw_rc = snap.get("exit_code")
            rc = int(raw_rc) if raw_rc is not None else -1
            combined = snap.get("output_tail") or ""
            out_tail = security.sanitize_output(combined.strip()[-1000:])
    except Exception as exc:
        rc = -1
        out_tail = security.sanitize_output(f"ERROR: {exc}")

    # Audit log to actions.log
    security.audit_log("task_executed", f"id={tid} name={task_name} exit={rc} cwd={cwd}")
    log(f"task '{task_name}' finished (exit={rc})")

    return rc, out_tail


def _exec_scheduled_task(task: dict) -> None:
    """Execute scheduled task with full security pipeline (Phase 0 P0-08)."""
    tid = str(task.get("id", ""))
    try:
        rc, out_tail = execute_task_with_security(task, skip_hmac=False)
    except ValueError as exc:
        _RUNNING_TASK_IDS.discard(tid)
        return

    # Update task record with race-free write
    with _TASKS_LOCK:
        try:
            items = json.loads(TASKS_FILE.read_text(encoding="utf-8-sig")) if TASKS_FILE.exists() else []
            if isinstance(items, list):
                for it in items:
                    if it.get("id") == tid:
                        it["last_run_ts"] = time.time()
                        it["last_run_at"] = datetime.now().isoformat(timespec="seconds")
                        it["last_exit_code"] = rc
                        it["last_output"] = out_tail
                        break
                tmp = TASKS_FILE.with_suffix(".json.tmp")
                tmp.write_text(json.dumps(items, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                os.replace(tmp, TASKS_FILE)
        except Exception:
            pass

    _RUNNING_TASK_IDS.discard(tid)


def run_due_scheduled_tasks() -> None:
    """F-303: Run due local scheduled tasks from tasks.json without Muse."""
    try:
        if not cfg.get("features.scheduled_tasks", True):
            return
    except Exception:
        pass
    if not TASKS_FILE.exists():
        return
    try:
        items = json.loads(TASKS_FILE.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return
    if not isinstance(items, list):
        return

    now = time.time()
    now_dt = datetime.now()
    hhmm = now_dt.strftime("%H:%M")

    for task in items:
        if not task.get("enabled", True):
            continue
        tid = str(task.get("id", ""))
        if not tid or tid in _RUNNING_TASK_IDS:
            continue
        last_ts = float(task.get("last_run_ts") or 0)
        stype = str(task.get("schedule_type") or "interval").lower()

        due = False
        if stype == "daily":
            target_hhmm = str(task.get("daily_time") or "").strip()
            if target_hhmm == hhmm and (now - last_ts) > 90:
                due = True
        else:
            mins = max(1, int(task.get("interval_minutes") or 60))
            if (now - last_ts) >= mins * 60:
                due = True

        if due:
            _RUNNING_TASK_IDS.add(tid)
            log(f"triggering scheduled task '{task.get('name', tid)}'")
            threading.Thread(target=_exec_scheduled_task, args=(dict(task),), daemon=True).start()


def write_heartbeat(server, tunnel, mode: str, port: int, admin=None, admin_port: int | None = None) -> None:
    try:
        HEARTBEAT.write_text(
            json.dumps(
                {
                    "alive": True,
                    "timestamp": datetime.now().isoformat(timespec="seconds"),
                    "server_pid": server.pid if server else None,
                    "admin_pid": admin.pid if admin else None,
                    "tunnel_pid": tunnel.pid if tunnel else None,
                    "mode": mode,
                    "port": port,
                    "admin_port": admin_port,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
    except OSError:
        pass


def main() -> int:
    global PORT

    ignore_console_signals()

    runtime = read_runtime()
    mode = str(runtime.get("mode") or "tailscale").strip().lower()
    expose = str(runtime.get("expose") or "public").strip().lower()
    target = runtime.get("target")
    token = str(runtime.get("token") or "").strip()
    admin_enabled = bool(runtime.get("admin_enabled", True))
    try:
        admin_port = int(runtime.get("admin_port") or 8768)
    except (TypeError, ValueError):
        admin_port = 8768

    try:
        PORT = int(runtime.get("port") or DEFAULT_PORT)
    except (TypeError, ValueError):
        PORT = DEFAULT_PORT

    # `target` is the port the tunnel should forward to.
    if target is None:
        target = PORT
    else:
        try:
            target = int(target)
        except (TypeError, ValueError):
            target = PORT

    try:
        https_port = tsm.validate_https_port(runtime.get("https_port", 443))
    except ValueError:
        https_port = 443
    force_overwrite = bool(runtime.get("force_overwrite", False))

    if admin_port == PORT or admin_port == target:
        log(f"refusing admin start: admin_port ({admin_port}) collides with MCP/tunnel port")
        admin_enabled = False

    if token:
        os.environ["MUSE_AGENT_TOKEN"] = token

    log(
        f"watchdog starting (mode={mode}, target={target}, port={PORT}, "
        f"https_port={https_port}, force_overwrite={force_overwrite}, "
        f"admin={'127.0.0.1:' + str(admin_port) if admin_enabled else 'off'}, "
        f"token={'yes' if token else 'no'})"
    )
    write_state(
        mode=mode,
        target=target,
        port=PORT,
        https_port=https_port,
        admin_port=admin_port if admin_enabled else None,
        started_at=datetime.now().isoformat(timespec="seconds"),
    )

    server: subprocess.Popen | None = None
    admin: subprocess.Popen | None = None
    tunnel: subprocess.Popen | None = None
    server_started_at = 0.0
    server_unhealthy_streak = 0
    last_beat = 0.0
    last_maint = 0.0
    last_sched = 0.0
    ts_retry_after = 0.0

    while not _STOP_REQUESTED:
        try:
            # --- MCP server ---
            if server is None or server.poll() is not None:
                if server is not None:
                    log(f"MCP server exited (code {server.returncode}) - restarting")
                server = spawn_server(PORT)
                server_started_at = time.monotonic()
                server_unhealthy_streak = 0
                write_state(server_pid=server.pid)
                time.sleep(2)

            # --- Admin dashboard (localhost only) ---
            if admin_enabled and (admin is None or admin.poll() is not None):
                if admin is not None:
                    log(f"admin dashboard exited (code {admin.returncode}) - restarting")
                admin = spawn_admin(admin_port)
                write_state(admin_pid=admin.pid)
                time.sleep(1)

            tcp_open = port_alive(PORT)
            healthy = tcp_open and http_health_alive(PORT)
            server_unhealthy_streak, should_restart_wedged, _reason = evaluate_server_health(
                healthy,
                started_at=server_started_at,
                now=time.monotonic(),
                unhealthy_streak=server_unhealthy_streak,
            )
            if should_restart_wedged and server is not None:
                log(
                    f"MCP server PID {server.pid} failed {server_unhealthy_streak} "
                    "consecutive /health checks - restarting wedged server"
                )
                graceful_stop_process(server.pid)
                server = spawn_server(PORT)
                server_started_at = time.monotonic()
                server_unhealthy_streak = 0
                write_state(server_pid=server.pid)
                time.sleep(2)
                tcp_open = port_alive(PORT)

            if not tcp_open:
                log("port not accepting connections yet - waiting")
            else:
                # --- tunnel ---
                if mode == "tailscale":
                    if tailscale_funnel_configured(expose, https_port=https_port, target_port=target):
                        ts_retry_after = 0.0
                    elif time.monotonic() >= ts_retry_after:
                        log(f"tailscale {expose} mapping missing on --https={https_port} - checking safety before apply")
                        spawn_tunnel(
                            mode,
                            target,
                            PORT,
                            expose=expose,
                            https_port=https_port,
                            force_overwrite=force_overwrite,
                        )
                        if _LAST_TUNNEL_RESULT and not _LAST_TUNNEL_RESULT.get("ok"):
                            ts_retry_after = time.monotonic() + 60.0
                        else:
                            time.sleep(4)
                elif mode == "cloudflare":
                    if tunnel is None or tunnel.poll() is not None:
                        if tunnel is not None:
                            log(
                                f"cloudflared exited (code {tunnel.returncode}) "
                                "- restarting"
                            )
                        tunnel = spawn_tunnel(mode, target, PORT)
                        if tunnel is not None:
                            write_state(tunnel_pid=tunnel.pid)
                        time.sleep(3)

            # --- heartbeat, maintenance & local scheduler ---
            now = time.time()
            if now - last_beat >= HEARTBEAT_INTERVAL:
                last_beat = now
                write_heartbeat(server, tunnel, mode, PORT, admin=admin, admin_port=admin_port if admin_enabled else None)
            if now - last_maint >= 300:
                last_maint = now
                run_maintenance()
            if now - last_sched >= 30:
                last_sched = now
                run_due_scheduled_tasks()

            time.sleep(5)

        except KeyboardInterrupt:
            log("watchdog interrupted - exiting")
            break
        except Exception as exc:  # pragma: no cover
            log(f"watchdog error: {exc}")
            time.sleep(RESTART_DELAY)

    if _STOP_REQUESTED:
        log("watchdog received stop signal - terminating children")
        for child in (server, admin, tunnel):
            if child is not None and child.poll() is None:
                pos.terminate_pid(child.pid, force=False)
    return 0


if __name__ == "__main__":
    if "--sync-runtime" in sys.argv[1:]:
        sync_runtime_from_config()
        sys.exit(0)
    sys.exit(main())