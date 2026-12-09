"""
Muse -> PC Agent : MCP server for full Windows control.

Exposes the local PC to Muse (MCP client) over HTTPS
via Tailscale (private serve) or a Cloudflare Quick Tunnel.

Transports served on the SAME port:
  - Streamable HTTP : POST/GET/DELETE /mcp      (preferred by Muse)
  - SSE              : GET /sse + /messages/     (legacy fallback)

Run:
    python server.py
"""

from __future__ import annotations

import ctypes
import hmac
import os
import shlex
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

import agent_brain
import capabilities
import config as cfg
import file_io
import platform_os as pos
import process_supervisor
import security

pos.ensure_display_env()

try:
    import pyautogui  # type: ignore

    pyautogui.FAILSAFE = False
    pyautogui.PAUSE = 0.05
except (Exception, SystemExit):  # pragma: no cover - headless Linux or missing python3-tk
    pyautogui = None

import anyio
import pyperclip
import uvicorn
from mcp.server.fastmcp import FastMCP, Image
from mcp.server.fastmcp.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from tools import browser as _tools_browser
from tools import context_tools as _tools_context
from tools import files_ext as _tools_files_ext
from tools import git_tools as _tools_git
from tools import jobs as _tools_jobs
from tools import mcp_bridge as _mcp_bridge
from tools import obsidian as _tools_obsidian
from tools import power_sys as _tools_power_sys
from tools import productivity as _tools_productivity
from tools import uia as _tools_uia
from tools import window_ext as _tools_window_ext

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

HOST = os.environ.get("MUSE_AGENT_HOST", "127.0.0.1")
PORT = int(os.environ.get("MUSE_AGENT_PORT", "8767"))

# Command-line override: python server.py [PORT] [HOST]
# (WMI-spawned processes do not inherit environment variables reliably)
if len(sys.argv) > 1 and sys.argv[1].isdigit():
    PORT = int(sys.argv[1])
if len(sys.argv) > 2 and sys.argv[2]:
    HOST = sys.argv[2]

BASE_DIR = Path(__file__).resolve().parent
SHOTS_DIR = BASE_DIR / "shots"
LOGS_DIR = BASE_DIR / "logs"
SHOTS_DIR.mkdir(parents=True, exist_ok=True)
LOGS_DIR.mkdir(parents=True, exist_ok=True)
ACTION_LOG = LOGS_DIR / "actions.log"

# Optional shared secret. Leave empty for an open endpoint (Muse: no auth).
MCP_TOKEN = os.environ.get("MUSE_AGENT_TOKEN", "").strip()

# Version of the `mcp` package actually in use. This server is written against
# the FastMCP API of mcp 1.x; mcp 2.x renamed FastMCP -> MCPServer and broke
# it. Reported by /health so a broken environment is visible immediately.
try:
    from importlib.metadata import version as _pkg_version

    MCP_VERSION = _pkg_version("mcp")
except Exception:  # pragma: no cover
    MCP_VERSION = "unknown"

MAX_OUTPUT_CHARS = 50_000
COMMAND_TIMEOUT_DEFAULT = 120
COMMAND_TIMEOUT_MAX = 900

# --------------------------------------------------------------------------
# MCP server
# --------------------------------------------------------------------------

class PolicyFastMCP(FastMCP):
    """FastMCP with hot-reloaded Fase 2 security guardrails and Fase 6B external MCP bridge."""

    async def list_tools(self):
        tools = list(await super().list_tools())
        try:
            ext_tools = await _mcp_bridge.list_external_tools()
            tools.extend(ext_tools)
        except Exception:
            pass
        caps = capabilities.get_platform_capabilities()
        return [
            t
            for t in tools
            if security.effective_policy(t.name) != "deny"
            and capabilities.is_tool_available(t.name, caps)[0]
        ]

    async def list_resources(self):
        """List resources, filtered by security policy."""
        resources = await super().list_resources()
        # Filter resources based on read_only and access scope
        allowed = []
        for r in resources:
            ok, _ = _check_resource_access(str(r.uri))
            if ok:
                allowed.append(r)
        return allowed

    async def call_tool(self, name: str, arguments: dict[str, Any]):
        args = arguments or {}

        # 1. Sliding-window rate limit (F-205)
        ok_rl, reason_rl = security.check_rate_limit(name)
        if not ok_rl:
            raise ToolError(reason_rl)

        # 2. Per-tool policy (F-201)
        policy = security.effective_policy(name)
        if policy == "deny":
            security.audit_log("policy_denied", f"tool={name}")
            raise ToolError(f"ERROR: Tool '{name}' is blocked by security policy (deny).")

        # 2a. Central platform capability check (M4)
        ok_cap, reason_cap = capabilities.is_tool_available(name)
        if not ok_cap:
            security.audit_log("capability_blocked", f"tool={name} reason={reason_cap}")
            raise ToolError(f"ERROR: {reason_cap}")

        # 2b. Access Scope enforcement: full / project / app / combined (F-602)
        ok_sc, reason_sc, args = security.check_access_scope(name, args)
        if not ok_sc:
            raise ToolError(reason_sc)
        arguments = args

        # 3. Path allowlist / denylist + hard-protected secrets (F-202, F-209)
        # Phase 0: Pass config_data to avoid multiple loads
        _cfg = cfg.load()
        if name in ("read_file", "write_file", "write_template_file", "edit_file", "read_image", "list_directory", "delete_path"):
            ok_p, reason_p = security.check_path_access(str(args.get("path", "")), tool_name=name, config_data=_cfg)
            if not ok_p:
                raise ToolError(reason_p)
        elif name == "search_files":
            ok_p, reason_p = security.check_path_access(str(args.get("root", ".")), tool_name=name, config_data=_cfg)
            if not ok_p:
                raise ToolError(reason_p)
        elif name == "move_path":
            for field in ("source", "destination"):
                ok_p, reason_p = security.check_path_access(str(args.get(field, "")), tool_name=name, config_data=_cfg)
                if not ok_p:
                    raise ToolError(reason_p)
        elif name in ("git_status", "git_diff", "git_branch", "git_commit"):
            ok_p, reason_p = security.check_path_access(str(args.get("repo_path", ".")), tool_name=name, config_data=_cfg)
            if not ok_p:
                raise ToolError(reason_p)

        # 4. Command regex denylist (F-203)
        if name in ("run_command", "start_job"):
            ok_cmd, reason_cmd = security.check_command(str(args.get("command", "")))
            if not ok_cmd:
                raise ToolError(reason_cmd)

        # 5. Approval workflow when policy == 'ask' (F-204) — Phase 0: 8s cap, pending ticket
        if policy == "ask":
            approved, reason_apr = await anyio.to_thread.run_sync(
                security.request_approval, name, args
            )
            if not approved:
                # Phase 0: Check for structured pending ticket response
                if reason_apr.startswith("PENDING_APPROVAL:"):
                    # Return structured pending ticket response instead of error
                    parts = reason_apr.split(":", 2)
                    if len(parts) == 3:
                        apr_id, timeout_s = parts[1], parts[2].rstrip("s")
                        return {
                            "status": "pending_approval",
                            "approval_id": apr_id,
                            "timeout_seconds": int(timeout_s),
                            "message": f"Approval required for '{name}'. Waiting for dashboard decision (timeout: {timeout_s}s).",
                        }
                raise ToolError(reason_apr)

        # 6. Pre-mutation undo snapshot (F-206)
        if name in ("write_file", "write_template_file", "edit_file", "delete_path"):
            snap_action = "write_file" if name in ("edit_file", "write_template_file") else name
            await anyio.to_thread.run_sync(
                security.snapshot_for_undo, snap_action, str(args.get("path", ""))
            )
        elif name == "move_path":
            await anyio.to_thread.run_sync(
                security.snapshot_for_undo,
                "move_path",
                str(args.get("source", "")),
                str(args.get("destination", "")),
            )

        # 7. Forward external MCP tools (F-603)
        if _mcp_bridge.parse_external_tool_name(name) is not None:
            try:
                return await _mcp_bridge.call_external_tool(name, args)
            except Exception as exc:
                raise ToolError(f"ERROR (external MCP '{name}'): {exc}") from exc

        return await super().call_tool(name, arguments)


_SRV_CFG = cfg.load().get("server", {})
SERVER_NAME = cfg.get_node_name()
STATELESS_HTTP = bool(_SRV_CFG.get("stateless_http", True))
SESSION_IDLE_TIMEOUT = float(_SRV_CFG.get("session_idle_timeout", 1800) or 1800)
KEEP_ALIVE_TIMEOUT = max(15, int(_SRV_CFG.get("keep_alive_timeout", 120) or 120))

mcp = PolicyFastMCP(
    name=SERVER_NAME,
    instructions=agent_brain.build_mcp_instructions(),
    host=HOST,
    port=PORT,
    streamable_http_path="/mcp",
    sse_path="/sse",
    message_path="/messages/",
    stateless_http=STATELESS_HTTP,
    session_idle_timeout=SESSION_IDLE_TIMEOUT,
    # Cloudflare proxies rewrite Host to <random>.trycloudflare.com.
    # DNS-rebinding protection would reject those with HTTP 421.
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
)

RO = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
RW = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True)


def _log(action: str, detail: str) -> None:
    """Append an audit entry for every mutating action."""
    stamp = datetime.now().isoformat(timespec="seconds")
    try:
        with ACTION_LOG.open("a", encoding="utf-8") as fh:
            fh.write(f"[{stamp}] {action} :: {detail}\n")
    except OSError:
        pass


def _clip(text: str, limit: int = MAX_OUTPUT_CHARS) -> str:
    if text is None:
        return ""
    if len(text) <= limit:
        return text
    dropped = len(text) - limit
    return text[:limit] + f"\n... [truncated {dropped} chars]"


def _require_pyautogui():
    if pyautogui is None:
        raise RuntimeError(
            "GUI automation (pyautogui) is unavailable in this session "
            "(ensure X11/Wayland display or python3-tk/xauth is configured)."
        )
    return pyautogui


def _require_session() -> None:
    """Fail loudly if the process has no interactive desktop."""
    if not pos.IS_WINDOWS:
        disp = pos.ensure_display_env()
        if disp["session_type"] == "headless":
            raise RuntimeError("No graphical display (X11/Wayland) available for GUI control.")
        return

    from ctypes import wintypes

    k32 = ctypes.windll.kernel32
    session_id = wintypes.DWORD()
    if not k32.ProcessIdToSessionId(wintypes.DWORD(os.getpid()), ctypes.byref(session_id)):
        raise RuntimeError("Could not determine the Windows session id for this process.")

    try:
        import win32ts  # type: ignore

        console_session = win32ts.WTSGetActiveConsoleSessionId()
    except Exception:
        console_session = None

    if console_session and console_session != session_id.value:
        raise RuntimeError(
            f"This MCP server runs in Windows session {session_id.value} but the active "
            f"console session is {console_session}. GUI control needs the server to run "
            f"inside the logged-in desktop session."
        )

    # Final proof: can we actually capture the screen?
    try:
        _require_pyautogui().screenshot()
    except Exception as exc:
        raise RuntimeError(
            f"No interactive desktop available for GUI control: {exc}. "
            f"Start the server from a logged-in Windows session."
        ) from exc


# --------------------------------------------------------------------------
# Shell / system
# --------------------------------------------------------------------------


@mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True),
    structured_output=False,
)
async def run_command(
    command: str,
    shell: Literal["", "powershell", "cmd", "bash", "sh"] = "",
    timeout: int = COMMAND_TIMEOUT_DEFAULT,
    cwd: str | None = None,
) -> str:
    """Execute a shell command on this PC via Process Supervisor.

    If execution exceeds `server.sync_command_soft_timeout`, returns a tracked `job_id`
    and partial output cleanly while the command continues in the background.

    Args:
        command: The command line to run.
        shell: Optional shell ("powershell"/"cmd" on Windows; "bash"/"sh" on Linux; empty = OS default).
        timeout: Hard timeout in seconds before terminating the process tree (max 900).
        cwd: Optional working directory.
    """
    timeout = max(5, min(int(timeout), COMMAND_TIMEOUT_MAX))
    workdir = cwd or str(Path.home())
    if not Path(workdir).is_dir():
        return f"ERROR: working directory does not exist: {workdir}"

    c = cfg.load()
    try:
        soft_timeout = max(1, min(int((c.get("server") or {}).get("sync_command_soft_timeout", 12)), 60))
    except (TypeError, ValueError):
        soft_timeout = 12

    _log("run_command", f"shell={shell or pos.default_shell()} cwd={workdir} cmd={command!r}")
    sup = process_supervisor.get_supervisor()
    try:
        meta = sup.start_job(
            command,
            shell=shell,
            cwd=workdir,
            label=f"cmd:{command[:50]}",
            hard_timeout=timeout,
            check_security=True,
        )
    except Exception as exc:
        return f"ERROR: failed to launch command: {exc}"

    job_id = meta["id"]
    wait_window = float(soft_timeout) if timeout > soft_timeout else float(timeout + 3)
    snap = await sup.wait_job_async(job_id, timeout=wait_window)
    if not snap:
        return f"ERROR: job snapshot missing for {job_id}"

    status = snap.get("status", "unknown")
    if status in process_supervisor.TERMINAL_STATES:
        if status == "timed_out":
            return (
                f"TIMEOUT after {timeout}s (process tree killed)\n"
                f"job_id: {job_id}\n"
                f"--- stdout ---\n{_clip(snap.get('stdout', ''))}\n"
                f"--- stderr ---\n{_clip(snap.get('stderr', ''))}"
            )
        return (
            f"exit_code: {snap.get('exit_code')}\n"
            f"elapsed: {float(snap.get('elapsed', 0.0)):.2f}s\n"
            f"--- stdout ---\n{_clip(snap.get('stdout', ''))}\n"
            f"--- stderr ---\n{_clip(snap.get('stderr', ''))}"
        )

    partial = snap.get("output_tail") or ""
    return (
        f"RUNNING_IN_BACKGROUND (soft timeout {soft_timeout}s reached; hard timeout {timeout}s)\n"
        f"job_id: {job_id}\n"
        f"status: {status}\n"
        f"pid: {snap.get('pid')}\n"
        f"Use get_job_output('{job_id}') to monitor progress/final output or stop_job('{job_id}') to cancel.\n"
        f"--- partial output ---\n{_clip(partial)}"
    )


@mcp.tool(annotations=RO, structured_output=False)
def get_system_info() -> str:
    """Get OS, CPU, RAM, disk and session information about this PC."""
    import platform

    sample = pos.collect_system_sample()
    disp = pos.detect_display_env()
    user = os.environ.get("USERNAME") or os.environ.get("USER") or "?"
    session = os.environ.get("SESSIONNAME") or disp["session_type"]
    disk_lines = ", ".join(
        f"{k}: {v['free_gb']}/{v['total_gb']} GB free" for k, v in (sample.get("disks") or {}).items()
    )
    procs = len(pos.list_processes(limit=200))

    return (
        f"hostname: {platform.node()}\n"
        f"os: {platform.platform()}\n"
        f"python: {sys.version.split()[0]}\n"
        f"cpu_cores: {os.cpu_count()}  cpu_usage: {sample['cpu_pct']}%\n"
        f"ram: {sample['ram_total_gb']:.1f} GB total / {sample['ram_free_gb']:.1f} GB free ({sample['ram_pct']}% used)\n"
        f"disks: {disk_lines or 'n/a'}\n"
        f"user: {user}  session: {session}\n"
        f"processes: {procs}\n"
        f"now: {sample['ts']}"
    )


@mcp.tool(annotations=RO, structured_output=False)
def list_processes(name_filter: str = "") -> str:
    """List running processes, optionally filtered by a case-insensitive name fragment."""
    procs = pos.list_processes(name_filter=name_filter, limit=200)
    if not procs:
        return "No matching processes."
    rows = [f"pid={p['pid']:<7d} mem={p['mem_kb']:>8d}KB  {p['name']}  {p['cmd']}" for p in procs]
    return "\n".join(rows) + f"\n[total shown: {len(rows)}]"


@mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    structured_output=False,
)
def kill_process(pid: int, force: bool = True) -> str:
    """Terminate a running process by PID."""
    _log("kill_process", f"pid={pid} force={force}")
    ok, msg = pos.terminate_pid(int(pid), force=force)
    return f"OK: {msg}" if ok else f"ERROR: {msg}"


@mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True),
    structured_output=False,
)
def open_application(target: str, arguments: str = "") -> str:
    """Launch an application, file, folder or URL.

    Args:
        target: Executable name/path, URL, document or folder to open.
        arguments: Optional command line arguments.
    """
    _log("open_application", f"target={target!r} args={arguments!r}")
    try:
        if arguments:
            argv = [shutil.which(target) or target, *shlex.split(arguments, posix=not pos.IS_WINDOWS)]
            kw = pos.subprocess_popen_kwargs(detached=True, no_window=False)
            if not pos.IS_WINDOWS:
                kw["env"] = pos.gui_env()
                kw["stdout"] = subprocess.DEVNULL
                kw["stderr"] = subprocess.DEVNULL
            else:
                kw["creationflags"] = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)
            proc = subprocess.Popen(argv, shell=False, **kw)
            time.sleep(1.0)
            return f"launched pid={proc.pid}: {target} {arguments}".strip()
        ok, msg = pos.open_application(target)
        time.sleep(1.0)
        return msg if ok else f"ERROR: {msg}"
    except Exception as exc:
        return f"ERROR: {exc}"


# --------------------------------------------------------------------------
# Files
# --------------------------------------------------------------------------


_READ_CACHE: dict[tuple, tuple[int, int, str]] = {}


@mcp.tool(annotations=RO, structured_output=False)
def read_file(
    path: str,
    max_bytes: int = 200_000,
    encoding: str = "utf-8",
    start_line: int | None = None,
    end_line: int | None = None,
) -> str:
    """Read a text file from disk, optionally sliced by 1-indexed line range.

    Args:
        path: Absolute or relative file path.
        max_bytes: Maximum number of bytes to read (default 200000).
        encoding: Text encoding (default utf-8).
        start_line: Optional 1-indexed first line to return.
        end_line: Optional 1-indexed last line to return (inclusive).
    """
    p = Path(path).expanduser()
    if not p.exists():
        return f"ERROR: file not found: {p}"
    if p.is_dir():
        return f"ERROR: path is a directory, use list_directory: {p}"

    use_cache = bool(cfg.get("features.tool_cache", True))
    st = p.stat()
    cache_key = (str(p.resolve()), max_bytes, encoding, start_line, end_line)
    if use_cache:
        cached = _READ_CACHE.get(cache_key)
        if cached and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
            return cached[2]

    if start_line is not None or end_line is not None:
        all_lines = p.read_text(encoding=encoding, errors="replace").splitlines()
        total = len(all_lines)
        s = max(1, int(start_line or 1))
        e = min(total, int(end_line or total))
        if s > e:
            return f"(empty range {s}-{e} of {total} lines)"
        numbered = [f"{idx}: {all_lines[idx - 1]}" for idx in range(s, e + 1)]
        result = _clip("\n".join(numbered)) + f"\n[lines {s}-{e} of {total}]"
    else:
        max_bytes = max(1, min(int(max_bytes), 5_000_000))
        data = p.read_bytes()[:max_bytes]
        text = data.decode(encoding, errors="replace")
        suffix = " [truncated]" if len(data) == max_bytes and st.st_size > max_bytes else ""
        result = f"{text}{suffix}"

    if use_cache:
        if len(_READ_CACHE) > 100:
            _READ_CACHE.clear()
        _READ_CACHE[cache_key] = (st.st_mtime_ns, st.st_size, result)
    return result


@mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    structured_output=False,
)
def write_file(
    path: str,
    content: str,
    append: bool = False,
    make_parents: bool = True,
    encoding: str = "utf-8",
) -> str:
    """Write text atomically to a file, creating parent folders if needed.

    Args:
        path: Absolute or relative file path.
        content: Text content to write.
        append: Append instead of overwriting.
        make_parents: Create missing parent directories.
        encoding: Text encoding (default utf-8). Non-text obfuscation encodings are rejected.
    """
    p = Path(path).expanduser()
    _log("write_file", security.sanitize_output(f"path={p} append={append} bytes={len(content)}"))
    try:
        written_bytes = file_io.atomic_write_text(
            p,
            content,
            encoding=encoding,
            append=append,
            make_parents=make_parents,
            newline="",
        )
    except Exception as exc:
        return f"ERROR: {security.sanitize_output(str(exc))}"
    return f"OK: {'appended to' if append else 'wrote'} {p} ({len(content)} chars, {written_bytes} bytes)"


@mcp.tool(annotations=RO, structured_output=False)
def list_directory(path: str, recursive: bool = False, pattern: str = "*", limit: int = 500) -> str:
    """List files and folders in a directory.

    Args:
        path: Directory to list.
        recursive: Walk sub-directories too.
        pattern: Glob filter such as "*.txt" or "*".
        limit: Maximum entries to return.
    """
    root = Path(path).expanduser()
    if not root.is_dir():
        return f"ERROR: not a directory: {root}"
    limit = max(1, min(int(limit), 5000))
    entries: list[str] = []
    try:
        if recursive:
            for item in sorted(root.rglob(pattern)):
                try:
                    rel = item.relative_to(root)
                except ValueError:
                    rel = item
                kind = "D" if item.is_dir() else "F"
                size = "" if item.is_dir() else f"  {item.stat().st_size}B"
                entries.append(f"[{kind}] {rel}{size}")
                if len(entries) >= limit:
                    entries.append("... [truncated]")
                    break
        else:
            for item in sorted(root.glob(pattern)):
                kind = "D" if item.is_dir() else "F"
                size = "" if item.is_dir() else f"  {item.stat().st_size}B"
                entries.append(f"[{kind}] {item.name}{size}")
                if len(entries) >= limit:
                    entries.append("... [truncated]")
                    break
    except Exception as exc:
        return f"ERROR: {exc}"
    if not entries:
        return f"(empty) {root}"
    return "\n".join(entries)


@mcp.tool(annotations=RO, structured_output=False)
def search_files(query: str, root: str = ".", max_results: int = 100, search_content: bool = False) -> str:
    """Search for files by name (and optionally by content) under a root folder.

    Args:
        query: File name fragment, or content substring when search_content is True.
        root: Folder to search in.
        max_results: Maximum matches to return.
        search_content: Also grep inside text files.
    """
    base = Path(root).expanduser().resolve()
    if not base.is_dir():
        return f"ERROR: not a directory: {base}"
    max_results = max(1, min(int(max_results), 2000))
    hits: list[str] = []

    if not search_content:
        needle = query.lower()
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in {".git", "node_modules", "__pycache__", "$RECYCLE.BIN"}]
            for fn in filenames:
                if needle in fn.lower():
                    hits.append(str(Path(dirpath) / fn))
                    if len(hits) >= max_results:
                        break
            if len(hits) >= max_results:
                break
    else:
        needle = query.lower()
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in {".git", "node_modules", "__pycache__", "$RECYCLE.BIN"}]
            for fn in filenames:
                if security.is_hidden_secret_name(fn):
                    continue
                fp = Path(dirpath) / fn
                try:
                    if fp.stat().st_size > 5_000_000:
                        continue
                    text = fp.read_text(encoding="utf-8", errors="ignore").lower()
                except OSError:
                    continue
                if needle in text:
                    hits.append(str(fp))
                if len(hits) >= max_results:
                    break
            if len(hits) >= max_results:
                break

    if not hits:
        return f"No matches for {query!r} under {base}"
    return "\n".join(hits) + f"\n[total: {len(hits)}]"


@mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    structured_output=False,
)
def delete_path(path: str, recursive: bool = False) -> str:
    """Delete a file or folder.

    Args:
        path: File or folder to delete.
        recursive: Allow deleting a non-empty folder.
    """
    p = Path(path).expanduser()
    _log("delete_path", f"path={p} recursive={recursive}")
    if not p.exists():
        return f"ERROR: not found: {p}"
    try:
        if p.is_dir():
            if not recursive:
                return f"ERROR: {p} is a folder. Set recursive=true to delete it."
            shutil.rmtree(p)
        else:
            p.unlink()
    except Exception as exc:
        return f"ERROR: {exc}"
    return f"OK: deleted {p}"


@mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    structured_output=False,
)
def move_path(source: str, destination: str, overwrite: bool = False) -> str:
    """Move or rename a file/folder."""
    src = Path(source).expanduser()
    dst = Path(destination).expanduser()
    _log("move_path", f"src={src} dst={dst} overwrite={overwrite}")
    if not src.exists():
        return f"ERROR: source not found: {src}"
    if dst.exists() and not overwrite:
        return f"ERROR: destination already exists (use overwrite=true): {dst}"
    try:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dst))
    except Exception as exc:
        return f"ERROR: {exc}"
    return f"OK: moved {src} -> {dst}"


# --------------------------------------------------------------------------
# Screen
# --------------------------------------------------------------------------


def _list_monitors() -> list[tuple[int, int, int, int]]:
    """Return list of (left, top, right, bottom) for all connected monitors."""
    return pos.list_monitors()


def _draw_coord_grid(img, origin_x: int = 0, origin_y: int = 0, step: int = 200):
    from PIL import ImageDraw

    draw = ImageDraw.Draw(img)
    w, h = img.size
    for x in range(step, w, step):
        draw.line([(x, 0), (x, h)], fill=(56, 189, 248), width=1)
        draw.text((x + 3, 4), str(origin_x + x), fill=(250, 204, 21))
    for y in range(step, h, step):
        draw.line([(0, y), (w, y)], fill=(56, 189, 248), width=1)
        draw.text((4, y + 3), str(origin_y + y), fill=(250, 204, 21))
    return img


@mcp.tool(annotations=RO, structured_output=False)
def take_screenshot(
    monitor: int | None = None,
    window_title: str = "",
    region: str = "",
    grid: bool = False,
    img_format: Literal["png", "jpeg"] = "png",
    quality: int = 80,
    max_width: int = 0,
) -> Image:
    """Capture the screen (full, specific monitor, window, or region) with optional coordinate grid and JPEG compression.

    Args:
        monitor: None = primary screen, 0 = all monitors combined, 1..N = specific monitor index.
        window_title: Optional partial window title to capture only that window's bounds.
        region: Optional "x,y,w,h" rectangle to crop.
        grid: Draw a coordinate grid overlay (every 200px) to help aim mouse clicks precisely.
        img_format: "png" (default) or "jpeg" (smaller & faster).
        quality: JPEG quality 30-95 (default 80).
        max_width: Optional max width in pixels to downscale (0 = original resolution).
    """
    from PIL import Image as PILImage

    _require_session()
    origin_x, origin_y = 0, 0

    if window_title.strip():
        needle = window_title.strip().lower()
        target_win = next((w for w in pos.list_windows() if needle in (w.get("title") or "").lower()), None)
        if not target_win:
            raise ValueError(f"No window matching {window_title!r}")
        bbox = (
            target_win["left"],
            target_win["top"],
            target_win["left"] + target_win["width"],
            target_win["top"] + target_win["height"],
        )
        origin_x, origin_y = target_win["left"], target_win["top"]
        img = pos.take_screenshot_pil(bbox=bbox, all_screens=True)
    elif region.strip():
        parts = [int(p.strip()) for p in region.split(",")]
        if len(parts) != 4:
            raise ValueError("region must be 'x,y,w,h'")
        rx, ry, rw, rh = parts
        origin_x, origin_y = rx, ry
        img = pos.take_screenshot_pil(bbox=(rx, ry, rx + rw, ry + rh), all_screens=True)
    elif monitor is not None:
        if monitor == 0:
            img = pos.take_screenshot_pil(all_screens=True)
        else:
            mons = _list_monitors()
            idx = int(monitor) - 1
            if idx < 0 or idx >= len(mons):
                raise ValueError(f"Monitor {monitor} not found (available: 1..{len(mons)})")
            bbox = mons[idx]
            origin_x, origin_y = bbox[0], bbox[1]
            img = pos.take_screenshot_pil(bbox=bbox, all_screens=True)
    else:
        img = pos.take_screenshot_pil(all_screens=False)

    if grid:
        img = _draw_coord_grid(img.convert("RGB"), origin_x=origin_x, origin_y=origin_y)

    if max_width and int(max_width) > 0 and img.width > int(max_width):
        ratio = int(max_width) / float(img.width)
        new_h = max(1, int(img.height * ratio))
        img = img.resize((int(max_width), new_h), PILImage.Resampling.LANCZOS)

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:18]
    fmt = "jpeg" if str(img_format).lower() == "jpeg" else "png"
    ext = "jpg" if fmt == "jpeg" else "png"
    out = SHOTS_DIR / f"screen_{stamp}.{ext}"
    if fmt == "jpeg":
        img.convert("RGB").save(out, format="JPEG", quality=max(30, min(int(quality), 95)))
    else:
        img.save(out, format="PNG")
    return Image(path=str(out), format=fmt)


@mcp.tool(annotations=RO, structured_output=False)
def get_screen_info() -> str:
    """Get screen resolution and current mouse cursor position."""
    pg = _require_pyautogui()
    w, h = pg.size()
    x, y = pg.position()
    return f"resolution: {w}x{h}\ncursor: {x},{y}\nprimary_screen_bounds: {pg.onScreen(x, y)}"


# --------------------------------------------------------------------------
# Mouse
# --------------------------------------------------------------------------


@mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    structured_output=False,
)
def mouse_move(x: int, y: int, duration: float = 0.25) -> str:
    """Move the mouse cursor to an absolute screen coordinate."""
    _require_session()
    pg = _require_pyautogui()
    w, h = pg.size()
    x = max(0, min(int(x), w - 1))
    y = max(0, min(int(y), h - 1))
    pg.moveTo(x, y, duration=max(0.0, float(duration)))
    _log("mouse_move", f"to {x},{y}")
    return f"cursor now at {x},{y} (screen {w}x{h})"


@mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    structured_output=False,
)
def mouse_click(
    x: int | None = None,
    y: int | None = None,
    button: Literal["left", "right", "middle"] = "left",
    clicks: int = 1,
    double: bool = False,
) -> str:
    """Click the mouse at an optional coordinate (defaults to current position).

    Args:
        x: Screen X, or None to click where the cursor already is.
        y: Screen Y, or None to click where the cursor already is.
        button: Which mouse button.
        clicks: Number of clicks.
        double: Set true for a double-click.
    """
    _require_session()
    pg = _require_pyautogui()
    if x is not None and y is not None:
        pg.moveTo(int(x), int(y), duration=0.15)
    pg.click(button=button, clicks=int(clicks), double=bool(double), interval=0.08)
    pos_xy = pg.position()
    _log("mouse_click", f"button={button} clicks={clicks} at {pos_xy[0]},{pos_xy[1]}")
    return f"clicked {button} at {pos_xy[0]},{pos_xy[1]}"


@mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    structured_output=False,
)
def mouse_drag(
    start_x: int,
    start_y: int,
    end_x: int,
    end_y: int,
    button: Literal["left", "right", "middle"] = "left",
    duration: float = 0.6,
) -> str:
    """Press, drag and release the mouse between two coordinates."""
    _require_session()
    pg = _require_pyautogui()
    pg.moveTo(int(start_x), int(start_y), duration=0.15)
    pg.dragTo(int(end_x), int(end_y), duration=max(0.1, float(duration)), button=button)
    _log("mouse_drag", f"({start_x},{start_y}) -> ({end_x},{end_y}) button={button}")
    return f"dragged ({start_x},{start_y}) -> ({end_x},{end_y})"


@mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    structured_output=False,
)
def mouse_scroll(clicks: int, x: int | None = None, y: int | None = None) -> str:
    """Scroll the mouse wheel. Positive clicks scroll up, negative scrolls down."""
    _require_session()
    pg = _require_pyautogui()
    if x is not None and y is not None:
        pg.moveTo(int(x), int(y), duration=0.1)
    pg.scroll(int(clicks))
    _log("mouse_scroll", f"clicks={clicks}")
    return f"scrolled {clicks} clicks"


# --------------------------------------------------------------------------
# Keyboard
# --------------------------------------------------------------------------

_KEY_ALIASES = {
    "enter": "enter",
    "return": "enter",
    "esc": "escape",
    "escape": "escape",
    "tab": "tab",
    "space": "space",
    "backspace": "backspace",
    "delete": "delete",
    "del": "delete",
    "insert": "insert",
    "home": "home",
    "end": "end",
    "pageup": "pageup",
    "pagedown": "pagedown",
    "up": "up",
    "down": "down",
    "left": "left",
    "right": "right",
    "win": "win",
    "cmd": "command",
    "ctrl": "ctrl",
    "control": "ctrl",
    "alt": "alt",
    "shift": "shift",
}


@mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    structured_output=False,
)
def type_text(text: str, use_clipboard: bool = True, press_enter: bool = False) -> str:
    """Type text into the focused window.

    Args:
        text: The text to type.
        use_clipboard: Paste via clipboard (fast, supports unicode/emoji).
        press_enter: Press Enter afterwards.
    """
    _require_session()
    pg = _require_pyautogui()
    _log("type_text", f"len={len(text)} clipboard={use_clipboard}")
    if use_clipboard:
        previous = None
        try:
            previous = pyperclip.paste()
        except Exception:
            previous = None
        pyperclip.copy(text)
        pg.hotkey("ctrl", "v")
        time.sleep(0.25)
        if previous is not None:
            try:
                pyperclip.copy(previous)
            except Exception:
                pass
    else:
        pg.typewrite(text, interval=0.01)
    if press_enter:
        pg.press("enter")
    return f"typed {len(text)} characters" + (" + enter" if press_enter else "")


@mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    structured_output=False,
)
def press_key(key: str) -> str:
    """Press a key or key combination.

    Accepts single keys ("enter", "esc", "f5", "a") or combos ("ctrl+c",
    "ctrl+shift+t", "alt+tab").
    """
    _require_session()
    pg = _require_pyautogui()
    raw = key.strip()
    _log("press_key", raw)
    if "+" in raw:
        parts = [p.strip().lower() for p in raw.split("+") if p.strip()]
        mapped = [_KEY_ALIASES.get(p, p) for p in parts]
        pg.hotkey(*mapped)
        return f"pressed hotkey: {raw} -> {mapped}"
    single = _KEY_ALIASES.get(raw.lower(), raw.lower())
    pg.press(single)
    return f"pressed key: {raw} -> {single}"


@mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    structured_output=False,
)
def clipboard(action: Literal["get", "set"], text: str = "") -> str:
    """Read or write the desktop clipboard (Windows clipboard; Linux X11 xclip/xsel or Wayland wl-clipboard; unavailable on headless).

    Args:
        action: "get" to read, "set" to write.
        text: Text to write when action is "set".
    """
    if action == "get":
        value = pyperclip.paste()
        if value:
            _tools_productivity.record_clipboard_entry(value, source="get")
        return value if value else "(clipboard empty)"
    pyperclip.copy(text)
    _tools_productivity.record_clipboard_entry(text, source="set")
    _log("clipboard_set", f"len={len(text)}")
    return f"OK: clipboard set ({len(text)} chars)"


# --------------------------------------------------------------------------
# Windows
# --------------------------------------------------------------------------


@mcp.tool(annotations=RO, structured_output=False)
def list_windows(title_filter: str = "") -> str:
    """List visible top-level windows, optionally filtered by title text."""
    _require_session()
    needle = title_filter.lower().strip()
    scope = security.get_access_scope()
    filter_by_apps = scope["mode"] in ("app", "combined") and bool(scope["allowed_apps"])
    rows = []
    active_title = pos.active_window_title()
    for win in pos.list_windows():
        title = win.get("title") or ""
        if not title:
            continue
        if filter_by_apps and not security.app_is_allowed(title, scope["allowed_apps"]):
            continue
        if needle and needle not in title.lower():
            continue
        active = "ACTIVE" if active_title and title == active_title else ""
        rows.append(f"handle={win['id']}  {active:6s}  {title}")
    if not rows:
        return "No matching windows."
    return "\n".join(rows[:200])


@mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    structured_output=False,
)
def focus_window(title_filter: str) -> str:
    """Bring a window to the foreground by matching part of its title."""
    _require_session()
    ok, msg = pos.focus_window(title_filter)
    if ok:
        _log("focus_window", msg)
        return f"focused: {msg}"
    return f"ERROR: {msg}"


@mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    structured_output=False,
)
def close_window(title_filter: str) -> str:
    """Close a window by matching part of its title."""
    _require_session()
    ok, msg = pos.close_window(title_filter)
    if ok:
        _log("close_window", msg)
        return f"closed: {msg}"
    return f"ERROR: {msg}"


# Register Fase 3, Fase 4 & Fase 5 modular tools
_tools_files_ext.register(mcp)
_tools_jobs.register(mcp)
_tools_productivity.register(mcp)
_tools_uia.register(mcp)
_tools_window_ext.register(mcp)
_tools_power_sys.register(mcp)
_tools_browser.register(mcp)
_tools_git.register(mcp)
_tools_obsidian.register(mcp)
_tools_context.register(mcp)


# --------------------------------------------------------------------------
# MCP Resources & Prompts (F-507) — Phase 0: Security Enforcement
# --------------------------------------------------------------------------


def _check_resource_access(resource_uri: str, tool_name: str = "resource") -> tuple[bool, str]:
    """
    Check if access to a resource is allowed under current security policy.
    Returns (allowed, error_message).
    """
    # Check active security policy
    c = cfg.load()
    active_profile = str(c.get("security", {}).get("active_profile", "") or "")

    # Read-only profile blocks sensitive resources
    if active_profile == "read_only":
        sensitive_resources = {
            "pc://memory",
            "pc://logs/recent",
            "pc://agent/rules",
        }
        if resource_uri in sensitive_resources:
            security.audit_log("resource_blocked", f"uri={resource_uri} reason=read_only_mode")
            return False, f"ERROR: Resource '{resource_uri}' is blocked in read_only mode."

    # Access Scope enforcement for resources
    scope = security.get_access_scope()
    mode = scope["mode"]
    if mode != "full":
        # In project/app/combined mode, check if resource access is allowed
        # Resources are treated as file-like for scope purposes
        from security import check_access_scope
        ok, msg, _ = check_access_scope("read_file", {"path": "."})
        if not ok:
            security.audit_log("resource_blocked", f"uri={resource_uri} reason=access_scope mode={mode}")
            return False, f"ERROR: Resource access blocked by Access Scope ({mode})."

    return True, ""


def _sanitize_resource_output(content: str) -> str:
    """Apply secret sanitization to resource output."""
    return security.sanitize_output(content)


@mcp.resource("pc://system/summary")
def resource_system_summary() -> str:
    """Live snapshot of host OS (Windows/Linux), CPU, RAM, and disk usage."""
    ok, msg = _check_resource_access("pc://system/summary", "resource_system_summary")
    if not ok:
        return msg
    return _sanitize_resource_output(get_system_info())


@mcp.resource("pc://memory")
def resource_memory() -> str:
    """Persistent cross-session memory (`memory.md`)."""
    ok, msg = _check_resource_access("pc://memory", "resource_memory")
    if not ok:
        return msg
    mp = BASE_DIR / Path(str(cfg.get("features.memory_file", "memory.md") or "memory.md")).name
    content = mp.read_text(encoding="utf-8", errors="replace") if mp.exists() else "(memory.md is empty)"
    return _sanitize_resource_output(content)


@mcp.resource("pc://logs/recent")
def resource_recent_logs() -> str:
    """Latest 40 entries from the mutation audit log."""
    ok, msg = _check_resource_access("pc://logs/recent", "resource_recent_logs")
    if not ok:
        return msg
    if not ACTION_LOG.exists():
        return "(no audit log entries yet)"
    lines = ACTION_LOG.read_text(encoding="utf-8", errors="replace").splitlines()
    return _sanitize_resource_output("\n".join(lines[-40:]))


@mcp.resource("pc://agent/rules")
def resource_agent_rules() -> str:
    """Agentic Brain rules (`AGENT_RULES.md`) and active persona metadata."""
    ok, msg = _check_resource_access("pc://agent/rules", "resource_agent_rules")
    if not ok:
        return msg
    data = agent_brain.load_rules()
    content = f"# Active Persona: {data['persona']}\n\n{data['content']}"
    return _sanitize_resource_output(content)


@mcp.prompt()
def agent_bootstrap(task: str = "") -> str:
    """Bootstrap prompt combining AGENT_RULES.md, persistent memory, and optional task."""
    # Prompts are allowed but their content is sanitized
    data = agent_brain.load_rules()
    mem = resource_memory()
    task_line = f"\n\nCurrent Task:\n{task.strip()}" if task.strip() else ""
    content = (
        f"Follow these Agentic Brain rules (persona={data['persona']}):\n\n"
        f"{data['content']}\n\n"
        f"Persistent Memory (`memory.md`):\n{mem}"
        f"{task_line}"
    )
    return _sanitize_resource_output(content)


@mcp.prompt()
def daily_health_check() -> str:
    """Prompt template to inspect PC health, disk space, battery, and recent agent logs."""
    content = (
        "Check this PC's health: call get_system_info, get_battery_info, "
        "and read pc://logs/recent. Summarize CPU/RAM/disk headroom, battery status, "
        "and flag any errors or unusual activity."
    )
    return _sanitize_resource_output(content)


@mcp.prompt()
def safe_workspace_cleanup(folder: str = "") -> str:
    """Prompt template to inspect a folder and propose safe cleanup actions before deleting."""
    target = folder.strip() or str(Path.home() / "Downloads")
    content = (
        f"Inspect {target} with list_directory. Group files by type/size, identify large "
        "or duplicate installers/archives, and propose a cleanup plan before calling move_path or delete_path."
    )
    return _sanitize_resource_output(content)

# --------------------------------------------------------------------------
# ASGI assembly: Streamable HTTP (/mcp) + SSE (/sse) on one port
# --------------------------------------------------------------------------


class BearerTokenMiddleware:
    """Optional shared-secret gate (only active when MUSE_AGENT_TOKEN is set).

    Accepts the token in any of these ways, because different MCP clients
    support different mechanisms:

      1. Authorization header  ->  "Authorization: Bearer <token>"
      2. Query string          ->  "https://host/mcp?token=<token>"
      3. Path prefix           ->  "https://host/<token>/mcp"

    Option 3 exists because Muse's connector may not forward custom headers
    or query strings when it appends the MCP path to the configured URL.
    """

    def __init__(self, app, token: str):
        self.app = app
        self.token = token

    def _extract(self, scope) -> str | None:
        headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}

        auth = headers.get("authorization", "").strip()
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        if headers.get("x-api-key"):
            return headers["x-api-key"].strip()

        query = scope.get("query_string", b"").decode()
        for part in query.split("&"):
            if part.startswith("token="):
                return part[6:]
            if part.startswith("access_token="):
                return part[13:]

        return None

    def _strip_token_prefix(self, scope) -> None:
        """Remove a leading /<token> segment so the inner app sees /mcp."""
        path = scope.get("path", "")
        parts = path.strip("/").split("/")
        if parts and parts[0] == self.token:
            new_path = "/" + "/".join(parts[1:])
            scope["path"] = new_path or "/"
            raw_path = scope.get("raw_path")
            if raw_path:
                scope["raw_path"] = raw_path.replace(
                    ("/" + self.token).encode(), b"", 1
                )

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        # The health endpoint stays open so monitoring can always reach it.
        # It exposes no data beyond tool count and auth mode.
        if scope.get("path", "").rstrip("/") in ("/health", ""):
            await self.app(scope, receive, send)
            return

        supplied = self._extract(scope)

        # token embedded in the path: /<token>/mcp
        if supplied is None:
            parts = scope.get("path", "").strip("/").split("/")
            if parts and hmac.compare_digest(parts[0], self.token):
                supplied = self.token
                self._strip_token_prefix(scope)

        if not supplied or not hmac.compare_digest(supplied, self.token):
            response = JSONResponse(
                {
                    "error": "unauthorized",
                    "hint": "Provide the token as 'Authorization: Bearer <token>', "
                    "'?token=<token>', or as a path prefix '/<token>/mcp'.",
                },
                status_code=401,
            )
            await response(scope, receive, send)
            return

        await self.app(scope, receive, send)


class StatelessGetGuardMiddleware:
    """Reject standalone GET /mcp SSE streams with HTTP 405 when stateless_http=True."""

    def __init__(self, app, *, enabled: bool = True):
        self.app = app
        self.enabled = enabled

    async def __call__(self, scope, receive, send):
        if self.enabled and scope.get("type") == "http":
            method = str(scope.get("method", "")).upper()
            path = str(scope.get("path", "")).rstrip("/") or "/"
            if method == "GET" and path == "/mcp":
                response = JSONResponse(
                    {
                        "jsonrpc": "2.0",
                        "id": "server-error",
                        "error": {
                            "code": -32600,
                            "message": "Method Not Allowed: Standalone GET SSE stream is disabled in stateless_http mode.",
                        },
                    },
                    status_code=405,
                    headers={"Allow": "POST"},
                )
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)


class MCPRequestObservabilityMiddleware:
    """Outermost timestamped, secret-redacted HTTP observability logger."""

    def __init__(self, app, token: str = "", log_fn=None):
        self.app = app
        self.token = str(token or "").strip()
        self._log_fn = log_fn or (lambda line: print(line, file=sys.stderr, flush=True))

    def _redact_path(self, path: str) -> str:
        raw = str(path or "/") or "/"
        if self.token:
            parts = raw.strip("/").split("/")
            if parts and hmac.compare_digest(parts[0], self.token):
                rest = "/".join(parts[1:])
                return "/<redacted>" + (f"/{rest}" if rest else "")
        return raw

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        started = time.monotonic()
        method = str(scope.get("method", "")).upper()
        redacted_path = self._redact_path(str(scope.get("path", "/")))
        headers = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])}
        sid_flag = "present" if headers.get("mcp-session-id") else "none"
        proto = headers.get("mcp-protocol-version", "-") or "-"
        status_holder = {"code": 500}

        async def send_wrapper(message):
            if message.get("type") == "http.response.start":
                status_holder["code"] = int(message.get("status", 500))
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            status_code = status_holder["code"]
            if not (method == "GET" and redacted_path.rstrip("/") == "/health" and status_code < 400):
                ms = int(round((time.monotonic() - started) * 1000))
                stamp = datetime.now().isoformat(timespec="seconds")
                line = f"[{stamp}] [http] {method} {redacted_path} -> {status_code} ({ms}ms, sid={sid_flag}, proto={proto})"
                self._log_fn(security.sanitize_output(line))


def graceful_stop_sentinel_path(pid: int | None = None, logs_dir: Path | None = None) -> Path:
    """Return the PID-scoped graceful shutdown sentinel file path."""
    target_pid = int(pid if pid is not None else os.getpid())
    target_dir = Path(logs_dir) if logs_dir is not None else LOGS_DIR
    return target_dir / f".graceful-stop-{target_pid}"


def run_with_graceful_sentinel(
    uvicorn_server: uvicorn.Server,
    *,
    logs_dir: Path | None = None,
    poll_interval: float = 0.2,
    pid: int | None = None,
    log_fn=None,
) -> None:
    """Run Uvicorn server while polling a PID-scoped sentinel file for graceful shutdown."""
    target_pid = int(pid if pid is not None else os.getpid())
    target_dir = Path(logs_dir) if logs_dir is not None else LOGS_DIR
    sentinel = graceful_stop_sentinel_path(pid=target_pid, logs_dir=target_dir)
    pid_file = target_dir / "server.pid"
    emit = log_fn or (lambda line: print(line, file=sys.stderr, flush=True))
    stop_watcher = threading.Event()

    try:
        sentinel.unlink(missing_ok=True)
        target_dir.mkdir(parents=True, exist_ok=True)
        pid_file.write_text(str(target_pid), encoding="utf-8")
    except OSError:
        pass

    def _watch_sentinel() -> None:
        while not stop_watcher.wait(timeout=max(0.05, float(poll_interval))):
            if sentinel.exists():
                try:
                    sentinel.unlink(missing_ok=True)
                except OSError:
                    pass
                stamp = datetime.now().isoformat(timespec="seconds")
                emit(f"[{stamp}] [lifecycle] graceful shutdown requested via sentinel (pid={target_pid})")
                uvicorn_server.should_exit = True
                return

    watcher = threading.Thread(target=_watch_sentinel, name=f"graceful-stop-{target_pid}", daemon=True)
    watcher.start()
    try:
        uvicorn_server.run()
    finally:
        stop_watcher.set()
        watcher.join(timeout=1.0)
        for p in (sentinel, pid_file):
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass


def build_app() -> Starlette:
    http_app = mcp.streamable_http_app()
    sse_app = mcp.sse_app()

    async def health(_request: Request) -> JSONResponse:
        caps = capabilities.get_platform_capabilities()
        try:
            active_jobs = sum(
                1
                for j in process_supervisor.get_supervisor().list_jobs()
                if j.get("status") in ("queued", "running")
            )
        except Exception:
            active_jobs = 0
        node = capabilities.build_node_summary(BASE_DIR, active_jobs=active_jobs, caps=caps)
        all_names = list(mcp._tool_manager._tools)
        tools_avail = sum(1 for t in all_names if capabilities.is_tool_available(t, caps)[0])
        tools_vis = sum(
            1
            for t in all_names
            if security.effective_policy(t) != "deny" and capabilities.is_tool_available(t, caps)[0]
        )
        return JSONResponse(
            {
                "status": "ok",
                "server": node["name"],
                "version": node["version"],
                "platform": node["platform"],
                "display_server": node["display_server"],
                "node": node,
                "transports": ["/mcp (streamable http)", "/sse (sse)"],
                "auth": "bearer-token" if MCP_TOKEN else "none",
                "tools": len(all_names),
                "tools_available": tools_avail,
                "tools_visible": tools_vis,
                "active_jobs": active_jobs,
                "mcp_version": MCP_VERSION,
                "python": sys.executable,
                "stateless_http": STATELESS_HTTP,
                "keep_alive_timeout": KEEP_ALIVE_TIMEOUT,
            }
        )

    routes = [*http_app.routes, *sse_app.routes, Route("/health", health, methods=["GET"])]
    app = Starlette(routes=routes, lifespan=http_app.router.lifespan_context)
    if STATELESS_HTTP:
        app = StatelessGetGuardMiddleware(app, enabled=True)
    if MCP_TOKEN:
        app = BearerTokenMiddleware(app, MCP_TOKEN)
    app = MCPRequestObservabilityMiddleware(app, token=MCP_TOKEN)
    return app


if __name__ == "__main__":
    app = build_app()
    print(f"{SERVER_NAME} listening on http://{HOST}:{PORT}", flush=True)
    print(f"  streamable http : http://{HOST}:{PORT}/mcp", flush=True)
    print(f"  sse             : http://{HOST}:{PORT}/sse", flush=True)
    print(f"  health          : http://{HOST}:{PORT}/health", flush=True)
    print(f"  auth            : {'bearer token' if MCP_TOKEN else 'NONE (open endpoint)'}", flush=True)
    uv_cfg = uvicorn.Config(
        app,
        host=HOST,
        port=PORT,
        log_level="info",
        access_log=False,
        timeout_keep_alive=KEEP_ALIVE_TIMEOUT,
        timeout_graceful_shutdown=10,
    )
    uv_srv = uvicorn.Server(uv_cfg)
    run_with_graceful_sentinel(uv_srv, logs_dir=LOGS_DIR)