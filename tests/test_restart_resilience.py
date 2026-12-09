r"""Isolated regression suite for M-INV (INC-008) — Restart Resilience, HTTP Observability & Wedged Recovery.

Covers:
  R1 - StatelessGetGuardMiddleware (GET /mcp -> 405 in stateless_http=True, 401 before 405 when auth enabled, POST /mcp succeeds with stale sid)
  R2 - MCPRequestObservabilityMiddleware (timestamped [http] logs, /<redacted> token masking, no raw token/sid leakage, healthy GET /health noise suppression)
  R3 - Graceful sentinel shutdown (run_with_graceful_sentinel ignores wrong PID, triggers uvicorn should_exit on matching PID, cleans sentinel & server.pid)
  R4 - Startup script invariants (start.sh pure LF, stop_processes without --teardown vs stop_all --stop teardown, start.ps1 preflight before stop + Stop-ProcessesGracefully)
  R5 - Watchdog HTTP /health probe + evaluate_server_health (startup grace, consecutive failure threshold, recovery reset)
  R6 - Admin restart_mcp control endpoint & README restart guidance sync

Run safely isolated:
    .\.venv\Scripts\python.exe -u tests/test_restart_resilience.py
"""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import httpx
import uvicorn
from starlette.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
import sys

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import admin
import server as mcp_server
import watchdog
from tests._isolated_harness import (
    isolated_agent_sandbox,
    snapshot_production_state,
    verify_zero_production_delta,
)

FAILS = 0


def check(label: str, cond: bool, detail: str = "") -> None:
    global FAILS
    mark = "PASS" if cond else "FAIL"
    print(f"[{mark}] {label}" + (f" ({detail})" if detail else ""))
    if not cond:
        FAILS += 1


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


async def test_r1_r2_asgi(env: dict) -> None:
    fake_tok = env["fake_mcp_token"]
    http_logs: list[str] = []

    with (
        mock.patch.object(mcp_server, "MCP_TOKEN", fake_tok),
        mock.patch.object(mcp_server, "STATELESS_HTTP", True),
        mock.patch.object(mcp_server.mcp, "_session_manager", None),
    ):
        base_app = mcp_server.build_app()
        inner = mcp_server.mcp.streamable_http_app()
        if isinstance(base_app, mcp_server.MCPRequestObservabilityMiddleware):
            base_app._log_fn = http_logs.append

        async with inner.router.lifespan_context(inner):
            transport = httpx.ASGITransport(app=base_app)
            async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
                # 1. Unauthenticated GET /mcp MUST return 401 (BearerTokenMiddleware runs before StatelessGetGuardMiddleware)
                r_unauth = await client.get("/mcp", headers={"Accept": "text/event-stream"})
                check("R1: unauthenticated GET /mcp returns 401", r_unauth.status_code == 401, f"got {r_unauth.status_code}")

                # 2. Authenticated GET /mcp MUST return 405 with Allow: POST
                r_get = await client.get(
                    f"/{fake_tok}/mcp",
                    headers={"Accept": "text/event-stream"},
                )
                check(
                    "R1: authenticated GET /mcp returns 405 Allow: POST",
                    r_get.status_code == 405 and r_get.headers.get("allow") == "POST",
                    f"status={r_get.status_code} allow={r_get.headers.get('allow')}",
                )

                # 3. Authenticated POST /mcp initialize + stale mcp-session-id tools/list -> 200 OK
                post_headers = {
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                }
                r_init = await client.post(
                    f"/{fake_tok}/mcp",
                    headers=post_headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": {},
                            "clientInfo": {"name": "r1-test", "version": "1.0"},
                        },
                    },
                )
                check("R1: authenticated POST /mcp initialize returns 200", r_init.status_code == 200)

                stale_sid = "SECRET_STALE_SESSION_XYZ_987"
                r_list = await client.post(
                    f"/mcp?token={fake_tok}",
                    headers={**post_headers, "mcp-session-id": stale_sid, "mcp-protocol-version": "2025-03-26"},
                    json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                )
                check(
                    "R1: POST /mcp with stale mcp-session-id returns 200 in stateless mode",
                    r_list.status_code == 200 and '"tools"' in r_list.text,
                    f"status={r_list.status_code}",
                )

                # 4. Healthy GET /health returns 200 and is NOT logged by observability middleware
                before_health_len = len(http_logs)
                r_health = await client.get("/health")
                check("R1/R2: GET /health returns 200", r_health.status_code == 200)
                check(
                    "R2: healthy GET /health does not spam observability log",
                    len(http_logs) == before_health_len,
                    f"delta={len(http_logs) - before_health_len}",
                )

    joined_logs = "\n".join(http_logs)
    check(
        "R2: observability logs include [http], redacted token path, status codes & sid presence",
        "[http]" in joined_logs
        and "/<redacted>/mcp -> 405" in joined_logs
        and "/<redacted>/mcp -> 200" in joined_logs
        and "sid=present" in joined_logs
        and "proto=2025-03-26" in joined_logs,
        joined_logs,
    )
    check(
        "R2: observability logs NEVER contain raw MCP token or raw session id",
        fake_tok not in joined_logs and stale_sid not in joined_logs,
    )


def test_r3_graceful_sentinel(env: dict) -> None:
    rt_logs = env["runtime"] / "logs"
    rt_logs.mkdir(parents=True, exist_ok=True)
    port = _free_port()
    test_pid = 999901

    with (
        mock.patch.object(mcp_server, "MCP_TOKEN", ""),
        mock.patch.object(mcp_server, "STATELESS_HTTP", True),
        mock.patch.object(mcp_server.mcp, "_session_manager", None),
    ):
        app = mcp_server.build_app()
        uv_cfg = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_level="warning",
            access_log=False,
            timeout_graceful_shutdown=2,
        )
        uv_srv = uvicorn.Server(uv_cfg)
        events: list[str] = []

        t = threading.Thread(
            target=mcp_server.run_with_graceful_sentinel,
            args=(uv_srv,),
            kwargs={"logs_dir": rt_logs, "poll_interval": 0.05, "pid": test_pid, "log_fn": events.append},
            daemon=True,
        )
        t.start()

        # Wait for server to listen
        ready = False
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            if watchdog.http_health_alive(port, timeout=1.0):
                ready = True
                break
            time.sleep(0.1)
        check("R3: isolated uvicorn server started on ephemeral port", ready, f"port={port}")

        # Wrong PID sentinel MUST NOT shut down our server
        wrong_sentinel = mcp_server.graceful_stop_sentinel_path(pid=test_pid + 1, logs_dir=rt_logs)
        wrong_sentinel.write_text("", encoding="utf-8")
        time.sleep(0.2)
        check("R3: wrong-PID sentinel leaves server alive", not uv_srv.should_exit and watchdog.http_health_alive(port, timeout=1.0))
        wrong_sentinel.unlink(missing_ok=True)

        # Pid file created during run
        pid_file = rt_logs / "server.pid"
        check("R3: server.pid records active PID during run", pid_file.is_file() and pid_file.read_text(encoding="utf-8").strip() == str(test_pid))

        # Matching PID sentinel shuts uvicorn down cleanly
        right_sentinel = mcp_server.graceful_stop_sentinel_path(pid=test_pid, logs_dir=rt_logs)
        right_sentinel.write_text("", encoding="utf-8")
        t.join(timeout=8.0)
        check("R3: matching PID sentinel triggers clean exit", not t.is_alive() and bool(uv_srv.should_exit))
        check("R3: sentinel & server.pid cleaned up on exit", not right_sentinel.exists() and not pid_file.exists())
        check(
            "R3: graceful shutdown emits lifecycle log",
            any("[lifecycle] graceful shutdown requested via sentinel" in e for e in events),
            str(events),
        )


def test_r4_scripts_invariants() -> None:
    sh_path = ROOT / "start.sh"
    sh_bytes = sh_path.read_bytes()
    sh_text = sh_bytes.decode("utf-8")
    check("R4: start.sh uses pure LF line endings", b"\r" not in sh_bytes)

    stop_proc_start = sh_text.index("stop_processes() {")
    stop_all_start = sh_text.index("stop_all() {")
    stop_proc_body = sh_text[stop_proc_start:stop_all_start]
    stop_all_body = sh_text[stop_all_start : sh_text.index("probe_http() {")]

    check(
        "R4: start.sh stop_processes does NOT run tailscale teardown",
        "tailscale_manager.py" not in stop_proc_body and "--teardown" not in stop_proc_body,
    )
    check(
        "R4: start.sh stop_all runs tailscale_manager.py --teardown (only for --stop)",
        "--teardown" in stop_all_body and 'if [[ "$ACTION" == "stop" ]]; then\n  stop_all' in sh_text,
    )
    check(
        "R4: start.sh restart runs tailscale --apply BEFORE stop_processes",
        sh_text.index("tailscale_manager.py\" \"${APPLY_ARGS[@]}") < sh_text.rindex("stop_processes"),
    )

    ps1_text = (ROOT / "start.ps1").read_text(encoding="utf-8")
    check(
        "R4: start.ps1 defines Stop-ProcessesGracefully and never calls tailscale reset",
        "function Stop-ProcessesGracefully" in ps1_text and "funnel reset" not in ps1_text and "serve reset" not in ps1_text,
    )
    check(
        "R4: start.ps1 runs --apply preflight BEFORE Stop-ProcessesGracefully in START mode",
        ps1_text.index('"--apply"') < ps1_text.rindex("Stop-ProcessesGracefully -IncludeTunnel"),
    )
    check(
        "R4: start.ps1 skips redundant 2s sleep when tailscale_manager reports already_configured",
        "already_configured" in ps1_text and "if (-not $alreadyConfigured)" in ps1_text,
    )


def test_r5_watchdog_health() -> None:
    port = _free_port()

    class _HealthHandler(BaseHTTPRequestHandler):
        status_to_send = 200
        body_to_send = b'{"status":"ok"}'

        def do_GET(self):  # noqa: N802
            if self.path == "/health":
                self.send_response(self.status_to_send)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(self.body_to_send)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format, *args):  # noqa: A002
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", port), _HealthHandler)
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    try:
        check("R5: http_health_alive returns True on 200 ok", watchdog.http_health_alive(port, timeout=2.0))
        _HealthHandler.status_to_send = 500
        _HealthHandler.body_to_send = b'{"status":"error"}'
        check("R5: http_health_alive returns False on 500", not watchdog.http_health_alive(port, timeout=2.0))
    finally:
        srv.shutdown()
        srv.server_close()

    check("R5: http_health_alive returns False on closed port", not watchdog.http_health_alive(port, timeout=1.0))

    # Startup grace suppresses false restarts immediately after spawn
    streak, restart, reason = watchdog.evaluate_server_health(False, started_at=100.0, now=110.0, unhealthy_streak=4)
    check("R5: startup grace period resets streak and suppresses restart", streak == 0 and not restart and reason == "startup_grace")

    # Consecutive failures escalate until threshold, then healthy probe resets streak
    streak = 0
    for step in range(1, 6):
        streak, restart, reason = watchdog.evaluate_server_health(False, started_at=100.0, now=130.0 + step, unhealthy_streak=streak)
        if step < 6:
            assert not restart
    check("R5: streak 5 does not trigger early restart", streak == 5 and not restart)
    streak, restart, reason = watchdog.evaluate_server_health(False, started_at=100.0, now=140.0, unhealthy_streak=streak)
    check("R5: streak 6 triggers wedged_threshold_reached restart", streak == 6 and restart and reason == "wedged_threshold_reached")
    streak, restart, reason = watchdog.evaluate_server_health(True, started_at=100.0, now=145.0, unhealthy_streak=streak)
    check("R5: healthy probe resets streak to 0", streak == 0 and not restart and reason == "ok")


def test_r6_admin_and_readme(env: dict) -> None:
    readme_text = (ROOT / "README.md").read_text(encoding="utf-8")
    check(
        "R6: README avoids overclaiming automatic Muse session survival across restarts and documents restart_mcp",
        "without dropping your Muse session" not in readme_text and "INC-008" in readme_text and "restart_mcp" in readme_text,
    )

    adm_tok = env["fake_admin_token"]
    app = admin.build_app()
    client = TestClient(app)

    # Login to obtain session cookie + CSRF token
    r_login = client.post("/api/login", json={"token": adm_tok})
    check("R6: Admin sandbox login succeeds", r_login.status_code == 200, r_login.text)
    csrf = r_login.json().get("csrf_token", "")

    # 1. With no server PID running, restart_mcp returns 409 cleanly
    r_none = client.post("/api/control/restart_mcp", headers={"X-CSRF-Token": csrf})
    check("R6: POST /api/control/restart_mcp returns 409 when no live server PID", r_none.status_code == 409, r_none.text)

    # 2. With a mocked alive PID in logs/watchdog-state.json, restart_mcp dispatches graceful_stop_process
    rt_logs = env["runtime"] / "logs"
    rt_logs.mkdir(parents=True, exist_ok=True)
    (rt_logs / "watchdog-state.json").write_text(json.dumps({"server_pid": 43210}), encoding="utf-8")

    dispatched: list[int] = []
    done_ev = threading.Event()

    def _fake_graceful_stop(pid: int, **_kw):
        dispatched.append(int(pid))
        done_ev.set()

    with (
        mock.patch.object(admin.pos, "pid_exists", side_effect=lambda p: int(p) == 43210),
        mock.patch.object(admin.watchdog, "graceful_stop_process", side_effect=_fake_graceful_stop),
    ):
        r_ok = client.post("/api/control/restart_mcp", headers={"X-CSRF-Token": csrf})
        done_ev.wait(timeout=2.0)

    check(
        "R6: POST /api/control/restart_mcp returns 200 and dispatches graceful_stop_process",
        r_ok.status_code == 200 and r_ok.json().get("action") == "restart_mcp" and dispatched == [43210],
        f"status={r_ok.status_code} dispatched={dispatched}",
    )


def main() -> int:
    prod_before = snapshot_production_state(ROOT)
    try:
        with isolated_agent_sandbox() as env:
            asyncio.run(test_r1_r2_asgi(env))
            test_r3_graceful_sentinel(env)
            test_r4_scripts_invariants()
            test_r5_watchdog_health()
            test_r6_admin_and_readme(env)
    finally:
        clean, diffs = verify_zero_production_delta(ROOT, prod_before)
        check("R0: zero production delta after test suite", clean, ", ".join(diffs))

    print(f"\nRestart Resilience (M-INV) summary: FAILS={FAILS}")
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
