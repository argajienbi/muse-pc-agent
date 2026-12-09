r"""Verification suite for Fase 3 Productivity features (F-301 .. F-310).

Default mode (100% isolated inside temp sandbox — ZERO live runtime mutations):
    .\.venv\Scripts\python.exe -u tests/test_phase3.py

Optional live mode (WARNING: mutates live config, memory, prompts, tasks):
    .\.venv\Scripts\python.exe -u tests/test_phase3.py --live-mutate
"""

from __future__ import annotations

import asyncio
import http.cookiejar
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import security
import server as mcp_server
from mcp.server.fastmcp.exceptions import ToolError
from tests._isolated_harness import (
    extract_tool_text,
    isolated_agent_sandbox,
    snapshot_production_state,
    verify_zero_production_delta,
)
from tools import productivity

ADMIN_BASE = "http://127.0.0.1:8768"
MCP_BASE = "http://127.0.0.1:8767"


async def isolated_main() -> int:
    prod_before = snapshot_production_state(BASE_DIR)
    failures: list[str] = []

    def check(label: str, cond: bool, detail: str = ""):
        print(f"  {'PASS' if cond else 'FAIL'}  {label:38s} {detail}")
        if not cond:
            failures.append(f"{label}: {detail}")

    with isolated_agent_sandbox(prefix=".gpa_phase3_iso_") as env:
        rt = env["runtime"]
        ws = env["workspace"]
        test_edit = ws / "_phase3_edit.txt"

        async def call_mcp(name: str, args: dict) -> tuple[bool, str]:
            try:
                res = await mcp_server.mcp.call_tool(name, args)
                return False, extract_tool_text(res)
            except ToolError as exc:
                return True, str(exc)

        # F-310: edit_file + read_file line range
        test_edit.write_text("line1\nalpha\nline3\nline4\n", encoding="utf-8")
        err_e, txt_e = await call_mcp("edit_file", {"path": str(test_edit), "old_text": "alpha", "new_text": "beta"})
        check("F-310 edit_file partial patch", not err_e and "beta" in test_edit.read_text(encoding="utf-8"), txt_e[:60])

        err_r, txt_r = await call_mcp("read_file", {"path": str(test_edit), "start_line": 2, "end_line": 3})
        check("F-310 read_file line range", not err_r and "2: beta" in txt_r and "3: line3" in txt_r)

        # F-305: start_job + get_job_output via isolated ProcessSupervisor
        job_args = {"command": "echo JOB_PHASE3_OK", "label": "test-p3"}
        if sys.platform == "win32":
            job_args["shell"] = "cmd"
        err_j, txt_j = await call_mcp("start_job", job_args)
        job_id = txt_j.split("started ")[1].split()[0] if "started " in txt_j else ""
        check("F-305 start_job non-blocking", not err_j and job_id.startswith("job_"), f"id={job_id}")
        jtxt = ""
        if job_id:
            await asyncio.to_thread(env["supervisor"].wait_job_sync, job_id, timeout=30.0)
            _, jtxt = await call_mcp("get_job_output", {"job_id": job_id})
        check("F-305 get_job_output completed", "JOB_PHASE3_OK" in jtxt, jtxt.splitlines()[0] if jtxt else "")

        # F-306: memory_write + memory_read
        err_mw, _ = await call_mcp("memory_write", {"content": "# Test Memory\nPhase 3 OK", "append": False})
        err_mr, mtxt = await call_mcp("memory_read", {})
        check("F-306 memory_read/write", not err_mw and not err_mr and "Phase 3 OK" in mtxt)

        # F-307: clipboard history record/read in isolated file
        productivity.record_clipboard_entry("phase3-clip-entry", source="isolated_test")
        err_ch, htxt = await call_mcp("clipboard_history", {"limit": 5})
        check("F-307 clipboard_history", not err_ch and "phase3-clip-entry" in htxt)

        # F-301 / F-303 atomic persistence checks in sandbox
        prompts_f = rt / "prompts.json"
        security._write_json_atomic(prompts_f, [{"id": "pr_1", "title": "Test", "text": "Hello"}])
        loaded_p = security._read_json_retry(prompts_f, [])
        check("F-301 prompts atomic storage", len(loaded_p) == 1 and loaded_p[0]["id"] == "pr_1")

    ok_delta, diffs = verify_zero_production_delta(BASE_DIR, prod_before)
    check("Zero production runtime delta", ok_delta, str(diffs))
    print(f"\n===PHASE 3 ISOLATED SUMMARY: Failures={len(failures)}===")
    return 1 if failures else 0


class AdminClient:
    def __init__(self, token: str):
        self.token = token
        self.cj = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cj))
        self.csrf = ""

    def req(self, method: str, path: str, body=None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if method != "GET" and self.csrf:
            headers["X-CSRF-Token"] = self.csrf
        r = urllib.request.Request(ADMIN_BASE + path, data=data, headers=headers, method=method)
        try:
            with self.opener.open(r, timeout=10) as resp:
                raw = resp.read()
                ct = resp.headers.get("Content-Type", "")
                return resp.status, (json.loads(raw.decode("utf-8")) if "json" in ct else raw)
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace")

    def login(self):
        c, d = self.req("POST", "/api/login", {"token": self.token})
        assert c == 200, f"admin login failed: {c}"
        self.csrf = d["csrf_token"]


async def live_main() -> int:
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    mcp_token = (BASE_DIR / "secret-token.txt").read_text(encoding="utf-8-sig").strip()
    admin_token = (BASE_DIR / "admin-token.txt").read_text(encoding="utf-8-sig").strip()
    admin = AdminClient(admin_token)
    admin.login()
    failures: list[str] = []

    async with streamablehttp_client(f"{MCP_BASE}/{mcp_token}/mcp") as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = [t.name for t in (await session.list_tools()).tools]
            if len(tools) < 34:
                failures.append(f"Tool count {len(tools)} < 34")
    return 1 if failures else 0


if __name__ == "__main__":
    if "--live-mutate" in sys.argv[1:]:
        sys.exit(asyncio.run(live_main()))
    sys.exit(asyncio.run(isolated_main()))
