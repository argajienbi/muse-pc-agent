r"""Verification suite for Fase 5 Integration features (F-501, F-503, F-507).

Default mode (100% isolated inside temp sandbox — ZERO live Chromium or endpoint calls):
    .\.venv\Scripts\python.exe -u tests/test_phase5.py

Optional live mode (WARNING: runs against live server & launches Chromium):
    .\.venv\Scripts\python.exe -u tests/test_phase5.py --live-mutate
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import server as mcp_server
from mcp.server.fastmcp.exceptions import ToolError
from tests._isolated_harness import (
    extract_tool_text,
    isolated_agent_sandbox,
    snapshot_production_state,
    verify_zero_production_delta,
)
from tools import browser as tools_browser


async def isolated_main() -> int:
    prod_before = snapshot_production_state(BASE_DIR)
    failures: list[str] = []

    def check(label: str, cond: bool, detail: str = ""):
        print(f"  {'PASS' if cond else 'FAIL'}  {label:38s} {detail}")
        if not cond:
            failures.append(f"{label}: {detail}")

    with isolated_agent_sandbox(prefix=".gpa_phase5_iso_") as env:
        rt = env["runtime"]

        # F-501: SSRF URL policy check (no browser launch)
        v_file = tools_browser.evaluate_url((rt / "secret-token.txt").as_uri())
        check("F-501 evaluate_url blocks file://", not v_file.allowed, v_file.reason[:70])
        v_loop = tools_browser.evaluate_url("http://127.0.0.1:9999/")
        check("F-501 evaluate_url blocks unlisted loopback", not v_loop.allowed, v_loop.reason[:70])

        try:
            res_bo = await mcp_server.mcp.call_tool("browser_open", {"url": (rt / "secret-token.txt").as_uri()})
            txt_bo = extract_tool_text(res_bo)
            err_bo = txt_bo.startswith("ERROR") or "not allowed" in txt_bo.lower()
        except ToolError as exc:
            txt_bo = str(exc)
            err_bo = True
        check("F-501 MCP browser_open blocks file://", err_bo, txt_bo[:70])

        # F-507: MCP Resources & Prompts in isolated sandbox
        resources = await mcp_server.mcp.list_resources()
        uris = [str(r.uri) for r in resources]
        check(
            "F-507 list_resources (3 pc:// URIs)",
            all(u in uris for u in ("pc://system/summary", "pc://memory", "pc://logs/recent")),
            f"uris={uris}",
        )
        res_sys = mcp_server.resource_system_summary()
        check("F-507 resource_system_summary", "hostname:" in res_sys.lower(), res_sys.splitlines()[0][:70])

        prompts = await mcp_server.mcp.list_prompts()
        pnames = [p.name for p in prompts]
        check(
            "F-507 list_prompts",
            "daily_health_check" in pnames and "safe_workspace_cleanup" in pnames,
            f"prompts={pnames}",
        )
        gp_text = mcp_server.daily_health_check()
        check("F-507 daily_health_check prompt", "get_system_info" in gp_text)

    ok_delta, diffs = verify_zero_production_delta(BASE_DIR, prod_before)
    check("Zero production runtime delta", ok_delta, str(diffs))
    print(f"\n===PHASE 5 ISOLATED SUMMARY: Failures={len(failures)}===")
    return 1 if failures else 0


async def live_main() -> int:
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    mcp_token = (BASE_DIR / "secret-token.txt").read_text(encoding="utf-8-sig").strip()
    failures: list[str] = []
    async with streamablehttp_client(f"http://127.0.0.1:8767/{mcp_token}/mcp") as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = [t.name for t in (await session.list_tools()).tools]
            if len(tools) < 54:
                failures.append(f"Tool count {len(tools)} < 54")
    return 1 if failures else 0


if __name__ == "__main__":
    if "--live-mutate" in sys.argv[1:]:
        sys.exit(asyncio.run(live_main()))
    sys.exit(asyncio.run(isolated_main()))
