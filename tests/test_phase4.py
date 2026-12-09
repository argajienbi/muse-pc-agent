r"""Verification suite for Fase 4 Smart Agent features (F-401 .. F-410).

Default mode (100% isolated inside temp sandbox — ZERO GUI/prevent_sleep/live mutations):
    .\.venv\Scripts\python.exe -u tests/test_phase4.py

Optional live mode (WARNING: mutates live config, templates, jobs, and GUI):
    .\.venv\Scripts\python.exe -u tests/test_phase4.py --live-mutate
"""

from __future__ import annotations

import asyncio
import difflib
import http.cookiejar
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import capabilities
import security
import server as mcp_server
from mcp.server.fastmcp.exceptions import ToolError
from tests._isolated_harness import (
    extract_tool_text,
    isolated_agent_sandbox,
    snapshot_production_state,
    verify_zero_production_delta,
)

ADMIN_BASE = "http://127.0.0.1:8768"
MCP_BASE = "http://127.0.0.1:8767"


async def isolated_main() -> int:
    prod_before = snapshot_production_state(BASE_DIR)
    failures: list[str] = []

    def check(label: str, cond: bool, detail: str = ""):
        print(f"  {'PASS' if cond else 'FAIL'}  {label:38s} {detail}")
        if not cond:
            failures.append(f"{label}: {detail}")

    with isolated_agent_sandbox(prefix=".gpa_phase4_iso_") as env:
        rt = env["runtime"]
        ws = env["workspace"]
        diff_file = ws / "_phase4_diff.txt"

        async def call_mcp(name: str, args: dict) -> tuple[bool, str]:
            try:
                res = await mcp_server.mcp.call_tool(name, args)
                return False, extract_tool_text(res)
            except ToolError as exc:
                return True, str(exc)

        # F-401 & F-402: read_file consistency + edit_file + undo snapshot diff
        diff_file.write_text("alpha\nbeta\n", encoding="utf-8")
        _, r1 = await call_mcp("read_file", {"path": str(diff_file)})
        _, r2 = await call_mcp("read_file", {"path": str(diff_file)})
        check("F-401 read_file cache consistent", r1 == r2 and "alpha" in r1)

        err_ed, _ = await call_mcp("edit_file", {"path": str(diff_file), "old_text": "beta", "new_text": "gamma"})
        snaps = [s for s in security.list_undo() if Path(s["original_path"]) == diff_file.resolve()]
        diff_ok = False
        if snaps:
            old_bytes = (rt / "undo" / snaps[0]["id"] / "payload").read_text(encoding="utf-8").splitlines()
            new_bytes = diff_file.read_text(encoding="utf-8").splitlines()
            diff_txt = "\n".join(difflib.unified_diff(old_bytes, new_bytes, lineterm=""))
            diff_ok = "-beta" in diff_txt and "+gamma" in diff_txt
        check("F-402 edit_file + undo diff", not err_ed and diff_ok)

        # F-410: short sleep_seconds non-mutating tool
        err_sl, txt_sl = await call_mcp("sleep_seconds", {"seconds": 0.05})
        check("F-410 sleep_seconds", not err_sl and "slept" in txt_sl, txt_sl)

        # F-408: isolated templates atomic CRUD
        tpl_f = rt / "templates.json"
        security._write_json_atomic(tpl_f, [{"id": "tpl_1", "name": "Echo", "template": "echo OK"}])
        t_items = security._read_json_retry(tpl_f, [])
        check("F-408 templates atomic storage", len(t_items) == 1 and t_items[0]["id"] == "tpl_1")

        # Capability check (read-only)
        caps = capabilities.get_platform_capabilities()
        check("F-409 capability map valid", "uia" in caps and "screenshot" in caps, f"os={caps.get('os_family')}")

    ok_delta, diffs = verify_zero_production_delta(BASE_DIR, prod_before)
    check("Zero production runtime delta", ok_delta, str(diffs))
    print(f"\n===PHASE 4 ISOLATED SUMMARY: Failures={len(failures)}===")
    return 1 if failures else 0


async def live_main() -> int:
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    mcp_token = (BASE_DIR / "secret-token.txt").read_text(encoding="utf-8-sig").strip()
    failures: list[str] = []
    async with streamablehttp_client(f"{MCP_BASE}/{mcp_token}/mcp") as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = [t.name for t in (await session.list_tools()).tools]
            if len(tools) < 44:
                failures.append(f"Tool count {len(tools)} < 44")
    return 1 if failures else 0


if __name__ == "__main__":
    if "--live-mutate" in sys.argv[1:]:
        sys.exit(asyncio.run(live_main()))
    sys.exit(asyncio.run(isolated_main()))
