r"""Verification suite for Stage 6B: Multi-App External MCP Hub (F-603).

Default mode (100% isolated inside temp sandbox — ZERO changes to live mcp_servers.json):
    .\.venv\Scripts\python.exe -u tests/test_phase6b.py

Optional live mode (WARNING: mutates live mcp_servers.json):
    .\.venv\Scripts\python.exe -u tests/test_phase6b.py --live-mutate
"""

from __future__ import annotations

import asyncio
import copy
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import config as cfg
import security
import tool_registry as tr
from tests._isolated_harness import (
    isolated_agent_sandbox,
    snapshot_production_state,
    verify_zero_production_delta,
)
from tools import mcp_bridge


async def isolated_main() -> int:
    prod_before = snapshot_production_state(BASE_DIR)
    failures: list[str] = []

    def check(label: str, cond: bool, detail: str = ""):
        print(f"  {'PASS' if cond else 'FAIL'}  {label:42s} {detail}")
        if not cond:
            failures.append(f"{label}: {detail}")

    with isolated_agent_sandbox(prefix=".gpa_phase6b_iso_") as env:
        rt = env["runtime"]
        srv_id = "demo_ext_iso"
        try:
            # 1. Save enabled server entry in isolated mcp_servers.json & register external tool
            mcp_bridge.save_servers([{"id": srv_id, "name": "Demo", "transport": "stdio", "enabled": True}])
            count = tr.ToolRegistry.register_external_tools(
                srv_id,
                [{"name": "ping_ext", "description": "demo external ping"}],
                enabled=True,
                server_config={"id": srv_id, "transport": "stdio"},
            )
            parsed = mcp_bridge.parse_external_tool_name(f"{srv_id}__ping_ext")
            check("F-603 external tool registered & parsed", count == 1 and parsed == (srv_id, "ping_ext"), str(parsed))

            # 2. Default-deny governance (even with default_policy=allow)
            pol_def = security.effective_policy(f"{srv_id}__ping_ext")
            check("F-603 external tool default-deny", pol_def == "deny", f"got={pol_def}")

            # 3. Explicit allow override permits dispatch policy
            c_over = copy.deepcopy(cfg.load(force=True))
            c_over["security"]["tool_policy"][f"{srv_id}__ping_ext"] = "allow"
            cfg.save(c_over)
            pol_allow = security.effective_policy(f"{srv_id}__ping_ext")
            check("F-603 explicit allow enables external tool", pol_allow == "allow", f"got={pol_allow}")

            # 4. Disabling server in isolated mcp_servers.json blocks parse_external_tool_name
            mcp_bridge.save_servers([{"id": srv_id, "name": "Demo", "transport": "stdio", "enabled": False}])
            loaded = mcp_bridge.load_servers()
            parsed_disabled = mcp_bridge.parse_external_tool_name(f"{srv_id}__ping_ext")
            check(
                "F-603 disabled external server rejects dispatch parsing",
                len(loaded) == 1 and parsed_disabled is None and (rt / "mcp_servers.json").is_file(),
            )
        finally:
            tr.ToolRegistry.unregister_external_server(srv_id)

    ok_delta, diffs = verify_zero_production_delta(BASE_DIR, prod_before)
    check("Zero production runtime delta", ok_delta, str(diffs))
    print(f"\n===STAGE 6B ISOLATED SUMMARY: Failures={len(failures)}===")
    return 1 if failures else 0


async def live_main() -> int:
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    mcp_token = (BASE_DIR / "secret-token.txt").read_text(encoding="utf-8-sig").strip()
    async with streamablehttp_client(f"http://127.0.0.1:8767/{mcp_token}/mcp") as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            names = [t.name for t in (await session.list_tools()).tools]
            return 0 if names else 1


if __name__ == "__main__":
    if "--live-mutate" in sys.argv[1:]:
        sys.exit(asyncio.run(live_main()))
    sys.exit(asyncio.run(isolated_main()))
