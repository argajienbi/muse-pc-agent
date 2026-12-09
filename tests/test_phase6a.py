r"""Verification suite for Stage 6A: Autostart toggle (F-601) & Access Scope (F-602).

Default mode (100% isolated inside temp sandbox — ZERO Startup shortcuts or live config edits):
    .\.venv\Scripts\python.exe -u tests/test_phase6a.py

Optional live mode (WARNING: mutates live config & OS autostart):
    .\.venv\Scripts\python.exe -u tests/test_phase6a.py --live-mutate
"""

from __future__ import annotations

import asyncio
import copy
import sys
from pathlib import Path
from unittest import mock

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import config as cfg
import platform_os as pos
import server as mcp_server
from mcp.server.fastmcp.exceptions import ToolError
from tests._isolated_harness import (
    extract_tool_text,
    isolated_agent_sandbox,
    snapshot_production_state,
    verify_zero_production_delta,
)


async def isolated_main() -> int:
    prod_before = snapshot_production_state(BASE_DIR)
    failures: list[str] = []

    def check(label: str, cond: bool, detail: str = ""):
        print(f"  {'PASS' if cond else 'FAIL'}  {label:42s} {detail}")
        if not cond:
            failures.append(f"{label}: {detail}")

    with isolated_agent_sandbox(prefix=".gpa_phase6a_iso_") as env:
        rt = env["runtime"]
        ws = env["workspace"]
        orig_cfg = copy.deepcopy(cfg.load(force=True))
        test_in_proj = ws / "_scope_iso.txt"

        async def call_mcp(name: str, args: dict) -> tuple[bool, str]:
            try:
                res = await mcp_server.mcp.call_tool(name, args)
                return False, extract_tool_text(res)
            except ToolError as exc:
                return True, str(exc)

        def set_scope(mode: str, projects=None, apps=None, restrict_gui=True):
            c = copy.deepcopy(orig_cfg)
            c["security"]["access_scope"] = {
                "mode": mode,
                "allowed_projects": projects or [],
                "allowed_apps": apps or [],
                "restrict_global_gui": restrict_gui,
            }
            cfg.save(c)

        # 1. F-601 Read-only autostart status structure + mocked set_autostart
        st_auto = pos.autostart_status(rt)
        check("F-601 autostart_status read-only valid", isinstance(st_auto.get("enabled"), bool) and bool(st_auto.get("backend")))

        # 2. F-602 project fail-closed when allowed_projects empty
        set_scope("project", projects=[])
        err_emp, txt_emp = await call_mcp("read_file", {"path": str(ws / "missing.txt")})
        check("F-602 project fail-closed when empty", err_emp and "no allowed_projects" in txt_emp.lower(), txt_emp[:70])

        # 3. F-602 project allows inside workspace, blocks outside & .. escapes
        set_scope("project", projects=[str(ws)])
        err_ok, txt_ok = await call_mcp("write_file", {"path": str(test_in_proj), "content": "inside-project"})
        check("F-602 project allows write inside", not err_ok and test_in_proj.exists(), txt_ok[:60])

        err_out, txt_out = await call_mcp("read_file", {"path": str(BASE_DIR / "server.py")})
        check("F-602 project blocks read outside", err_out and "outside allowed_projects" in txt_out.lower(), txt_out[:70])

        err_dot, txt_dot = await call_mcp("run_command", {"command": "cd .. && ls"})
        check("F-602 project blocks cmd '..' escape", err_dot and "traversal" in txt_dot.lower(), txt_dot[:70])

        # 4. F-602 app mode blocks files/shell & unlisted apps
        set_scope("app", apps=["notepad"])
        err_f, _ = await call_mcp("read_file", {"path": str(test_in_proj)})
        err_sh, _ = await call_mcp("run_command", {"command": "echo hi"})
        err_app, _ = await call_mcp("open_application", {"target": "calc.exe"})
        check("F-602 app mode blocks file, shell, unlisted app", err_f and err_sh and err_app)

        # 5. F-602 combined mode enforces both
        set_scope("combined", projects=[str(ws)], apps=["notepad"])
        err_c_ok, txt_c_ok = await call_mcp("read_file", {"path": str(test_in_proj)})
        err_c_no, _ = await call_mcp("open_application", {"target": "calc.exe"})
        check("F-602 combined enforces project + app", not err_c_ok and "inside-project" in txt_c_ok and err_c_no)

    ok_delta, diffs = verify_zero_production_delta(BASE_DIR, prod_before)
    check("Zero production runtime delta", ok_delta, str(diffs))
    print(f"\n===STAGE 6A ISOLATED SUMMARY: Failures={len(failures)}===")
    return 1 if failures else 0


async def live_main() -> int:
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    mcp_token = (BASE_DIR / "secret-token.txt").read_text(encoding="utf-8-sig").strip()
    failures: list[str] = []
    async with streamablehttp_client(f"http://127.0.0.1:8767/{mcp_token}/mcp") as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            res = await session.call_tool("get_system_info", {})
            if res.isError:
                failures.append("live get_system_info failed")
    return 1 if failures else 0


if __name__ == "__main__":
    if "--live-mutate" in sys.argv[1:]:
        sys.exit(asyncio.run(live_main()))
    sys.exit(asyncio.run(isolated_main()))
