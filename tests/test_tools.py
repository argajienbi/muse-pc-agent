r"""Smoke-test core MCP tools cleanly in isolated mode by default (no GUI/notepad side effects).

Default mode (100% isolated inside temp sandbox):
    .\.venv\Scripts\python.exe -u tests/test_tools.py

Optional live mode (WARNING: mutates live workspace & desktop GUI):
    .\.venv\Scripts\python.exe -u tests/test_tools.py --live-mutate [http://127.0.0.1:8767/mcp]
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import server as mcp_server
from tests._isolated_harness import (
    extract_tool_text,
    isolated_agent_sandbox,
    snapshot_production_state,
    verify_zero_production_delta,
)


async def isolated_main() -> int:
    prod_before = snapshot_production_state(ROOT)
    failures: list[str] = []

    with isolated_agent_sandbox(prefix=".gpa_tools_iso_") as env:
        ws = env["workspace"]
        sample_file = ws / "_iso_test.txt"
        moved_file = ws / "_iso_test2.txt"
        tmpl_file = ws / "_iso_tmpl.txt"

        tools = await mcp_server.mcp.list_tools()
        names = [t.name for t in tools]
        print(f"isolated tools ({len(names)}): OK")

        checks = [
            ("get_system_info", {}),
            ("list_directory", {"path": str(ws), "recursive": False}),
            ("write_file", {"path": str(sample_file), "content": "hello-agent\nline2\n"}),
            ("read_file", {"path": str(sample_file)}),
            ("edit_file", {"path": str(sample_file), "old_text": "hello-agent", "new_text": "hello-isolated"}),
            ("write_template_file", {"path": str(tmpl_file), "template": "PORT={{GPA_LOCAL_PORT}}\n"}),
            ("search_files", {"query": "_iso_test", "root": str(ws)}),
            ("list_processes", {"name_filter": "python"}),
            ("run_command", {"command": "echo CMD_ISO_OK"}),
            ("move_path", {"source": str(sample_file), "destination": str(moved_file)}),
            ("delete_path", {"path": str(moved_file)}),
        ]

        print("\n--- isolated tool calls ---")
        for name, args in checks:
            if name not in names:
                failures.append(f"{name}: NOT REGISTERED")
                print(f"  {name:22s} MISSING")
                continue
            try:
                res = await mcp_server.mcp.call_tool(name, args)
                text = extract_tool_text(res)
                is_err = text.startswith("ERROR")
            except Exception as exc:
                failures.append(f"{name}: EXCEPTION {exc}")
                print(f"  {name:22s} EXCEPTION {exc}")
                continue
            snippet = text.replace("\n", " ")[:120]
            print(f"  {name:22s} {'ERR ' if is_err else 'OK  '}{snippet}")
            if is_err:
                failures.append(f"{name}: {snippet}")

    ok_delta, diffs = verify_zero_production_delta(ROOT, prod_before)
    if not ok_delta:
        failures.append(f"zero prod delta violated: {diffs}")

    print("\n===SUMMARY===")
    print(f"Tested: {len(checks)}  Failures: {len(failures)}")
    for f in failures:
        print("  FAIL:", f)
    print("=============")
    return 1 if failures else 0


async def live_main(url: str) -> int:
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    failures = []
    async with streamablehttp_client(url) as (read, write, _):
        async with ClientSession(read, write) as session:
            init = await session.initialize()
            print("server:", init.serverInfo.name, init.serverInfo.version)

            tools = await session.list_tools()
            names = [t.name for t in tools.tools]
            print(f"tools ({len(names)}):", ", ".join(names))

            async def call(name, args):
                res = await session.call_tool(name, args)
                err = res.isError
                text = " | ".join(
                    c.text for c in res.content if getattr(c, "type", "") == "text"
                )
                imgs = [c for c in res.content if getattr(c, "type", "") == "image"]
                return err, text, len(imgs)

            checks = [
                ("get_system_info", {}),
                ("list_directory", {"path": str(ROOT), "recursive": True}),
                ("read_file", {"path": str(ROOT / "server.py"), "max_bytes": 400}),
                ("write_file", {"path": str(ROOT / "logs" / "_test.txt"), "content": "hello-agent"}),
                ("read_file", {"path": str(ROOT / "logs" / "_test.txt")}),
                ("search_files", {"query": "server.py", "root": str(ROOT)}),
                ("run_command", {"command": "Write-Output 'PS_OK'; $PSVersionTable.PSVersion.ToString()"}),
                ("run_command", {"command": "echo CMD_OK", "shell": "cmd"}),
                ("list_processes", {"name_filter": "python"}),
                ("get_screen_info", {}),
                ("take_screenshot", {}),
                ("list_windows", {}),
                ("clipboard", {"action": "get"}),
                ("clipboard", {"action": "set", "text": "muse-agent-test"}),
                ("mouse_move", {"x": 400, "y": 300}),
                ("mouse_scroll", {"clicks": 1}),
                ("press_key", {"key": "f5"}),
                ("move_path", {"source": str(ROOT / "logs" / "_test.txt"), "destination": str(ROOT / "logs" / "_test2.txt")}),
                ("delete_path", {"path": str(ROOT / "logs" / "_test2.txt")}),
                ("open_application", {"target": "notepad.exe"}),
            ]

            for name, args in checks:
                if name not in names:
                    failures.append(f"{name}: NOT REGISTERED")
                    continue
                try:
                    err, text, nimg = await call(name, args)
                except Exception as exc:
                    failures.append(f"{name}: EXCEPTION {exc}")
                    continue
                if err:
                    failures.append(f"{name}: isError -> {text[:150]}")

    return 1 if failures else 0


if __name__ == "__main__":
    if "--live-mutate" in sys.argv[1:]:
        args = [a for a in sys.argv[1:] if a != "--live-mutate"]
        target_url = args[0] if args else "http://127.0.0.1:8767/mcp"
        sys.exit(asyncio.run(live_main(target_url)))
    sys.exit(asyncio.run(isolated_main()))
