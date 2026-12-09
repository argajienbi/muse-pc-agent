r"""Phase 7 verification suite (Tahap 7A/7B/7C): Profiles, Agentic Brain & Obsidian Vault.

Default mode (100% isolated inside temp sandbox — ZERO live config/AGENT_RULES/vault writes):
    .\.venv\Scripts\python.exe -u tests/test_phase7.py

Optional live mode (WARNING: mutates live config & AGENT_RULES.md):
    .\.venv\Scripts\python.exe -u tests/test_phase7.py --live-mutate
"""

from __future__ import annotations

import asyncio
import copy
import json
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import agent_brain
import config as cfg
import profiles as profiles_mod
import security
import server as mcp_server
from tests._isolated_harness import (
    extract_tool_text,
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


async def isolated_main() -> int:
    global FAILS
    FAILS = 0
    prod_before = snapshot_production_state(ROOT)

    with isolated_agent_sandbox(prefix=".gpa_phase7_iso_") as env:
        vault_dir = env["vault"]

        # 1. Version & Profile sanity
        ver = cfg.get_app_version()
        check("App VERSION non-empty", bool(ver and ver[0].isdigit()), f"version={ver}")
        check("install.ps1 & install.sh exist", (ROOT / "install.ps1").is_file() and (ROOT / "install.sh").is_file())
        builtin_ids = {p["id"] for p in profiles_mod.list_profiles()["profiles"]}
        check("Built-in security profiles present", {"safe_coding", "read_only", "full_control"}.issubset(builtin_ids))

        # Apply read_only and verify restricted Access Scope is preserved (P0-03)
        profiles_mod.apply_profile("read_only")
        ro_cfg = cfg.load(force=True)
        check(
            "apply_profile('read_only') preserves project scope & denies writes",
            ro_cfg["security"]["access_scope"]["mode"] == "project"
            and security.effective_policy("write_file") == "deny",
        )

        # Apply safe_coding and verify AGENT_RULES.md sync
        profiles_mod.apply_profile("safe_coding")
        synced_rules = agent_brain.load_rules()
        check(
            "apply_profile('safe_coding') syncs AGENT_RULES.md",
            synced_rules["persona"] == "coding" and "Senior Software Engineer" in synced_rules["content"],
        )

        # 2. Agentic Brain presets
        presets = {p["id"] for p in agent_brain.list_presets()}
        check("Agent Brain has 4 persona presets", presets == {"coding", "assistant", "obsidian", "custom"})
        res_obs = agent_brain.apply_persona_preset("obsidian")
        check("Apply obsidian persona", res_obs["persona"] == "obsidian" and "obsidian_list" in res_obs["content"])
        res_cust = agent_brain.save_rules("# Custom Agent Rule\nVerify twice before edits.\n", persona="custom")
        check("Save custom AGENT_RULES.md", res_cust["persona"] == "custom" and "Verify twice" in res_cust["content"])

        # 3. Obsidian Vault unit + guardrail checks inside sandbox vault
        c_full = copy.deepcopy(cfg.load(force=True))
        c_full["security"]["default_policy"] = "allow"
        c_full["security"]["require_approval"] = False
        c_full["security"]["tool_policy"] = {}
        c_full["features"]["obsidian_vault_dir"] = str(vault_dir)
        cfg.save(c_full)

        w1 = extract_tool_text(await mcp_server.mcp.call_tool("obsidian_write", {"note_path": "Projects/alpha", "content": "# Alpha\nInitial line.", "mode": "create"}))
        check("obsidian_write create appends .md", w1.startswith("OK:") and (vault_dir / "Projects" / "alpha.md").is_file(), w1)

        w2 = extract_tool_text(await mcp_server.mcp.call_tool("obsidian_write", {"note_path": "Projects/alpha.md", "content": "Dup", "mode": "create"}))
        check("obsidian_write mode=create rejects existing", w2.startswith("ERROR:"), w2)

        w3 = extract_tool_text(await mcp_server.mcp.call_tool("obsidian_write", {"note_path": "Projects/alpha.md", "content": "## Second Section\nAdded note.", "mode": "append"}))
        check("obsidian_write mode=append succeeds", w3.startswith("OK:"), w3)

        r1 = extract_tool_text(await mcp_server.mcp.call_tool("obsidian_read", {"note_path": "Projects/alpha"}))
        check("obsidian_read resolves without .md", "# Projects/alpha.md" in r1 and "Added note." in r1)

        s1 = extract_tool_text(await mcp_server.mcp.call_tool("obsidian_search", {"query": "Added note"}))
        check("obsidian_search finds content", "Projects/alpha.md:" in s1, s1)

        l1 = extract_tool_text(await mcp_server.mcp.call_tool("obsidian_list", {}))
        check("obsidian_list lists note", "Projects/alpha.md" in l1, l1)

        for bad_name, bad_arg in (
            ("dotdot", "../secret-token.txt"),
            ("abs_unix", "/etc/passwd.md"),
            ("protected_obsidian", ".obsidian/workspace.md"),
            ("non_markdown", "payload.ps1"),
        ):
            out = extract_tool_text(await mcp_server.mcp.call_tool("obsidian_write", {"note_path": bad_arg, "content": "blocked"}))
            check(f"obsidian_write blocks {bad_name}", out.startswith("ERROR:"), out)

    ok_delta, diffs = verify_zero_production_delta(ROOT, prod_before)
    check("Zero production runtime delta", ok_delta, str(diffs))
    print(f"\nPhase 7 isolated checks finished: FAILS={FAILS}")
    return 1 if FAILS else 0


async def live_main() -> int:
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    token = (ROOT / "secret-token.txt").read_text(encoding="utf-8").strip()
    url = f"http://127.0.0.1:{int(cfg.get('server.port', 8767))}/mcp?token={token}"
    async with streamablehttp_client(url, timeout=15) as (read_stream, write_stream, _):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            tools = (await session.list_tools()).tools
            check("Live MCP tool count >= 58", len(tools) >= 58, f"count={len(tools)}")
    return 1 if FAILS else 0


if __name__ == "__main__":
    if "--live-mutate" in sys.argv[1:]:
        raise SystemExit(asyncio.run(live_main()))
    raise SystemExit(asyncio.run(isolated_main()))
