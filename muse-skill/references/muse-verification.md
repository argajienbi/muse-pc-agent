# Muse Verification Procedure

Use this manual checklist to verify real end-to-end integration after starting or restarting Muse PC Agent.

## Prerequisites
1. Confirm local server health (`GET http://127.0.0.1:8768/health`) and the Tailscale MCP endpoint (`https://<host-pc>.ts.net/mcp`).
2. Confirm Muse is connected once via the secure link: endpoint `https://<host-pc>.ts.net/mcp` with the token from `secret-token.txt` as the API key (`Authorization: Bearer <token>`).
3. If the server added new tools (`agent_bootstrap`, `prompt_list`, `prompt_get`), **refresh/re-sync** the MCP connection in Muse so Muse loads the updated tool schema.
4. Import or attach `muse-skill/SKILL.md` as your Muse skill instructions.
5. Use your MCP client's tool-call log / inspection view (or the Dashboard audit log) so you can inspect raw MCP tool invocations and JSON payloads.

## Verification Checklist
1. **Bootstrap Session Start**:
   - Prompt Muse: *"Start a PC Agent session, inspect our rules, memory, active OS, and saved prompts, then summarize without running any shell commands yet."*
   - Verify in the tool-call log: Muse calls `agent_bootstrap` first, receives JSON with `agent_rules`, `memory_context`, `runtime_environment`, `prompt_catalog`, and accurately names the detected `os_family` / `os_name`.
2. **Prompt Library Discovery**:
   - Save a test prompt in Dashboard **Prompts & Memory**, then ask Muse: *"Find my saved prompts and load the one about `<keyword>`."*
   - Verify in the tool-call log: Muse calls `prompt_list` and `prompt_get(prompt_id=...)` with the exact ID and quotes the exact prompt text.
3. **Memory Read & Write Persistence**:
   - Ask Muse: *"Read full memory, append a note `<safe test note>`, then verify it persisted."*
   - Verify in the tool-call log: Muse calls `memory_read`, `memory_write(append=True)`, and `memory_read` again; confirm the update also appears in Dashboard **Prompts & Memory** after clicking **Reload**.
4. **Cross-Platform Runtime Honesty**:
   - When connected to Linux, ask Muse whether `inspect_ui` or Windows UI Automation is available.
   - Verify Muse checks `runtime_environment` / `available_capability_domains` and clearly states Linux limitations instead of assuming Windows.
