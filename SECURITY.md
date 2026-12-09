# Security Guide

**Muse PC Agent** grants an AI assistant powerful control over your Windows PC (shell commands, file edits, GUI automation, browser control). Follow these rules to keep your machine safe:

## Core Protections Built In
1. **Separate Tokens**:
   - `secret-token.txt` protects the MCP endpoint (`/<TOKEN>/mcp`, `?token=`, or `Authorization: Bearer`).
   - `admin-token.txt` protects the Local Admin Dashboard (`http://127.0.0.1:8768`).
   - Both files are created with user-only Windows ACLs and are permanently blocked from all agent file tools.
2. **Local-Only Admin Dashboard**:
   - `admin.py` **always** binds strictly to `127.0.0.1` and refuses to share the MCP/tunnel port. Never expose port `8768` to the internet.
   - Protected by `HttpOnly; SameSite=Strict` signed JWT cookies, CSRF token enforcement (`X-CSRF-Token`), login rate limiting, and optional **TOTP 2FA**.
3. **Access Scope & Per-Tool Policies**:
   - Use **Access Scope** (`Project Folders Only`, `Apps Only`, or `Project + Apps`) in the Dashboard to restrict the agent strictly to specific folders or apps.
   - Set high-risk tools (`delete_path`, `run_command`, `kill_process`) to **`ask`** so they pause and wait for your approval in the Dashboard.
4. **Undo Stack & Emergency Kill**:
   - Pre-mutation snapshots (`undo/`) let you inspect diffs and restore overwritten/deleted files with 1 click.
   - The red **Emergency Kill** button immediately rotates `secret-token.txt`, shuts down Tailscale Funnel/Serve, and stops all agent processes.

## Best Practices
- **Never share or screenshot** your full MCP URL (it contains your secret token).
- Stop the tunnel (`start.ps1 -Stop`) whenever you are not actively using the agent.
- Use `tunnel.expose = "private"` (`tailscale serve`) if you only connect from devices on your own Tailscale tailnet.
- Review `logs/actions.log` (or the **Audit Log** tab) periodically.

## Network Security: DNS Rebinding & Egress Proxy (Phase 1)

Outbound browser and Node HTTP connections are routed through a **local
in-process egress proxy** (`tools/egress_proxy.py`) that closes the DNS
rebinding TOCTOU:

- The proxy resolves DNS, validates **every** resolved address against the
  private-address policy, pins one public IP, and connects only to that pinned
  IP (never re-resolving the hostname at connect time).
- TLS is not intercepted: HTTPS/WSS uses CONNECT tunneling so end-to-end
  certificate validation is preserved.
- The proxy fails closed: DNS failure, any private/blocked record, or proxy
  unavailability rejects the connection (no direct-network fallback).
- Chromium is launched through the proxy (`proxy=`); Node HTTP preflight
  fetches (`context.request`) are routed through the same proxy.
- Loopback self-access to `127.0.0.1:8768` (Dashboard) and
  `127.0.0.1:8767` (MCP health) remains direct and is guarded by the exact
  origin allowlist + authentication gate in `evaluate_url`. Chromium bypasses
  its proxy for loopback; the proxy also blocks loopback as defense in depth.

See `docs/DECISION-LOG.md` (`ADR-001`) for the full design, trade-offs, and test
strategy (`DNS-001`..`DNS-022`).
