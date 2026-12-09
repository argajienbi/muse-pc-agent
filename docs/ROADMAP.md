# Development Roadmap — Muse → PC Agent (Windows)

This document outlines the architecture principles, completed milestones (Phases 0–6), and optional future extensions for **Muse PC Agent**.

---

## 1. Architecture Principles

1. **Control > Flashiness** — Safety and observability come before raw capability.
2. **Never Public by Accident** — The Local Admin Dashboard (`admin.py`) **always** binds strictly to `127.0.0.1:8768`, never shares the MCP/tunnel port, and uses a separate token (`admin-token.txt`).
3. **Incremental & Reversible** — New tools live in modular files under `tools/` without rewriting the core server; every guardrail can be toggled via hot-reloaded `config.json`.
4. **Offline-First & Zero Frontend Build Step** — The dashboard uses Starlette + SSE (`sse-starlette`) + Vanilla HTML/CSS/JS + inline SVG (zero CDN, zero `npm`).
5. **Auditable & Verified** — Mutating actions are logged to `logs/actions.log` and covered by automated integration test suites under `tests/`.

---

## 2. Architecture Overview

```
Browser (localhost only)               Muse (MCP client)
   │ http://127.0.0.1:8768                  │ HTTPS (+ secret-token.txt)
   ▼                                        ▼
admin.py (Starlette + SSE)          Tailscale Funnel / Serve → 127.0.0.1:8767
   │ (admin-token.txt + CSRF/TOTP)          ▼
   └──────────► config.json ◄──────── server.py (PolicyFastMCP, 54+ tools)
            (single source)                 │ + tools/* + External MCP Hub
                     ▲                      ▼
                     └─── watchdog.py ◄─────┘
                 (supervises server + admin + cron)
```

---

## 3. Completed Milestones

### Phase 0 — Foundation & Hardening ✅
- `config.py` + `config.example.json` (mtime-cached, thread-safe, atomic writes, port-collision guard).
- `admin.py` local dashboard scaffold (`127.0.0.1:8768`) + separate `admin-token.txt` with user-only ACL.
- `watchdog.py` & `start.ps1` integration (`config.json` as single source of truth, `CREATE_NO_WINDOW` everywhere).
- Constant-time token verification (`hmac.compare_digest`) & shell-injection removal in `open_application`.

### Phase 1 — Core Local Dashboard ✅
- Offline-first `web/` UI (`index.html`, `style.css`, `app.js`).
- SSE real-time status, resource sparklines (Win32 CPU/RAM/Disk), and live audit log stream (`/api/events`).
- Single-page Settings editor with *Restart Required* detection, CSRF protection, Audit Log filter + JSON/CSV export, and Start/Stop/Restart controls.

### Phase 2 — Security & Control Engine ✅
- `security.py` + `PolicyFastMCP`: per-tool policy (`allow` / `ask` / `deny`, dynamically hidden from `list_tools`).
- Canonical path allowlist/denylist + permanent protection for `secret-token.txt`, `admin-token.txt`, `admin-totp.txt`.
- Command regex denylist + automatic stdout/stderr secret redaction (`[REDACTED]`).
- Cross-process **Approval Workflow** (`approvals/pending.json` + live SSE badge + auto-deny timeout).
- Sliding-window rate limiter (`per_minute` / `per_hour` / `per_day`).
- **Undo Stack** (`undo/`) with 1-click restore, optional RFC 6238 **TOTP 2FA**, and **Emergency Kill**.

### Phase 3 — Productivity Suite ✅
- Modular `tools/`: `edit_file`, `read_image`, `read_file` line ranges, Background Job Manager (`start_job`, `get_job_output`, `list_jobs`, `stop_job`), `notify_user` (Windows Toast / ntfy), persistent `memory.md` (`memory_read`/`memory_write`), and `clipboard_history`/`clipboard_image`.
- Watchdog auto-cleanup for `shots/`, automatic log rotation, and local scheduled tasks (`tasks.json`).
- Dashboard tabs for Screenshot Gallery, Jobs & Command Rerun, Prompt Library (`prompts.json`), Memory editor, and Markdown session export.

### Phase 4 — Smart Agent Extensions ✅
- `take_screenshot` upgrade: multi-monitor, window capture, region crop, coordinate grid overlay (`grid=True`), JPEG compression & resize.
- **Windows UI Automation** (`tools/uia.py`: `inspect_ui`, `click_element` via native .NET `UIAutomationClient`).
- Smart Wait & Window Management (`tools/window_ext.py`: `wait_for_window`, `sleep_seconds`, `resize_move_window`, `set_window_state`).
- Power & System control (`tools/power_sys.py`: `prevent_sleep`, `get_battery_info`, `set_volume`, `lock_screen`).
- `read_file` mtime/size cache, Undo Unified Diff Viewer, daily tool usage statistics, and parameterized command templates.

### Phase 5 — Integrations & Extensions ✅
- **Browser Automation** (`tools/browser.py` via Playwright: `browser_open`, `browser_click`, `browser_type`, `browser_read`, `browser_screenshot`, `browser_close`; `file://` blocked).
- **Private Tailscale Mode** (`tunnel.expose = "private"` using `tailscale serve`).
- **Git-Aware Tools** (`tools/git_tools.py`: `git_status`, `git_diff`, `git_branch`, `git_commit`).
- **MCP Resources** (`pc://system/summary`, `pc://memory`, `pc://logs/recent`) & **MCP Prompts** (`daily_health_check`, `safe_workspace_cleanup`).

### Phase 6 — Flexible Access Scope, Multi-App MCP Hub & Open-Source Release ✅
- **Windows Autostart ON/OFF** toggle directly in the Dashboard (`/api/autostart`).
- **Access Scope Engine** (`full` / `project` / `app` / `combined`) with fail-closed enforcement, shell path-escape protection, and open-app auto-detection (`/api/apps/open`).
- **External MCP Hub** (`tools/mcp_bridge.py` + `mcp_servers.json` supporting `stdio`, `http`, and `sse` servers).
- Full open-source sanitization, 1-click `setup.ps1`, MIT `LICENSE`, `SECURITY.md`, and public `v1.0.0` release.

---

## 4. Optional Future Ideas (Community / Nice-to-Have)
- Multi-profile configuration presets
- Signed inbound webhooks
- Push-to-talk voice input
- Home Assistant integration
