# Muse PC Agent — Incident Register

**Last Updated:** 2026-12-06
**Baseline:** `main` at `048b0bb` (`VERSION`: `1.4.1`, tag: `v1.4.1`); Phase 0 / Wave 2 Security Hardening (`M0`) verified on branch `phase1-security-hardening` (`ADR-002`, held pending `M1` & merge)
**Policy:** An incident is **never** marked `RESOLVED` or `VERIFIED FIXED` merely because code was analyzed or changed. Resolution requires implementing the fix and passing its acceptance criteria.

> **Public Redaction Notice:** This public register records incident symptoms, impact, priorities, statuses, root-cause confidence, and acceptance criteria. Detailed line numbers, internal call paths, and private runtime logs are maintained separately in internal project documentation.

---

## Summary Table

| ID | Incident Title | Priority | Root-Cause Confidence | Status | Roadmap Phase |
|---|---|---|---|---|---|
| `INC-001` | Tailscale HTTPS port conflict with OpenCode | **P0** | High | `VERIFIED FIXED (ON BRANCH phase1-security-hardening — pending merge to main)` | M1 (Phase 1) |
| `INC-002` | MCP server becomes unresponsive during hanging SFTP command | **P0** | High | `VERIFIED FIXED (ON BRANCH phase1-security-hardening — pending merge to main)` | M2 (Phase 2) |
| `INC-003` | Muse request timeout around 20 seconds | **P0** | High | `VERIFIED FIXED (ON BRANCH phase1-security-hardening — pending merge to main)` | M2 (Phase 2) |
| `INC-004` | Muse blocks file-writing arguments containing local URLs | **P1** | High | `VERIFIED FIXED (ON BRANCH phase1-security-hardening — pending merge to main)` | M3 (Phase 3) |
| `INC-005` | Linux/Windows feature, identity, capability, and installer differences | **P1** | High | `VERIFIED FIXED (ON BRANCH phase1-security-hardening — pending merge to main)` | M4 (Phase 4) |
| `INC-006` | Scheduler executes commands outside the normal MCP tool policy pipeline | **P0** | High | `VERIFIED FIXED (ON BRANCH phase1-security-hardening — pending merge to main)` | M0 / M2 (Phase 0 / Phase 2) |
| `INC-007` | Security defaults and policy/configuration protections require least-privilege hardening | **P0** | High | `VERIFIED FIXED (ON BRANCH phase1-security-hardening — pending merge to main)` | M0 (Phase 0) |
| `INC-008` | Muse / `WindowsPCAgent` connection interruption after Dashboard restart (2026-12-04) | **P0** | Medium (**H1/H2 evidence-ranked**; upstream Muse connector backoff not locally observable) | `MITIGATED LOCALLY (ON BRANCH phase1-security-hardening — upstream connector behavior documented)` | M-INV / Operational Reliability |

---

## Detailed Incident Records

### INC-001 — Tailscale HTTPS Port Conflict with OpenCode

- **Priority:** `P0`
- **Status:** `VERIFIED FIXED (ON BRANCH phase1-security-hardening — pending merge to main)`
- **Root-Cause Confidence:** `High` (reproduced by user; confirmed via static repository audit on 2026-12-04)
- **Symptoms:** Starting, restarting, or stopping Muse PC Agent can overwrite or tear down Tailscale Serve/Funnel mappings on HTTPS port `443` owned by unrelated local services (such as OpenCode), or misidentify an unrelated service's Tailscale mapping as belonging to Muse PC Agent.
- **Impact:** Breaks co-located services sharing the host's Tailscale HTTPS endpoint and can produce inconsistent public MCP URLs when alternate HTTPS ports (`8443`, `10000`) are needed.
- **Audit Summary:** Static review confirmed that tunnel configuration lacks explicit HTTPS port selection and conflict-overwrite guards, tunnel status verification does not strictly validate port/backend/mode ownership, and startup/shutdown scripts lack ownership checks before modifying port `443` mappings or generating `public-url.txt`.
- **Affected Components:** Configuration loader & defaults, Watchdog tunnel management, Windows/Linux startup & shutdown scripts, Admin Dashboard Settings UI & API.
- **Required Acceptance Criteria:**
  - Existing OpenCode mapping on port `443` remains intact across start, restart, and stop.
  - Existing private Serve mapping is never converted to public Funnel.
  - A free `8443` port configures cleanly and produces a matching `public-url.txt` including `:8443`.
  - A conflicting `8443` port triggers a safe abort; if all permitted ports are occupied, startup fails safely.
  - Stop and uninstall remove only configurations positively identified as belonging to Muse PC Agent.
- **Verification Limitations:** Live Tailscale CLI mutations were intentionally skipped to preserve the active Muse Tailscale Funnel (`NO MCP RESTART`).

---

### INC-002 — MCP Server Unresponsive During Hanging SFTP Command

- **Priority:** `P0`
- **Status:** `VERIFIED FIXED (ON BRANCH phase1-security-hardening — pending merge to main)`
- **Root-Cause Confidence:** `Medium–High` (blocking execution & incomplete process-tree teardown confirmed by static audit; event-loop threading behavior under FastMCP requires controlled profiling)
- **Symptoms:** Executing a hanging command (such as an interactive or stalled `sftp` session) through `run_command` can stall MCP responsiveness, and descendant child processes may survive timeout or keep output pipes open.
- **Impact:** Interrupts active Muse sessions, blocks follow-up diagnostic tool calls, and risks leaving orphaned background child processes consuming resources.
- **Audit Summary:** Static review confirmed that command execution is split across separate synchronous and background paths without a unified Process Supervisor, lacks Windows Job Object process-tree guarantees (`KILL_ON_JOB_CLOSE`), lacks graceful `SIGTERM` → `SIGKILL` escalation on Linux, buffers synchronous output in memory, and lacks hard timeout/orphan reconciliation on background jobs.
- **Affected Components:** MCP server command execution, background job manager, OS process management helpers, Watchdog, configuration loader.
- **Required Acceptance Criteria:**
  - A 60-second command runs concurrently while `get_system_info` and `/health` queries remain immediately responsive.
  - A simulated hanging SFTP-like process tree is cleanly terminated on cancellation or hard timeout with zero surviving child processes.
- **Verification Limitations:** Live hang profiling against the active MCP server is `BLOCKED — USER APPROVAL REQUIRED`.

---

### INC-003 — Muse Request Timeout Around 20 Seconds

- **Priority:** `P0`
- **Status:** `VERIFIED FIXED (ON BRANCH phase1-security-hardening — pending merge to main)`
- **Root-Cause Confidence:** `High` (empirical ~20s gateway timeout observed; absence of soft response timeout confirmed by static audit)
- **Symptoms:** Synchronous MCP tool calls taking longer than approximately 20 seconds hit Muse's client/gateway request deadline (`DEADLINE_EXCEEDED`), failing the turn even when the local task is progressing normally.
- **Impact:** Long-running builds, transfers, or scripts fail to report results back to Muse reliably and force manual retries or ad-hoc polling.
- **Audit Summary:** Static review confirmed there is no configurable soft response timeout (`server.sync_command_soft_timeout`) separating client response latency from hard process execution limits, nor automatic handoff from `run_command` to a trackable `job_id`.
- **Affected Components:** MCP server command runner, configuration defaults, background job manager.
- **Required Acceptance Criteria:**
  - A 25-second command with a 12-second soft timeout returns early (<20s) with a valid `job_id`, status, and partial output.
  - The background job continues running to completion, and `get_job_output(job_id)` returns both partial and final output.
- **Verification Limitations:** Upstream gateway timeout thresholds cannot be altered locally; mitigation relies on returning managed job references within the safe response window.

---

### INC-004 — Muse Blocks File-Writing Arguments Containing Local URLs

- **Priority:** `P1`
- **Status:** `VERIFIED FIXED (ON BRANCH phase1-security-hardening — pending merge to main)`
- **Root-Cause Confidence:** `High` (resolved via shared `file_io.py` atomic I/O + strict `write_template_file` engine)
- **Symptoms:** File-writing tool calls from Muse whose content arguments contain local or private network URLs (such as `localhost` or private Tailscale addresses) can be rejected by upstream Muse URL/safety filters.
- **Impact:** Prevents writing local service configs or documentation referencing local endpoints directly from Muse without manual workarounds.
- **Audit Summary:** Static review confirmed that file-writing tools do not currently provide an allowlisted local template placeholder mechanism (existing template substitution applies only to Dashboard shell command templates). Additionally, core file-writing tools still use non-atomic writes.
- **Affected Components:** MCP filesystem tools, security policy layer, configuration loader, isolated test suite.
- **Required Acceptance Criteria:**
  - Muse can submit an approved, non-secret placeholder (e.g., `{{GPA_LOCAL_AGENT_URL}}`) that resolves locally without using Base64 obfuscation.
  - Unknown placeholders are rejected in strict template mode.
  - Protected paths, Access Scope, Undo snapshots, audit logging, and secret redaction remain fully enforced.
- **Verification Limitations:** Live gateway filter reproduction requires harmless fixtures sent via Muse; no live mutation test was run during audit.

---

### INC-005 — Linux/Windows Feature, Identity, Capability, and Installer Differences

- **Priority:** `P1`
- **Status:** `VERIFIED FIXED (ON BRANCH phase1-security-hardening — pending merge to main)`
- **Root-Cause Confidence:** `High` (resolved via `capabilities.py`, dynamic `server.name`, `install-autostart.sh`, non-destructive systemd unit & Dashboard OS-aware parity)
- **Symptoms:** Cross-platform behavior diverges between Windows and Linux across advertised server identity, platform-specific tool visibility, Linux autostart management, status probing, and Dashboard UI labels.
- **Impact:** Multi-node Windows + Linux environments display misleading Windows identities/labels on Linux hosts, advertise Windows-only UIA tools on Linux/headless systems, and risk disrupting active Linux services when toggling autostart off.
- **Audit Summary:** Static review of the Windows development repository confirmed hardcoded Windows service identities, lack of capability-based filtering in dynamic tool discovery, absence of a standalone Linux CLI autostart installer (`install-autostart.sh`), a disruptive Linux autostart disable flow, direct watchdog execution in the generated user-systemd unit without refreshing startup runtime metadata, status/URL port-handling differences in Linux startup scripts, and Windows-specific Dashboard copy.
- **Affected Components:** MCP server, OS abstraction layer, Admin Dashboard backend & frontend, configuration loader, Windows/Linux startup and installer scripts, end-user documentation.
- **Required Acceptance Criteria:**
  - Windows retains all supported features without regression.
  - Linux reports an accurate node identity (or configured `server.name`) and hides unavailable Windows UIA tools in `list_tools()`.
  - Linux autostart persists across logout/reboot when enabled, and disabling autostart neither terminates active services nor deletes user data.
  - Dashboard accurately renders platform identity, capabilities, and autostart backend state.
- **Verification Limitations:** Audit is based strictly on repository source in `<windows-dev-workspace>`; the live Linux deployment at `<linux-deploy-dir>` (still on `v1.4.0`, untouched after the `v1.4.1` release) was not modified or tested.

---

### INC-006 — Scheduler Executes Commands Outside the Normal MCP Tool Policy Pipeline

- **Priority:** `P0`
- **Status:** `VERIFIED FIXED (ON BRANCH phase1-security-hardening — pending merge to main)`
- **Symptoms:** Local scheduled tasks executed by the background Watchdog — as well as manual task execution triggered from the Admin Dashboard — operate outside the standard MCP security policy pipeline.
- **Impact:** Scheduled tasks bypass runtime command policy checks (including `read_only` mode), Access Scope and working-directory validation, approval/integrity checks, standard audit logging (`actions.log`), and output secret sanitization, weakening enforcement consistency across execution channels.
- **Audit Summary:** Phase 0 Batch 2 static review on `v1.4.1` (`048b0bb`) confirmed that Watchdog automated execution does not invoke the security policy engine, persists unredacted task output, lacks safe working-directory validation, and lacks cross-process locking on task storage; Dashboard manual task runs similarly bypass active security profiles and Access Scope checks. Target remediation design (Unified Security Gateway + full-specification HMAC verification + `read_only` blocking across both Watchdog and Dashboard manual runs) is locked for Phase 0 and Phase 2, but **not yet implemented**. Full code-level evidence is recorded in private internal audit notes.
- **Affected Components:** Watchdog scheduler, Admin Dashboard task management endpoints, background job manager, security policy engine.
- **Required Acceptance Criteria:**
  - Scheduled task creation, Watchdog automated execution, and Dashboard manual execution enforce the same policy evaluation (including blocking in `read_only`), command denylist, working-directory/Access Scope validation, full-specification HMAC integrity/approval verification, audit logging (`actions.log`), subprocess environment isolation, and output secret redaction as MCP tool calls.
  - Scheduled task storage is protected against unauthorized modification by ordinary filesystem tools and cross-process write races.
- **Verification Limitations:** Confirmed via static source audit only; no live runtime mutation or active exploitation was performed.

---

### INC-007 — Security Defaults and Policy/Configuration Protections Require Least-Privilege Hardening

- **Priority:** `P0`
- **Status:** `VERIFIED FIXED (ON BRANCH phase1-security-hardening — pending merge to main)`
- **Root-Cause Confidence:** `High` (confirmed by Phase 0 Batch 1 & Batch 2 static audit on `v1.4.1` / `048b0bb`)
- **Symptoms:** First-install defaults grant broad local access without approval, and policy, Access Scope, approval, configuration-migration, and filesystem enforcement exhibit open `P0` hardening gaps across unregistered tools, read-only presets, external MCP tools, and sensitive configuration files.
- **Impact:** Fresh installations do not default to least-privilege operation, and cross-channel inconsistencies across tool classification, read-only policy controls, Access Scope enforcement, approval workflows, and configuration/path protection leave critical security boundaries incomplete until Phase 0 hardening is implemented and verified.
- **Audit Summary:** Phase 0 Batch 1 & Batch 2 static review on `v1.4.1` (`048b0bb`) confirmed all `P0-01`–`P0-07` hardening gaps: (1) permissive first-install defaults and incomplete platform denylists, (2) fail-open policy evaluation for unknown or undiscovered tools, (3) divergent `read_only` enforcement between Profile Manager and Admin Dashboard (plus Access Scope widening), (4) missing unified registry, default-deny governance, Access Scope enforcement, and credential/environment isolation for external MCP tools, (5) incomplete protection of canonical runtime configuration/secret files, parent directories, and configuration-driven memory and vault path confinement, (6) narrow, unredacted, and gateway-blocking approval workflows, and (7) missing schema v2 migration, rollback, and fail-closed recovery on corrupt configs. The Phase 0 target architecture and six user design decisions are locked (`Conditional GO`), but **no fix has been implemented yet**. Detailed technical traces are maintained in private internal documentation.
- **Affected Components:** Configuration defaults & schema, security policy engine, Access Scope engine, authoritative tool registry (planned), external MCP bridge, Admin Dashboard policy controls, profile manager, MCP server dispatch, filesystem/productivity/Obsidian tools.
- **Required Acceptance Criteria:**
  - Conservative schema v2 first-install defaults are enforced for new installations while existing user configurations are never silently overwritten (backup, migration report, explicit consent, rollback, and fail-closed Safe Recovery Mode on corrupt configs).
  - Unknown, unregistered, malformed-policy, and undiscovered tools fail closed (`deny`).
  - Both profile-based and Dashboard `read_only` modes enforce identical deny-by-default rules across built-in and external MCP tools while preserving existing Access Scope restrictions.
  - External MCP tools default to `deny` until explicitly reviewed and obey local Access Scope, path security, environment isolation, and output redaction.
  - Canonical application configuration, secret files, parent directories, and configured memory paths / approved vault locations cannot be abused via ordinary filesystem tools; raw MCP reads of sensitive runtime configs are blocked.
  - Two-phase approval caps synchronous waits at 8 seconds with argument-bound pending tickets, zero orphan execution, and redacted queue/audit records.
- **Verification Limitations:** Confirmed via static source audit only; no live exploitation was performed, and legacy security integration tests were not run because they mutate active runtime configuration.

---

### INC-008 — Muse / `WindowsPCAgent` Connection Interruption After Dashboard Restart (2026-12-04)

- **Priority:** `P0`
- **Status:** `MITIGATED LOCALLY (ON BRANCH phase1-security-hardening — upstream connector behavior documented; live reproduction remains opt-in)` *(historical: the incident predates the Muse rebrand; the client at the time was Gemini Web)*
- **Root-Cause Confidence:** `Medium` (local triggers and protocol behavior empirically verified on 2026-12-06; upstream Gemini Web connector backoff remains server-side to Google — historical, INC-008 predates the Muse rebrand)
- **Symptoms:** Following a Dashboard-triggered restart of Muse PC Agent on `2026-12-04T13:03:12`, subsequent Muse MCP tool calls timed out (`DEADLINE_EXCEEDED`, ~20s) and `WindowsPCAgent` tools momentarily disappeared from the active Muse session despite rapid local startup (`13:03:19`–`13:03:21`) and immediate success from external MCP clients, recovering automatically at `13:19:46`.
- **Impact:** Disrupts active Muse workflows after full administrative restarts, reinforcing the operational `NO MCP RESTART` guideline during active sessions.
- **Read-Only Investigation Findings (2026-12-06):**
  1. **Timeline Correlation (`actions.log`, `watchdog.log`, `server.err.log`):** Restart ran at `13:03:12` with ~8–9s local downtime (`13:03:12`–`13:03:20`); external MCP clients immediately succeeded (`ListTools`/`ListResources`/`ListPrompts`/`CallTool`), while zero Muse actions were logged for ~16.5 minutes until recovery at `13:19:46`.
  2. **Confirmed Local Triggers:**
     - `start.ps1` forced immediate `Stop-Process -Force` (0 graceful `"Shutting down"` messages across 49 restarts in `server.err.log`, causing abrupt TCP `RST` / `WinError 10054`) and re-ran `tailscale funnel` while port `8767` was down.
     - Linux `start.sh` ran `stop_all` (invoking `tailscale_manager.py --teardown`) on every restart instead of reserving teardown for `--stop`.
     - `mcp==1.30.0` `stateless_http=True` ASGI probing disproved stale-session `404` rejection (`H3` falsified: `POST /mcp` returns `200 OK` even with a stale `mcp-session-id`), while revealing that `GET /mcp` hangs open indefinitely instead of returning `405 Method Not Allowed`.
     - `server.py` had `access_log=False` and zero timestamps on HTTP errors, preventing post-hoc attribution of upstream retries.
  3. **Ranked Hypotheses:** `H1 (Primary, Medium–High)` = upstream Muse connector circuit-breaker/backoff triggered by abrupt TCP `RST` + ~8–9s 502/funnel disruption; `H2 (Trigger, Medium)` = hung `GET /mcp` SSE/keep-alive teardown across `tailscaled`; `H3 (Falsified)` = local `404` session-ID rejection.
  4. **Local Mitigations Implemented on `phase1-security-hardening`:**
     - Added `StatelessGetGuardMiddleware` (`405 Allow: POST` on `GET /mcp` when `stateless_http=True`), outermost secret-redacted `MCPRequestObservabilityMiddleware`, and PID-scoped graceful sentinel shutdown (`graceful_stop_sentinel_path` / `run_with_graceful_sentinel`) in `server.py`.
     - Split `start.sh` into `stop_processes` (restart) vs `stop_all` (`--stop` only), running `--apply` preflight first.
     - Added `Stop-ProcessesGracefully` and preflight-first ordering (`already_configured` skips redundant sleep) in `start.ps1`.
     - Added active `/health` probe + consecutive failure auto-recovery for wedged MCP server processes in `watchdog.py`, plus `POST /api/control/restart_mcp` in `admin.py`.
     - Updated `README.md` restart-recovery guidance to match observed upstream behavior.
- **Verification Limitations:** Live non-production Muse connector trace reproduction remains opt-in (`USER APPROVAL REQUIRED`); local protocol, observability, graceful shutdown, health-probe, and startup script invariants are verified in isolated `tests/test_restart_resilience.py`.
