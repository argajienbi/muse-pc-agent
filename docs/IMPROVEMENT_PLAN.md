# Muse PC Agent — Reliability, Security & Cross-Platform Improvement Plan

**Last Updated:** 2026-12-06
**Repository Baseline:** `main` at `048b0bb` (`VERSION`: `1.4.1`, tag: `v1.4.1` — **RELEASED / PUBLISHED**)
**Phase 0 / Milestone M0 Status:** **IMPLEMENTED & VERIFIED ON BRANCH `phase1-security-hardening`** (`P0-01`–`P0-08` + Wave 2 Browser SSRF / Symlink-Junction-ADS containment / Local Egress Proxy `ADR-001`; held on branch per `ADR-002` Option B — pending merge/release with `M1`)
**Next Active Milestone:** **`M1` — Tailscale Port Isolation (`INC-001`)** (see [docs/CURRENT-STATE.md](CURRENT-STATE.md) & [docs/TASKS.md](TASKS.md))
**Target Platforms:** Windows 10/11 + Linux (X11, Wayland, Headless)
**Priority Axis:** Reliability → Security → Compatibility → Automation

> **Historical Note:** Earlier roadmap drafts targeted `v1.3.0`, and an intermediate audit baseline referenced `v1.4.0` (`41cfdef`) while `v1.4.1` was held locally. Both are historical milestones. Release `v1.4.1` (`048b0bb`, Phase 8 Context Bootstrap hardening on `tools/context_tools.py` and `tests/test_phase8_context.py`, verified at `77/77 PASS` in isolated mode) is now **released and published** as the active baseline.
>
> **Public Documentation Scope:** This repository document captures architecture, improvement phases, approved target design, priorities, acceptance criteria, and open status. Line-level security audit evidence and internal diagnostic traces are maintained separately in private project documentation.

---

## 1. Objectives & Architectural Principles

Improve **Muse PC Agent** without changing its core architecture:

**Muse remains the AI brain. Muse PC Agent remains the local execution, security, and orchestration layer.**

- Preserve the **Muse Custom MCP** architecture (do not migrate primary AI interaction to Muse API, OpenAI API, or another model).
- **Reliability and security take precedence over adding new features.**
- Apply **least-privilege** principles across defaults, tool policies, file access, external integrations, and automation paths.
- Changes must be **small, testable, reversible, and documented**.
- Preserve existing user configurations and runtime data; never silently overwrite existing `config.json` files without a migration report and explicit user consent.

Core improvement goals:

1. Eliminate conflicts with existing Tailscale Serve/Funnel services (`INC-001`).
2. Prevent hanging or long-running commands from blocking the MCP server (`INC-002`).
3. Handle Muse request timeouts (~20s gateway window) gracefully via managed background execution (`INC-003`).
4. Improve Muse file-writing compatibility for local URLs without weakening or bypassing upstream security filters (`INC-004`).
5. Establish accurate Windows/Linux feature, identity, capability, and autostart parity (`INC-005`).
6. Strengthen first-install security defaults, tool catalog integrity, configuration file protection, approval workflow safety, and scheduled task policy enforcement (`INC-006`, `INC-007`).
7. Provide read-only self-diagnostics (`--doctor` / `-Doctor`) and isolated cross-platform regression tests.
8. Investigate post-restart connectivity interruptions cleanly (`INC-008`).

---

## 2. Environment Separation & Mandatory Operational Rules

### 2.1 Environment Boundaries

| Environment | Path | Role | Allowed Operations |
|---|---|---|---|
| **Windows** | `<windows-dev-workspace>` | Primary development workspace (single source of truth) | Development, read-only audits, isolated worktrees & tests, approved releases |
| **Linux** | `<linux-deploy-dir>` | GitHub release deployment runtime | Deployment from GitHub only; **never** edit source directly |

### 2.2 NO MCP RESTART — Preserve Muse Connectivity

During active sessions connected via Muse (`WindowsPCAgent`):

- **NEVER** restart, stop, disconnect, or reconnect Windows MCP / `WindowsPCAgent`.
- **NEVER** restart PC Agent, Local Admin Dashboard, Watchdog, or supporting services without explicit user approval.
- **NEVER** run `tailscale serve reset`, `tailscale funnel reset`, or modify live Tailscale mappings without explicit approval.
- **NEVER** execute non-isolated tests against live MCP or Admin Dashboard endpoints.
- Any task requiring a service restart, tunnel change, or disruptive test must stop immediately and be marked `BLOCKED — USER APPROVAL REQUIRED`.

### 2.3 Change Control & Baseline Status (2026-12-06)

- **Active Release Baseline (`main`):** `v1.4.1` (`048b0bb`, annotated tag `v1.4.1`, `VERSION`: `1.4.1` — **RELEASED / PUBLISHED**).
- **Active Development Branch (`phase1-security-hardening` / Milestone `M0`):** Phase 0 Security Hardening (`P0-01`–`P0-08`) plus Security Hardening Wave 2 (symlink/junction/ADS raw-path containment and `tools/egress_proxy.py` DNS rebinding TOCTOU closure) are implemented and verified on Windows (`.venv`: `py_compile` `35/35`, `test_phase0_security.py` `FAILS=0`, `test_symlink_junction_containment.py` `14/14`, `test_dns_rebinding.py` `27/27`, `test_browser_ssrf_runtime.py` `38/38`, `test_phase8_context.py` `FAILS=0`, `test_platform_os.py` `Failures: 0`). Held on branch per `ADR-002` (Option B) until **`M1` (Tailscale Port Isolation)** completes.
- **Linux Deployment Status:** `<linux-deploy-dir>` remains untouched at `v1.4.0` pending scheduled release deployment.
- **Unrelated Local Changes:** Preserved strictly inside `D:\jalal\Muse-PC-Agent`; redundant worktrees (`wt-docs-phase0`, `wt-phase0`) consolidated into `D:\jalal\Muse-PC-Agent-wt-phase1`.

---

## 3. Improvement Roadmap (Phase 0 – Phase 6)

### Phase 0 — Baseline, Security & Change Control

- **Priority:** Critical (`P0`)
- **Addresses:** `INC-007`, `INC-006` (policy foundation)
- **Current Status:** **IMPLEMENTED & VERIFIED ON BRANCH `phase1-security-hardening` (`M0`, awaiting `M1` & merge to `main` per `ADR-002`)** | Covers `P0-01`–`P0-08` + Wave 2 Browser SSRF, Symlink/Junction/ADS containment & Local Egress Proxy (`ADR-001`)
- **Primary Components:** Configuration loader & defaults, security policy & Access Scope engines, authoritative tool registry (new), MCP server dispatch, external MCP bridge, Admin Dashboard policy & task controls, profile manager, Watchdog scheduler, OS abstraction defaults, filesystem/productivity/Obsidian tools

#### Phase 0 Verified Audit Basis (`P0-01`–`P0-08` on `v1.4.1` / `048b0bb`)

All eight requirement groups are **CONFIRMED** as open gaps on the `v1.4.1` baseline (implementation not yet started):

1. **`P0-01` — Conservative First-Install Defaults (`CONFIRMED`):** Fresh installations default to permissive settings (`default_policy="allow"`, `require_approval=false`, empty `path_allowlist`, `access_scope.mode="full"`), and platform denylists do not cover application runtime configuration or global secret file patterns.
2. **`P0-02` — Default-Deny Unknown Tools (`CONFIRMED`):** Policy evaluation does not verify membership in an authoritative tool registry; unknown, newly added, or malformed-policy tools fall back fail-open rather than evaluating to `deny`.
3. **`P0-03` — Read-Only Profile Consistency (`CONFIRMED`):** The Profile Manager `read_only` profile and the Admin Dashboard `read_only` preset diverge in default-policy semantics, the Profile Manager resets existing restricted Access Scope modes back to `full`, and non-tool read surfaces (MCP resources) operate outside the policy engine.
4. **`P0-04` — Authoritative Tool Registry & External MCP (`CONFIRMED`):** Built-in tools (61 cataloged) and dynamically discovered external MCP tools are not unified under a single risk-tiered registry. External MCP tools are not manageable per-tool via the Dashboard policy API, fall through Access Scope enforcement, lack discovery-verified dispatch and output redaction, and external server subprocesses can inherit sensitive runtime environment variables.
5. **`P0-05` — Protected Configuration & Sensitive Files (`CONFIRMED`):** Hard path protection covers only core token files. Application runtime configuration, automation definitions, logs/undo/approval storage, and common secret file patterns lack comprehensive direct, indirect, parent-directory (`delete`/`move`), and configuration-driven memory and vault path confinement protection across ordinary filesystem and productivity tools.
6. **`P0-06` — Approval Workflow (`CONFIRMED`):** Approval enforcement is wired only to MCP tool dispatch, disabled by default, narrow in coverage, writes unsanitized arguments/previews to queue/audit storage, and uses long synchronous polling that conflicts with the ~20s Muse gateway timeout (risking delayed orphan execution after client timeout).
7. **`P0-07` — Config Migration & Backward Compatibility (`CONFIRMED`):** Configuration loading lacks versioned migration handlers, pre-migration backups, additive list merging for updated security denylists, cleanup of derived configuration metadata, a migration report with explicit user consent, rollback helpers, and fail-closed recovery on corrupt configuration files.
8. **`P0-08` — Scheduled Task Policy Enforcement (`CONFIRMED`):** Automated Watchdog execution runs outside the MCP security policy, command denylist, Access Scope, working-directory validation, approval, audit-logging, and output-sanitization pipeline; Dashboard manual task/template/rerun execution also bypasses active policy profiles (including `read_only`), Access Scope, and working-directory validation.

#### Approved Design Decisions (Policy Target — Not Yet Implemented)

The following six user-approved design decisions govern Phase 0 implementation and **do not represent current `v1.4.1` runtime behavior**:

1. **Workspace-Scoped Mutation & Approval Boundaries:** `write_file` and `edit_file` are permitted within explicitly approved workspaces; `move_path`, `git_commit`, and `obsidian_write` require approval.
2. **Redacted-Only Runtime Configuration Inspection:** Raw access to sensitive runtime configuration files is blocked through MCP filesystem tools; safe inspection is routed through redacted administrative and bootstrap APIs.
3. **Explicitly Scoped Obsidian Vault Access:** Obsidian tools are permitted only through an explicitly configured, approved vault location that does not overlap with the application runtime directory.
4. **Bounded Two-Phase Approval (No Orphan Execution):** Synchronous approval waits are capped at **8 seconds**, after which the call returns a structured pending approval ticket without executing the action in the background after the client response completes.
5. **Strict Read-Only Consistency on Dashboard Manual Runs:** Manual task execution triggered from the Admin Dashboard remains blocked whenever the active security profile is `read_only`.
6. **Separated Documentation & Implementation Change Control:** Baseline documentation synchronization is maintained separately from Phase 0 implementation commits.

#### Target Security Architecture (Unified Security Gateway)

Phase 0 consolidates enforcement across **MCP requests**, **Admin Dashboard actions**, and **Watchdog scheduled tasks** behind one **Unified Security Gateway** and **Authoritative Tool Registry**:

- **Authoritative Tool Registry:** Single catalog uniting all 61 built-in tools and dynamically discovered external MCP tools with explicit metadata (`source`, `risk_tier`: `read_only` | `mutating` | `destructive`, `scope_kind`, `path_args`, `mutates_state`). Any unknown, unregistered, or unverified tool evaluates to **`deny` (fail-closed)**. External MCP servers default to disabled/unreviewed, and every external MCP tool defaults to **`deny`** until explicitly reviewed and approved by the administrator.
- **Unified Policy & Read-Only Enforcement:** `list_tools()`, `call_tool()`, Profile Manager, Dashboard Tools/Presets, and Watchdog share one policy evaluator. Applying `read_only` from either Profile Manager or Dashboard invokes the exact same deny-by-default logic, hides and blocks all mutating/destructive/external tools and scheduled runs, and **preserves existing Access Scope restrictions** rather than widening `project` to `full`.
- **Fail-Closed Access Scope & Path/Command Boundary Evaluator:** Eliminates fail-open fallbacks in Access Scope across all built-in and external tools. `path_allowlist` is never assumed to constrain `full` mode by itself; file tools, shell/job/task working directories, command path checks, application launches, approved vault locations, and external MCP path arguments are evaluated consistently.
- **Three-Layer Protected Paths & Confinement Guards:**
  1. *Canonical Runtime Protection (application runtime directory anchored):* Blocks MCP mutation/deletion/movement (and raw reads where sensitive) of application config, external server config, scheduled tasks, profiles, prompts, templates, tokens/TOTP, approvals, undo snapshots, and logs — without blocking legitimate user project files (such as a `config.json` inside a user repository).
  2. *Global Secret Pattern Protection:* Blocks ordinary file tools from reading or modifying secret patterns (tokens, `.env` excluding example templates, private keys/certificates, credential stores).
  3. *Bidirectional Containment & Input Normalization:* Evaluates both literal and resolved paths (blocking symlink, junction, and NTFS alternate data stream escapes), enforces bidirectional containment so recursive `delete`/`move` on a parent directory containing protected paths is blocked, and restricts configured memory paths and approved vault locations against overlapping with or redirecting into protected application runtime resources.
- **Non-Blocking Two-Phase Approval & Secret Sanitization:** Enforces an 8-second synchronous wait ceiling with single-use approved tickets bound to the canonical `(tool + arguments)` hash, sanitizes arguments and impact previews before writing to the approval queue or audit log, strips sensitive process environment variables from child subprocesses, and applies output sanitization uniformly across all read, resource, external MCP, and scheduler channels.
- **Config Schema v2 Migration & Safe Recovery Mode:** Fresh installs generate conservative schema v2 defaults consistent with `config.example.json` and platform defaults. Existing v1 installations are never silently overwritten; they receive automatic pre-migration backups, additive denylist merging, removal of derived configuration metadata, a migration report with explicit opt-in consent, and atomic rollback. Corrupt configuration files are preserved as `.corrupt.*` copies and enter fail-closed **Safe Recovery Mode** rather than falling back to permissive defaults.
- **Scheduler Security Integration:** Task creation, updates, Watchdog automatic runs, and Dashboard manual runs validate command policy, working directory, Access Scope, active profile (`read_only` blocks execution), **HMAC-bound integrity over the full task execution specification** (not just command and working directory), audit logging to `actions.log`, and output redaction before persisting task output.

#### Planned Phase 0 Implementation Sequence

1. **Package 1 (`P0-04a`, `P0-02`):** Authoritative Tool Registry & fail-closed policy evaluation.
2. **Package 2 (`P0-05`):** Three-layer protected paths, bidirectional parent containment, and configured memory path / approved vault location confinement guards.
3. **Package 3 (`P0-04b`):** Fail-closed Access Scope, external MCP default-deny governance, environment secret isolation, and `list_tools()`/`call_tool()` parity.
4. **Package 4 (`P0-03`):** Unified `read_only` enforcement across Profile Manager, Dashboard preset, MCP dispatch, and MCP resources.
5. **Package 5 (`P0-06`):** Risk-based two-phase approval (8s sync cap, argument-bound tickets, no orphan execution) and queue/output sanitization.
6. **Package 6 (`P0-01`, `P0-07`):** Conservative first-install defaults, config schema v2 migration planner/report, rollback helper, and Safe Recovery Mode.
7. **Package 7 (`P0-08`):** Scheduled task security pipeline with full-specification HMAC verification, Watchdog/Dashboard parity, file locking, and output redaction.
8. **Package 8 (Verification):** Fully isolated Phase 0 regression test suite (`tests/test_phase0_security.py`) with zero production runtime delta.

#### Phase 0 Acceptance Criteria (14 Criteria — Target Verification Gate)

Phase 0 implementation is complete only when all 14 criteria pass 100% in isolated regression testing without touching active MCP/Admin endpoints or production runtime files:

1. **Authoritative Registry (`P0-04`):** All 61 built-in tools and all discovered external MCP tools are registered in one authoritative registry with explicit `risk_tier` (`read_only` | `mutating` | `destructive`), `scope_kind`, and `source`.
2. **Fail-Closed Unknown & Undiscovered Tools (`P0-02`, `P0-04`):** Unknown tools, corrupted policy values, and undiscovered external tool names always evaluate to `deny`.
3. **External MCP Default-Deny & Governance (`P0-04`):** Newly added external MCP servers default to disabled/unreviewed; external tools default to `deny` until explicitly approved; per-tool policy is manageable via Dashboard; external responses/errors are sanitized; sensitive server headers/env values are redacted in API responses; and external tools obey Access Scope and Path Security.
4. **Read-Only Consistency (`P0-03`):** Profile Manager `read_only` and Dashboard preset `read_only` produce identical deny-by-default policy, hide and block all mutating/destructive/external tools, block scheduled and Dashboard manual task runs, and preserve existing Access Scope restrictions without widening `project` to `full`.
5. **Three-Layer Protected Files & Bidirectional Containment (`P0-05`):** Ordinary MCP file tools cannot mutate, move, or delete canonical runtime configuration/secret/state paths or global secret patterns; raw reads of sensitive runtime configs are blocked via MCP; recursive `delete`/`move` on parent directories containing protected paths is blocked; symlink/junction/ADS escapes are blocked; legitimate user project files outside the application runtime directory continue working normally.
6. **Memory & Vault Confinement Guards (`P0-05`):** Configured memory paths are restricted to approved safe Markdown locations and cannot target protected application runtime resources; the approved vault location cannot overlap with the application runtime directory; Obsidian read/search operations restrict sensitive or non-Markdown targets and sanitize outputs.
7. **Subprocess Environment Isolation (`P0-04`, `P0-08`):** Untrusted child processes spawned across command execution, background jobs, scheduled tasks, application launches, and external MCP integrations do not inherit internal agent authentication tokens or sensitive process environment variables.
8. **Non-Blocking Two-Phase Approval & Redaction (`P0-06`):** Approval waits never exceed the configured synchronous cap (default 8s), return a structured pending ticket without orphan background execution, accept single-use approved tickets bound to `(tool + canonical args)`, and redact secrets before writing to approval queues and audit logs.
9. **Conservative First-Install Defaults (`P0-01`):** Fresh installations without `config.json` initialize conservative schema v2 defaults consistent with `config.example.json` and OS-specific defaults, implementing the approved workspace-scoped write/edit and approval boundaries.
10. **Non-Destructive Migration, Cleanup & Rollback (`P0-07`):** Existing v1 configurations are never silently overwritten; pre-migration backups are created; updated security denylists merge additively; derived configuration metadata is stripped on save; a migration report is emitted; security profile upgrades require explicit user consent; and atomic rollback to backup is verified.
11. **Safe Recovery Mode (`P0-07`):** Corrupted `config.json` files are preserved as `.corrupt.*` snapshots and load into fail-closed Safe Recovery Mode rather than falling back to permissive defaults.
12. **Scheduled Task Full Security Pipeline (`P0-08`):** Task creation, Watchdog automated execution, and Dashboard manual execution verify full-specification HMAC integrity, active policy (`read_only` blocks execution), command validation, working-directory path security, Access Scope, audit logging to `actions.log`, sanitized persisted task output, safe working-directory defaults outside the application runtime directory, and race-free `tasks.json` persistence.
13. **Output Sanitization Parity (`P0-05`, `P0-06`):** All read channels, MCP resources, external MCP results, and scheduled task outputs consistently apply secret redaction.
14. **Isolated Regression Suite:** `tests/test_phase0_security.py` executes 100% isolated (temporary directories, dummy configs, fake registry, mock external MCP, mock approval, fake scheduler, fake subprocess, filesystem fixtures) with 100% pass rate and zero delta on production runtime files.

---

### Phase 1 — Tailscale Port Isolation (`M1`)

- **Priority:** Critical (`P0`)
- **Addresses:** `INC-001`
- **Current Status:** **IMPLEMENTED & VERIFIED ON BRANCH `phase1-security-hardening` (`43/43 PASS` isolated fixture/mock suite in `tests/test_tailscale_isolation.py`; pending merge to `main`)**
- **Dependency:** Phase 0 (`M0`)
- **Primary Components:** `tailscale_manager.py`, configuration loader & defaults (`config.py`, `config.example.json`), Watchdog tunnel manager (`watchdog.py`), Windows/Linux startup scripts (`start.ps1`, `start.sh`), Admin Dashboard Settings UI & API (`admin.py`, `web/index.html`, `web/app.js`)

**Scope:**

1. **Explicit Tunnel Config:** Add `tunnel.https_port` (allowed values: `443`, `8443`, `10000`; default `443` for backward compatibility without assuming availability) and `tunnel.force_overwrite` (default `false`), with restart-required change tracking in the Dashboard.
2. **Explicit Tunnel Spawning & Safe Teardown:**
   - Public: `tailscale funnel --bg --https=<https_port> 127.0.0.1:<target_port>`
   - Private: `tailscale serve --bg --https=<https_port> 127.0.0.1:<target_port>`
   - Validate CLI syntax against the installed Tailscale version; never run `tailscale serve reset` or `tailscale funnel reset` during routine lifecycle operations; only tear down tunnel mappings positively identified as belonging to Muse PC Agent.
3. **Accurate Tunnel Status Verification:** Rewrite Tailscale status verification against tested JSON fixtures to confirm exact HTTPS port, backend target (`127.0.0.1:<target_port>`), Serve vs Funnel mode, host/port mapping, and Funnel permission.
4. **Pre-Flight Conflict Detection:** Inspect active Tailscale Serve and Funnel configurations (not just local TCP listeners) before applying changes. If port `443` belongs to another service (e.g., OpenCode), leave it untouched, report the conflict, offer confirmed free alternatives (`8443` or `10000`), and require administrator confirmation.
5. **Dashboard Integration & URL Generation:** Expose HTTPS port selection, active exposure mode, detected conflicts, existing vs intended backend mapping, and explicit `force_overwrite` confirmation in Settings. Generate `public-url.txt` consistently (omit `:443`, include `:8443` or `:10000`).

**Acceptance Criteria:**

- Existing OpenCode mapping on port `443` remains untouched.
- Existing private Serve mapping is never converted into public Funnel.
- A free `8443` port can be configured and verified accurately.
- A conflicting `8443` port triggers a safe abort without modifying the existing mapping.
- If all permitted ports (`443`, `8443`, `10000`) are occupied, startup fails safely.
- Agent restart does not modify unrelated Tailscale mappings.
- Stop and uninstall only remove configurations positively identified as belonging to Muse PC Agent.

---

### Phase 2 — Process Supervisor & Non-Blocking Execution (`M2`)

- **Priority:** Critical (`P0`)
- **Addresses:** `INC-002`, `INC-003`, `INC-006`
- **Current Status:** **IMPLEMENTED & VERIFIED ON BRANCH `phase1-security-hardening` (`23/23 PASS` isolated suite in `tests/test_process_supervisor.py`; pending merge to `main`)**
- **Dependency:** Phase 0 (`M0`)
- **Primary Components:** `process_supervisor.py` (new), `config.py` / `config.example.json`, `platform_os.py` (`_SAFE_ENV_VARS`), `server.py` (`async run_command`), `tools/jobs.py`, `watchdog.py`, `web/app.js`

**Scope:**

1. **Shared Process Supervisor:** Consolidate `run_command`, `start_job`, local scheduled tasks, and Dashboard command jobs into one reusable process-management subsystem.
2. **Async Subprocess & OS Process Tree Management:** Prefer `asyncio.create_subprocess_exec` with platform-specific process-tree control:
   - **Linux:** `start_new_session=True`, process-group termination (`SIGTERM` → grace period → `SIGKILL`).
   - **Windows:** dedicated process group + Windows Job Objects (`KILL_ON_JOB_CLOSE`), with process-tree termination fallback so child processes cannot survive parent cancellation.
3. **Output Pipe Deadlock Prevention:** Concurrently drain stdout and stderr, enforce output size bounds, stream long outputs to job-specific log files, support incremental tailing without unbounded memory growth, and close handles cleanly on completion or cancellation.
4. **Muse Soft Response Timeout:** Add `server.sync_command_soft_timeout` (default `12` seconds, configurable ~10–14s) distinct from the hard execution timeout. Launch commands under Process Supervisor; return full output if completed within the soft window, or return `job_id`, status, and partial output while execution continues for monitoring via `get_job_output(job_id)`.
5. **Standardized Job Lifecycle:** Consistent states (`queued`, `running`, `succeeded`, `failed`, `timed_out`, `cancelled`), concurrency caps, hard timeout enforcement, job persistence, startup orphan reconciliation, and output retention.
6. **Scheduled Task Integration:** Route local scheduled task execution through the Process Supervisor with full command policy, working directory, authorization, enabled-state, approval, audit logging, and secret redaction enforcement.

**Acceptance Criteria:**

1. A 60-second command runs while simultaneous `get_system_info` / health queries remain responsive.
2. Health and information tools never stall during active shell commands.
3. A simulated hanging SFTP command can be cancelled cleanly.
4. Cancellation terminates the entire process tree with zero surviving child processes.
5. A 25-second task with a 12-second soft timeout returns an early response containing a valid `job_id`.
6. The background job continues running and completes normally.
7. `get_job_output()` returns both partial (while running) and final output.
8. Hard execution timeout enforces termination and sets state to `timed_out`.
9. Output stream limits prevent pipe deadlocks and unbounded RAM growth.
10. Scheduled tasks enforce the exact same security rules as MCP command execution.

---

### Phase 3 — Muse File-Writing Compatibility (`M3`)

- **Priority:** High (`P1`)
- **Addresses:** `INC-004`
- **Current Status:** **IMPLEMENTED & VERIFIED ON BRANCH `phase1-security-hardening` (`tests/test_file_writing_compat.py` `FAILS=0`, isolated; pending merge to `main`)**
- **Dependency:** Phase 0 (`M0`)
- **Primary Components:** `file_io.py` (new), `config.py` / `config.example.json`, `tool_registry.py` (62 built-in tools), `security.py`, `server.py` (`write_file`), `tools/files_ext.py` (`write_template_file`, `edit_file`), `tools/obsidian.py`, `tools/productivity.py`, `agent_brain.py`, `tests/test_file_writing_compat.py`

**Scope:**

1. **Gateway URL Filtering Investigation:** Record Muse gateway false-positive filtering behavior on local/private URLs using harmless fixtures.
2. **Local Template Substitution (No Base64 Bypass):** Introduce explicitly allowlisted, non-secret local placeholders (e.g., `{{GPA_LOCAL_AGENT_URL}}`) via a dedicated `write_template_file` tool (keeping `write_file` unambiguous). Strictly prohibit Base64 obfuscation, arbitrary environment-variable expansion, and secret substitution; reject unknown placeholders in strict mode; avoid echoing resolved local URLs unnecessarily; preserve path validation, Access Scope, Undo snapshots, audit logging, and secret redaction.
3. **File Operation Hardening:** Standardize atomic file writes (`temp` + `os.replace`) across file-writing tools, enforce large-file limits, and verify UTF-8, Windows/Linux line endings, binary vs text handling, parent directory creation, append behavior, and Undo restoration.

**Acceptance Criteria:**

- Muse can send a template containing an approved placeholder and produce the intended local file.
- Unknown placeholders are rejected in strict template mode.
- Protected configuration and secret paths remain blocked.
- Undo snapshots accurately restore overwritten files.
- Secret values never leak into MCP responses or audit logs.

---

### Phase 4 — Linux Parity & Multi-Node Support (`M4`)

- **Priority:** High (`P1`)
- **Addresses:** `INC-005`
- **Current Status:** **IMPLEMENTED & VERIFIED ON BRANCH `phase1-security-hardening` (`tests/test_linux_parity.py` `FAILS=0`, isolated; pending merge to `main`)**
- **Dependency:** Phase 0–3 (`M0`–`M3`)
- **Primary Components:** `capabilities.py` (new), `platform_os.py`, `config.py` / `config.example.json`, `watchdog.py` (`--sync-runtime`), `server.py`, `tools/context_tools.py`, `admin.py`, `web/index.html`, `web/i18n.js`, `web/app.js`, `install-autostart.sh` (new), `start.sh`, `tests/test_linux_parity.py`

**Scope:**

1. **Dynamic Node Identity:** Add configurable `server.name` (defaulting by platform/hostname, e.g., `WindowsPCAgent` / `LinuxPCAgent`) to replace hardcoded Windows service names.
2. **Central Platform Capability Registry:** Detect Windows UIA, clipboard, Linux X11, Linux Wayland, headless Linux, browser, screenshot backend, and mouse/keyboard capabilities. Enforce identical availability checks in both dynamic tool listing and tool execution so unavailable platform tools are not advertised.
3. **Linux Autostart Parity:** Reconcile existing user-systemd autostart support with a dedicated CLI installer (`install-autostart.sh`), ensure disabling autostart does not terminate active services, ensure clean boot-time configuration loading and properly quoted unit paths, validate user-systemd ordering without assuming system-level `tailscaled.service`, and keep `loginctl enable-linger` an explicit administrator choice.
4. **Dashboard Parity & Multi-Node Clarity:** Replace platform-specific UI copy with OS-aware labels and expose node identity, platform, capabilities, version, MCP/tunnel health, and active jobs in health/status endpoints and Dashboard views.

**Acceptance Criteria:**

- Windows retains all currently supported features without regression.
- Linux nodes do not advertise unavailable Windows UIA tools in `list_tools()`.
- Node identity accurately reflects Windows vs Linux (or custom configured name).
- Linux autostart survives logout/reboot when configured, and disabling autostart does not terminate active services or delete application data.
- Dashboard accurately displays platform capabilities and autostart backend state.

---

### Phase 5 — Self-Diagnostic Mode (Doctor / `M5`)

- **Priority:** Medium (`P2`)
- **Addresses:** Operational observability for `INC-001`..`INC-008`
- **Current Status:** **IMPLEMENTED & VERIFIED ON BRANCH `phase1-security-hardening` (`tests/test_doctor.py` `FAILS=0`, isolated; pending merge to `main`)**
- **Dependency:** Phase 1–4 (`M1`–`M4`)
- **Primary Components:** `doctor.py` (new), `start.ps1` (`-Doctor`, `-Json`), `start.sh` (`--doctor`, `--json`), `tests/test_doctor.py` (new)

**Scope:**

Add strictly read-only CLI diagnostic entry points (`./start.sh --doctor`, `.\start.ps1 -Doctor`) outputting structured `PASS` / `WARN` / `FAIL` checks across 6 categories:

1. **System:** OS version, Python version, `.venv`, dependency health, `VERSION`.
2. **Processes:** MCP server, Admin Dashboard, Watchdog, Process Supervisor, active/stale jobs.
3. **Networking:** Local ports `8767`/`8768`, backend health, Tailscale status, Serve/Funnel status, configured vs actual HTTPS port, port conflicts.
4. **Security:** MCP & Admin token presence (never print values), file permissions (`ACL` / `0600`), configuration schema validity, active security profile, approval configuration, protected path checks.
5. **GUI:** Windows interactive session, Linux `DISPLAY`/Wayland, screenshot backend, clipboard availability.
6. **Endpoints:** Local MCP `/health`, Admin `/health`, tunnel connectivity, read-only authentication health.

**Non-Destructive Guarantee:** Doctor mode must **never** reset Tailscale, kill processes, alter security profiles, overwrite configuration, or restart services.

---

### Phase 6 — Automated Testing & Release Hardening (`M6`)

- **Priority:** Critical before release (`P0` gate)
- **Addresses:** Regression prevention for all incidents (`INC-001`..`INC-008`)
- **Current Status:** **IMPLEMENTED & VERIFIED ON BRANCH `phase1-security-hardening` (`T-020`–`T-021` DONE — all 21 suites green + `release_gate.py` PASS; `T-022` tag/release awaiting explicit `G7` user approval)**
- **Dependency:** Phase 0–5 (`M0`–`M5`)
- **Primary Components:** `tests/_isolated_harness.py` (new), all 9 legacy suites in `tests/`, `release_gate.py` (new), `tests/test_release_gate.py` (new), `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `docs/RELEASE-CHECKLIST.md` (new)

**Scope:**

1. **Isolated Regression Suites:** Build fully isolated (temp-dir + mock) test suites covering Tailscale port isolation (`I1`), Process Supervisor & hanging commands (`I2`), Security defaults/catalog/protected files/scheduler (`I3`), and Linux identity/capabilities/systemd (`I4`).
2. **Legacy Suite Isolation:** Refactor the 8 mutating legacy test suites to isolate default runs from live production state, matching `test_phase8_context.py`.
3. **CI Matrix Expansion:** Run isolated suites (including `test_phase8_context.py` default mode) on both `ubuntu-latest` and `windows-latest`, compile all Python modules, validate all shell scripts (including `install.sh`), validate `config.example.json` schema, and add lightweight linting.
4. **Release Gate Procedure:** Enforce CI green, `VERSION == <tag>`, P0 acceptance test pass, and release candidate (`-rc`) verification before tagging stable releases.

---

## 4. Recommended Implementation Order, Dependencies & Risks

| Order | Workstream | Priority | Dependency | Key Technical / Security Risks | Rationale |
|---|---|---|---|---|---|
| **0 (Completed)** | Release **`v1.4.1`** (`048b0bb`, Phase 8 hardening) & isolate Phase 0 baseline documentation | Done | — | — | `v1.4.1` is published (`77/77 PASS` isolated); baseline documentation sync is separated from Phase 0 code changes |
| **1 (Conditional GO — Awaiting Gate)** | **Phase 0 — Security Hardening & Catalog Integrity** | **Critical (P0)** | User approval to open implementation worktree | Breaking existing user workflows if `config.json` defaults change silently; approval latency vs 20s gateway window | Addresses all 8 `CONFIRMED` `P0` gaps (`P0-01`–`P0-08`, `INC-007`, `INC-006`) via Unified Security Gateway before adding features |
| **2** | **Phase 1 — Tailscale Port Isolation** | **Critical (P0)** | Phase 0 | Risk of disrupting live Tailscale Funnel if tested live (`BLOCKED` without approval) | Eliminates `INC-001` (port `443` service conflicts and unintended tunnel teardown) using fixture-driven parser tests first |
| **3** | **Phase 2 — Process Supervisor & Non-Blocking Execution** | **Critical (P0)** | Phase 0 | Windows Job Object handle lifecycle & async stream cleanup bugs | Resolves `INC-002`, `INC-003`, and `INC-006` (scheduler execution alignment) in one unified subsystem |
| **4** | **Phase 3 — Muse File-Writing Compatibility** | High (P1) | Phase 0 | Template injection if allowlist is too broad; non-atomic write regressions | Resolves `INC-004` safely without Base64 obfuscation and upgrades file writes to atomic operations |
| **5** | **Phase 4 — Linux Parity & Multi-Node** | High (P1) | Phase 0–3 | Disruptive Linux autostart toggle; user-systemd ordering variations | Resolves `INC-005` cleanly after core security, tunnel, and process subsystems stabilize |
| **6** | **Phase 5 — Self-Diagnostic Mode (`--doctor`)** | Medium (P2) | Phase 1–4 | Accidental side effects if diagnostic checks trigger screenshots or mutations | Depends on Phase 1 Tailscale parser, Phase 2 Process Supervisor, and Phase 4 capability registry |
| **7** | **Phase 6 — Automated Regression Suite, CI & Release** | **Critical** | Phase 0–5 | Non-isolated legacy tests mutating active user state | Locks in regression protection across Windows + Linux CI before major release |

*Parallel Investigation Track:* **`INC-008`** remains `OPEN / UNDER INVESTIGATION`. Any active reproduction involving MCP/Dashboard restart is strictly `BLOCKED — USER APPROVAL REQUIRED` and must be performed outside active Muse sessions.

---

## 5. Related Documentation & Follow-Up Sync

- `docs/INCIDENT_LOG.md` — Public incident register (`INC-001` through `INC-008`).
- `docs/IMPLEMENTATION_INVENTORY.md` — Component-level implementation status, Phase 0 `CONFIRMED` findings, cross-channel consistency matrix, cross-platform gap, and test safety inventory.
- `SECURITY.md` — Security guidelines for end users *(recommended for separate follow-up sync once Phase 0 & Linux parity work progresses)*.
- `README.md` & `docs/ROADMAP.md` — Existing user/historical docs *(recommended for separate follow-up sync to add legacy test safety warnings, reconcile historical milestones, and align restart-recovery notes with `INC-008`)*.
- Internal technical audit notes (exact line references, call-path traces, and investigation logs) are maintained privately outside this public repository.
