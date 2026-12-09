# Changelog — Muse PC Agent

## [1.6.0] — 2026-12-08

### Security Defaults & Onboarding (`M7` / Package 1)
- `config.py`, `config.example.json`, `profiles.py`, `setup.ps1`, `setup.sh`, `web/index.html`, `web/app.js`: aligned fresh-install defaults and the `safe_coding` profile with least-privilege (`default_policy="deny"`, `require_approval=true`, `access_scope.mode="project"`, `allowed_projects=[]`, `tunnel.expose="private"`), added workspace onboarding guidance, and gated public Tailscale Funnel exposure on explicit opt-in consent while preserving existing user configs and tokens.

### Egress Proxy Reliability & Overload Protection (`M7` / Packages 2–3 + Post-Audit Fixes)
- `tools/egress_proxy.py`: fixed HTTP request-body framing across single-send, fragmented, and large payloads, enforced strict `Content-Length` / duplicate `Content-Length` / `Transfer-Encoding: chunked` (`400`/`501`) validation, and prevented forwarding of truncated client-disconnected bodies.
- `tools/egress_proxy.py`: added pre-thread `BoundedSemaphore(_MAX_CONNECTIONS=64)` admission control (`503 Service Unavailable`) and separate `time.monotonic()` idle deadlines across HTTP (`30s`), HTTPS `CONNECT` (`120s`), and WebSocket (`300s`) tunnels.
- `tools/egress_proxy.py`: added clean `SHUT_WR` half-close and bounded monotonic overload drain (`_OVERLOAD_DRAIN_DEADLINE=0.04s`, `_OVERLOAD_DRAIN_MAX_BYTES=65536`) in `_send_overload_503()` to prevent Windows Winsock RST (`WinError 10053`) without allowing slow-drip clients to block the accept loop.

### CI Matrix, Release Gate & Installer Supply Chain (`M7` / Packages 4–5)
- `.github/workflows/security-gate.yml`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `README.md`: extracted a shared reusable security-gate workflow run across Windows and Linux at the exact commit SHA and synchronized `README.md` Python version claims (`3.11 – 3.13`) with tested CI coverage.
- `.github/workflows/release.yml`, `install.ps1`, `install.sh`, `README.md`: pinned installers (`install.ps1`, `install.sh`, `install-windows.bat`) to stable release tags (removing mutable `main` fallbacks), added `SHA256SUMS.txt` generation and fail-closed verification before extraction, and added backup/preservation for existing user configs and tokens.

### Documentation, Migration Preview & Diagnostics (`M7` / Packages 6–7)
- `README.md`, `config.py`, `admin.py`, `web/index.html`, `web/app.js`: synchronized built-in MCP tool inventory (`62` Windows / `60` Linux), documented `write_template_file` and Windows-only UIA tools (`inspect_ui`, `click_element`), and added redacted v1-to-v2 Migration Preview with `409 stale_preview` fingerprint enforcement.
- `doctor.py`, `start.ps1`, `start.sh`, `.github/ISSUE_TEMPLATE/`: added strictly allowlisted, secret-redacted local diagnostic bundle generation (`doctor.py --bundle`, `start.ps1 -Bundle`, `start.sh --bundle`) with user-review prompt and added `bug_report.yml` / `mcp_disconnect.yml` GitHub Issue Forms.

## [1.5.2] — 2026-12-07

### Bug Fixes
- `config.example.json`: updated `"version": 1` to `"version": 2` (reported in Issue #1) so fresh installations are no longer stuck in pending-migration fail-closed mode (`tools_visible: 0`) after choosing a security profile.
- `release_gate.py`: enforced `config.example.json` `version == config.SCHEMA_VERSION` in `validate_config_example()` to prevent schema version drift in future releases.

## [1.5.1] — 2026-12-07

### Admin Dashboard Simplification & Realtime Logs
- `web/index.html`, `web/style.css`, `web/i18n.js`: consolidated sidebar navigation from 11 to 7 main tabs with sub-tabs (`Tools` → *Built-in Tools* / *External MCP*; `Security` → *Profiles & Scope* / *Guardrails & 2FA* / *Undo Stack*; `Workspace` → *Prompts & Memory* / *Scheduled Tasks* / *Gallery & Jobs*; `Logs` → *System Logs* / *Audit Log*) and removed duplicate controls (*Quick Controls* panel, sidebar *Restart Agent* button, duplicate *Security Profile* switcher in Tools, duplicate *Default Policy* selector in Settings, and duplicate `actions.log` option in System Logs).
- `web/app.js`: persisted active tab, sub-tab, and selected log file in `localStorage` and URL hash (`#<tab>/<subtab>`) so refreshing stays on the last opened view.
- `web/index.html`, `web/app.js`: added `Live (2s)` auto-refresh polling with `LIVE`/`PAUSED` status indicator and `Auto-scroll` in *System Logs*, plus live SSE row updates in *Audit Log*.

## [1.5.0] — 2026-12-07

### Prerelease & Cross-Platform CI Fixes (post `-rc.1`)
- `config.py`, `web/index.html`, `web/app.js`: prevented repeated `config.json.backup_v1_*` file creation during read-only pending-migration checks and added the Admin Dashboard `#migrationBanner` consent UI (`Accept v2 Migration` / `Keep v1 Config`).
- `start.ps1`: fixed `Get-PublicUrl` `$LASTEXITCODE` handling in PowerShell 5.1 so `start.ps1 -Status` accurately reports `PublicURL` and `PublicHealth`.
- `tests/test_guardrails.py`, `tests/test_phase8_context.py`, `tests/test_phase3.py`: resolved POSIX `/?` scope collision, Windows 8.3 short-path comparison, and cold `windows-latest` runner polling so `Cross-Platform CI` (`ubuntu-latest` + `windows-latest`) passes 100%.

### Restart Resilience & Observability (`M-INV` / `INC-008`)
- `server.py`: added `StatelessGetGuardMiddleware` (returns `405 Method Not Allowed`
  with `Allow: POST` for authenticated `GET /mcp` requests in `stateless_http=True`
  mode inside `BearerTokenMiddleware`), outermost secret-redacted
  `MCPRequestObservabilityMiddleware` logging timestamped `[http]` request status
  and latency without leaking raw tokens or `mcp-session-id` values, and PID-scoped
  graceful shutdown sentinel support (`logs/.graceful-stop-<pid>` + `logs/server.pid`).
- `start.sh` / `start.ps1`: separated non-disruptive process stop from Tailscale
  teardown during restarts, moved Tailscale/`venv` preflight checks before process
  stop, skipped redundant `already_configured` sleep, and drained `server.py`
  cleanly via sentinel before force-killing survivors.
- `watchdog.py` / `admin.py`: added active `/health` probe auto-recovery for wedged
  MCP server processes and `POST /api/control/restart_mcp` for MCP-only restarts
  without touching Tailscale Funnel; updated `README.md` restart troubleshooting notes.
- Added isolated regression suite `tests/test_restart_resilience.py`.

### Automated Testing, Legacy Isolation & Release Hardening (`M6`)
- `tests/_isolated_harness.py`: shared sandbox isolating all 9 legacy suites
  (`test_auth.py`, `test_tools.py`, `test_guardrails.py`, `test_phase3.py`–`test_phase7.py`)
  from production config/state by default while keeping explicit `--live` / `--live-mutate`
  opt-in.
- `release_gate.py`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`,
  `docs/RELEASE-CHECKLIST.md`: added automated pre-release validator (`config.example.json`
  schema, LF shell scripts, AST hygiene, SemVer tag matching, `"$TAG - Muse Agent"`
  release title check, prerelease flag on `-rc`/`-alpha`/`-beta` tags) and cross-platform
  Windows/Linux CI matrix checks.

### Self-Diagnostic Mode (`M5`)
- `doctor.py`, `start.ps1` (`-Doctor`/`-Json`), `start.sh` (`--doctor`/`--json`):
  strictly read-only 6-category diagnostics (`System`, `Processes`, `Networking`,
  `Security`, `GUI`, `Endpoints`) with zero disk mutations and secret redaction.
- Added isolated regression suite `tests/test_doctor.py`.

### Linux Parity & Multi-Node Identity (`M4` / `INC-005`)
- `capabilities.py`, `config.py`, `server.py`, `admin.py`, `tools/context_tools.py`:
  added configurable `server.name` node identity (`WindowsPCAgent` / `LinuxPCAgent`),
  centralized capability detection across Windows/X11/Wayland/Headless, and identical
  capability gating across `list_tools()`, `call_tool()`, and Dashboard Tools UI.
- `install-autostart.sh`, `watchdog.py` (`--sync-runtime`), `platform_os.py`, `start.sh`,
  `web/*`: non-destructive Linux systemd user autostart (`--enable`/`--disable`/
  `--status`/`--linger`), OS-aware Dashboard labels, and `Unavailable` tool badges.
- Added isolated regression suite `tests/test_linux_parity.py`.

### Muse File-Writing Compatibility (`M3` / `INC-004`)
- `file_io.py`, `tools/files_ext.py`: added 62nd built-in tool `write_template_file`
  with strict non-secret local placeholders (`GPA_LOCAL_*`, `GPA_PUBLIC_BASE_URL`,
  validated `GPA_CUSTOM_*`), rejecting unknown placeholders and obfuscation codecs.
- Standardized cross-platform atomic file writes (`mkstemp` + `fsync` + `os.replace`),
  size caps (`server.max_write_bytes`), CRLF/LF preservation, and Undo snapshots across
  file-writing tools; added `tests/test_file_writing_compat.py`.

### Process Supervisor & Non-Blocking Execution (`M2` / `INC-002`, `INC-003`, `INC-006`)
- New `process_supervisor.py`: cross-platform async `ProcessSupervisor` with
  dedicated asyncio daemon loop, Windows Job Objects (`KILL_ON_JOB_CLOSE`) +
  `taskkill` fallback, POSIX process-group `SIGTERM`→`SIGKILL` escalation,
  concurrent stdout/stderr draining, byte-capped per-job logs, seek-based
  `tail_log_file()`, 6 standardized job states (`queued`, `running`, `succeeded`,
  `failed`, `timed_out`, `cancelled`), semaphore concurrency cap, and startup
  orphan PID reconciliation.
- `server.py`: converted `run_command` to non-blocking `async` execution with
  configurable `server.sync_command_soft_timeout` (default `12`s) returning a
  tracked `job_id` and partial output while long commands finish in background.
- `tools/jobs.py`, `watchdog.py`, `web/app.js`: unified background jobs and
  scheduled/manual tasks through `process_supervisor.get_supervisor()`, removed
  duplicate shadowed `_exec_scheduled_task`, and enabled Stop for `queued` jobs.
- `platform_os.py`: added `PATHEXT` and non-secret OS runtime variables to
  `_SAFE_ENV_VARS` so PowerShell subprocesses resolve native executables cleanly
  under isolated environments.
- Added `tests/test_process_supervisor.py` (`23/23 PASS`) and wired into
  `.github/workflows/ci.yml`.

### Tailscale Port Isolation (`M1` / `INC-001`)
- New `tailscale_manager.py`: fixture-tested Serve/Funnel JSON status parser,
  exact port/backend/exposure ownership verification, pre-flight conflict
  detection across `443`/`8443`/`10000`, protected foreign private Serve
  safeguard, non-destructive `--https=<port>` apply & ownership-scoped teardown
  (never emits `reset`), and accurate `public-url.txt` formatting.
- `config.py` / `config.example.json`: added validated `tunnel.https_port`
  (default `443`; allowed `443`, `8443`, `10000`) and `tunnel.force_overwrite`
  (default `false`).
- `watchdog.py`, `start.ps1`, `start.sh`: integrated `tailscale_manager.py` for
  pre-flight conflict abort, conflict retry backoff, ownership-verified teardown,
  and accurate port-aware public URL output.
- `admin.py`, `web/index.html`, `web/app.js`: added read-only `GET /api/tunnel/status`,
  HTTPS port selector, explicit `force_overwrite` confirmation dialog, and live
  Tailscale port status display in Settings.
- Added `tests/test_tailscale_isolation.py` (`43/43 PASS`) and wired into
  `.github/workflows/ci.yml`.

### Security fixes

**Path containment (symlink / junction / ADS)**
- `security.py`: symlink/junction/ADS escape detection is now performed on the
  raw/unresolved path **before** `Path.resolve()` can destroy symlink
  information. Every path component is inspected with `lstat`, catching nested
  reparse points and broken/unreachable symlinks (fail closed).
- Reachable symlink/junction targets are validated against
  `access_scope.allowed_projects`; with no allowed projects configured, every
  symlink/junction/ADS is blocked.
- Retains bidirectional containment, Windows junction detection, and Alternate
  Data Stream (ADS) detection.

**DNS rebinding TOCTOU closure (egress proxy)**
- New `tools/egress_proxy.py`: local in-process egress proxy with connection-time
  DNS validation, IP pinning, HTTP absolute-form forwarding, HTTPS CONNECT
  (TLS passthrough, no interception), WebSocket (`ws`/`wss`) support, and a
  fail-closed lifecycle (proxy down ⇒ no direct-network fallback).
- `tools/browser.py`: Chromium is launched through the proxy (`proxy=`); Node
  HTTP stack preflight fetches are routed through the proxy via
  `_fetch_via_proxy()`. Loopback self-access (Dashboard `127.0.0.1:8768`, MCP
  health `127.0.0.1:8767`) stays direct and is guarded by the exact-origin
  allowlist + auth gate.
- `validate_destination()` accepts an injectable resolver for controlled
  rebinding simulation in tests.

### Tests added

- `tests/test_symlink_junction_containment.py`: SYM-001..SYM-012 (normal path,
  symlink to outside, broken symlink, nested symlink, Windows junction, ADS,
  symlink loop, non-existent safe target).
- `tests/test_dns_rebinding.py`: DNS-001..DNS-022 (injectable-resolver policy
  tests + real-proxy end-to-end tests: public allowed, private/rebinding
  blocked, proxy-unavailable fail-closed, loopback self-access).

### Test fixtures

- `tests/test_phase0_security.py`: AC6 vault fixture is now portable — it probes
  candidate vault roots (user home, repository root, system temp) through
  `security.check_path_access()` instead of hardcoding a Windows path. Passes on
  Windows (AppData and non-AppData checkouts) and Linux.

### CI (`.github/workflows/ci.yml`)

- Compile step now includes the new security test files.
- New CI steps: symlink/junction containment tests and DNS rebinding/egress proxy
  tests, run on both `ubuntu-latest` and `windows-latest`.
- Browser SSRF regression suite now runs cross-platform (was Windows-only;
  verified green on Linux via the egress proxy).

### Verification

- Windows: Phase 0 122/0, Phase 8 FAILS=0, Browser SSRF exit 0, SYM 14/0,
  DNS 27/0 — all from a clean `git archive HEAD` snapshot.
- Linux (via SSH, clean snapshot, isolated venv): Phase 0 122/0, Phase 8
  FAILS=0, Browser SSRF exit 0, SYM 14/0, DNS 27/0.
- Production files, services, firewall, ports 8767/8768 untouched. No push,
  merge, tag, or release performed.

### Known limitations

- Chromium bypasses its own proxy for loopback; self-access remains protected by
  the exact-origin allowlist (not widened).
- Proxy is a single local listener (`127.0.0.1`) managed alongside the browser
  lifecycle; it is not exposed publicly.
