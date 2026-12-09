# Session Log — Muse PC Agent

## 2026-12-06 — AIDF Consolidation, Defect Remediation & M0 Verification
- **Focus:** Audit all four divergent Git worktrees, eliminate naming collisions via AIDF milestones (`M0`–`M6`), independently verify all Phase 0 / Wave 2 security hardening tests, and consolidate onto `D:\jalal\Muse-PC-Agent-wt-phase1` (`phase1-security-hardening`).
- **Defects Caught & Fixed During Independent Verification:**
  1. `admin.py`: Removed two orphaned `except Exception as exc:` + `return JSONResponse({"ok": True, "job": meta, ...})` blocks in `api_templates_run()` (lines 1062–1064) and `api_commands_rerun()` (lines 1448–1450) that caused `py_compile` to fail with `SyntaxError`.
  2. `tools/browser.py`: Fixed 13/38 failures in `tests/test_browser_ssrf_runtime.py` caused by allowlisted literal loopback (`127.0.0.1`, `[::1]`) traffic being routed through `EgressProxy` (which strictly rejects loopback) and uppercase HTTP header keys (`Location` vs `location`) + partial body reads in `_fetch_via_proxy()`. Added `bypass="127.0.0.1,[::1]"` to Chromium launch proxy config, allowed pre-approved exact-origin literal loopback direct sockets in `_fetch_via_proxy()`, lowercased response header keys, and bounded body reads up to EOF/2 MiB while keeping `tools/egress_proxy.py` strictly fail-closed on all non-approved/hostname destinations.
- **Decisions Recorded:** `ADR-001` (translated/moved into `docs/DECISION-LOG.md`), `ADR-002` (AIDF Milestone Re-Alignment, Worktree Consolidation & Option B branch hold).
- **Verification Evidence (`D:\jalal\Muse-PC-Agent\.venv\Scripts\python.exe` in `wt-phase1`):**
  - `py_compile` across 35 files: `35/35 PASS` (`exit 0`)
  - `tests/test_phase0_security.py`: `PASS` (`FAILS=0`, `exit 0`)
  - `tests/test_symlink_junction_containment.py`: `14/14 PASS` (`exit 0`)
  - `tests/test_dns_rebinding.py`: `27/27 PASS` (`exit 0`)
  - `pytest tests/test_browser_ssrf_runtime.py -v`: `38 passed in 38.18s` (`BROWSER_SUITE_ASSERTIONS=105`, `exit 0`)
  - `tests/test_phase8_context.py`: `PASS` (`FAILS=0`, `exit 0`)
  - `tests/test_platform_os.py`: `PASS` (`Failures: 0`, `exit 0`)
  - *Scope note:* Linux runtime was not re-tested after the `admin.py` and `tools/browser.py` fixes during this Windows session.
- **Documentation & Cleanup:**
  - Deleted non-English root artifacts `ADR-001-local-egress-proxy.md` and `PHASE1-SECURITY-HARDENING-REPORT.md`.
  - Created 6 AIDF continuity documents in `docs/` and synchronized `IMPROVEMENT_PLAN.md`, `INCIDENT_LOG.md`, `IMPLEMENTATION_INVENTORY.md`, and `SECURITY.md`.
  - Removed redundant worktrees (`wt-docs-phase0`, `wt-phase0`) and branches (`phase0-doc-baseline`, `phase0-security-hardening`).
- **Handoff Notes:** `main` (`D:\jalal\Muse-PC-Agent`, `v1.4.1`) remains untouched. Next active work starts cleanly at **`M1` (`T-006` — Tailscale Port Isolation, `INC-001`)** inside `D:\jalal\Muse-PC-Agent-wt-phase1`.

## 2026-12-06 — Session 2: Milestone M1 Implementation & Verification (Tailscale Port Isolation)
- **Focus:** Implement and isolate `M1` (`INC-001`, `T-006`–`T-008`) across `tailscale_manager.py`, configuration schema, Watchdog, Windows/Linux startup scripts, and Admin Dashboard Settings UI/API.
- **Completed & Verified:**
  - Created `tailscale_manager.py` with `ALLOWED_HTTPS_PORTS = (443, 8443, 10000)`, fixture-tested `parse_tailscale_serve_json()`, `is_agent_owned_mapping()`, `inspect_tailscale_ports()`, `build_spawn_cmd()`, `build_teardown_cmds()`, `safe_apply_tunnel()`, `safe_teardown_tunnel()`, `format_public_url()`, and CLI flags (`--inspect`, `--apply`, `--teardown`, `--public-url`).
  - Wired `tunnel.https_port` (`443` default, validated `443`/`8443`/`10000`) and `tunnel.force_overwrite` (`False` default) into `config.py`, `config.example.json`, `watchdog.py`, `start.ps1`, `start.sh`, `admin.py` (`GET /api/tunnel/status`, `RESTART_REQUIRED_PATHS`, `api_status`, `api_control_emergency` dry-run), `web/index.html`, and `web/app.js`.
  - Created isolated suite `tests/test_tailscale_isolation.py` and wired it into `.github/workflows/ci.yml`.
- **Verification Evidence (`D:\jalal\Muse-PC-Agent\.venv\Scripts\python.exe` in `wt-phase1`):**
  - `start.ps1` PowerShell AST parse check: `0` parse errors
  - `py_compile` (37 files): `37/37 PASS` (`exit 0`)
  - `tests/test_tailscale_isolation.py`: `43/43 PASS` (`exit 0`)
  - `tests/test_phase0_security.py`: `PASS` (`FAILS=0`, `exit 0`)
  - `tests/test_symlink_junction_containment.py`: `14/14 PASS` (`exit 0`)
  - `tests/test_dns_rebinding.py`: `27/27 PASS` (`exit 0`)
  - `tests/test_phase8_context.py`: `PASS` (`FAILS=0`, `exit 0`)
  - `tests/test_platform_os.py`: `PASS` (`Failures: 0`, `exit 0`)
  - *Scope note:* Linux runtime (`start.sh` + Linux Tailscale CLI) was not executed in this Windows session and awaits CI / Linux test.
- **Handoff Notes:** `M1` is complete and verified on `phase1-security-hardening`. Ready for user decision: continue to **`M2` (Process Supervisor)** or merge/release **`M0 + M1`** (`T-005`).

## 2026-12-06 — Session 3: Milestone M2 Implementation & Verification (Process Supervisor)
- **Focus:** Implement and verify `M2` (`INC-002`, `INC-003`, `INC-006`, `T-009`–`T-012`) using one shared async Process Supervisor subsystem.
- **Defects Caught & Fixed During M2 Verification:**
  1. `process_supervisor.py`: `_ManagedJob.lock` used a non-reentrant `threading.Lock()`, causing self-deadlock when `_run_managed_job()` and `snapshot_dict()` called `meta_dict()` while holding the lock. Fixed with `threading.RLock()` and `_meta_dict_unlocked()`, keeping `notify_done()` outside lock scope.
  2. `platform_os.py`: `filter_subprocess_env()` omitted `PATHEXT` (and standard non-secret Windows OS vars like `COMSPEC`, `SYSTEMDRIVE`, `OS`, `PROGRAMFILES`), causing PowerShell subprocesses on Windows to silently skip native `.exe` invocations (e.g., `.venv\Scripts\python.exe`). Added safe non-secret OS runtime keys to `_SAFE_ENV_VARS`.
- **Completed & Verified:**
  - Created `process_supervisor.py` with Windows Job Objects (`KILL_ON_JOB_CLOSE`), POSIX process-group `SIGTERM`→`SIGKILL` escalation, concurrent pipe draining with incremental UTF-8 decoder & bounded log cap, seek-based `tail_log_file()`, 6 standardized job states, semaphore concurrency caps, and startup `reconcile_orphans()`.
  - Updated `config.py` / `config.example.json` (`sync_command_soft_timeout=12`, `max_concurrent_jobs=8`, `max_job_log_bytes=5242880`), converted `server.run_command` to `async` soft-timeout handoff, routed `tools/jobs.py` and `watchdog.execute_task_with_security` through `process_supervisor`, removed duplicate dead `_exec_scheduled_task` in `watchdog.py`, and updated `web/app.js` to show Stop for `queued` jobs.
  - Created isolated suite `tests/test_process_supervisor.py` (`23/23 PASS`) and wired into `.github/workflows/ci.yml`.
- **Verification Evidence (`D:\jalal\Muse-PC-Agent\.venv\Scripts\python.exe` in `wt-phase1`):**
  - `py_compile` (39 files): `39/39 PASS` (`exit 0`)
  - `tests/test_process_supervisor.py`: `23/23 PASS` (`exit 0`)
  - `tests/test_tailscale_isolation.py`: `43/43 PASS` (`exit 0`)
  - `tests/test_phase0_security.py`: `PASS` (`FAILS=0`, `exit 0`)
  - `tests/test_symlink_junction_containment.py`: `14/14 PASS` (`exit 0`)
  - `tests/test_dns_rebinding.py`: `27/27 PASS` (`exit 0`)
  - `tests/test_phase8_context.py`: `PASS` (`FAILS=0`, `exit 0`)
  - `tests/test_platform_os.py`: `PASS` (`Failures: 0`, `exit 0`)
  - *Scope note:* Linux runtime execution has not been re-run in this Windows session.
- **Handoff Notes:** `M2` is complete and verified on `phase1-security-hardening`. Ready for user decision: proceed to **`M3` (Muse File-Writing Compatibility)** or merge/release **`M0 + M1 + M2`** (`T-005`).

## 2026-12-06 — Session 4: Milestone M3 Implementation & Verification (Muse File-Writing Compatibility)
- **Focus:** Implement and verify `M3` (`INC-004`, `T-013`–`T-014`) with a shared atomic file I/O subsystem and strict non-secret local template substitution.
- **Completed & Verified:**
  - Created `file_io.py` providing cross-platform atomic writes (`tempfile.mkstemp` + `fsync` + `os.replace` with retry & orphan `.tmp` cleanup), validated text encodings (disallowing Base64/hex/rot13/zlib obfuscation codecs), `server.max_write_bytes` enforcement (default 10 MiB, clamped 64 KiB–50 MiB), CRLF/LF-preserving reads, binary NUL-byte rejection, and single-pass `render_template_strict()` over approved built-in URLs/ports, sanitized `GPA_PUBLIC_BASE_URL` origin, and validated non-secret `features.template_placeholders` (`GPA_CUSTOM_*`).
  - Added `write_template_file` (62nd built-in tool) in `tools/files_ext.py` and wired it through `tool_registry.py`, `security.py` (`_FILE_AND_GIT_TOOLS`, approval previews, atomic Undo restore), and `server.py` (`check_path_access`, `snapshot_for_undo`) without echoing resolved local URLs or tokens in MCP outputs or `actions.log`.
  - Standardized atomic writes onto `file_io` across `server.py` (`write_file`), `tools/files_ext.py` (`edit_file` with CRLF preservation and binary guard), `tools/obsidian.py`, `tools/productivity.py`, `agent_brain.py`, and `security.py` (`restore_undo`).
  - Created isolated suite `tests/test_file_writing_compat.py` (T1–T10, zero production delta), updated built-in tool count assertions (`61` → `62`) in `tests/test_phase0_security.py` and `tests/test_phase8_context.py`, and wired `file_io.py` + `tests/test_file_writing_compat.py` into `.github/workflows/ci.yml`.
- **Verification Evidence (`D:\jalal\Muse-PC-Agent\.venv\Scripts\python.exe` in `wt-phase1`):**
  - `py_compile` (43 files): `43/43 PASS` (`exit 0`)
  - `tests/test_file_writing_compat.py`: `PASS` (`FAILS=0`, `exit 0`)
  - `tests/test_phase0_security.py`: `PASS` (`FAILS=0`, `exit 0`)
  - `tests/test_symlink_junction_containment.py`: `14/14 PASS` (`exit 0`)
  - `tests/test_dns_rebinding.py`: `27/27 PASS` (`exit 0`)
  - `tests/test_phase8_context.py`: `PASS` (`FAILS=0`, `exit 0`)
  - `tests/test_platform_os.py`: `PASS` (`Failures: 0`, `exit 0`)
  - `tests/test_tailscale_isolation.py`: `43/43 PASS` (`exit 0`)
  - `tests/test_process_supervisor.py`: `23/23 PASS` (`exit 0`)
  - `pytest tests/test_browser_ssrf_runtime.py -v`: `38 passed in 37.94s` (`exit 0`)
  - *Scope note:* Linux runtime execution (POSIX permission preservation, Linux CI scripts) has not been executed in this Windows session.
- **Handoff Notes:** `M3` is complete and verified on `phase1-security-hardening`. Ready for user decision: proceed to **`M4` (Linux Parity & Multi-Node Support)** or merge/release **`M0 + M1 + M2 + M3`** (`T-005`).

## 2026-12-06 — Session 5: Milestone M4 Implementation & Verification (Linux Parity & Multi-Node Support)
- **Focus:** Implement and verify `M4` (`INC-005`, `T-015`–`T-017`) across node identity, central platform capabilities, non-destructive Linux autostart, and Dashboard UI/API parity.
- **Completed & Verified:**
  - Created `capabilities.py` with centralized detection across Windows, Linux X11, Linux Wayland, and Headless sessions (`uia`, `clipboard`, `screenshot`, `mouse_keyboard`, `window_management`, `browser`, `notifications`, `autostart_backend`) plus `build_node_summary()`.
  - Added configurable `server.name` to `config.py` and `config.example.json` (with platform defaults `WindowsPCAgent` / `LinuxPCAgent` via `platform_os.default_server_name()`), tracked in `admin.RESTART_REQUIRED_PATHS`, and wired into `server.py`, `admin.py`, and `tools/context_tools.py`.
  - Enforced identical platform capability gating in `PolicyFastMCP.list_tools()`, `PolicyFastMCP.call_tool()` (`capability_blocked` audit log), `context_tools._build_capability_domains()`, and `admin.api_tools_get()` while retaining all 62 built-in tools on Windows.
  - Hardened Linux autostart: created LF-clean `install-autostart.sh` (`--enable`/`--disable`/`--status`/`--linger`), added `watchdog.py --sync-runtime`, quoted systemd unit directives with `After=network-online.target` (no `tailscaled.service` assumption), ensured disabling never passes `--now` or `stop`, and updated `start.sh --status` to report node name, HTTPS port, and public `/health`.
  - Updated Dashboard (`web/index.html`, `web/i18n.js`, `web/app.js`) to display `#nodeMetaBar` and `#nodeIdentitySub`, remove hardcoded Windows/61/54 strings, handle POSIX `/` mount tabs, add `server.name` in Settings, and show `Unavailable` badges for host-unsupported tools.
  - Created isolated suite `tests/test_linux_parity.py` (`FAILS=0`), updated platform-aware tool count checks in `tests/test_phase0_security.py` and `tests/test_phase8_context.py`, and wired into `.github/workflows/ci.yml`.
- **Verification Evidence (`D:\jalal\Muse-PC-Agent\.venv\Scripts\python.exe` in `wt-phase1`):**
  - `py_compile` (45 files): `45/45 PASS` (`exit 0`)
  - `tests/test_linux_parity.py`: `PASS` (`FAILS=0`, `exit 0`)
  - `tests/test_platform_os.py`: `PASS` (`Failures: 0`, `exit 0`)
  - `tests/test_file_writing_compat.py`: `PASS` (`FAILS=0`, `exit 0`)
  - `tests/test_phase0_security.py`: `PASS` (`FAILS=0`, `exit 0`)
  - `tests/test_symlink_junction_containment.py`: `14/14 PASS` (`exit 0`)
  - `tests/test_dns_rebinding.py`: `27/27 PASS` (`exit 0`)
  - `tests/test_phase8_context.py`: `PASS` (`FAILS=0`, `exit 0`)
  - `tests/test_tailscale_isolation.py`: `43/43 PASS` (`exit 0`)
  - `tests/test_process_supervisor.py`: `23/23 PASS` (`exit 0`)
  - `pytest tests/test_browser_ssrf_runtime.py -v`: `38 passed in 39.72s` (`exit 0`)
  - *Scope note:* Live Linux execution (`bash -n install-autostart.sh`, live `systemd --user`) awaits `ubuntu-latest` CI or Linux host run.
- **Handoff Notes:** `M4` is complete and verified on `phase1-security-hardening`. Ready for user decision: proceed to **`M5` (Self-Diagnostic Mode `--doctor` / `-Doctor`)** or merge/release **`M0`–`M4`** (`T-005`).

## 2026-12-06 — Session 6: Milestone M5 Implementation & Verification (Self-Diagnostic Mode)
- **Focus:** Implement and verify `M5` (`T-018`–`T-019`) adding strictly read-only 6-category diagnostics via `doctor.py`, `start.ps1 -Doctor`, and `start.sh --doctor`.
- **Completed & Verified:**
  - Created `doctor.py` checking `System`, `Processes`, `Networking`, `Security`, `GUI`, and `Endpoints` with `--json` and `--base-dir` CLI options, direct read-only config/jobs/heartbeat parsing (bypassing `cfg.load()` and `process_supervisor.get_supervisor()` to avoid disk writes/threads), read-only `security.check_path_access` verification with `audit_log` suppressed, and in-memory secret scrubbing across all report strings.
  - Wired `-Doctor` / `-Json` into `start.ps1` and `--doctor` / `--json` into `start.sh` before any log directory creation, process shutdown, or Tailscale call.
  - Created isolated suite `tests/test_doctor.py` (`FAILS=0`, D1–D5) verifying 0 disk delta (even on corrupt `config.json` and missing `logs/`), secret non-disclosure, failure/warning detection, script AST/LF integrity, and CLI `--json` execution, and added `doctor.py` + `tests/test_doctor.py` to `.github/workflows/ci.yml`.
- **Verification Evidence (`D:\jalal\Muse-PC-Agent\.venv\Scripts\python.exe` in `wt-phase1`):**
  - `start.ps1` AST parse: `0` errors; `start.sh` LF check: zero `\r` bytes
  - `py_compile` (47 files): `47/47 PASS` (`exit 0`)
  - `tests/test_doctor.py`: `PASS` (`FAILS=0`, `exit 0`)
  - `tests/test_linux_parity.py`: `PASS` (`FAILS=0`, `exit 0`)
  - `tests/test_platform_os.py`: `PASS` (`Failures: 0`, `exit 0`)
  - `tests/test_file_writing_compat.py`: `PASS` (`FAILS=0`, `exit 0`)
  - `tests/test_phase0_security.py`: `PASS` (`FAILS=0`, `exit 0`)
  - `tests/test_symlink_junction_containment.py`: `14/14 PASS` (`exit 0`)
  - `tests/test_dns_rebinding.py`: `27/27 PASS` (`exit 0`)
  - `tests/test_phase8_context.py`: `PASS` (`FAILS=0`, `exit 0`)
  - `tests/test_tailscale_isolation.py`: `43/43 PASS` (`exit 0`)
  - `tests/test_process_supervisor.py`: `23/23 PASS` (`exit 0`)
  - `pytest tests/test_browser_ssrf_runtime.py -v`: `38 passed in 37.93s` (`exit 0`)
  - *Scope note:* Live Linux `./start.sh --doctor` and live POSIX `chmod 600` checks await `ubuntu-latest` CI or Linux host run.
- **Handoff Notes:** `M5` is complete and verified on `phase1-security-hardening`. Ready for user decision: proceed to **`M6` (Automated Testing, Legacy Isolation & Release Hardening)** or merge/release **`M0`–`M5`** (`T-005`).

## 2026-12-06 — Session 7: Milestone M6 Implementation & Verification (Testing Isolation, CI & Release Hardening)
- **Focus:** Implement and verify `M6` (`T-020`–`T-021` DONE; `T-022` ready & gated) by isolating all 9 legacy suites, adding `release_gate.py`, and hardening CI + release workflows.
- **Completed & Verified:**
  - Created `tests/_isolated_harness.py` (`isolated_agent_sandbox`, `snapshot_production_state`, `verify_zero_production_delta`) and refactored all 9 legacy test suites (`test_auth.py`, `test_tools.py`, `test_guardrails.py`, `test_phase3.py`–`test_phase7.py`) to 100% isolated default execution with explicit `--live`/`--live-mutate` opt-in.
  - Created `release_gate.py` and `tests/test_release_gate.py` verifying `config.example.json` schema/invariants, LF shell scripts, Python AST & conflict marker hygiene, SemVer `VERSION == tag`, and `.github/workflows/release.yml` `"$TAG - Muse Agent"` title policy.
  - Expanded `.github/workflows/ci.yml` (dynamic `*.py`/`tools/*.py`/`tests/*.py` compile, `release_gate.py`, `bash -n *.sh` on Linux, `.ps1` AST on Windows, all 21 test suites) and hardened `.github/workflows/release.yml` (`gate` job before `release` + automatic `--prerelease` for `-rc` tags) plus added `docs/RELEASE-CHECKLIST.md`.
- **Verification Evidence (`D:\jalal\Muse-PC-Agent\.venv\Scripts\python.exe` in `wt-phase1`):**
  - PowerShell AST check (all 6 `*.ps1`): `0` parse errors; all 5 `*.sh` verified pure LF
  - `release_gate.py`: `RELEASE_GATE=PASS` (`exit 0`)
  - `py_compile` (50 files): `50/50 PASS` (`exit 0`)
  - Core & hardening suites (12/12 PASS): `test_release_gate` (`FAILS=0`), `test_doctor` (`FAILS=0`), `test_linux_parity` (`FAILS=0`), `test_platform_os` (`Failures: 0`), `test_file_writing_compat` (`FAILS=0`), `test_tailscale_isolation` (`43/43`), `test_process_supervisor` (`23/23`), `test_phase0_security` (`FAILS=0`), `test_phase8_context` (`FAILS=0`), `test_symlink_junction_containment` (`14/14`), `test_dns_rebinding` (`27/27`), `pytest test_browser_ssrf_runtime.py` (`38 passed`)
  - Isolated legacy suites (9/9 PASS, zero production delta): `test_auth` (`Failures: 0`), `test_tools` (`11/11`), `test_guardrails` (`Failures=0`), `test_phase3` (`Failures=0`), `test_phase4` (`Failures=0`), `test_phase5` (`Failures=0`), `test_phase6a` (`Failures=0`), `test_phase6b` (`Failures=0`), `test_phase7` (`FAILS=0`)
  - *Scope note:* Linux CI execution (`ubuntu-latest` matrix + `release.yml`) awaits GitHub Actions run after merge/push (`G7`).
- **Handoff Notes:** All planned engineering milestones `M0`–`M6` are DONE and verified on `phase1-security-hardening`. Ready for user **`G7` Merge & Release Decision** (`v1.5.0-rc.1` or `v1.5.0`). `M-INV` (`INC-008`) remains `BLOCKED — USER APPROVAL REQUIRED`.

## 2026-12-06 — Session 8: M-INV (INC-008) Investigation & Local Restart-Resilience Hardening
- **Focus:** Execute read-only investigation of `INC-008` (`2026-12-04T13:03:12` Dashboard restart interruption) and implement local Point 1 hardening (`T-023`) on `phase1-security-hardening` without touching live services (`NO MCP RESTART`).
- **Investigation Findings:**
  - Read-only correlation (`actions.log`, `watchdog.log`, `server.err.log`) confirmed ~8–9s hard-kill restart downtime (`Stop-Process -Force`, 0 graceful shutdown messages across 49 restarts), immediate external MCP success, and ~16.5m absence of Muse calls (`H1` upstream connector backoff triggered by abrupt TCP `RST` / `WinError 10054` + funnel/port disruption).
  - In-memory `mcp==1.30.0` `stateless_http=True` ASGI probing falsified `H3` (`POST /mcp` with stale `mcp-session-id` returns `200 OK`), while exposing that `GET /mcp` hung open indefinitely instead of returning `405`.
  - Linux `start.sh` unconditionally ran `--teardown` via `stop_all` during normal restarts, and read-only live observation on `2026-12-06` detected `v1.4.1` PID `6400` wedged (`LISTENING` but `SYN_SENT` on `/health`) while `watchdog.py` only checked `server.poll() is not None`.
- **Completed & Verified:**
  - `server.py`: Added `StatelessGetGuardMiddleware` (`405 Allow: POST` on `GET /mcp` inside `BearerTokenMiddleware`), outermost redacted `MCPRequestObservabilityMiddleware`, and PID-scoped sentinel graceful shutdown (`graceful_stop_sentinel_path` / `run_with_graceful_sentinel` writing `logs/server.pid` to cover Windows `.venv` launcher shims).
  - `start.sh`: Split `stop_processes()` (graceful `TERM` poll before `KILL`, zero teardown) from `stop_all()` (`--stop` only) and moved `--apply` before `stop_processes()` with pure LF preserved.
  - `start.ps1`: Added `Stop-ProcessesGracefully` (stopping watchdog first, triggering sentinel drain on `server.py`, then cleaning survivors) and ran Tailscale/`mcp` preflight checks before stopping running processes (skipping redundant 2s sleep on `already_configured`).
  - `watchdog.py`: Added `http_health_alive()`, `evaluate_server_health()`, and `graceful_stop_process()` with startup grace (`20s`) and threshold (`6` consecutive failed `/health` probes) auto-recovery for wedged servers.
  - `admin.py`: Added `POST /api/control/restart_mcp` (`_resolve_live_server_pid` + async `watchdog.graceful_stop_process`) and documented the restart/backoff nuance in `README.md`, `docs/INCIDENT_LOG.md`, and `docs/TASKS.md`.
  - Created isolated suite `tests/test_restart_resilience.py` (`FAILS=0`) and wired into `.github/workflows/ci.yml`.
- **Verification Evidence (`D:\jalal\Muse-PC-Agent\.venv\Scripts\python.exe` in `wt-phase1`):**
  - PowerShell AST check (all 6 `*.ps1`): `0` parse errors; all 5 `*.sh` pure LF
  - `py_compile` (51 files): `51/51 PASS` (`exit 0`); `release_gate.py`: `RELEASE_GATE=PASS` (`exit 0`)
  - All 13 core/hardening suites + 9 isolated legacy suites (**22/22 suites PASS**, including `tests/test_restart_resilience.py` `FAILS=0`, `pytest tests/test_browser_ssrf_runtime.py -v` `38 passed in 39.55s`, `test_phase7.py` `FAILS=0`, zero production delta).
- **Handoff Notes:** `M0`–`M6` and `M-INV` Point 1 are complete and verified on `phase1-security-hardening`. Ready for **`G7` Merge & Release** (`v1.5.0-rc.1` or `v1.5.0`) or optional opt-in isolated funnel trace reproduction.

## 2026-12-06 — Session 9: G7 Prerelease Cut (`v1.5.0-rc.1`)
- **Focus:** Prepare `v1.5.0-rc.1` (`VERSION`, `CHANGELOG.md`, `release.yml`, AIDF docs), verify `release_gate.py --tag v1.5.0-rc.1` and `tests/test_release_gate.py`, merge into `main`, push + tag `v1.5.0-rc.1`, clean up `wt-phase1`, and restart local Windows services per user approval.

## 2026-12-07 — Session 10: `-rc.1` Fixes, Cross-Platform CI Green & Stable Release `v1.5.0`
- **Completed & Verified:**
  - Fixed `config.py` v1→v2 pending-migration backup spam (`create_backup=False` on preview), added Admin Dashboard `#migrationBanner` consent UI (`web/index.html`, `web/app.js`), fixed `start.ps1 -Status` `Get-PublicUrl`, and fixed CI test portability (`tests/test_guardrails.py`, `tests/test_phase8_context.py`, `tests/test_phase3.py`).
  - `Cross-Platform CI` run `47736025344` passed 100% on both `ubuntu-latest` (`1m36s`) and `windows-latest` (`2m38s`); live Windows MCP `initialize` & `tools/list` verified returning `62` tools.
  - Bumped `VERSION` to `1.5.0`, finalized `CHANGELOG.md` and `docs/TASKS.md` (`T-022` → `DONE`), tagged `v1.5.0`, and published GitHub Release `v1.5.0 - Muse Agent` via `gh`.
