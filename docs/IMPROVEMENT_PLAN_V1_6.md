# Muse PC Agent — v1.6.0 Final Improvement Plan (Milestone M7)

**Last Updated:** 2026-12-08  
**Repository Baseline:** `main` at `e212215` (`VERSION`: `1.5.2`, tag: `v1.5.2` — **RELEASED / PUBLISHED**)  
**Target Milestone:** **`M7` (`v1.6.0`)** — Post-Release Hardening, Egress Proxy Reliability, Supply-Chain & DX  
**Target Platforms:** Windows 10/11 + Linux (X11, Wayland, Headless)  
**Document Status:** **RELEASED — `v1.6.0`** (Packages 1–7 + 2 Post-Audit Fixes Complete; Locally Integrated; Hosted CI `8/8` & Release Assets `10/10` Green; Tag `v1.6.0` & GitHub Release Published and Verified `2026-12-08T12:06:20Z`; Production Deployment & Worktree Cleanup Pending Separate Approval)

> **Architectural Invariant:** **Muse remains the AI brain. Muse PC Agent remains the local execution, security, and orchestration layer.**  
> No package in this plan migrates primary AI interaction away from Muse Custom MCP, introduces breaking changes to `config.json` v2 schema, or weakens Phase 0 security invariants.

---

## 1. Executive Summary

Following the stabilization of `v1.5.0` (`M0`–`M6`, `M-INV`), the Admin Dashboard simplification (`v1.5.1`), and the fresh-install schema version fix (`v1.5.2`, Issue #1), a comprehensive repository audit identified **13 verified findings (`F-01` – `F-13`)** across security defaults, local egress proxy correctness/resource management, CI/release parity, supply-chain pinning, documentation accuracy, and issue diagnostics.

This Final Improvement Plan organizes all 13 findings into **7 sequential, reversible packages (`Package 1` – `Package 7`)** under Milestone **`M7` (`v1.6.0`)**:
- **P1 Critical Security Defaults (`Package 1`)**: Align fresh-install defaults and `safe_coding` profile with least-privilege (`deny`, `project` scope, `require_approval=true`), add workspace onboarding, and gate public Funnel exposure on explicit consent.
- **P2 Egress Proxy Reliability (`Packages 2–3`)**: Reproduce and fix HTTP request body framing/loss edge cases in `tools/egress_proxy.py`, enforce active connection caps (`_MAX_CONNECTIONS`), and replace non-terminating socket timeouts with monotonic idle deadlines.
- **P2 CI, Release & Installer Supply Chain (`Packages 4–5`)**: Align Python version CI coverage with documentation, run the full security suite on release gates at the exact commit SHA, extract a reusable CI workflow, pin default installers to stable release tags, and publish/verify `SHA256SUMS.txt`.
- **P3 Developer Experience & Diagnostics (`Packages 6–7`)**: Generate tool counts from `ToolRegistry`, sync `README.md` verification commands and OS tool deltas, enrich the v1→v2 Migration Preview UI, add GitHub issue templates, and build a local, user-reviewed, redacted diagnostic bundle (`doctor.py --bundle`).

---

## 2. Verified Findings (`F-01` – `F-13`)

Every finding has been verified against `main` (`e212215` / `v1.5.2`) and classified strictly into one of four categories:
- **Confirmed bug**: Deterministic defect observed in source code/runtime behavior.
- **Confirmed design inconsistency**: Verified mismatch between components, configs, workflows, or documentation.
- **Valid improvement recommendation**: Verified gap where adding tooling/UX/verification improves safety or maintainability.
- **Potential bug requiring reproduction**: Static inspection indicates a likely defect, but a failing reproduction test is mandatory before modifying implementation.

| ID | Area | Classification | Verified Evidence in Repository (`e212215`) | Priority | Mapped Package |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **F-01** | Fresh-install defaults | **Confirmed design inconsistency** | `config.py` `DEFAULT_CONFIG` uses `default_policy="deny"`, `require_approval=True`, `access_scope.mode="project"`, `allowed_projects=[]`. `config.example.json` (fixed to `"version": 2` in `v1.5.2`) still sets `default_policy="allow"`, `require_approval=false`, `access_scope.mode="full"`, `tunnel.expose="public"`, and `setup.ps1` copies it on fresh install. | **P1** | Package 1 |
| **F-02** | `safe_coding` preset | **Confirmed design inconsistency** | `profiles.py` (`_builtin_profiles()`) defines `safe_coding` with `default_policy="allow"`, `require_approval=False`, and `access_scope_mode="project_if_configured"` (falls back to `full` when `allowed_projects` is empty). | **P1** | Package 1 |
| **F-03** | Egress proxy HTTP body | **Potential bug requiring reproduction** *(confirmed static flaw)* | In `tools/egress_proxy.py`, `_read_block()` reads 4096B chunks until `\r\n\r\n`; `handle()` splits `raw.split(b"\r\n\r\n", 1)[0]` and drops any body bytes already read in the same TCP segment before reading `Content-Length`. Must be reproduced via failing tests before editing. | **P2** | Package 2 |
| **F-04** | Egress proxy connection cap | **Confirmed bug** | `tools/egress_proxy.py` defines `_MAX_CONNECTIONS = 64` (line 86), but `ThreadingTCPServer` / `handle()` has no semaphore or admission control enforcing it. | **P2** | Package 3 |
| **F-05** | Egress proxy idle timeout | **Confirmed bug** | In `tools/egress_proxy.py`, `_copy()` (lines 195–221) and `_pump_one_way()` catch `socket.timeout` and `continue`, so idle connections never close on deadline. | **P2** | Package 3 |
| **F-06** | Python CI matrix vs README | **Confirmed design inconsistency** | `README.md` claims `Python 3.11 – 3.14`, whereas `.github/workflows/ci.yml` and `release.yml` only test `python-version: "3.12"`. | **P2** | Package 4 |
| **F-07** | Release gate vs CI suite | **Confirmed design inconsistency** | `.github/workflows/ci.yml` runs all suites (including `test_symlink_junction_containment.py`, `test_dns_rebinding.py`, `test_browser_ssrf_runtime.py`, and 9 legacy isolated suites), while `.github/workflows/release.yml` only runs 10 core/gate suites. | **P2** | Package 4 |
| **F-08** | Transitive dependency lock | **Valid improvement recommendation** | `requirements.txt` pins direct dependencies only; no transitive hash-lock exists. Cross-platform wheel hash differences make full transitive hash-locking a **Deferred Item**. | **Deferred** | Deferred |
| **F-09** | Installer branch pinning & checksums | **Confirmed design inconsistency** | `README.md` (`install.ps1` / `install.sh`) and installer flows pull from mutable `main` branch (`raw.githubusercontent.com/.../main/...`) without `SHA256SUMS.txt` verification. | **P2** | Package 5 |
| **F-10** | Tool count drift | **Confirmed design inconsistency** | `README.md` states `61 MCP tools`, while `ToolRegistry` registers `62` built-in tools on Windows (`60` available on Linux). | **P3** | Package 6 |
| **F-11** | Verification guide drift | **Confirmed design inconsistency** | `README.md` verification section lists outdated manual test commands and omits newer isolated suites (`test_doctor.py`, `test_restart_resilience.py`, `test_browser_ssrf_runtime.py`, etc.). | **P3** | Package 6 |
| **F-12** | Migration preview detail | **Valid improvement recommendation** | `#migrationBanner` in `web/index.html` / `web/app.js` offers `Accept v2 Migration` / `Keep v1 Config`, but does not show a field-by-field preview of changed/preserved keys and security posture impact. | **P3** | Package 6 |
| **F-13** | MCP disconnect diagnostics (Issue #2) | **Potential bug requiring reproduction** / **Valid improvement recommendation** | Issue #2 reflects Muse context-compression clearing MCP tool declarations; however, local diagnostic evidence collection lacks an issue template and a redacted diagnostic bundle (`doctor.py --bundle`). | **P3** | Package 7 |

---

## 3. Prioritized Roadmap

| Priority | Package | Milestone | Findings Addressed | Execution Order |
| :---: | :--- | :---: | :--- | :---: |
| **P1** | **Package 1 — Fresh-Install Defaults & Safe Coding** | `M7` | `F-01`, `F-02` | 1 |
| **P2** | **Package 2 — Egress Proxy HTTP Correctness** | `M7` | `F-03` | 2 |
| **P2** | **Package 3 — Egress Proxy Resource Management** | `M7` | `F-04`, `F-05` | 3 |
| **P2** | **Package 4 — CI Matrix & Release Gate** | `M7` | `F-06`, `F-07` | 4 |
| **P2** | **Package 5 — Installer Pinning & Checksum** | `M7` | `F-09` | 5 |
| **P3** | **Package 6 — Documentation & Migration Preview** | `M7` | `F-10`, `F-11`, `F-12` | 6 |
| **P3** | **Package 7 — Diagnostics & Issue Template** | `M7` | `F-13` | 7 |

---

## 4. Package Breakdown

| Package | Primary Component(s) | Core Deliverable | Checkpoint Commit Target |
| :--- | :--- | :--- | :--- |
| **Package 1** | `config.example.json`, `profiles.py`, `setup.ps1`, `setup.sh`, `admin.py` / `web/` | Conservative fresh-install defaults, fail-closed `safe_coding`, workspace onboarding, explicit public Funnel consent | `M7-P1`: Safe defaults & onboarding |
| **Package 2** | `tools/egress_proxy.py`, `tests/test_egress_proxy_http.py` | Reproduction tests + exact request body framing, `Content-Length` validation, explicit `chunked` rejection | `M7-P2`: Egress proxy HTTP framing |
| **Package 3** | `tools/egress_proxy.py`, `tests/test_egress_proxy_resources.py` | Pre-thread admission control (`_MAX_CONNECTIONS`), `503` overload response, monotonic idle deadlines per protocol | `M7-P3`: Egress proxy limits & deadlines |
| **Package 4** | `.github/workflows/ci.yml`, `.github/workflows/release.yml`, reusable workflow | Verified Python matrix (Windows + Linux), full security suite in `release.yml`, SHA-pinned gate | `M7-P4`: CI & release parity |
| **Package 5** | `install.ps1`, `install.sh`, `install-windows.bat`, `.github/workflows/release.yml`, `README.md` | Tag-pinned stable installers, `SHA256SUMS.txt` generation & verification, non-destructive upgrade/backup | `M7-P5`: Tag-pinned verified installers |
| **Package 6** | `tool_registry.py`, `README.md`, `admin.py`, `web/index.html`, `web/app.js` | Registry-sourced tool count + OS delta docs, synced verification guide, detailed v1→v2 Migration Preview | `M7-P6`: Docs parity & migration preview |
| **Package 7** | `.github/ISSUE_TEMPLATE/`, `doctor.py`, `tests/test_doctor.py` | GitHub issue templates + `doctor.py --bundle` allowlisted, user-reviewed, secret-redacted diagnostic bundle | `M7-P7`: Issue templates & safe bundle |

---

## 5. Detailed Scope per Package

### Package 1 — Fresh-Install Defaults & Safe Coding (`P1`)
- **Objective**: Ensure every fresh installation and `safe_coding` profile enforces least-privilege by default (`deny`, `require_approval=true`, `project` scope) and requires explicit user action before enabling `full` access or public Tailscale Funnel.
- **Affected Files / Components**: `config.example.json`, `config.py`, `profiles.py`, `setup.ps1`, `setup.sh`, `web/index.html`, `web/app.js`, `tests/test_phase0_security.py`.
- **In-Scope**:
  - Align `config.example.json` with `DEFAULT_CONFIG` (`default_policy="deny"`, `require_approval=true`, `access_scope.mode="project"`, `allowed_projects=[]`, `tunnel.expose="private"` or explicit consent prompt in setup).
  - Fix `safe_coding` in `profiles.py`: set `default_policy="deny"` (explicitly allowing safe read/coding tools), `require_approval=True` for mutating/destructive operations, and remove `project_if_configured` fallback to `full` (stay `project` with empty `allowed_projects` and emit clear workspace-configuration guidance).
  - Add workspace onboarding prompt/guidance in `setup.ps1`, `setup.sh`, and Dashboard when `allowed_projects` is empty.
  - Require explicit user confirmation in `setup.ps1` / `setup.sh` before activating public Tailscale Funnel; preserve `private` (Tailscale Serve) and `none` (local-only) modes.
- **Out-of-Scope**: Changing `config.json` v2 schema structure or breaking existing migrated user configs.
- **Acceptance Criteria**:
  1. Fresh `setup.ps1` / `setup.sh` produces `config.json` with `version=2`, `default_policy="deny"`, `require_approval=true`, `access_scope.mode="project"`.
  2. Applying `safe_coding` with empty `allowed_projects` keeps `access_scope.mode="project"` (never becomes `full`) and returns actionable workspace setup guidance.
  3. Public Funnel is never enabled silently without explicit user confirmation; `private` and `local-only` modes remain functional.
- **Regression Tests**: `tests/test_phase0_security.py`, `tests/test_release_gate.py`, plus new assertions in `test_phase0_security.py` covering `safe_coding` with empty `allowed_projects` and `config.example.json` conservative defaults.
- **Dependencies**: None (starting package).
- **Risks**: New users might think tools are missing if `allowed_projects` is empty; mitigated by clear onboarding banners/prompts in setup & Dashboard.
- **Rollback Strategy**: Single isolated checkpoint commit; `git revert <sha>` restores previous defaults without affecting existing `config.json` files.
- **Definition of Done**: All tests pass on Windows `.venv`; `release_gate.py` passes; no existing user `config.json` mutated.

---

### Package 2 — Egress Proxy HTTP Correctness (`P2`)
- **Objective**: Reproduce potential HTTP request-body framing loss (`F-03`) first, then fix body preservation, header validation, and framing ambiguity handling in `tools/egress_proxy.py`.
- **Affected Files / Components**: `tools/egress_proxy.py`, `tests/test_egress_proxy_http.py` (new), `tests/test_browser_ssrf_runtime.py`.
- **In-Scope**:
  - **Step 1 (Mandatory Reproduction First)**: Write failing regression tests for single-TCP-send header+body, split-send header+body, large body (>4096B), and client disconnect mid-body before touching `tools/egress_proxy.py`.
  - Fix `_read_block()` / `handle()` to preserve remainder bytes after `\r\n\r\n` and forward exact `Content-Length` bytes.
  - Validate `Content-Length` strictly (non-negative integer, reject malformed values with `400`).
  - Reject duplicate/conflicting `Content-Length` headers (`400`) and mixed `Transfer-Encoding` + `Content-Length` framing ambiguity (`400`).
  - Explicitly reject `Transfer-Encoding: chunked` (`501 Not Implemented`) if not supported, rather than hanging or corrupting upstream streams.
  - Handle premature client disconnect cleanly without hanging sockets or leaking unhandled exceptions.
- **Out-of-Scope**: Adding full `Transfer-Encoding: chunked` streaming proxy engine (explicit rejection is cleaner and safer for SSRF control) or modifying `tools/browser.py` policy rules.
- **Acceptance Criteria**:
  1. Reproduction test initially demonstrates body loss/corruption on current code, then passes 100% after the fix.
  2. Upstream receives byte-for-byte identical POST bodies across 1-send, 2-send, and >4096B payloads.
  3. Duplicate `Content-Length`, invalid `Content-Length`, `Transfer-Encoding: chunked`, and client disconnect return deterministic error responses and close cleanly.
- **Regression Tests**: `tests/test_egress_proxy_http.py`, `tests/test_browser_ssrf_runtime.py`, `tests/test_dns_rebinding.py`.
- **Dependencies**: None (independent of Package 1, sequenced second by priority).
- **Risks**: Subtle socket buffering regression with Playwright HTTP requests; mitigated by running full `pytest tests/test_browser_ssrf_runtime.py`.
- **Rollback Strategy**: `git revert <sha>` on Package 2 commit; SSRF/DNS protections remain intact.
- **Definition of Done**: Reproduction documented in test; all HTTP framing, browser SSRF, and DNS rebinding tests pass.

---

### Package 3 — Egress Proxy Resource Management (`P2`)
- **Objective**: Enforce `_MAX_CONNECTIONS` admission control before spawning worker threads and implement monotonic-clock idle deadlines per connection type (`F-04`, `F-05`).
- **Affected Files / Components**: `tools/egress_proxy.py`, `tests/test_egress_proxy_resources.py` (new).
- **In-Scope**:
  - Implement non-blocking admission control (`threading.BoundedSemaphore(_MAX_CONNECTIONS)` or active counter) **before** worker/thread dispatch; return `503 Service Unavailable` with `Connection: close` cleanly when at capacity.
  - Replace non-terminating `except socket.timeout: continue` in `_copy()` / `_pump_one_way()` with `time.monotonic()` idle deadline tracking (resetting on actual bytes transferred).
  - Differentiate idle timeouts cleanly across plain HTTP request/response, HTTPS `CONNECT` tunnels, and WebSocket-upgraded connections.
- **Out-of-Scope**: Replacing `ThreadingTCPServer` with an async `asyncio` proxy rewrite.
- **Acceptance Criteria**:
  1. Concurrent connections beyond `_MAX_CONNECTIONS` are rejected with `503` without spawning unbounded threads, and slots are always released on error/disconnect.
  2. Idle connections close deterministically after the monotonic idle deadline expires.
  3. Active transfers and legitimate long-lived/WebSocket sessions with traffic do not prematurely disconnect.
- **Regression Tests**: `tests/test_egress_proxy_resources.py` (capacity saturation + slot release, slow/idle connection termination, active transfer preservation), `tests/test_browser_ssrf_runtime.py`.
- **Dependencies**: **Package 2** (both modify `tools/egress_proxy.py`).
- **Risks**: Too-aggressive idle deadline on WebSocket/CONNECT tunnels could drop valid Playwright sessions; mitigated by protocol-aware idle thresholds and `test_browser_ssrf_runtime.py`.
- **Rollback Strategy**: `git revert <sha>` on Package 3 commit cleanly restores prior relay behavior while keeping Package 2 HTTP framing fixes.
- **Definition of Done**: New resource/timeout tests and `test_browser_ssrf_runtime.py` pass 100%.

---

### Package 4 — CI Matrix & Release Gate (`P2`)
- **Objective**: Ensure CI tests only genuinely verified Python versions across Windows and Linux, run the complete security suite on releases at the exact commit SHA, and eliminate workflow duplication (`F-06`, `F-07`).
- **Affected Files / Components**: `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `.github/workflows/_reusable-test-suite.yml` (new reusable workflow), `README.md` (Python version claim).
- **In-Scope**:
  - Define a reusable GitHub Actions workflow (`workflow_call`) containing the full cross-platform test & security suite (Phase 0, Phase 8, symlink, DNS, browser SSRF, restart resilience, and 9 isolated legacy suites).
  - Invoke the reusable workflow from both `ci.yml` and `release.yml` so release tags run the **full** security suite against the exact tagged commit SHA.
  - Establish the verified Python matrix (`3.11`, `3.12`, `3.13` — or adjust `README.md` to match only the matrix versions that pass cleanly on both `ubuntu-latest` and `windows-latest`, noting `3.14` only if supported by all pinned wheels).
- **Out-of-Scope**: Full cross-platform transitive dependency hash-locking (`F-08` — deferred).
- **Acceptance Criteria**:
  1. `ci.yml` and `release.yml` share a single source of truth via reusable workflow.
  2. Release workflow runs all security suites (including `test_symlink_junction_containment.py`, `test_dns_rebinding.py`, `test_browser_ssrf_runtime.py`) on the exact tagged commit SHA.
  3. `README.md` Python version support claim matches the green CI matrix 100%.
- **Regression Tests**: `release_gate.py`, `tests/test_release_gate.py`, and live GitHub Actions verification via `gh run list`.
- **Dependencies**: Best executed after **Packages 1–3** so the expanded matrix validates all new proxy and security tests.
- **Risks**: `3.11`/`3.13`/`3.14` wheel availability (`mcp==1.30.0`, `playwright==1.65.3`, `pydantic-core`) on Windows/Ubuntu runners; mitigated by testing matrix first and aligning `README.md` strictly to verified green versions.
- **Rollback Strategy**: `git revert <sha>` restores single-version CI/release workflows without affecting runtime code.
- **Definition of Done**: `ci.yml` passes across all matrix versions and `release_gate.py` passes.

---

### Package 5 — Installer Pinning & Checksum (`P2`)
- **Objective**: Pin default installation paths to stable GitHub Release tags, publish and verify `SHA256SUMS.txt` before installation, inspect Windows wrapper scripts, and guarantee non-destructive config upgrades (`F-09`).
- **Affected Files / Components**: `.github/workflows/release.yml`, `install.ps1`, `install.sh`, `install-windows.bat`, `README.md`, `tests/test_release_gate.py`.
- **In-Scope**:
  - Update `.github/workflows/release.yml` to generate and attach `SHA256SUMS.txt` covering release installer scripts and source archive/assets.
  - Update `install.ps1`, `install.sh`, and `install-windows.bat` to default to the latest stable release tag (or explicit `-Tag` / `--tag`), display the target version before downloading/extracting, and verify SHA-256 checksums before execution.
  - Ensure installers/upgraders create a timestamped backup and **never** overwrite existing user `config.json`, `secret-token.txt`, `admin-token.txt`, or `memory.md`.
  - Update `README.md` default install commands to use tagged release assets instead of mutable `main` raw URLs.
- **Out-of-Scope**: Sigstore / Cosign / GPG cryptographic signing (**Deferred Item**).
- **Acceptance Criteria**:
  1. Release workflow attaches `SHA256SUMS.txt` alongside `install-linux.sh`, `install-windows.bat`, and `install-windows.ps1`.
  2. Installers abort cleanly on checksum mismatch, print target version prior to install, and preserve existing `config.json` + tokens on upgrade.
  3. `install-windows.bat` wrapper delegates cleanly to the pinned PowerShell installer without bypassing checksum checks.
- **Regression Tests**: PowerShell AST check, `bash -n install.sh`, `release_gate.py`, and isolated installer/upgrade dry-run tests (temp directory preserving pre-existing `config.json`).
- **Dependencies**: **Package 4** (modifies `.github/workflows/release.yml`).
- **Risks**: Tag-fetch network issues in restricted regions; mitigated by clear error reporting and explicit `--tag` / `-Tag` override.
- **Rollback Strategy**: `git revert <sha>` restores prior installer scripts and release workflow behavior.
- **Definition of Done**: Dry-run installer verification passes on Windows & Linux; `release_gate.py` passes.

---

### Package 6 — Documentation & Migration Preview (`P3`)
- **Objective**: Eliminate documentation drift (tool counts, OS tool differences, verification guide) and upgrade the Admin Dashboard v1→v2 migration banner with a clear, secret-free field preview (`F-10`, `F-11`, `F-12`).
- **Affected Files / Components**: `tool_registry.py` (helper/CLI snippet if needed), `README.md`, `admin.py`, `web/index.html`, `web/app.js`, `tests/test_doctor.py` or `tests/test_phase0_security.py`.
- **In-Scope**:
  - Derive built-in tool count dynamically from `ToolRegistry` (e.g., `62` total / Windows, `60` Linux) and document the Windows vs. Linux capability delta clearly in `README.md`.
  - Synchronize `README.md` verification section with actual Windows (`.\.venv\Scripts\python.exe -u`) and Linux (`.venv/bin/python -u`) commands, grouped by unit/security/platform/browser-binary suites.
  - Enhance `/api/config/migration/status` (`admin.py`) and `#migrationBanner` (`web/index.html`, `web/app.js`) to display: changed fields, preserved fields, newly added defaults, security posture impact (`deny` + `project` vs `keep v1`), and backup/rollback file path — strictly excluding all secret values.
- **Out-of-Scope**: Automated docs-generation CI bot or re-architecting `config.py` migration internals.
- **Acceptance Criteria**:
  1. `README.md` tool count and OS delta match `ToolRegistry` and `capabilities.py` 100%.
  2. All verification commands in `README.md` execute cleanly without stale paths or missing flags.
  3. Migration Preview UI renders changed/preserved/new fields and backup notice accurately with zero secrets exposed.
- **Regression Tests**: `node --check web/app.js`, DOM ID consistency check, `tests/test_phase0_security.py`, `tests/test_auth.py`.
- **Dependencies**: Should run after **Package 1** (since Package 1 may refine onboarding/defaults text).
- **Risks**: Low (docs + read-only preview UI); ensure `web/` changes preserve Batch `B-001` 7-tab layout.
- **Rollback Strategy**: `git revert <sha>` on Package 6 commit.
- **Definition of Done**: Docs match codebase; JS syntax + DOM IDs + migration API tests pass.

---

### Package 7 — Diagnostics & Issue Template (`P3`)
- **Objective**: Provide structured GitHub issue templates and a strictly allowlisted, secret-redacted local diagnostic bundle (`doctor.py --bundle`) that users review before sharing (`F-13`).
- **Affected Files / Components**: `.github/ISSUE_TEMPLATE/bug_report.yml`, `.github/ISSUE_TEMPLATE/mcp_disconnect.yml`, `doctor.py`, `tests/test_doctor.py`.
- **In-Scope**:
  - Add GitHub issue templates capturing agent version, OS, transport, Tailscale mode, and whether disconnect occurred after context compression, idle, or restart.
  - Add `doctor.py --bundle` (wired to `start.sh --bundle` / `start.ps1 -Bundle`) generating a local reviewable archive/report (JSON/text) using a **strict allowlist** of safe fields/files: `VERSION`, `doctor.py` check results, sanitized `config.json` (`config.get_redacted()`), tail of `server.err.log` / `watchdog.log` / `tunnel.log` (covering initialize/reinitialize/HTTP status/correlation IDs).
  - Strictly **exclude** `secret-token.txt`, `admin-token.txt`, `admin-totp.txt`, `memory.md`, `AGENT_RULES.md`, `prompts.json`, raw tool arguments, and environment variables.
  - Require explicit local path printout prompting the user to review contents before uploading/sharing.
  - Add secret-leakage regression tests with canary tokens/passwords/memory entries proving zero leakage in generated bundles.
- **Out-of-Scope**: Automatic telemetry upload or network transmission of diagnostic bundles.
- **Acceptance Criteria**:
  1. `doctor.py --bundle` writes a local bundle containing version, OS, doctor summary, and redacted logs/config.
  2. Canary secrets (`secret-token.txt`, `admin-token.txt`, `admin-totp.txt`, `memory.md` content) never appear in the bundle (verified by automated leakage test).
  3. Issue templates appear cleanly in `.github/ISSUE_TEMPLATE/`.
- **Regression Tests**: `tests/test_doctor.py` (bundle allowlist + canary secret-leakage tests + CLI wrapper checks).
- **Dependencies**: Independent; best placed last so bundle reflects final `v1.6.0` doctor/config schema.
- **Risks**: Accidental log line containing a secret or personal path; mitigated by strict allowlist + `security.sanitize_output()` + canary leakage tests.
- **Rollback Strategy**: `git revert <sha>` removes bundle option and issue templates with zero impact on MCP runtime.
- **Definition of Done**: `tests/test_doctor.py` passes with zero canary leakage; `.ps1` AST & `bash -n` pass.

---

## 6. Consolidated Acceptance Criteria

Milestone `M7` (`v1.6.0`) is accepted only when ALL of the following hold:
1. Fresh installs (`config.example.json` / `setup.ps1` / `setup.sh`) and `safe_coding` are fail-closed (`deny`, `project` scope, `require_approval=true`) with explicit consent for `full` scope or public Funnel.
2. `tools/egress_proxy.py` passes reproduction & regression tests for single-send/fragmented/large POST bodies, `Content-Length` / `chunked` validation, `_MAX_CONNECTIONS` `503` admission control, and monotonic idle deadlines.
3. `ci.yml` and `release.yml` share a reusable workflow running the full security suite across Windows and Linux on verified Python versions at the exact commit SHA.
4. Default installers pin stable release tags, attach and verify `SHA256SUMS.txt`, and never overwrite user config/tokens.
5. `README.md` tool counts, OS tool deltas, and verification commands match `ToolRegistry` and CI; Migration Preview shows exact field diffs without secrets.
6. `doctor.py --bundle` generates a strictly allowlisted, user-reviewed, secret-redacted diagnostic bundle verified by canary leakage tests.

---

## 7. Regression Test Plan

All Python commands run via `.\.venv\Scripts\python.exe -u` (Windows) and `.venv/bin/python -u` (Linux):
- **Package 1**: `tests/test_phase0_security.py`, `tests/test_release_gate.py`
- **Package 2**: `tests/test_egress_proxy_http.py` *(new, must fail on pre-fix reproduction)*, `tests/test_browser_ssrf_runtime.py`, `tests/test_dns_rebinding.py`
- **Package 3**: `tests/test_egress_proxy_resources.py` *(new)*, `tests/test_browser_ssrf_runtime.py`
- **Package 4**: `release_gate.py`, `tests/test_release_gate.py`, full GitHub Actions matrix (`ubuntu-latest` + `windows-latest`)
- **Package 5**: `release_gate.py`, PowerShell AST parse check, `bash -n *.sh`, temp-dir installer non-destructive upgrade test
- **Package 6**: `node --check web/app.js`, DOM ID check, `tests/test_auth.py`, `tests/test_phase0_security.py`
- **Package 7**: `tests/test_doctor.py` (with new canary secret-leakage assertions)
- **Full Pre-Release Suite**: All 21+ suites in `tests/` + `release_gate.py --tag v1.6.0`

---

## 8. Dependency Map

```mermaid
flowchart LR
  P1["Package 1: Safe Defaults & Safe Coding (P1)"] --> P6["Package 6: Docs & Migration Preview (P3)"]
  P2["Package 2: Egress Proxy HTTP Correctness (P2)"] --> P3["Package 3: Egress Proxy Resource & Deadlines (P2)"]
  P1 --> P4["Package 4: CI Matrix & Release Gate (P2)"]
  P3 --> P4
  P4 --> P5["Package 5: Installer Pinning & SHA256SUMS (P2)"]
  P6 --> P7["Package 7: Diagnostics & Issue Template (P3)"]
  P5 --> P7
```

- **Hard Technical Dependencies**:
  - `Package 3` depends on `Package 2` (sequential edits to `tools/egress_proxy.py`).
  - `Package 5` depends on `Package 4` (both govern `.github/workflows/release.yml`).
- **Logical Sequencing Dependencies**:
  - `Package 4` runs after `Packages 1–3` so the expanded CI matrix validates all security and proxy fixes.
  - `Package 6` runs after `Package 1` so documented defaults and onboarding match the final `Package 1` behavior.

---

## 9. Risk Register

| Risk ID | Package | Risk Description | Likelihood | Impact | Mitigation |
| :---: | :---: | :--- | :---: | :---: | :--- |
| **R-01** | Package 1 | New users see `tools_visible: 0` on first run due to `deny` + empty `allowed_projects` and think the server is broken | High | Medium | Clear onboarding prompts in `setup.ps1`/`setup.sh` and prominent Dashboard guidance banner |
| **R-02** | Package 2 | Fixing `_read_block()` / `Content-Length` breaks edge-case Playwright local proxy requests | Medium | High | Reproduce `F-03` first with failing unit test; validate against full `pytest tests/test_browser_ssrf_runtime.py` |
| **R-03** | Package 3 | Monotonic idle deadline drops legitimate long-lived WebSocket or slow HTTPS `CONNECT` streams | Medium | High | Reset deadline on bytes transferred; separate HTTP vs CONNECT/WebSocket idle thresholds |
| **R-04** | Package 4 | Adding Python 3.11 / 3.13 / 3.14 fails on upstream wheels (`mcp`, `playwright`, `pydantic-core`) | Medium | Medium | Test matrix early; restrict `README.md` support claim strictly to verified green CI versions |
| **R-05** | Package 5 | Tag-pinned installer fails if user is offline or behind a proxy blocking `github.com/releases` | Low | Medium | Preserve explicit `-Tag` / `--tag` parameter and clear error message with manual download fallback |
| **R-06** | Package 7 | Diagnostic bundle accidentally captures sensitive log content or user memory | Low | Critical | Strict allowlist (never include `memory.md`, `AGENT_RULES.md`, or token files) + `sanitize_output()` + canary leakage tests |

---

## 10. Rollback Strategy

1. **Per-Package Local Checkpoint Commits**: Each package (`M7-P1` through `M7-P7`) is committed independently on the working branch/main after passing its own regression suite.
2. **Surgical Revert**: Any regression introduced by a specific package can be rolled back cleanly via `git revert <package-commit-sha>` without undoing prior verified packages.
3. **Zero Breaking Schema/API Changes**: `config.json` remains `SCHEMA_VERSION = 2` throughout `M7`, and existing user `config.json` files are never overwritten by installers or code updates.
4. **Production Safety**: Live Windows/Linux services and Tailscale Funnel configurations are never modified or restarted without explicit user approval.

---

## 11. Deferred Items

The following items are explicitly **deferred** out of `v1.6.0`:

| Item | Source Finding | Reason for Deferral | Re-Prioritization Trigger |
| :--- | :---: | :--- | :--- |
| **Sigstore / Cosign / GPG cryptographic signing** | `F-09` | High operational complexity (key management / OIDC provenance setup) relative to current project scale; `SHA256SUMS.txt` on tagged GitHub Releases provides sufficient integrity verification for `v1.6.0`. | Adoption by enterprise/managed environments requiring hardware/OIDC signature attestation, or distribution via package managers (`winget` / `apt` / `brew`). |
| **Full cross-platform transitive dependency hash-lock** | `F-08` | `pip` wheel hashes differ across Windows (`win_amd64`), Linux (`manylinux`), and Python minor versions (`playwright`, `pywin32`, `cryptography`, `pydantic-core`), making a single cross-platform hash-lock brittle. | Moving to per-OS lockfiles (`requirements-lock-windows.txt`, `requirements-lock-linux.txt`) generated via `pip-compile` / `uv lock` in dedicated CI tooling. |

---

## 12. Implementation Sequence

Once the user approves starting implementation:
1. **Package 1 (`P1`)** → Commit checkpoint `M7-P1`
2. **Package 2 (`P2`)** (reproduction test first, then fix) → Commit checkpoint `M7-P2`
3. **Package 3 (`P2`)** → Commit checkpoint `M7-P3`
4. **Package 4 (`P2`)** → Commit checkpoint `M7-P4`
5. **Package 5 (`P2`)** → Commit checkpoint `M7-P5`
6. **Package 6 (`P3`)** → Commit checkpoint `M7-P6`
7. **Package 7 (`P3`)** → Commit checkpoint `M7-P7`
8. **Release Gate (`v1.6.0`)** → Full suite + `release_gate.py --tag v1.6.0` + GitHub Release upon explicit user approval.

---

## 13. Final Completion Criteria

`v1.6.0` is ready for release only when:
- All 7 packages (`T-024` – `T-030` in `docs/TASKS.md`) are `DONE`.
- Every existing and newly added test suite passes 100% on both `ubuntu-latest` and `windows-latest` CI.
- `release_gate.py --tag v1.6.0` reports `RELEASE_GATE=PASS`.
- No secrets, tokens, or personal data appear in any test fixture, log, or diagnostic bundle.
- `docs/CURRENT-STATE.md`, `docs/TASKS.md`, `docs/NEXT-ACTIONS.md`, and `CHANGELOG.md` are synchronized with the final release commit.
