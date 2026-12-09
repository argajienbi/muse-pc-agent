# Decision Log — Muse PC Agent

> Record all non-trivial product, architecture, roadmap, and quality-gate decisions here using standard ADR format.

---

## ADR-001 — Local In-Process Egress Proxy for DNS Rebinding TOCTOU Closure
- **Date:** 2026-12-05
- **Status:** `Accepted` (Implemented on branch `phase1-security-hardening`, commit `e041488`, refined in `tools/browser.py`)
- **Linked Ref:** `G3`, `INC-007`, Browser SSRF Hardening
- **Context:**
  Phase 0 browser audit demonstrated an exploitable **DNS rebinding TOCTOU** gap: a hostname resolving to a public IP during `evaluate_url()` preflight can resolve to a private/loopback IP when Chromium, Playwright's Node HTTP stack, or WebSocket opens the actual socket, because each component performed independent DNS resolution with no proxy, host-resolver pinning, or QUIC restriction.
- **Options Considered:**
  1. **Local in-process HTTP/CONNECT egress proxy with connection-time DNS validation + IP pinning (`tools/egress_proxy.py`)** — Single outbound enforcement point resolving DNS once per connection, validating every returned A/AAAA record against private/blocked ranges, pinning one public IP, and connecting directly to that IP (TLS via raw `CONNECT` tunnel without interception). Cross-platform using Python stdlib only.
  2. **Chromium `--host-resolver-rules`** — Static at browser launch; unsuitable for dynamic per-navigation resolution and does not cover preflight HTTP fetches.
  3. **OS-level firewall / `nftables` egress filters** — Requires privileged admin/root setup, alters host networking outside repo scope, and risks disrupting legitimate loopback self-access.
  4. **CDP `Fetch` / `Network` interception only** — Inspects URLs before TCP connect, leaving DNS resolution decoupled and TOCTOU open.
- **Decision:**
  Select **Option 1**: implement `tools/egress_proxy.py` using Python stdlib (`socket`, `socketserver`, `threading`, `ssl`, `ipaddress`, `urllib.parse`), bind strictly to `127.0.0.1` on an ephemeral port tied to browser lifecycle, fail closed on DNS failure / any private record / proxy unavailability, and pair Chromium (`proxy={"server": proxy_server, "bypass": "127.0.0.1,[::1]"}`) and `_fetch_via_proxy()` with `evaluate_url()` exact-origin loopback allowlisting (`127.0.0.1:8767/health`, `127.0.0.1:8768` allowlisted endpoints + auth gate).
- **Consequences & Trade-offs:**
  - Adds one local ephemeral listener (`127.0.0.1`) during active browser sessions, shut down on `browser_close`.
  - Literal loopback (`127.0.0.1`, `[::1]`) bypasses the egress proxy for approved self-access (no DNS lookup involved) and remains strictly gated by `evaluate_url()`, `context.route`, and `context.route_web_socket`. Domain aliases (`localhost`, `*.local`, `127-0-0-1.nip.io`) still traverse the proxy and are blocked.
  - No TLS interception: HTTPS/WSS payload content is opaque to the proxy, while end-to-end TLS certificate verification remains intact.

---

## ADR-002 — AIDF Milestone Re-Alignment, Worktree Consolidation & Branch Hold (Option B)
- **Date:** 2026-12-06
- **Status:** `Accepted`
- **Linked Ref:** `G4`, `INC-001`..`INC-008`
- **Context:**
  Multi-agent sessions across OpenCode and ChatGPT Web created four parallel Git worktrees (`Muse-PC-Agent`, `wt-docs-phase0`, `wt-phase0`, `wt-phase1`) and introduced a naming collision: branch `phase1-security-hardening` implemented **Phase 0 Security Hardening Wave 2** (symlink/junction/ADS containment + local egress proxy), whereas the master roadmap defines **Phase 1 = Tailscale Port Isolation (`INC-001`)**. Additionally, non-English report files were placed in the repository root and stale dirty drafts remained in `wt-phase0`.
- **Options Considered:**
  1. **Consolidate onto `wt-phase1` (`phase1-security-hardening`), adopt non-colliding `M0`–`M6` milestone IDs under AIDF, remove redundant worktrees (`wt-docs-phase0`, `wt-phase0`), and merge M0 to `main` as `v1.5.0` immediately (Option A).**
  2. **Consolidate onto `wt-phase1` (`phase1-security-hardening`), adopt `M0`–`M6` milestone IDs, remove redundant worktrees, and hold M0 on the branch while proceeding directly into `M1` Tailscale Port Isolation before merging/releasing `main` (Option B).**
- **Decision:**
  Select **Option 2 (Option B)** per explicit user approval on `2026-12-06`:
  - `D:\jalal\Muse-PC-Agent` stays clean on `main` (`v1.4.1`, `048b0bb`).
  - `D:\jalal\Muse-PC-Agent-wt-phase1` (`phase1-security-hardening`) becomes the single active implementation worktree.
  - `M0` covers consolidation, independent verification, and AIDF baseline setup; `M1` covers Tailscale Port Isolation (`INC-001`), keeping `M1`–`M6` aligned with `docs/IMPROVEMENT_PLAN.md` Phases 1–6.
  - All repository docs and commit messages strictly use English (`GEMINI.md`).
- **Consequences & Trade-offs:**
  - Keeps `main` untouched on `v1.4.1` until `M1` is also completed and verified, avoiding premature release churn, at the cost of a larger combined PR/merge when `M0 + M1` land.
  - Redundant `wt-docs-phase0` and dirty draft `wt-phase0` are removed cleanly after confirming 100% of useful changes exist (and are surpassed cleanly) in `wt-phase1`.
