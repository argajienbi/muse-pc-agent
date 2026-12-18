<p align="center">
  <img src="assets/banner.jpg" alt="Muse PC Agent Banner" width="100%" />
</p>

# Muse → PC Agent (Windows & Linux)

An **MCP (Model Context Protocol) server + offline-first Local Admin Dashboard** that lets **Muse** (Meta's personal AI agent) safely control your Windows PC or Linux machine: run shell commands, edit files, inspect UI, automate browsers, manage Git repositories, and bridge external MCP servers — all protected by granular security guardrails.

> **Attribution:** Diadaptasi dari [AmajinXLab/gemini-pc-agent](https://github.com/AmajinXLab/gemini-pc-agent) v1.6.0 (MIT) — rebrand untuk Muse; logic, security, dan guardrails dipertahankan apa adanya.

> **Panduan Bahasa Indonesia:** [Cara pasang langkah demi langkah](docs/PANDUAN-PASANG-ID.md) — dari syarat, setup Tailscale, pengaturan izin, menyambungkan Muse, sampai pemecahan masalah yang paling sering terjadi.

```
Muse (MCP client)                          Your Browser (localhost ONLY)
        │  HTTPS + Bearer token (API key)            │  http://127.0.0.1:8768
        ▼                                            ▼
Tailscale Serve — private, tailnet-only (or Funnel / Cloudflare)   Local Admin Dashboard (admin.py)
        │  → http://127.0.0.1:8767                   │  (admin-token.txt + CSRF + TOTP)
        ▼                                            │
WindowsPCAgent (server.py — 62 MCP tools on Windows / 60 on Linux) ◄── config.json ──► watchdog.py
        │                                                       (auto-restart + scheduler)
        ▼
Windows 10/11 or Linux Desktop/Headless + External MCP Hub (mcp_servers.json)
```

---

## Key Features

- **62 Built-in MCP Tools (Windows) / 60 (Linux) + 4 Resources + 3 Prompts** *(inspect live via `GET /health` or `--doctor`)*:
  - **Shell & Background Jobs**: `run_command` (PowerShell/cmd on Windows; bash/sh on Linux), `start_job`, `get_job_output`, `list_jobs`, `stop_job`
  - **Files & Images**: `read_file` (line ranges + mtime cache), `edit_file` (partial patch), `write_file`, `write_template_file`, `read_image`, `list_directory`, `search_files`, `delete_path`, `move_path`
  - **Screen & UI Automation**: `take_screenshot` (multi-monitor, region, window, coordinate grid overlay, JPEG/resize), `get_screen_info`, `inspect_ui` *(Windows-only UIA)*, `click_element` *(Windows-only UIA)*
  - **Mouse, Keyboard & Window Control**: `mouse_*`, `type_text`, `press_key`, `clipboard`, `clipboard_history`, `clipboard_image`, `list_windows`, `focus_window`, `close_window`, `wait_for_window`, `sleep_seconds`, `resize_move_window`, `set_window_state`
  - **Browser Automation (Playwright)**: `browser_open`, `browser_click`, `browser_type`, `browser_read`, `browser_screenshot`, `browser_close`
  - **Git & System Power**: `git_status`, `git_diff`, `git_branch`, `git_commit`, `get_system_info`, `list_processes`, `kill_process`, `open_application`, `prevent_sleep`, `get_battery_info`, `set_volume`, `lock_screen`
  - **Obsidian Vault (Native)**: `obsidian_list`, `obsidian_search`, `obsidian_read`, `obsidian_write` (strict vault confinement + Undo snapshots)
  - **Context & Prompt Library**: `agent_bootstrap` (loads `AGENT_RULES.md`, `memory.md` summary, live OS/arch/display runtime info & `prompts.json` catalog metadata via MCP tool result), `prompt_list`, `prompt_get`
  - **Productivity**: `notify_user` (Windows Toast / Linux notify-send / ntfy), `memory_read`, `memory_write`
  - **MCP Resources**: `pc://system/summary`, `pc://memory`, `pc://logs/recent`, `pc://agent/rules`
  - **MCP Prompts**: `daily_health_check`, `safe_workspace_cleanup`, `agent_bootstrap`
- **Agentic Brain (`AGENT_RULES.md`)**: Choose from 4 persona presets (`coding`, `assistant`, `obsidian`, `custom`) or write custom instructions editable in the Dashboard, delivered to Muse on `agent_bootstrap` calls (and exposed via `pc://agent/rules` & MCP instructions for clients that support them).
- **Multi-App External MCP Hub**: Connect other MCP servers (`stdio`, `http`, or `sse` — e.g., Obsidian, Notion, Blender, SQLite) from the Dashboard and expose them through the same Muse endpoint (`<server_id>__<tool>`).
- **Granular Security & Control**:
  - **Multi-Profile Security Presets**: 1-click switch between `safe_coding`, `read_only`, and `full_control` or create custom profiles (`profiles.json`).
  - **Access Scope Modes**: `Full Access`, `Project Folders Only`, `Apps Only`, or `Project + Apps` (hot-reload).
  - **Per-Tool Policies**: `allow` / `ask` / `deny` (denied tools are dynamically hidden from `list_tools`).
  - **Live Approval Queue**: Tools set to `ask` pause and show an impact card in the Dashboard for 1-click Approve/Deny.
  - **Undo Stack + Diff Viewer**: Automatic snapshots before `write_file`/`edit_file`/`delete_path`/`move_path` with 1-click restore.
  - **Hardening**: Separate MCP & Admin tokens, constant-time verification, CSRF protection, optional TOTP 2FA, sliding-window rate limiter, command regex denylist, shared secret & API-key pattern redaction/write-blocking across `memory_*`, `agent_bootstrap`, `prompt_*`, and shell stdout, plus **Emergency Kill**.
- **Offline-First Local Admin Dashboard (`http://127.0.0.1:8768`)**: Zero npm/CDN dependencies, **Update Notification Banner** (`GET /api/update/check`), **Dark & Light theme toggle**, **5-language switcher** (`English`, `Bahasa Indonesia`, `中文`, `日本語`, `Español`), configurable persistent login duration (`2h`–`30d`), SSE live status & audit log stream, CPU/RAM/Disk sparklines, Windows Autostart ON/OFF toggle, screenshot gallery, prompt library, persistent `memory.md` & `AGENT_RULES.md` editors, and local scheduled tasks.

---

## Dashboard Preview

<p align="center">
  <img src="docs/muse-pc-agent-dashboard-light.jpg" alt="Muse PC Agent Local Admin Dashboard (Light Mode)" width="100%" />
</p>

---

## Quick Start (Windows 10/11)

### Prerequisites
- **Windows 10/11** (interactive logged-in desktop session required for GUI tools)
- **Python 3.11 – 3.13** (verified in CI matrix across Windows and Ubuntu)
- **Tailscale** (recommended — gives a free, permanent `https://<your-host>.ts.net` URL) or **cloudflared** (temporary URL)

### 1. Tailscale One-Time Setup (Recommended for Permanent URL)
If you want a permanent HTTPS URL that never changes across restarts:
1. **Install & Sign In**: Download Tailscale for Windows from https://tailscale.com/download/windows and sign in from the system tray icon.
2. **Enable MagicDNS & HTTPS Certificates**: Open the [Tailscale Admin Console → DNS](https://login.tailscale.com/admin/dns), ensure **MagicDNS** is **ON**, then scroll down and click **Enable HTTPS**.
3. **Enable Funnel (one-time, public mode only)**: Private tailnet-only mode (the default, `"tunnel": { "expose": "private" }`) needs no Funnel setup — skip this step. Only if you need a *public* URL, run once in PowerShell:
   ```powershell
   tailscale funnel --bg 8767
   ```
   If Funnel is not enabled on your tailnet yet, Tailscale will print an approval link — open it in your browser and click **Enable Funnel**.
   > Private tailnet-only access (recommended for Muse — see §5) uses `tailscale serve` instead of Funnel; switch `tunnel.expose` to `"private"` in the Dashboard **Settings** tab.

### 2. Verified Release Installer (Recommended) or Manual Setup
Install or upgrade from a **tagged stable release** with **SHA-256 verification before execution** (never runs unverified `main` branch scripts):

```powershell
# 1. Resolve latest stable tag (or pin an explicit tag like $tag = "v1.5.2")
$tag = (Invoke-RestMethod "https://api.github.com/repos/argajienbi/muse-pc-agent/releases" | Where-Object { -not $_.draft -and -not $_.prerelease } | Select-Object -First 1).tag_name
$base = "https://github.com/argajienbi/muse-pc-agent/releases/download/$tag"
$tmp = New-Item -ItemType Directory -Force (Join-Path $env:TEMP ("gpa_" + [Guid]::NewGuid().ToString("N")))
Invoke-WebRequest "$base/SHA256SUMS.txt" -OutFile "$tmp\SHA256SUMS.txt" -UseBasicParsing
Invoke-WebRequest "$base/install-windows.ps1" -OutFile "$tmp\install-windows.ps1" -UseBasicParsing
$exp = ((Get-Content "$tmp\SHA256SUMS.txt" | Where-Object { $_ -match 'install-windows\.ps1$' }) -split '\s+')[0].ToLowerInvariant()
if ((Get-FileHash "$tmp\install-windows.ps1" -Algorithm SHA256).Hash.ToLowerInvariant() -ne $exp) { throw "Checksum mismatch!" }
powershell -NoProfile -ExecutionPolicy Bypass -File "$tmp\install-windows.ps1" -Tag $tag
```

- **Explicit version**: Pass `-Tag v1.5.2` (or set `$env:GPA_TAG = "v1.5.2"`).
- **Windows Batch Wrapper**: Download `install-windows.bat` from the desired [GitHub Release](https://github.com/argajienbi/muse-pc-agent/releases) — it downloads and verifies `install-windows.ps1` against `SHA256SUMS.txt` from that same release tag before running.
- **Upgrade safety**: Existing `config.json`, `secret-token.txt`, `admin-token.txt`, `memory.md`, and user data are backed up to `.upgrade_backup_<timestamp>` and never overwritten. Any checksum mismatch or missing entry aborts immediately.
- **Integrity scope**: `SHA256SUMS.txt` verifies asset integrity within a tagged GitHub Release; independent cryptographic publisher signing (Sigstore/GPG) is deferred.

Or clone and run manually:
```powershell
git clone https://github.com/argajienbi/muse-pc-agent.git
cd muse-pc-agent
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```
`setup.ps1` automatically creates an isolated `.venv` (pinning `mcp==1.30.0`), installs all dependencies, copies `config.example.json` → `config.json`, and generates `secret-token.txt` & `admin-token.txt` with user-only ACLs.

### 3. Start the Agent
```powershell
powershell -ExecutionPolicy Bypass -File .\start.ps1 -Mode tailscale
```
Other modes:
```powershell
powershell -ExecutionPolicy Bypass -File .\start.ps1 -Mode cloudflare  # temporary trycloudflare URL
powershell -ExecutionPolicy Bypass -File .\start.ps1 -Mode none        # local only (127.0.0.1:8767)
```
Your full MCP URL (`https://<your-host>.ts.net/<TOKEN>/mcp`) is saved to `public-url.txt` and copied to your clipboard automatically.

### 4. Open Local Admin Dashboard
Open **`http://127.0.0.1:8768`** in your browser and log in with the token in `admin-token.txt`.
From here you can toggle **Windows Autostart (ON/OFF)**, set **Access Scope** (`Full` / `Project Folders` / `Apps Only` / `Project + Apps`), configure tool policies, approve `ask` requests, connect external MCP apps, and monitor live logs.

### 5. Connect Muse

Connect once, then Muse can see and invoke your enabled PC tools in any session.

**Recommended: Tailscale private mode (tailnet-only, no public URL).** The Muse VM already shares a tailnet with Arga's network, so the PC's `https://<host-pc>.ts.net` address is reachable directly from Muse with no public exposure — a real advantage over the old setup, which needed a public Tailscale Funnel URL because the previous client connected from a public cloud. Keep `"tunnel": { "expose": "private" }` in `config.json` (the default) — this uses `tailscale serve`, not `funnel` — and start with `.\start.ps1 -Mode tailscale` (or `./start.sh --mode tailscale`).

1. **Start the agent and note the endpoint + API key:**
   - **Endpoint:** `https://<host-pc>.ts.net/mcp`
   - **API key:** the bearer token in `secret-token.txt` (the server's `MUSE_AGENT_TOKEN`). Treat it like a password; never share it or commit it.
   - `public-url.txt` (written at startup and copied to your clipboard) holds the same endpoint in token-in-path form, `https://<host-pc>.ts.net/<TOKEN>/mcp` — use it if your client cannot send a custom header.
2. **Connect Muse once via the secure link:** add an MCP server / custom app in Muse with the endpoint above and the API key. The token is sent as an `Authorization: Bearer <token>` header on every MCP request.
3. **Verify the connection with the MCP client helper:**
   ```
   list-tools                    # expect 62 tools on Windows / 60 on Linux, including agent_bootstrap
   call-tool agent_bootstrap     # loads AGENT_RULES.md, memory.md summary, runtime info & prompt catalog
   ```
4. *(Recommended)* Import [muse-skill/SKILL.md](muse-skill/SKILL.md) into your Muse instructions so Muse calls `agent_bootstrap` at session startup and uses `prompt_list` / `prompt_get` / `memory_*` reliably (see [muse-verification.md](muse-skill/references/muse-verification.md)).

> If Muse ever runs outside the tailnet, switch `tunnel.expose` to `"public"` in the Dashboard **Settings** tab (uses `tailscale funnel`) — the endpoint and Bearer-token auth stay the same.

---

## Quick Start (Linux — Ubuntu / Debian / Mint / Fedora / Arch)

Works on **Linux Desktop (X11 & Wayland)** and **Headless / VPS servers** using the exact same repository.

### 1. Verified Release Installer or Manual Setup
Install or upgrade from a **tagged stable release** after verifying `SHA256SUMS.txt` (never executes unverified `main` branch scripts):

```bash
TAG="$(python3 -c 'import json,urllib.request; rels=json.loads(urllib.request.urlopen("https://api.github.com/repos/argajienbi/muse-pc-agent/releases").read()); print(next(r["tag_name"] for r in rels if not r.get("draft") and not r.get("prerelease")))')"
BASE="https://github.com/argajienbi/muse-pc-agent/releases/download/${TAG}"
TMP="$(mktemp -d)" && curl -fsSL "$BASE/SHA256SUMS.txt" -o "$TMP/SHA256SUMS.txt" && curl -fsSL "$BASE/install-linux.sh" -o "$TMP/install-linux.sh"
(cd "$TMP" && grep ' install-linux\.sh$' SHA256SUMS.txt | sha256sum -c -) && bash "$TMP/install-linux.sh" --tag "$TAG"
rm -rf "$TMP"
```

Pass `--tag v1.5.2` (or `GPA_TAG=v1.5.2`) to pin a specific version. Existing `config.json`, tokens, and user files are backed up to `.upgrade_backup_<timestamp>` and preserved.

Or clone and run manually:
```bash
git clone https://github.com/argajienbi/muse-pc-agent.git
cd muse-pc-agent
chmod +x setup.sh start.sh new-token.sh
./setup.sh
```
> On Ubuntu/Debian/Linux Mint, ensure `python3-venv` is installed (`sudo apt install -y python3-venv`).
> For Linux **Desktop** GUI/window/screenshot tools, optionally install:
> - **X11**: `sudo apt install -y wmctrl xdotool scrot xclip libnotify-bin`
> - **Wayland**: `sudo apt install -y grim wl-clipboard libnotify-bin`

### 2. Start & Check the Agent
```bash
./start.sh --mode tailscale    # permanent Tailscale URL (private serve by default)
./start.sh --mode cloudflare   # temporary trycloudflare URL
./start.sh --mode none         # local only (127.0.0.1:8767)
./start.sh --status            # health check
./start.sh --stop              # stop all processes cleanly
```

### 3. Open Local Admin Dashboard (Local or via SSH Tunnel)
- **Desktop machine**: open **`http://127.0.0.1:8768`** and sign in with `admin-token.txt`.
- **Headless / remote server**: forward the localhost port safely over SSH:
  ```bash
  ssh -L 18768:127.0.0.1:8768 user@your-linux-host
  ```
  Then open **`http://127.0.0.1:18768`** in your local browser.

---

## Platform Support Matrix

| Feature Category | Windows 10/11 | Linux X11 | Linux Wayland | Linux Headless / VPS |
|---|---|---|---|---|
| Shell, Background Jobs & Scheduler | PowerShell / cmd | `bash` / `sh` | `bash` / `sh` | `bash` / `sh` |
| Files, Git & External MCP Hub | Full | Full | Full | Full |
| Admin Dashboard & Guardrails | Full | Full | Full | Full (via SSH tunnel) |
| Browser Automation (Playwright) | Full | Full | Full | Headless Chromium |
| Screenshot & Clipboard | Full | `scrot` / `xclip` | `grim` / `wl-paste` | Not applicable (no display) |
| Window Control / UI Automation | Win32 + .NET UIA | `wmctrl` / `xdotool` | Limited by compositor | Not applicable (no display) |
| Login Autostart Toggle | Startup Folder | `systemd --user` / `.desktop` | `systemd --user` / `.desktop` | `systemd --user` |

---

## Useful Commands

| Windows (`PowerShell`) | Linux (`bash`) | Description |
|---|---|---|
| `.\start.ps1` | `./start.sh` | Start / restart agent using `config.json` |
| `.\start.ps1 -Status` | `./start.sh --status` | Check Watchdog, MCP, Admin & Public health |
| `.\start.ps1 -Stop` | `./start.sh --stop` | Stop MCP server, Admin Dashboard, Watchdog & tunnel |
| `.\new-token.ps1 -Force` | `./new-token.sh --force` | Rotate MCP `secret-token.txt` |
| `.\new-token.ps1 -Admin -Force` | `./new-token.sh --admin --force` | Rotate Dashboard `admin-token.txt` |
| `.\install-shortcuts.ps1` | — | Create Windows Desktop & Start Menu shortcuts |

## Verification Tests

All CI and release builds share the same reusable quality gate ([`.github/workflows/security-gate.yml`](.github/workflows/security-gate.yml)) across **Windows** and **Ubuntu** (`Python 3.11 – 3.13`), plus **Browser SSRF** runtime tests (`Python 3.12` + Playwright Chromium):

- **Core, M7 & Security Suites (Cross-Platform)**: `test_release_gate.py`, `test_platform_os.py`, `test_tailscale_isolation.py`, `test_process_supervisor.py`, `test_file_writing_compat.py`, `test_linux_parity.py`, `test_doctor.py`, `test_restart_resilience.py`, `test_package1_fresh_install.py`, `test_egress_proxy_http.py`, `test_egress_proxy_resource.py`, `test_installer_integrity.py`, `test_migration_preview.py`, `test_phase0_security.py`, `test_phase8_context.py`, `test_symlink_junction_containment.py`, `test_dns_rebinding.py`, and isolated legacy integration suites (`test_auth.py` – `test_phase7.py`).
- **Platform-Specific Checks**: `bash -n *.sh` + POSIX guardrails run on **Linux**; PowerShell AST syntax checks (`*.ps1`) run on **Windows**.
- **Browser Runtime Suite (Requires Chromium)**: `pytest tests/test_browser_ssrf_runtime.py -v` after `playwright install chromium`.
- **Release Gate**: `.github/workflows/release.yml` resolves the exact tag `commit_sha`, runs `security-gate.yml` against that SHA, and publishes assets only after all mandatory gates pass.

```powershell
.\.venv\Scripts\python.exe -u release_gate.py
.\.venv\Scripts\python.exe -u tests\test_phase0_security.py
.\.venv\Scripts\python.exe -u tests\test_egress_proxy_http.py
.\.venv\Scripts\python.exe -u tests\test_egress_proxy_resource.py
.\.venv\Scripts\python.exe -u -m pytest tests\test_browser_ssrf_runtime.py -v
```

## Troubleshooting: Frequent Disconnects

If Muse occasionally drops the MCP connection even in Tailscale mode:
1. **Use `stateless_http: true` & `keep_alive_timeout: 120` (default since `v1.2.1+`)**: Avoids server-side session-expiry `404` errors (`mcp-session-id` mismatch) and helps survive brief Tailscale DERP network blips. **Note on restarts (`INC-008`):** restarting the agent during an active Muse session can still trigger temporary upstream connector backoff (~20s timeouts or hidden tools until Muse re-polls); avoid full restarts mid-session, or use the Dashboard MCP-only graceful restart (`POST /api/control/restart_mcp`) instead of full teardown/re-apply cycles.
2. **Prevent PC Sleep / Wi-Fi Power Saving**: On laptops, disable automatic Sleep while plugged in and disable Wi-Fi adapter power-saving mode (or invoke `prevent_sleep(enabled=True)` during long tasks).
3. **Check Conflicting VPNs**: Other active VPN clients (e.g., Cloudflare WARP, corporate VPNs) can interrupt Tailscale routing; pause them when using Tailscale.

## Security Notice

Read [SECURITY.md](SECURITY.md) before exposing your endpoint. Never commit `secret-token.txt`, `admin-token.txt`, `admin-totp.txt`, `public-url.txt`, or `config.json`.

## License

MIT — see [LICENSE](LICENSE).
