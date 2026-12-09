"""
Muse PC Agent — Local Admin Dashboard (Fase 1: Dashboard Inti).

Non-negotiable security rules:
  1. ALWAYS binds to 127.0.0.1 (never 0.0.0.0, never exposed through tunnel).
  2. Uses its own separate token (`admin-token.txt`), independent from MCP's
     `secret-token.txt`.
  3. Constant-time token verification (`hmac.compare_digest`), signed
     HttpOnly SameSite=Strict session cookie (`PyJWT` HS256), and CSRF token
     enforcement (`X-CSRF-Token`) for all cookie-authenticated mutating calls.
  4. Offline-first static frontend in `web/` (zero CDN, zero npm/build step).

Run:
    python admin.py [PORT]
"""

from __future__ import annotations

import asyncio
import copy
import csv
import ctypes
import difflib
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import jwt
import uvicorn
from sse_starlette.sse import EventSourceResponse
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, PlainTextResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

import agent_brain
import capabilities
import config as cfg
import platform_os as pos
import process_supervisor
import profiles as profiles_mod
import security
import tailscale_manager as tsm
import watchdog
from tools import jobs as jobs_mod
from tools import mcp_bridge as mcp_bridge_mod

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"
LOGS_DIR = BASE_DIR / "logs"
SHOTS_DIR = BASE_DIR / "shots"
PROMPTS_FILE = BASE_DIR / "prompts.json"
TASKS_FILE = BASE_DIR / "tasks.json"
TEMPLATES_FILE = BASE_DIR / "templates.json"
DEFAULT_EXPORTS_DIR = BASE_DIR / "exports"
HEARTBEAT_FILE = LOGS_DIR / "heartbeat.json"
STATE_FILE = LOGS_DIR / "state.json"
ACTION_LOG = LOGS_DIR / "actions.log"
URL_FILE = BASE_DIR / "public-url.txt"

ADMIN_HOST = "127.0.0.1"  # NON-NEGOTIABLE
SESSION_COOKIE = "muse_admin_session"
_FALLBACK_JWT_SECRET = secrets.token_bytes(32)
_REVOKED_JTIS: set[str] = set()
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

ALLOWED_LOG_FILES = {
    "actions.log",
    "server.out.log",
    "server.err.log",
    "watchdog.log",
    "watchdog.out.log",
    "watchdog.err.log",
    "admin.out.log",
    "admin.err.log",
    "tunnel.log",
    "tunnel.err.log",
}

RESTART_REQUIRED_PATHS = {
    "server.name",
    "server.host",
    "server.port",
    "tunnel.mode",
    "tunnel.target_port",
    "tunnel.expose",
    "tunnel.https_port",
    "tunnel.force_overwrite",
    "admin.enabled",
    "admin.port",
}

_AUDIT_RE = re.compile(r"^\[([^\]]+)\]\s+(\S+)\s+::\s+(.*)$")

# Resource history ring buffer (last 30 samples for sparklines)
_SYS_HISTORY: deque[dict[str, Any]] = deque(maxlen=30)
_LOGIN_FAILS: dict[str, list[float]] = {}
_SESSION_LAST_SEEN: dict[str, float] = {}
_PENDING_TOTP_SECRET: str | None = None
GITHUB_LATEST_RELEASE_URL = "https://api.github.com/repos/argajienbi/muse-pc-agent/releases/latest"
UPDATE_CACHE_TTL_SEC = 6 * 3600
_UPDATE_CACHE: dict[str, Any] = {"ts": 0.0, "data": None}


# ---------------------------------------------------------------------------
# Audit & auth helpers
# ---------------------------------------------------------------------------


def _audit(action: str, detail: str) -> None:
    stamp = datetime.now().isoformat(timespec="seconds")
    try:
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        with ACTION_LOG.open("a", encoding="utf-8") as fh:
            fh.write(f"[{stamp}] {action} :: {detail}\n")
    except OSError:
        pass


def _load_admin_token() -> str:
    token_name = str(cfg.get("admin.token_file", "admin-token.txt"))
    token_path = BASE_DIR / token_name
    if not token_path.exists():
        return ""
    try:
        return token_path.read_text(encoding="utf-8-sig").strip()
    except OSError:
        return ""


def _verify_token(candidate: str | None) -> bool:
    expected = _load_admin_token()
    if not expected or not candidate:
        return False
    return hmac.compare_digest(candidate.strip(), expected)


def _get_jwt_secret() -> bytes:
    """Derive signing key deterministically from admin-token.txt so sessions survive
    admin restarts and PC reboots, while immediately invalidating on token rotation."""
    tok = _load_admin_token()
    if not tok:
        return _FALLBACK_JWT_SECRET
    return hashlib.sha256(b"muse-pc-agent-admin-jwt-v1:" + tok.encode("utf-8")).digest()


def _issue_session(remember_minutes: int | None = None) -> tuple[str, str, int]:
    default_min = int(cfg.get("admin.session_minutes", 120))
    if remember_minutes is not None:
        try:
            minutes = int(remember_minutes)
        except (TypeError, ValueError):
            minutes = default_min
    else:
        minutes = default_min
    minutes = max(5, min(43200, minutes))  # 5 min .. 30 days
    ttl_sec = minutes * 60
    now = int(time.time())
    csrf_tok = secrets.token_urlsafe(24)
    jti = secrets.token_hex(12)
    _SESSION_LAST_SEEN[jti] = float(now)
    payload = {
        "sub": "admin",
        "jti": jti,
        "csrf": csrf_tok,
        "ttl": ttl_sec,
        "iat": now,
        "exp": now + ttl_sec,
    }
    cookie_jwt = jwt.encode(payload, _get_jwt_secret(), algorithm="HS256")
    return cookie_jwt, csrf_tok, ttl_sec


def _decode_session(cookie_val: str | None) -> dict[str, Any] | None:
    if not cookie_val:
        return None
    try:
        data = jwt.decode(cookie_val, _get_jwt_secret(), algorithms=["HS256"])
        if data.get("sub") != "admin":
            return None
        jti = str(data.get("jti") or "")
        if jti and jti in _REVOKED_JTIS:
            return None
        idle_limit = int(data.get("ttl") or (max(5, int(cfg.get("admin.session_minutes", 120))) * 60))
        now = time.time()
        last = _SESSION_LAST_SEEN.get(jti)
        if last is not None and (now - last) > idle_limit:
            _SESSION_LAST_SEEN.pop(jti, None)
            return None
        if jti:
            _SESSION_LAST_SEEN[jti] = now
        return data
    except Exception:
        return None


def _auth_context(request: Request) -> tuple[bool, str | None, bool]:
    """Returns (authenticated, csrf_token, via_bearer_header)."""
    auth = request.headers.get("authorization", "").strip()
    if auth.lower().startswith("bearer ") and _verify_token(auth[7:]):
        return True, None, True
    if _verify_token(request.headers.get("x-admin-token")):
        return True, None, True
    session = _decode_session(request.cookies.get(SESSION_COOKIE))
    if session:
        return True, str(session.get("csrf") or ""), False
    return False, None, False


def _require_auth(request: Request, *, mutating: bool = False) -> JSONResponse | None:
    ok, csrf_expected, via_header = _auth_context(request)
    if not ok:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    if mutating and not via_header:
        supplied = request.headers.get("x-csrf-token", "").strip()
        if not csrf_expected or not hmac.compare_digest(supplied, csrf_expected):
            return JSONResponse({"error": "invalid_csrf_token"}, status_code=403)
    return None


# ---------------------------------------------------------------------------
# System metrics (cross-platform via platform_os.py)
# ---------------------------------------------------------------------------


def _collect_system_sample() -> dict[str, Any]:
    sample = pos.collect_system_sample()
    _SYS_HISTORY.append(
        {
            "ts": sample["ts"],
            "cpu_pct": sample["cpu_pct"],
            "ram_pct": sample["ram_pct"],
        }
    )
    return sample


# ---------------------------------------------------------------------------
# Probes & log parsing
# ---------------------------------------------------------------------------


def _read_json(path: Path) -> dict[str, Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}


def _probe_url(url: str, timeout: float = 2.5) -> dict[str, Any]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return {"ok": resp.status == 200, "data": json.loads(resp.read().decode("utf-8"))}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _public_base_url() -> str | None:
    st = _read_json(STATE_FILE)
    if st.get("url"):
        return str(st["url"]).rstrip("/")
    if URL_FILE.exists():
        try:
            raw = URL_FILE.read_text(encoding="utf-8-sig").strip()
            if raw:
                parts = raw.split("/")
                if len(parts) >= 3:
                    return f"{parts[0]}//{parts[2]}"
        except OSError:
            pass
    return None


def _autostart_shortcut_path() -> Path:
    return Path(pos.autostart_status(BASE_DIR)["path"])


def _autostart_enabled() -> bool:
    return bool(pos.autostart_status(BASE_DIR)["enabled"])


def _build_status_payload(*, include_public: bool = False) -> dict[str, Any]:
    c = cfg.load()
    mcp_port = int(c["server"]["port"])
    hb = _read_json(HEARTBEAT_FILE)
    st = _read_json(STATE_FILE)
    pub_base = _public_base_url()

    watchdog_alive = False
    hb_age_sec: int | None = None
    if hb.get("alive") and hb.get("timestamp"):
        try:
            age = (datetime.now() - datetime.fromisoformat(str(hb["timestamp"]))).total_seconds()
            hb_age_sec = max(0, int(age))
            watchdog_alive = hb_age_sec <= 90
        except ValueError:
            pass

    autostart_info = pos.autostart_status(BASE_DIR)
    try:
        active_jobs_cnt = sum(
            1
            for j in process_supervisor.get_supervisor().list_jobs()
            if j.get("status") in ("queued", "running")
        )
    except Exception:
        active_jobs_cnt = 0
    node_summary = capabilities.build_node_summary(BASE_DIR, c, active_jobs=active_jobs_cnt)

    payload: dict[str, Any] = {
        "now": datetime.now().isoformat(timespec="seconds"),
        "watchdog_alive": watchdog_alive,
        "heartbeat_age_sec": hb_age_sec,
        "heartbeat": hb,
        "state": st,
        "admin": {"host": ADMIN_HOST, "port": c["admin"]["port"]},
        "public_url": pub_base,
        "mcp_health": _probe_url(f"http://127.0.0.1:{mcp_port}/health", timeout=2.0),
        "autostart": autostart_info,
        "autostart_enabled": bool(autostart_info.get("enabled", False)),
        "node": node_summary,
        "config_summary": {
            "server_name": node_summary["name"],
            "mode": c["tunnel"]["mode"],
            "expose": c["tunnel"]["expose"],
            "https_port": c["tunnel"].get("https_port", 443),
            "force_overwrite": bool(c["tunnel"].get("force_overwrite", False)),
            "server_port": mcp_port,
            "admin_port": c["admin"]["port"],
            "default_policy": c["security"]["default_policy"],
            "access_scope": security.get_access_scope(c),
        },
    }
    if include_public and pub_base:
        payload["public_health"] = _probe_url(f"{pub_base}/health", timeout=4.0)
    return payload


def _parse_audit_lines(
    *,
    limit: int = 200,
    q: str = "",
    tool: str = "",
    since: str = "",
) -> tuple[list[dict[str, str]], list[str]]:
    if not ACTION_LOG.exists():
        return [], []
    try:
        lines = ACTION_LOG.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return [], []

    entries: list[dict[str, str]] = []
    tools_seen: set[str] = set()
    q_low = q.strip().lower()
    tool_low = tool.strip().lower()
    since_clean = since.strip()

    for line in lines:
        m = _AUDIT_RE.match(line)
        if not m:
            continue
        ts, act, detail = m.group(1), m.group(2), m.group(3)
        tools_seen.add(act)
        if tool_low and act.lower() != tool_low:
            continue
        if since_clean and ts < since_clean:
            continue
        if q_low and (q_low not in act.lower() and q_low not in detail.lower() and q_low not in ts.lower()):
            continue
        entries.append({"timestamp": ts, "tool": act, "detail": detail})

    entries.reverse()  # newest first
    return entries[: max(1, min(limit, 2000))], sorted(tools_seen)


def _diff_restart_keys(old_cfg: dict[str, Any], new_cfg: dict[str, Any]) -> list[str]:
    changed: list[str] = []
    for path in sorted(RESTART_REQUIRED_PATHS):
        parts = path.split(".")
        ov, nv = old_cfg, new_cfg
        for p in parts:
            ov = ov.get(p) if isinstance(ov, dict) else None
            nv = nv.get(p) if isinstance(nv, dict) else None
        if ov != nv:
            changed.append(path)
    return changed


# ---------------------------------------------------------------------------
# Security headers middleware
# ---------------------------------------------------------------------------


class SecurityHeadersMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                headers.extend(
                    [
                        (b"x-frame-options", b"DENY"),
                        (b"x-content-type-options", b"nosniff"),
                        (b"referrer-policy", b"no-referrer"),
                        (
                            b"content-security-policy",
                            b"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:",
                        ),
                    ]
                )
                if path == "/" or path.startswith("/static/"):
                    headers.append((b"cache-control", b"no-cache, must-revalidate"))
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_with_headers)


# ---------------------------------------------------------------------------
# Route handlers
# ---------------------------------------------------------------------------


async def index(_request: Request):
    return FileResponse(WEB_DIR / "index.html")


async def health(_request: Request) -> JSONResponse:
    c = cfg.load()
    node_name = cfg.get_node_name(c)
    return JSONResponse(
        {
            "status": "ok",
            "service": f"{node_name}Admin",
            "node_name": node_name,
            "platform": pos.os_family(),
            "version": cfg.get_app_version(),
            "bind": ADMIN_HOST,
            "port": c["admin"]["port"],
            "mcp_port": c["server"]["port"],
            "auth": "admin-token" if _load_admin_token() else "unconfigured",
            "now": datetime.now().isoformat(timespec="seconds"),
        }
    )


def _parse_semver(tag: str) -> tuple[int, ...]:
    cleaned = str(tag or "").strip().lstrip("vV").split("-", 1)[0]
    parts: list[int] = []
    for seg in cleaned.split("."):
        m = re.match(r"^(\d+)", seg.strip())
        parts.append(int(m.group(1)) if m else 0)
    return tuple(parts) if parts else (0,)


def _check_github_update(force: bool = False) -> dict[str, Any]:
    now = time.time()
    cached_data = _UPDATE_CACHE.get("data")
    if not force and cached_data is not None and (now - float(_UPDATE_CACHE.get("ts") or 0.0)) < UPDATE_CACHE_TTL_SEC:
        return {**cached_data, "cached": True}

    current = cfg.get_app_version()
    fallback_url = "https://github.com/argajienbi/muse-pc-agent/releases"
    checked_at = datetime.now().isoformat(timespec="seconds")
    try:
        req = urllib.request.Request(
            GITHUB_LATEST_RELEASE_URL,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": f"MusePCAgent/{current}",
            },
        )
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            raw = json.loads(resp.read().decode("utf-8", errors="replace"))
        latest = str(raw.get("tag_name") or "").strip()
        rel_url = str(raw.get("html_url") or fallback_url).strip()
        rel_name = str(raw.get("name") or latest).strip()
        update_avail = bool(latest) and _parse_semver(latest) > _parse_semver(current)
        result = {
            "current": current,
            "latest": latest,
            "update_available": update_avail,
            "release_url": rel_url,
            "release_name": rel_name,
            "checked_at": checked_at,
            "cached": False,
        }
        _UPDATE_CACHE["ts"] = now
        _UPDATE_CACHE["data"] = result
        return result
    except Exception as exc:
        return {
            "current": current,
            "latest": "",
            "update_available": False,
            "release_url": fallback_url,
            "release_name": "",
            "checked_at": checked_at,
            "cached": False,
            "error": str(exc),
        }


async def api_update_check(request: Request) -> JSONResponse:
    err = _require_auth(request)
    if err:
        return err
    force = request.query_params.get("force", "0") in ("1", "true", "yes")
    res = await asyncio.to_thread(_check_github_update, force=force)
    return JSONResponse(res)


def _totp_is_active() -> bool:
    return bool(cfg.get("admin.totp", False)) and bool(security.load_totp_secret())


async def api_auth_info(_request: Request) -> JSONResponse:
    return JSONResponse({"totp_required": _totp_is_active()})


async def api_login(request: Request) -> JSONResponse:
    client_ip = request.client.host if request.client else "127.0.0.1"
    now = time.time()
    recent = [t for t in _LOGIN_FAILS.get(client_ip, []) if now - t < 300]
    _LOGIN_FAILS[client_ip] = recent
    if len(recent) >= 5:
        return JSONResponse({"error": "too_many_attempts", "retry_after_sec": 300}, status_code=429)

    try:
        body = await request.json()
    except Exception:
        body = {}
    token = str(body.get("token", ""))
    if not _verify_token(token):
        _LOGIN_FAILS.setdefault(client_ip, []).append(now)
        _audit("admin_login_failed", f"ip={client_ip} reason=bad_token")
        return JSONResponse({"error": "unauthorized"}, status_code=401)

    if _totp_is_active():
        totp_code = str(body.get("totp_code", "")).strip()
        if not security.totp_verify(security.load_totp_secret(), totp_code):
            _LOGIN_FAILS.setdefault(client_ip, []).append(now)
            _audit("admin_login_failed", f"ip={client_ip} reason=bad_totp")
            return JSONResponse({"error": "invalid_totp", "totp_required": True}, status_code=401)

    _LOGIN_FAILS.pop(client_ip, None)
    remember_minutes = body.get("remember_minutes")
    cookie_jwt, csrf_tok, ttl_sec = _issue_session(remember_minutes=remember_minutes)
    _audit("admin_login", f"ip={client_ip} ttl_min={ttl_sec // 60}")
    resp = JSONResponse({"ok": True, "csrf_token": csrf_tok, "ttl_minutes": ttl_sec // 60})
    resp.set_cookie(
        SESSION_COOKIE,
        cookie_jwt,
        httponly=True,
        samesite="strict",
        secure=False,  # localhost HTTP only
        max_age=ttl_sec,
    )
    return resp


async def api_logout(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    session = _decode_session(request.cookies.get(SESSION_COOKIE))
    if session and session.get("jti"):
        jti = str(session["jti"])
        _SESSION_LAST_SEEN.pop(jti, None)
        _REVOKED_JTIS.add(jti)
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(SESSION_COOKIE)
    return resp


async def api_me(request: Request) -> JSONResponse:
    ok, csrf_tok, via_header = _auth_context(request)
    if not ok:
        return JSONResponse({"authenticated": False}, status_code=401)
    return JSONResponse({"authenticated": True, "csrf_token": csrf_tok or "", "via_header": via_header})


async def api_status(request: Request) -> JSONResponse:
    err = _require_auth(request)
    if err:
        return err
    include_public = request.query_params.get("public", "0") in ("1", "true")
    data = await asyncio.to_thread(_build_status_payload, include_public=include_public)
    return JSONResponse(data)


async def api_system(request: Request) -> JSONResponse:
    err = _require_auth(request)
    if err:
        return err
    sample = await asyncio.to_thread(_collect_system_sample)
    return JSONResponse({"current": sample, "history": list(_SYS_HISTORY)})


async def api_config_get(request: Request) -> JSONResponse:
    err = _require_auth(request)
    if err:
        return err
    return JSONResponse(cfg.get_redacted())


async def api_config_put(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    try:
        body = await request.json()
        if not isinstance(body, dict):
            return JSONResponse({"error": "payload must be a JSON object"}, status_code=400)
    except Exception:
        return JSONResponse({"error": "invalid_json"}, status_code=400)

    old_cfg = cfg.load(force=True)
    try:
        saved = cfg.save(body)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)

    restart_keys = _diff_restart_keys(old_cfg, saved)
    _audit(
        "admin_config_update",
        f"restart_required={bool(restart_keys)} keys={restart_keys}",
    )
    return JSONResponse(
        {
            "ok": True,
            "config": cfg.get_redacted(),
            "restart_required": bool(restart_keys),
            "restart_keys": restart_keys,
        }
    )


async def api_config_reset(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    old_cfg = cfg.load(force=True)
    saved = cfg.save(copy.deepcopy(cfg.DEFAULT_CONFIG))
    restart_keys = _diff_restart_keys(old_cfg, saved)
    _audit("admin_config_reset", f"restart_required={bool(restart_keys)}")
    return JSONResponse(
        {
            "ok": True,
            "config": cfg.get_redacted(),
            "restart_required": bool(restart_keys),
            "restart_keys": restart_keys,
        }
    )


async def api_migration_status(request: Request) -> JSONResponse:
    """Get migration status, pending report, and redacted field preview."""
    err = _require_auth(request)
    if err:
        return err
    c = cfg.load(force=True)
    migration_pending = bool(c.get("_migration_pending", False))
    report = cfg.get_migration_report()
    preview = cfg.get_migration_preview() if migration_pending else None
    return JSONResponse({
        "migration_pending": migration_pending,
        "report": report,
        "preview": preview,
    })


async def api_migration_consent(request: Request) -> JSONResponse:
    """Give consent for v1->v2 config migration."""
    err = _require_auth(request, mutating=True)
    if err:
        return err
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "invalid_json"}, status_code=400)
    action = str(body.get("action", "")).strip().lower()
    if action not in ("accept", "decline"):
        return JSONResponse({"error": "action must be 'accept' or 'decline'"}, status_code=400)

    c = cfg.load(force=True)
    if not c.get("_migration_pending", False):
        return JSONResponse({"error": "no pending migration"}, status_code=400)

    expected_fp = str(body.get("preview_fingerprint") or "").strip()
    if expected_fp:
        cur_fp = cfg.get_migration_preview().get("source_fingerprint", "")
        if cur_fp and expected_fp != cur_fp:
            return JSONResponse(
                {
                    "error": "stale_preview",
                    "message": "Config changed since preview was generated. Refresh preview and try again.",
                },
                status_code=409,
            )

    if action == "decline":
        # User declined - set declined flag, remove pending flag, keep v1 config
        c["_migration_declined"] = True
        c.pop("_migration_pending", None)
        cfg.save(c)
        _audit("migration_declined", "user declined v1->v2 migration")
        return JSONResponse({"ok": True, "action": "declined", "message": "Migration declined. Current v1 config preserved."})

    # action == "accept"
    # Set consent flag to allow migration on next load
    c["_migration_consent"] = True
    c.pop("_migration_pending", None)
    cfg.save(c)

    # Force reload to trigger migration and persist to disk
    cfg.load(force=True)
    _audit("migration_accepted", "user accepted v1->v2 migration")
    return JSONResponse({"ok": True, "action": "accepted", "message": "Migration accepted. Config migrated to v2."})


async def api_logs_audit(request: Request) -> Any:
    err = _require_auth(request)
    if err:
        return err
    qp = request.query_params
    try:
        limit = int(qp.get("limit", "200"))
    except ValueError:
        limit = 200
    q = qp.get("q", "")
    tool = qp.get("tool", "")
    since = qp.get("since", "")
    fmt = qp.get("format", "json").lower()

    entries, tools = await asyncio.to_thread(_parse_audit_lines, limit=limit, q=q, tool=tool, since=since)

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=["timestamp", "tool", "detail"])
        writer.writeheader()
        writer.writerows(entries)
        return PlainTextResponse(
            buf.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="actions-audit.csv"'},
        )

    return JSONResponse({"entries": entries, "tools": tools, "count": len(entries)})


async def api_logs_file(request: Request) -> JSONResponse:
    err = _require_auth(request)
    if err:
        return err
    name = request.path_params.get("name", "")
    if name not in ALLOWED_LOG_FILES:
        return JSONResponse({"error": "unknown_log_file", "allowed": sorted(ALLOWED_LOG_FILES)}, status_code=404)
    try:
        lines_n = max(1, min(int(request.query_params.get("lines", "150")), 2000))
    except ValueError:
        lines_n = 150
    target = LOGS_DIR / name
    if not target.exists():
        return JSONResponse({"name": name, "lines": []})
    try:
        all_lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        return JSONResponse({"name": name, "lines": all_lines[-lines_n:]})
    except OSError as exc:
        return JSONResponse({"error": str(exc)}, status_code=500)


def _tool_counts_7d() -> dict[str, int]:
    counts: dict[str, int] = {}
    if not ACTION_LOG.exists():
        return counts
    cutoff = (datetime.now() - timedelta(days=7)).isoformat(timespec="seconds")
    try:
        for line in ACTION_LOG.read_text(encoding="utf-8", errors="replace").splitlines():
            m = _AUDIT_RE.match(line)
            if not m or m.group(1) < cutoff:
                continue
            act = m.group(2)
            counts[act] = counts.get(act, 0) + 1
    except OSError:
        pass
    return counts


async def api_tools_get(request: Request) -> JSONResponse:
    err = _require_auth(request)
    if err:
        return err
    c = cfg.load()
    overrides = (c.get("security", {}) or {}).get("tool_policy") or {}
    counts = await asyncio.to_thread(_tool_counts_7d)
    caps = capabilities.get_platform_capabilities()
    rows = []
    for meta in security.TOOL_CATALOG:
        name = meta["name"]
        ok_cap, reason_cap = capabilities.is_tool_available(name, caps)
        rows.append(
            {
                "name": name,
                "category": meta["category"],
                "read_only": meta["read_only"],
                "policy": security.effective_policy(name, c),
                "override": overrides.get(name, ""),
                "calls_7d": counts.get(name, 0),
                "available": ok_cap,
                "unavailable_reason": reason_cap,
            }
        )
    return JSONResponse(
        {
            "tools": rows,
            "default_policy": c["security"]["default_policy"],
            "require_approval": bool(c["security"].get("require_approval", False)),
            "capabilities": caps,
        }
    )


async def api_tools_policy_put(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "invalid_json"}, status_code=400)

    c = cfg.load(force=True)
    sec = c.setdefault("security", {})
    overrides = dict(sec.get("tool_policy") or {})

    preset = str(body.get("preset", "")).strip().lower()
    if preset:
        if preset == "all_ask":
            sec["default_policy"] = "ask"
            overrides = {}
        elif preset == "read_only":
            # Phase 0: Unified read_only - deny by default, allow only read-only tools
            # Preserve existing Access Scope restrictions (don't widen to full)
            sec["default_policy"] = "deny"
            sec["require_approval"] = False
            sec["active_profile"] = "read_only"
            overrides = {
                t["name"]: ("allow" if t["read_only"] else "deny")
                for t in security.TOOL_CATALOG
            }
            # Preserve existing Access Scope restrictions
            cur_scope = dict(sec.get("access_scope") or {})
            cur_scope.setdefault("restrict_global_gui", True)
            sec["access_scope"] = cur_scope
        elif preset == "all_allow":
            sec["default_policy"] = "allow"
            sec["require_approval"] = False
            overrides = {}
        elif preset == "reset":
            sec["default_policy"] = "allow"
            sec["require_approval"] = False
            overrides = {}
        else:
            return JSONResponse({"error": f"unknown preset: {preset}"}, status_code=400)
        sec["tool_policy"] = overrides
        cfg.save(c)
        _audit("admin_tool_policy", f"preset={preset}")
        return JSONResponse({"ok": True, "preset": preset})

    tool_name = str(body.get("tool", "")).strip()
    policy = str(body.get("policy", "")).strip().lower()
    if tool_name not in security.TOOL_META_BY_NAME:
        return JSONResponse({"error": f"unknown tool: {tool_name}"}, status_code=400)
    if policy == "":
        overrides.pop(tool_name, None)
    elif policy in ("allow", "ask", "deny"):
        overrides[tool_name] = policy
    else:
        return JSONResponse({"error": "policy must be allow, ask, deny, or empty"}, status_code=400)

    sec["tool_policy"] = overrides
    cfg.save(c)
    _audit("admin_tool_policy", f"tool={tool_name} policy={policy or 'default'}")
    return JSONResponse({"ok": True, "tool": tool_name, "effective_policy": security.effective_policy(tool_name)})


async def api_approvals_get(request: Request) -> JSONResponse:
    err = _require_auth(request)
    if err:
        return err
    items = await asyncio.to_thread(security.list_approvals)
    pending_count = sum(1 for i in items if i.get("status") == "pending")
    return JSONResponse({"items": items, "pending_count": pending_count})


async def api_approvals_decide(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    approval_id = request.path_params.get("approval_id", "")
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "invalid_json"}, status_code=400)
    decision = str(body.get("decision", ""))
    ok, result = await asyncio.to_thread(security.decide_approval, approval_id, decision)
    if not ok:
        return JSONResponse({"error": str(result)}, status_code=400)
    return JSONResponse({"ok": True, "item": result})


async def api_undo_get(request: Request) -> JSONResponse:
    err = _require_auth(request)
    if err:
        return err
    items = await asyncio.to_thread(security.list_undo)
    return JSONResponse({"items": items, "enabled": bool(cfg.get("security.undo_enabled", False))})


async def api_undo_restore(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    snap_id = request.path_params.get("snap_id", "")
    ok, msg = await asyncio.to_thread(security.restore_undo, snap_id)
    if not ok:
        return JSONResponse({"error": msg}, status_code=400)
    return JSONResponse({"ok": True, "message": msg})


async def api_undo_diff(request: Request) -> JSONResponse:
    """F-402: Unified diff between pre-mutation undo snapshot and current file on disk."""
    err = _require_auth(request)
    if err:
        return err
    snap_id = request.path_params.get("snap_id", "")
    items = security.list_undo()
    item = next((i for i in items if i.get("id") == snap_id), None)
    if not item:
        return JSONResponse({"error": "snapshot not found"}, status_code=404)
    if item.get("is_dir"):
        return JSONResponse({"id": snap_id, "diff": "(directory snapshot — text diff not applicable)"})

    payload = security.UNDO_DIR / snap_id / "payload"
    orig = Path(item["original_path"])
    before = payload.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True) if payload.exists() else []
    after = orig.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True) if orig.exists() else []
    diff_lines = list(
        difflib.unified_diff(
            before,
            after,
            fromfile=f"before ({snap_id})",
            tofile=f"current ({orig.name})",
            n=3,
        )
    )
    return JSONResponse({"id": snap_id, "path": str(orig), "diff": "".join(diff_lines) or "(no text differences)"})


async def api_stats_tools(request: Request) -> JSONResponse:
    """F-407: Per-tool and per-day usage statistics from actions.log."""
    err = _require_auth(request)
    if err:
        return err
    try:
        days = max(1, min(int(request.query_params.get("days", "7")), 90))
    except ValueError:
        days = 7
    cutoff = (datetime.now() - timedelta(days=days)).isoformat(timespec="seconds")
    by_tool: dict[str, int] = {}
    by_day: dict[str, int] = {}
    if ACTION_LOG.exists():
        for line in ACTION_LOG.read_text(encoding="utf-8", errors="replace").splitlines():
            m = _AUDIT_RE.match(line)
            if not m or m.group(1) < cutoff:
                continue
            day = m.group(1)[:10]
            tool = m.group(2)
            by_tool[tool] = by_tool.get(tool, 0) + 1
            by_day[day] = by_day.get(day, 0) + 1
    top_tools = sorted(by_tool.items(), key=lambda kv: kv[1], reverse=True)
    daily = [{"date": d, "calls": by_day[d]} for d in sorted(by_day)]
    return JSONResponse(
        {
            "days": days,
            "total_calls": sum(by_tool.values()),
            "top_tools": [{"tool": k, "calls": v} for k, v in top_tools[:20]],
            "daily": daily,
        }
    )


async def api_templates_get(request: Request) -> JSONResponse:
    """F-408: List parameterized run_command templates."""
    err = _require_auth(request)
    if err:
        return err
    items = security._read_json_retry(TEMPLATES_FILE, [])
    return JSONResponse({"items": items if isinstance(items, list) else []})


async def api_templates_post(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "invalid_json"}, status_code=400)
    name = str(body.get("name", "")).strip()
    template = str(body.get("template", "")).strip()
    if not name or not template:
        return JSONResponse({"error": "name and template are required"}, status_code=400)
    placeholders = sorted(set(re.findall(r"\{\{(\w+)\}\}", template)))
    items = security._read_json_retry(TEMPLATES_FILE, [])
    if not isinstance(items, list):
        items = []
    entry = {
        "id": f"tpl_{int(time.time())}_{secrets.token_hex(3)}",
        "name": name,
        "template": template,
        "placeholders": placeholders,
        "cwd": str(body.get("cwd") or BASE_DIR),
        "created_at": datetime.now().isoformat(timespec="seconds"),
    }
    items.append(entry)
    security._write_json_atomic(TEMPLATES_FILE, items)
    _audit("admin_template_add", f"name={name!r}")
    return JSONResponse({"ok": True, "item": entry})


async def api_templates_delete(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    tid = request.path_params.get("tpl_id", "")
    items = security._read_json_retry(TEMPLATES_FILE, [])
    if not isinstance(items, list):
        items = []
    new_items = [i for i in items if i.get("id") != tid]
    if len(new_items) == len(items):
        return JSONResponse({"error": "template not found"}, status_code=404)
    security._write_json_atomic(TEMPLATES_FILE, new_items)
    _audit("admin_template_delete", f"id={tid}")
    return JSONResponse({"ok": True})


async def api_templates_run(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    tid = request.path_params.get("tpl_id", "")
    items = security._read_json_retry(TEMPLATES_FILE, [])
    tpl = next((i for i in (items if isinstance(items, list) else []) if i.get("id") == tid), None)
    if not tpl:
        return JSONResponse({"error": "template not found"}, status_code=404)
    try:
        body = await request.json()
    except Exception:
        body = {}
    params = body.get("params") or {}
    cmd = str(tpl["template"])
    for key in tpl.get("placeholders") or []:
        if key not in params:
            return JSONResponse({"error": f"missing parameter: {key}"}, status_code=400)
        cmd = cmd.replace(f"{{{{{key}}}}}", str(params[key]))
    # Execute through unified security pipeline (skip HMAC for non-persisted templates)
    task_spec = {
        "command": cmd,
        "cwd": tpl.get("cwd") or str(BASE_DIR),
        "id": f"tpl_{tid}",
        "name": f"template:{tpl['name']}",
    }
    try:
        rc, out_tail = await asyncio.to_thread(watchdog.execute_task_with_security, task_spec, skip_hmac=True)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=403)
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse({"ok": True, "exit_code": rc, "output": out_tail})


async def api_totp_setup(request: Request) -> JSONResponse:
    global _PENDING_TOTP_SECRET
    err = _require_auth(request, mutating=True)
    if err:
        return err
    _PENDING_TOTP_SECRET = security.totp_generate_secret()
    return JSONResponse(
        {
            "secret": _PENDING_TOTP_SECRET,
            "uri": security.totp_uri(_PENDING_TOTP_SECRET),
        }
    )


async def api_totp_enable(request: Request) -> JSONResponse:
    global _PENDING_TOTP_SECRET
    err = _require_auth(request, mutating=True)
    if err:
        return err
    if not _PENDING_TOTP_SECRET:
        return JSONResponse({"error": "run /api/totp/setup first"}, status_code=400)
    try:
        body = await request.json()
    except Exception:
        body = {}
    code = str(body.get("code", "")).strip()
    if not security.totp_verify(_PENDING_TOTP_SECRET, code):
        return JSONResponse({"error": "invalid_totp_code"}, status_code=400)
    security.save_totp_secret(_PENDING_TOTP_SECRET)
    _PENDING_TOTP_SECRET = None
    cfg.set_value("admin.totp", True)
    # Rotate task integrity key on TOTP enable (credential rotation)
    try:
        watchdog._rotate_integrity_key()
    except Exception:
        pass
    _audit("admin_totp_enabled", "totp=true")
    return JSONResponse({"ok": True, "totp_enabled": True})


async def api_totp_disable(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    security.clear_totp_secret()
    cfg.set_value("admin.totp", False)
    # Invalidate task integrity key on TOTP disable (credential rotation)
    try:
        watchdog._invalidate_integrity_key()
    except Exception:
        pass
    _audit("admin_totp_disabled", "totp=false")
    return JSONResponse({"ok": True, "totp_enabled": False})


# ---------------------------------------------------------------------------
# Fase 3 API: Prompts, Shots, Tasks, Jobs, Memory, Rerun, Obsidian Export
# ---------------------------------------------------------------------------


def _memory_file() -> Path:
    name = str(cfg.get("features.memory_file", "memory.md") or "memory.md")
    return BASE_DIR / Path(name).name


async def api_prompts_get(request: Request) -> JSONResponse:
    err = _require_auth(request)
    if err:
        return err
    items = security._read_json_retry(PROMPTS_FILE, [])
    return JSONResponse({"items": items if isinstance(items, list) else []})


async def api_prompts_post(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "invalid_json"}, status_code=400)
    title = str(body.get("title", "")).strip()
    text = str(body.get("text", "")).strip()
    tags = [str(t).strip() for t in (body.get("tags") or []) if str(t).strip()]
    if not title or not text:
        return JSONResponse({"error": "title and text are required"}, status_code=400)
    items = security._read_json_retry(PROMPTS_FILE, [])
    if not isinstance(items, list):
        items = []
    entry = {
        "id": f"prm_{int(time.time())}_{secrets.token_hex(3)}",
        "title": title,
        "text": text,
        "tags": tags,
        "created_at": datetime.now().isoformat(timespec="seconds"),
    }
    items.append(entry)
    security._write_json_atomic(PROMPTS_FILE, items)
    _audit("admin_prompt_add", f"title={title!r}")
    return JSONResponse({"ok": True, "item": entry})


async def api_prompts_delete(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    pid = request.path_params.get("prompt_id", "")
    items = security._read_json_retry(PROMPTS_FILE, [])
    if not isinstance(items, list):
        items = []
    new_items = [i for i in items if i.get("id") != pid]
    if len(new_items) == len(items):
        return JSONResponse({"error": "prompt not found"}, status_code=404)
    security._write_json_atomic(PROMPTS_FILE, new_items)
    _audit("admin_prompt_delete", f"id={pid}")
    return JSONResponse({"ok": True})


def _safe_shot_path(filename: str) -> Path | None:
    if not filename or Path(filename).name != filename:
        return None
    if Path(filename).suffix.lower() not in (".png", ".jpg", ".jpeg", ".webp"):
        return None
    p = (SHOTS_DIR / filename).resolve()
    if p.parent != SHOTS_DIR.resolve():
        return None
    return p


async def api_shots_list(request: Request) -> JSONResponse:
    err = _require_auth(request)
    if err:
        return err
    SHOTS_DIR.mkdir(parents=True, exist_ok=True)
    files = sorted(
        [p for p in SHOTS_DIR.iterdir() if p.is_file() and p.suffix.lower() in (".png", ".jpg", ".jpeg", ".webp")],
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    items = [
        {
            "name": p.name,
            "size_kb": round(p.stat().st_size / 1024, 1),
            "mtime": datetime.fromtimestamp(p.stat().st_mtime).isoformat(timespec="seconds"),
            "url": f"/api/shots/{p.name}",
        }
        for p in files[:100]
    ]
    return JSONResponse({"items": items})


async def api_shots_get(request: Request):
    err = _require_auth(request)
    if err:
        return err
    p = _safe_shot_path(request.path_params.get("filename", ""))
    if not p or not p.exists():
        return JSONResponse({"error": "not_found"}, status_code=404)
    return FileResponse(p)


async def api_shots_delete(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    p = _safe_shot_path(request.path_params.get("filename", ""))
    if not p or not p.exists():
        return JSONResponse({"error": "not_found"}, status_code=404)
    p.unlink(missing_ok=True)
    _audit("admin_shot_delete", f"file={p.name}")
    return JSONResponse({"ok": True})


async def api_tasks_get(request: Request) -> JSONResponse:
    err = _require_auth(request)
    if err:
        return err
    items = security._read_json_retry(TASKS_FILE, [])
    return JSONResponse({"items": items if isinstance(items, list) else []})


async def api_tasks_post(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "invalid_json"}, status_code=400)
    name = str(body.get("name", "")).strip()
    command = str(body.get("command", "")).strip()
    if not name or not command:
        return JSONResponse({"error": "name and command are required"}, status_code=400)
    ok_cmd, reason = security.check_command(command)
    if not ok_cmd:
        return JSONResponse({"error": reason}, status_code=400)

    # Phase 0: Validate working directory path security
    cwd = str(body.get("cwd") or BASE_DIR)
    ok_path, reason_path = security.check_path_access(cwd, tool_name="task_scheduler")
    if not ok_path:
        return JSONResponse({"error": reason_path}, status_code=400)

    # Phase 0: Access Scope check for task creation
    scope_ok, scope_msg, _ = security.check_access_scope("run_command", {"command": command, "cwd": cwd})
    if not scope_ok:
        return JSONResponse({"error": scope_msg}, status_code=403)

    items = security._read_json_retry(TASKS_FILE, [])
    if not isinstance(items, list):
        items = []

    # Build task spec for HMAC
    task_spec = {
        "command": command,
        "cwd": cwd,
        "schedule_type": str(body.get("schedule_type") or "interval").lower(),
        "interval_minutes": max(1, int(body.get("interval_minutes") or 60)),
        "daily_time": str(body.get("daily_time") or "09:00").strip(),
        "enabled": bool(body.get("enabled", True)),
        "id": f"tsk_{int(time.time())}_{secrets.token_hex(3)}",
        "name": name,
    }
    # Compute HMAC for integrity using watchdog's canonical function
    task_spec["hmac"] = watchdog._compute_task_hmac(task_spec)

    entry = {
        **task_spec,
        "last_run_ts": 0,
        "last_run_at": None,
        "last_exit_code": None,
        "last_output": "",
    }
    items.append(entry)
    security._write_json_atomic(TASKS_FILE, items)
    _audit("admin_task_add", f"name={name!r}")
    return JSONResponse({"ok": True, "item": entry})


async def api_tasks_delete(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    tid = request.path_params.get("task_id", "")
    items = security._read_json_retry(TASKS_FILE, [])
    if not isinstance(items, list):
        items = []
    new_items = [i for i in items if i.get("id") != tid]
    if len(new_items) == len(items):
        return JSONResponse({"error": "task not found"}, status_code=404)
    security._write_json_atomic(TASKS_FILE, new_items)
    _audit("admin_task_delete", f"id={tid}")
    return JSONResponse({"ok": True})


async def api_tasks_run(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    tid = request.path_params.get("task_id", "")
    items = security._read_json_retry(TASKS_FILE, [])
    task = next((i for i in (items if isinstance(items, list) else []) if i.get("id") == tid), None)
    if not task:
        return JSONResponse({"error": "task not found"}, status_code=404)
    try:
        # Execute through unified security pipeline (verifies HMAC, policy, scope, etc.)
        rc, out_tail = await asyncio.to_thread(watchdog.execute_task_with_security, task, skip_hmac=False)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=403)
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse({"ok": True, "exit_code": rc, "output": out_tail})


async def api_jobs_list(request: Request) -> JSONResponse:
    err = _require_auth(request)
    if err:
        return err
    return JSONResponse({"items": jobs_mod.list_all_jobs()})


async def api_jobs_get(request: Request) -> JSONResponse:
    err = _require_auth(request)
    if err:
        return err
    jid = request.path_params.get("job_id", "")
    detail = jobs_mod.get_job_detail(jid, tail_lines=120)
    if not detail:
        return JSONResponse({"error": "job not found"}, status_code=404)
    return JSONResponse(detail)


async def api_jobs_stop(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    jid = request.path_params.get("job_id", "")
    ok, msg = jobs_mod.stop_background_job(jid)
    if not ok:
        return JSONResponse({"error": msg}, status_code=404)
    return JSONResponse({"ok": True, "message": msg})


async def api_memory_get(request: Request) -> JSONResponse:
    err = _require_auth(request)
    if err:
        return err
    mp = _memory_file()
    content = mp.read_text(encoding="utf-8", errors="replace") if mp.exists() else ""
    return JSONResponse({"file": mp.name, "content": content})


async def api_memory_put(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "invalid_json"}, status_code=400)
    content = str(body.get("content", ""))
    mp = _memory_file()
    mp.write_text(content, encoding="utf-8")
    _audit("admin_memory_save", f"chars={len(content)}")
    return JSONResponse({"ok": True, "chars": len(content)})


async def api_commands_recent(request: Request) -> JSONResponse:
    err = _require_auth(request)
    if err:
        return err
    entries, _ = await asyncio.to_thread(_parse_audit_lines, limit=40, tool="run_command")
    cmd_re = re.compile(r"shell=(\w+)\s+cwd=(.+?)\s+cmd=(.+)$")
    parsed = []
    for e in entries:
        m = cmd_re.match(e["detail"])
        if not m:
            continue
        raw_cmd = m.group(3).strip()
        if (raw_cmd.startswith("'") and raw_cmd.endswith("'")) or (raw_cmd.startswith('"') and raw_cmd.endswith('"')):
            raw_cmd = raw_cmd[1:-1]
        parsed.append(
            {
                "timestamp": e["timestamp"],
                "shell": m.group(1),
                "cwd": m.group(2),
                "command": raw_cmd,
            }
        )
    return JSONResponse({"items": parsed[:25]})


async def api_commands_rerun(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "invalid_json"}, status_code=400)
    command = str(body.get("command", "")).strip()
    shell = str(body.get("shell") or pos.default_shell()).lower()
    cwd = body.get("cwd") or None
    if not command:
        return JSONResponse({"error": "command is required"}, status_code=400)
    if shell not in ("powershell", "cmd", "bash", "sh"):
        shell = pos.default_shell()
    # Execute through unified security pipeline (skip HMAC for ad-hoc commands)
    task_spec = {
        "command": command,
        "cwd": cwd or str(BASE_DIR),
        "id": f"rerun_{int(time.time())}",
        "name": f"rerun:{command[:45]}",
    }
    try:
        rc, out_tail = await asyncio.to_thread(watchdog.execute_task_with_security, task_spec, skip_hmac=True)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=403)
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse({"ok": True, "exit_code": rc, "output": out_tail})


async def api_export_obsidian(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    try:
        body = await request.json()
    except Exception:
        body = {}
    limit = max(10, min(int(body.get("limit", 100)), 500))
    title = str(body.get("title", "")).strip() or f"Session Log {datetime.now().strftime('%Y-%m-%d %H:%M')}"
    entries, _ = await asyncio.to_thread(_parse_audit_lines, limit=limit)

    export_dir_cfg = str(cfg.get("features.obsidian_export_dir", "") or "").strip()
    target_dir = Path(export_dir_cfg).expanduser() if export_dir_cfg else DEFAULT_EXPORTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    fname = f"{datetime.now().strftime('%Y-%m-%d_%H%M%S')}_Muse_Agent_Session.md"
    out_path = target_dir / fname
    lines = [
        "---",
        "tags:",
        "  - automation",
        "  - muse-agent",
        "  - session-log",
        f"created: {datetime.now().strftime('%Y-%m-%d')}",
        "---",
        "",
        f"# {title}",
        "",
        f"Automatically exported from Admin Dashboard ({len(entries)} recent entries).",
        "",
        "| Time | Tool | Detail |",
        "|---|---|---|",
    ]
    for e in entries:
        safe_det = e["detail"].replace("|", "\\|").replace("\n", " ")[:220]
        lines.append(f"| `{e['timestamp']}` | `{e['tool']}` | `{safe_det}` |")
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    _audit("admin_export_obsidian", f"file={out_path}")
    return JSONResponse({"ok": True, "path": str(out_path), "count": len(entries)})


async def api_autostart_get(request: Request) -> JSONResponse:
    """F-601: Check whether OS login autostart is installed."""
    err = _require_auth(request)
    if err:
        return err
    st = await asyncio.to_thread(pos.autostart_status, BASE_DIR)
    return JSONResponse({"enabled": st["enabled"], "path": st["path"], "backend": st["backend"]})


async def api_autostart_post(request: Request) -> JSONResponse:
    """F-601: Enable or disable OS login autostart cleanly."""
    err = _require_auth(request, mutating=True)
    if err:
        return err
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "invalid_json"}, status_code=400)
    enabled = bool(body.get("enabled", False))
    res = await asyncio.to_thread(pos.set_autostart, BASE_DIR, enabled)
    _audit("admin_autostart", f"requested={enabled} actual={res.get('enabled')} backend={res.get('backend')}")
    if not res.get("ok"):
        return JSONResponse(
            {"error": res.get("error") or "Failed to update autostart", "enabled": bool(res.get("enabled"))},
            status_code=500,
        )
    return JSONResponse({"ok": True, "enabled": bool(res["enabled"]), "path": res["path"], "backend": res.get("backend")})


async def api_apps_open(request: Request) -> JSONResponse:
    """F-602 helper: Return visible open desktop windows/apps for easy allowlist selection."""
    err = _require_auth(request)
    if err:
        return err
    apps = await asyncio.to_thread(pos.open_apps_summary, 40)
    return JSONResponse({"apps": apps})


async def api_mcp_servers_get(request: Request) -> JSONResponse:
    """F-603: List configured external MCP servers."""
    err = _require_auth(request)
    if err:
        return err
    return JSONResponse({"servers": mcp_bridge_mod.load_servers()})


async def api_mcp_servers_post(request: Request) -> JSONResponse:
    """F-603: Add or update an external MCP server entry in mcp_servers.json."""
    err = _require_auth(request, mutating=True)
    if err:
        return err
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "invalid_json"}, status_code=400)
    ok, parsed = mcp_bridge_mod.validate_server_entry(body if isinstance(body, dict) else {})
    if not ok:
        return JSONResponse({"error": str(parsed)}, status_code=400)
    assert isinstance(parsed, dict)
    servers = [s for s in mcp_bridge_mod.load_servers() if s.get("id") != parsed["id"]]
    servers.append(parsed)
    mcp_bridge_mod.save_servers(servers)
    _audit("admin_mcp_server_save", f"id={parsed['id']} transport={parsed['transport']} enabled={parsed['enabled']}")
    return JSONResponse({"ok": True, "server": parsed})


async def api_mcp_servers_delete(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    sid = request.path_params.get("server_id", "")
    servers = mcp_bridge_mod.load_servers()
    new_servers = [s for s in servers if s.get("id") != sid]
    if len(new_servers) == len(servers):
        return JSONResponse({"error": "server not found"}, status_code=404)
    mcp_bridge_mod.save_servers(new_servers)
    _audit("admin_mcp_server_delete", f"id={sid}")
    return JSONResponse({"ok": True})


async def api_mcp_servers_toggle(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    sid = request.path_params.get("server_id", "")
    servers = mcp_bridge_mod.load_servers()
    target = next((s for s in servers if s.get("id") == sid), None)
    if not target:
        return JSONResponse({"error": "server not found"}, status_code=404)
    target["enabled"] = not bool(target.get("enabled", True))
    mcp_bridge_mod.save_servers(servers)
    _audit("admin_mcp_server_toggle", f"id={sid} enabled={target['enabled']}")
    return JSONResponse({"ok": True, "server": target})


async def api_mcp_servers_test(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    sid = request.path_params.get("server_id", "")
    target = next((s for s in mcp_bridge_mod.load_servers() if s.get("id") == sid), None)
    if not target:
        return JSONResponse({"error": "server not found"}, status_code=404)
    result = await mcp_bridge_mod.test_server_connection(target, timeout=15.0)
    return JSONResponse(result, status_code=200 if result.get("ok") else 502)


async def api_profiles_get(request: Request) -> JSONResponse:
    err = _require_auth(request)
    if err:
        return err
    return JSONResponse(profiles_mod.list_profiles())


async def api_profiles_post(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "invalid_json"}, status_code=400)
    try:
        item = profiles_mod.save_custom_profile(body.get("name", ""), body.get("description", ""))
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse({"ok": True, "profile": item})


async def api_profiles_apply(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    pid = request.path_params.get("profile_id", "")
    try:
        res = profiles_mod.apply_profile(pid)
    except KeyError as exc:
        return JSONResponse({"error": str(exc)}, status_code=404)
    return JSONResponse({"ok": True, **res})


async def api_profiles_delete(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    pid = request.path_params.get("profile_id", "")
    ok, msg = profiles_mod.delete_custom_profile(pid)
    if not ok:
        status = 400 if "built-in" in msg.lower() else 404
        return JSONResponse({"error": msg}, status_code=status)
    return JSONResponse({"ok": True, "message": msg})


async def api_agent_rules_get(request: Request) -> JSONResponse:
    err = _require_auth(request)
    if err:
        return err
    return JSONResponse(agent_brain.load_rules())


async def api_agent_rules_put(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON body."}, status_code=400)
    content = str(body.get("content", ""))
    persona = body.get("persona")
    try:
        res = agent_brain.save_rules(content, persona=persona)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse({"ok": True, **res})


async def api_agent_rules_preset(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON body."}, status_code=400)
    preset = str(body.get("persona", "") or body.get("preset", "")).strip()
    if not preset:
        return JSONResponse({"error": "Missing 'persona' preset id."}, status_code=400)
    try:
        res = agent_brain.apply_persona_preset(preset)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse({"ok": True, **res})


async def api_control_emergency(request: Request) -> JSONResponse:
    """F-208 Emergency Kill: rotate MCP secret token, disable exposure, and stop all processes."""
    err = _require_auth(request, mutating=True)
    if err:
        return err
    try:
        body = await request.json()
    except Exception:
        body = {}
    dry_run = bool(body.get("dry_run", False))
    _audit("admin_emergency_kill", f"dry_run={dry_run}")
    if dry_run:
        c = cfg.load()
        https_port = c.get("tunnel", {}).get("https_port", 443)
        return JSONResponse(
            {
                "ok": True,
                "dry_run": True,
                "actions": [
                    "rotate secret-token.txt",
                    f"safe teardown agent-owned tailscale mapping on --https={https_port}",
                    "start.ps1 -Stop" if pos.IS_WINDOWS else "start.sh --stop",
                ],
            }
        )

    popen_kw = pos.subprocess_popen_kwargs(detached=True, no_window=True)
    if pos.IS_WINDOWS:
        ps_cmd = (
            f"& '{BASE_DIR / 'new-token.ps1'}' -Force | Out-Null; "
            f"& '{BASE_DIR / 'start.ps1'}' -Stop | Out-Null"
        )
        subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
            cwd=str(BASE_DIR),
            **popen_kw,
        )
    else:
        sh_cmd = (
            f"'{BASE_DIR / 'new-token.sh'}' --force >/dev/null 2>&1; "
            f"'{BASE_DIR / 'start.sh'}' --stop >/dev/null 2>&1"
        )
        subprocess.Popen(["/bin/bash", "-lc", sh_cmd], cwd=str(BASE_DIR), **popen_kw)
    return JSONResponse(
        {
            "ok": True,
            "message": "EMERGENCY KILL triggered: MCP token rotated, tunnel disabled, server & dashboard stopping.",
        }
    )


async def api_tunnel_status(request: Request) -> JSONResponse:
    """Read-only inspection of Tailscale HTTPS port mappings and conflicts (INC-001)."""
    err = _require_auth(request)
    if err:
        return err
    c = cfg.load()
    tunnel = c.get("tunnel") or {}
    mode = str(tunnel.get("mode") or "tailscale")
    expose = str(tunnel.get("expose") or "public")
    target_port = int(tunnel.get("target_port", c.get("server", {}).get("port", 8767)))
    https_port = int(tunnel.get("https_port", 443))
    force_overwrite = bool(tunnel.get("force_overwrite", False))

    if mode != "tailscale":
        return JSONResponse(
            {
                "available": False,
                "mode": mode,
                "desired_https_port": https_port,
                "target_port": target_port,
                "desired_expose": expose,
                "force_overwrite": force_overwrite,
                "reason": f"Tunnel mode is '{mode}' (Tailscale inspection inactive).",
            }
        )

    ts_bin = watchdog._tailscale_bin()
    if not ts_bin:
        return JSONResponse(
            {
                "available": False,
                "mode": mode,
                "desired_https_port": https_port,
                "target_port": target_port,
                "desired_expose": expose,
                "force_overwrite": force_overwrite,
                "reason": "Tailscale CLI executable not found.",
            }
        )

    status = await asyncio.to_thread(
        tsm.get_live_status,
        ts_bin,
        desired_https_port=https_port,
        target_port=target_port,
        desired_expose=expose,
    )
    status["mode"] = mode
    status["force_overwrite"] = force_overwrite
    return JSONResponse(status)


def _resolve_live_server_pid() -> int | None:
    """Return the active MCP server PID from server.pid, watchdog-state.json, or state.json."""
    pid_file = LOGS_DIR / "server.pid"
    if pid_file.is_file():
        try:
            val = int(pid_file.read_text(encoding="utf-8").strip())
            if val > 0 and pos.pid_exists(val):
                return val
        except (OSError, ValueError):
            pass
    for state_name in ("watchdog-state.json", "state.json"):
        sp = LOGS_DIR / state_name
        if not sp.is_file():
            continue
        try:
            data = json.loads(sp.read_text(encoding="utf-8-sig"))
            val = int(data.get("server_pid") or 0)
            if val > 0 and pos.pid_exists(val):
                return val
        except (OSError, ValueError, TypeError):
            pass
    return None


async def api_control(request: Request) -> JSONResponse:
    err = _require_auth(request, mutating=True)
    if err:
        return err
    action = request.path_params.get("action", "").lower()
    if action not in ("start", "stop", "restart", "restart_mcp"):
        return JSONResponse({"error": "invalid_action"}, status_code=400)

    if action == "restart_mcp":
        srv_pid = _resolve_live_server_pid()
        if not srv_pid:
            return JSONResponse(
                {"error": "server_not_running", "message": "No running MCP server PID found."},
                status_code=409,
            )
        _audit("admin_control", f"action=restart_mcp pid={srv_pid}")
        threading.Thread(
            target=watchdog.graceful_stop_process,
            args=(srv_pid,),
            kwargs={"logs_dir": LOGS_DIR},
            name=f"restart-mcp-{srv_pid}",
            daemon=True,
        ).start()
        return JSONResponse(
            {
                "ok": True,
                "action": "restart_mcp",
                "server_pid": srv_pid,
                "message": "Triggered graceful MCP-only restart (watchdog will respawn server without touching tunnel).",
            }
        )

    _audit("admin_control", f"action={action}")
    popen_kw = pos.subprocess_popen_kwargs(detached=True, no_window=True)

    if pos.IS_WINDOWS:
        ps_script = str(BASE_DIR / "start.ps1")
        if action == "stop":
            subprocess.Popen(
                ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps_script, "-Stop"],
                cwd=str(BASE_DIR),
                **popen_kw,
            )
            return JSONResponse({"ok": True, "action": "stop", "message": "Stopping agent & dashboard..."})
        subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps_script],
            cwd=str(BASE_DIR),
            **popen_kw,
        )
        return JSONResponse({"ok": True, "action": action, "message": f"Triggered {action} via start.ps1..."})

    sh_script = str(BASE_DIR / "start.sh")
    if action == "stop":
        subprocess.Popen(["/bin/bash", sh_script, "--stop"], cwd=str(BASE_DIR), **popen_kw)
        return JSONResponse({"ok": True, "action": "stop", "message": "Stopping agent & dashboard..."})
    subprocess.Popen(["/bin/bash", sh_script], cwd=str(BASE_DIR), **popen_kw)
    return JSONResponse({"ok": True, "action": action, "message": f"Triggered {action} via start.sh..."})


async def api_events(request: Request):
    err = _require_auth(request)
    if err:
        return err

    async def event_generator():
        last_size = ACTION_LOG.stat().st_size if ACTION_LOG.exists() else 0
        last_apr_mtime: float = -1.0
        tick = 0
        while True:
            if await request.is_disconnected():
                break

            # Emit status & system metrics every 3 seconds
            if tick % 3 == 0:
                status = await asyncio.to_thread(_build_status_payload, include_public=False)
                yield {"event": "status", "data": json.dumps(status, ensure_ascii=False)}
                sample = await asyncio.to_thread(_collect_system_sample)
                yield {
                    "event": "system",
                    "data": json.dumps({"current": sample, "history": list(_SYS_HISTORY)}, ensure_ascii=False),
                }

            # Emit approval queue snapshot on first tick or whenever pending.json changes
            apr_mtime = security.APPROVALS_FILE.stat().st_mtime if security.APPROVALS_FILE.exists() else 0.0
            if tick == 0 or apr_mtime != last_apr_mtime or tick % 5 == 0:
                last_apr_mtime = apr_mtime
                apr_items = await asyncio.to_thread(security.list_approvals)
                pending_count = sum(1 for i in apr_items if i.get("status") == "pending")
                yield {
                    "event": "approvals",
                    "data": json.dumps({"items": apr_items, "pending_count": pending_count}, ensure_ascii=False),
                }

            # Tail new lines from actions.log every second
            if ACTION_LOG.exists():
                try:
                    size = ACTION_LOG.stat().st_size
                    if size < last_size:
                        last_size = 0
                    if size > last_size:
                        with ACTION_LOG.open("r", encoding="utf-8", errors="replace") as fh:
                            fh.seek(last_size)
                            chunk = fh.read()
                            last_size = fh.tell()
                        for raw_line in chunk.splitlines():
                            if not raw_line.strip():
                                continue
                            m = _AUDIT_RE.match(raw_line)
                            item = (
                                {"timestamp": m.group(1), "tool": m.group(2), "detail": m.group(3)}
                                if m
                                else {"timestamp": datetime.now().isoformat(timespec="seconds"), "tool": "log", "detail": raw_line}
                            )
                            yield {"event": "log", "data": json.dumps(item, ensure_ascii=False)}
                except OSError:
                    pass

            tick += 1
            await asyncio.sleep(1.0)

    return EventSourceResponse(event_generator())


def build_app():
    WEB_DIR.mkdir(parents=True, exist_ok=True)
    routes = [
        Route("/", index, methods=["GET"]),
        Route("/health", health, methods=["GET"]),
        Route("/api/auth/info", api_auth_info, methods=["GET"]),
        Route("/api/login", api_login, methods=["POST"]),
        Route("/api/logout", api_logout, methods=["POST"]),
        Route("/api/me", api_me, methods=["GET"]),
        Route("/api/status", api_status, methods=["GET"]),
        Route("/api/tunnel/status", api_tunnel_status, methods=["GET"]),
        Route("/api/update/check", api_update_check, methods=["GET"]),
        Route("/api/system", api_system, methods=["GET"]),
        Route("/api/config", api_config_get, methods=["GET"]),
        Route("/api/config", api_config_put, methods=["PUT"]),
        Route("/api/config/reset", api_config_reset, methods=["POST"]),
        Route("/api/config/migration/status", api_migration_status, methods=["GET"]),
        Route("/api/config/migration/consent", api_migration_consent, methods=["POST"]),
        Route("/api/tools", api_tools_get, methods=["GET"]),
        Route("/api/tools/policy", api_tools_policy_put, methods=["PUT"]),
        Route("/api/approvals", api_approvals_get, methods=["GET"]),
        Route("/api/approvals/{approval_id:str}", api_approvals_decide, methods=["POST"]),
        Route("/api/undo", api_undo_get, methods=["GET"]),
        Route("/api/undo/{snap_id:str}", api_undo_restore, methods=["POST"]),
        Route("/api/undo/{snap_id:str}/diff", api_undo_diff, methods=["GET"]),
        Route("/api/stats/tools", api_stats_tools, methods=["GET"]),
        Route("/api/templates", api_templates_get, methods=["GET"]),
        Route("/api/templates", api_templates_post, methods=["POST"]),
        Route("/api/templates/{tpl_id:str}", api_templates_delete, methods=["DELETE"]),
        Route("/api/templates/{tpl_id:str}/run", api_templates_run, methods=["POST"]),
        Route("/api/totp/setup", api_totp_setup, methods=["POST"]),
        Route("/api/totp/enable", api_totp_enable, methods=["POST"]),
        Route("/api/totp/disable", api_totp_disable, methods=["POST"]),
        Route("/api/prompts", api_prompts_get, methods=["GET"]),
        Route("/api/prompts", api_prompts_post, methods=["POST"]),
        Route("/api/prompts/{prompt_id:str}", api_prompts_delete, methods=["DELETE"]),
        Route("/api/shots", api_shots_list, methods=["GET"]),
        Route("/api/shots/{filename:str}", api_shots_get, methods=["GET"]),
        Route("/api/shots/{filename:str}", api_shots_delete, methods=["DELETE"]),
        Route("/api/tasks", api_tasks_get, methods=["GET"]),
        Route("/api/tasks", api_tasks_post, methods=["POST"]),
        Route("/api/tasks/{task_id:str}", api_tasks_delete, methods=["DELETE"]),
        Route("/api/tasks/{task_id:str}/run", api_tasks_run, methods=["POST"]),
        Route("/api/jobs", api_jobs_list, methods=["GET"]),
        Route("/api/jobs/{job_id:str}", api_jobs_get, methods=["GET"]),
        Route("/api/jobs/{job_id:str}/stop", api_jobs_stop, methods=["POST"]),
        Route("/api/memory", api_memory_get, methods=["GET"]),
        Route("/api/memory", api_memory_put, methods=["PUT"]),
        Route("/api/agent-rules", api_agent_rules_get, methods=["GET"]),
        Route("/api/agent-rules", api_agent_rules_put, methods=["PUT"]),
        Route("/api/agent-rules/preset", api_agent_rules_preset, methods=["POST"]),
        Route("/api/commands/recent", api_commands_recent, methods=["GET"]),
        Route("/api/commands/rerun", api_commands_rerun, methods=["POST"]),
        Route("/api/export/obsidian", api_export_obsidian, methods=["POST"]),
        Route("/api/autostart", api_autostart_get, methods=["GET"]),
        Route("/api/autostart", api_autostart_post, methods=["POST"]),
        Route("/api/apps/open", api_apps_open, methods=["GET"]),
        Route("/api/profiles", api_profiles_get, methods=["GET"]),
        Route("/api/profiles", api_profiles_post, methods=["POST"]),
        Route("/api/profiles/{profile_id:str}/apply", api_profiles_apply, methods=["POST"]),
        Route("/api/profiles/{profile_id:str}", api_profiles_delete, methods=["DELETE"]),
        Route("/api/mcp-servers", api_mcp_servers_get, methods=["GET"]),
        Route("/api/mcp-servers", api_mcp_servers_post, methods=["POST"]),
        Route("/api/mcp-servers/{server_id:str}", api_mcp_servers_delete, methods=["DELETE"]),
        Route("/api/mcp-servers/{server_id:str}/toggle", api_mcp_servers_toggle, methods=["POST"]),
        Route("/api/mcp-servers/{server_id:str}/test", api_mcp_servers_test, methods=["POST"]),
        Route("/api/logs/audit", api_logs_audit, methods=["GET"]),
        Route("/api/logs/{name:str}", api_logs_file, methods=["GET"]),
        Route("/api/control/emergency", api_control_emergency, methods=["POST"]),
        Route("/api/control/{action:str}", api_control, methods=["POST"]),
        Route("/api/events", api_events, methods=["GET"]),
        Mount("/static", app=StaticFiles(directory=str(WEB_DIR)), name="static"),
    ]
    return SecurityHeadersMiddleware(Starlette(routes=routes))


if __name__ == "__main__":
    cfg.ensure_exists()
    port = int(cfg.get("admin.port", 8768))
    if len(sys.argv) > 1 and sys.argv[1].isdigit():
        port = int(sys.argv[1])
    mcp_port = int(cfg.get("server.port", 8767))
    if port == mcp_port:
        raise SystemExit(f"REFUSED: admin port ({port}) must not equal MCP server port ({mcp_port})")
    app = build_app()
    node_name = cfg.get_node_name()
    print(f"{node_name}Admin listening on http://{ADMIN_HOST}:{port} (localhost only)", flush=True)
    uvicorn.run(app, host=ADMIN_HOST, port=port, log_level="info", access_log=False)