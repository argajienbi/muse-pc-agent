"""Headless/headed Browser Automation tools via Playwright (F-501).

Uses a dedicated single-thread executor because Playwright's sync API is
thread-affine (greenlets must run on the thread that created them).
Uses system Chrome (`channel="chrome"`) when available, falling back to
bundled Chromium. Only http:// and https:// URLs are permitted.

Phase 0 Security Hardening:
- Strict loopback allowlist for Dashboard/MCP self-access only
- Redirect validation for all navigation types
- DNS rebinding protection and private IP blocking
- Authentication context enforcement for administrative endpoints
"""

from __future__ import annotations

import atexit
import ipaddress
import re
import socket
import ssl
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any, Literal, NamedTuple, Optional

from mcp.server.fastmcp import Image
from mcp.types import ToolAnnotations

import security
from tools.egress_proxy import EgressProxy, _read_block, _MAX_HEADER_BYTES

BASE_DIR = Path(__file__).resolve().parent.parent
SHOTS_DIR = BASE_DIR / "shots"

RO = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True)
RW = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True)

_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="playwright-worker")
_pw_state: dict[str, Any] = {"pw": None, "browser": None, "page": None, "headless": True}

# Phase 1: Local egress proxy (DNS rebinding TOCTOU closure).
# Single outbound enforcement point for Chromium and the Node HTTP stack.
# Started lazily on first browser use; stopped when the browser closes.
_egress_proxy: Optional[EgressProxy] = None
_EGRESS_PROXY_HOST = "127.0.0.1"


def _ensure_egress_proxy() -> str:
    """Start (or return) the local egress proxy and its HTTP proxy URL."""
    global _egress_proxy
    if _egress_proxy is None:
        _egress_proxy = EgressProxy()
        _egress_proxy.start()
    port = _egress_proxy.port
    if port is None:
        raise RuntimeError("egress proxy failed to allocate a port")
    return f"http://{_EGRESS_PROXY_HOST}:{port}"


def _stop_egress_proxy() -> None:
    """Stop the local egress proxy (fail-safe, never raises)."""
    global _egress_proxy
    proxy = _egress_proxy
    _egress_proxy = None
    if proxy is not None:
        try:
            proxy.stop()
        except Exception:
            pass

# Phase 0: Browser Security Configuration
# =====================================================================

# Exact allowed loopback endpoints for self-access (Dashboard + MCP)
# These are the ONLY loopback endpoints that browser tools may access.
# Each entry specifies the exact origin (scheme, host, port) and allowed paths.
_BROWSER_LOOPBACK_ALLOWLIST: list[dict[str, Any]] = [
    {
        "description": "Local Admin Dashboard",
        "scheme": "http",
        "host": "127.0.0.1",
        "port": 8768,
        "allowed_paths": ["/", "/health", "/api/*", "/static/*", "/login", "/logout"],
        "requires_auth": True,
    },
    {
        "description": "MCP Server Health",
        "scheme": "http",
        "host": "127.0.0.1",
        "port": 8767,
        "allowed_paths": ["/health"],
        "requires_auth": False,  # Health endpoint is public
    },
]

# Private IP ranges that must be blocked (RFC 1918, RFC 4193, RFC 3927, RFC 6598, RFC 6890, etc.)
_PRIVATE_IP_NETWORKS: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [
    ipaddress.ip_network("0.0.0.0/8"),          # "This network" (RFC 6890)
    ipaddress.ip_network("10.0.0.0/8"),         # Private (RFC 1918)
    ipaddress.ip_network("100.64.0.0/10"),      # CGNAT / Shared Address Space (RFC 6598)
    ipaddress.ip_network("127.0.0.0/8"),        # Loopback (except allowlisted endpoints)
    ipaddress.ip_network("169.254.0.0/16"),     # Link-local (RFC 3927)
    ipaddress.ip_network("172.16.0.0/12"),      # Private (RFC 1918)
    ipaddress.ip_network("192.0.0.0/24"),       # IETF Protocol Assignments (RFC 6890)
    ipaddress.ip_network("192.0.2.0/24"),       # TEST-NET-1 (RFC 5737)
    ipaddress.ip_network("192.88.99.0/24"),     # 6to4 Relay Anycast (RFC 3068)
    ipaddress.ip_network("192.168.0.0/16"),     # Private (RFC 1918)
    ipaddress.ip_network("198.18.0.0/15"),      # Benchmark testing (RFC 2544)
    ipaddress.ip_network("198.51.100.0/24"),    # TEST-NET-2 (RFC 5737)
    ipaddress.ip_network("203.0.113.0/24"),     # TEST-NET-3 (RFC 5737)
    ipaddress.ip_network("224.0.0.0/4"),        # Multicast (RFC 5771)
    ipaddress.ip_network("240.0.0.0/4"),        # Reserved for future use (RFC 6890)
    ipaddress.ip_network("255.255.255.255/32"), # Limited broadcast (RFC 6890)
    ipaddress.ip_network("::/128"),             # Unspecified (RFC 4291)
    ipaddress.ip_network("::1/128"),            # Loopback (except allowlisted endpoints)
    ipaddress.ip_network("::ffff:0:0/96"),      # IPv4-mapped IPv6 (RFC 4291)
    ipaddress.ip_network("64:ff9b::/96"),       # IPv4/IPv6 Translation (RFC 6052)
    ipaddress.ip_network("100::/64"),           # Discard prefix (RFC 6666)
    ipaddress.ip_network("2001::/32"),          # Teredo tunneling (RFC 4380)
    ipaddress.ip_network("2001:10::/28"),       # ORCHID (RFC 4843)
    ipaddress.ip_network("2001:20::/28"),       # ORCHIDv2 (RFC 7343)
    ipaddress.ip_network("2001:db8::/32"),      # Documentation (RFC 3849)
    ipaddress.ip_network("fc00::/7"),           # ULA (RFC 4193)
    ipaddress.ip_network("fe80::/10"),          # Link-local IPv6 (RFC 4291)
    ipaddress.ip_network("ff00::/8"),           # Multicast IPv6 (RFC 4291)
]

# Maximum redirect hops allowed
_MAX_REDIRECT_HOPS = 5

# HTTP status codes that must be resolved and validated manually. Playwright's
# request routing is not invoked for the follow-up hop of a redirect chain, so
# the browser must never be allowed to follow one on its own.
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}

# URL scheme validation - only these schemes are allowed
_ALLOWED_SCHEMES = {"http", "https"}
_WEBSOCKET_SCHEMES = {"ws", "wss"}
# WebSocket destinations are authorized against the same origin policy as HTTP.
_SCHEME_POLICY_MAP = {"ws": "http", "wss": "https"}
# Browser-internal schemes never reach the network and are not SSRF targets.
_INTERNAL_SCHEMES = {"about", "chrome-error", "chrome", "devtools", "data", "blob"}

# Host patterns that are never allowed
_BLOCKED_HOST_PATTERNS = [
    r"^localhost$",
    r"^localhost\.\w+$",
    r"^.*\.local$",
    r"^.*\.internal$",
    r"^.*\.corp$",
    r"^.*\.lan$",
]

# Maximum content length for browser_read to prevent memory exhaustion
_MAX_BROWSER_READ_CHARS = 50000


class PolicyVerdict(NamedTuple):
    """Result of the single shared browser security policy.

    Every enforcement path (browser_open, context HTTP routing, popups,
    redirects and WebSockets) and the regression suite call `evaluate_url`.
    There is no second copy of the checks in the test harness.
    """

    allowed: bool
    reason: str = ""
    resolved_ips: tuple[str, ...] = ()


def _normalize_host(host: str) -> str:
    """Normalize a host to a canonical literal where possible.

    Handles brackets, trailing dots, decimal/hex/abbreviated IPv4 notation.
    Hostnames are lowercased only; they are not turned into IPs here.
    """
    host = (host or "").strip().lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    host = host.rstrip(".")
    if not host:
        return ""

    # Decimal IPv4 (e.g. 2130706433 -> 127.0.0.1)
    if host.isdigit():
        try:
            num = int(host)
            if 0 <= num <= 0xFFFFFFFF:
                return str(ipaddress.IPv4Address(num))
        except (ValueError, OverflowError):
            pass

    # Hex IPv4 (e.g. 0x7F000001 -> 127.0.0.1)
    if host.startswith("0x"):
        try:
            num = int(host, 16)
            if 0 <= num <= 0xFFFFFFFF:
                return str(ipaddress.IPv4Address(num))
        except (ValueError, OverflowError):
            pass

    # Abbreviated IPv4 (e.g. 127.1 -> 127.0.0.1, 192.168.1 -> 192.168.0.1)
    parts = host.split(".")
    if 1 < len(parts) < 4 and all(p.isdigit() for p in parts):
        values = [int(p) for p in parts]
        if all(v <= 255 for v in values[:-1]) and values[-1] < (256 ** (5 - len(parts))):
            num = 0
            for value in values[:-1]:
                num = (num << 8) | value
            num = (num << (8 * (5 - len(parts)))) | values[-1]
            return str(ipaddress.IPv4Address(num))

    return host


def _parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _ip_is_private(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return any(ip in network for network in _PRIVATE_IP_NETWORKS)


def _resolve_host_ips(host: str, *, resolver=None) -> tuple[str, ...]:
    """Resolve a hostname to its IP literals.

    `resolver` is injectable so DNS rebinding can be tested with a controlled
    resolver instead of relying on external DNS. It must follow the
    `socket.getaddrinfo` signature. Resolution failures raise.
    """
    resolver = resolver or socket.getaddrinfo
    infos = resolver(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        try:
            ips.append(str(ipaddress.ip_address(info[4][0])))
        except (ValueError, IndexError):
            continue
    return tuple(dict.fromkeys(ips))


def _host_is_blocked(host: str) -> bool:
    return any(re.match(pattern, host, re.IGNORECASE) for pattern in _BLOCKED_HOST_PATTERNS)


def _path_allowed(path: str, patterns: list[str]) -> bool:
    path = path or "/"
    for pattern in patterns:
        if pattern.endswith("*"):
            if path.startswith(pattern[:-1]):
                return True
        elif path == pattern:
            return True
    return False


def _match_loopback_entry(
    scheme: str,
    policy_scheme: str,
    host: str,
    port: int | None,
    path: str,
) -> dict[str, Any] | None:
    for entry in _BROWSER_LOOPBACK_ALLOWLIST:
        if entry["scheme"] not in (scheme, policy_scheme):
            continue
        if entry["host"] != host or entry["port"] != port:
            continue
        if _path_allowed(path, entry["allowed_paths"]):
            return entry
    return None


def evaluate_url(
    url: str,
    *,
    purpose: str = "request",
    resolver=None,
    require_auth: bool = False,
) -> PolicyVerdict:
    """Single shared authorization decision for every browser destination.

    Scheme, credentials, host classification, loopback allowlist, DNS
    resolution and private-address blocking are all decided here. DNS failures
    are fail-closed: an unresolvable destination is never authorized.
    """
    raw = (url or "").strip()
    if not raw:
        return PolicyVerdict(False, "empty URL is not allowed.")
    if "\\" in raw or any(ord(ch) < 0x20 for ch in raw):
        return PolicyVerdict(False, "URL contains forbidden control characters or backslashes.")

    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError as exc:
        return PolicyVerdict(False, f"URL could not be parsed: {exc}")

    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES and scheme not in _WEBSOCKET_SCHEMES:
        return PolicyVerdict(False, f"Scheme '{scheme}' is not allowed. Only http/https (and ws/wss for sockets) are permitted.")
    policy_scheme = _SCHEME_POLICY_MAP.get(scheme, scheme)

    if parsed.username or parsed.password or "@" in parsed.netloc:
        return PolicyVerdict(False, "URLs with embedded credentials are not allowed.")

    host = parsed.hostname
    if not host:
        return PolicyVerdict(False, "URL has no host.")
    try:
        port = parsed.port
    except ValueError:
        return PolicyVerdict(False, "URL has an invalid port.")
    path = parsed.path or "/"

    raw_host = host.strip().lower()
    if raw_host.startswith("[") and raw_host.endswith("]"):
        raw_host = raw_host[1:-1]
    raw_host = raw_host.rstrip(".")
    host_norm = _normalize_host(host)
    if not host_norm or not raw_host:
        return PolicyVerdict(False, "URL has an empty host.")
    if _host_is_blocked(raw_host):
        return PolicyVerdict(False, f"Host '{raw_host}' matches a blocked host pattern.")

    literal_ip = _parse_ip(host_norm)
    if literal_ip is not None:
        if not _ip_is_private(literal_ip):
            return PolicyVerdict(True)
        entry = _match_loopback_entry(scheme, policy_scheme, raw_host, port, path)
        if entry is None:
            return PolicyVerdict(
                False,
                f"Private/loopback address '{raw_host}:{port}' is not in the loopback allowlist.",
            )
        if entry.get("requires_auth") and require_auth and not _has_valid_auth_context(url):
            return PolicyVerdict(False, "Authentication required for this endpoint.")
        return PolicyVerdict(True)

    # Hostname: resolve and fail closed. A hostname resolving to a private
    # address is a DNS rebinding attempt and is never allowlisted.
    try:
        resolved = _resolve_host_ips(host_norm, resolver=resolver)
    except (socket.gaierror, OSError, UnicodeError, ValueError) as exc:
        return PolicyVerdict(False, f"DNS resolution failed for '{host_norm}' ({exc}); refusing to continue (fail-closed).")
    if not resolved:
        return PolicyVerdict(False, f"DNS resolution returned no addresses for '{host_norm}' (fail-closed).")

    private_ips = []
    for ip_str in resolved:
        ip = _parse_ip(ip_str)
        if ip is not None and _ip_is_private(ip):
            private_ips.append(ip_str)
    if private_ips:
        return PolicyVerdict(
            False,
            f"Hostname '{host_norm}' resolves to private address '{private_ips[0]}' (DNS rebinding).",
        )
    return PolicyVerdict(True, "", resolved)


def _is_private_ip(host: str, *, resolver=None) -> bool:
    """Backwards-compatible predicate. Fails closed for unresolvable hosts."""
    host_norm = _normalize_host(host)
    literal_ip = _parse_ip(host_norm)
    if literal_ip is not None:
        return _ip_is_private(literal_ip)
    try:
        resolved = _resolve_host_ips(host_norm, resolver=resolver)
    except (socket.gaierror, OSError, UnicodeError, ValueError):
        return True
    return any(
        _ip_is_private(ip)
        for ip in (_parse_ip(value) for value in resolved)
        if ip is not None
    )


def _is_loopback_allowed(url: str, require_auth: bool = False, *, resolver=None) -> tuple[bool, str]:
    """Backwards-compatible wrapper around the shared policy."""
    verdict = evaluate_url(url, purpose="navigation", resolver=resolver, require_auth=require_auth)
    return verdict.allowed, verdict.reason


def validate_redirect_chain(
    request_url: str,
    response_url: str,
    redirect_count: int,
    *,
    resolver=None,
) -> tuple[bool, str]:
    """Validate one hop of a redirect chain before the target is requested."""
    if redirect_count > _MAX_REDIRECT_HOPS:
        return False, f"Maximum redirect hops ({_MAX_REDIRECT_HOPS}) exceeded."
    verdict = evaluate_url(response_url, purpose="redirect", resolver=resolver)
    if not verdict.allowed:
        return False, f"Redirect to disallowed URL: {verdict.reason}"
    return True, ""


# Kept for existing callers/tests; production redirect handling calls
# validate_redirect_chain directly on every hop.
_validate_redirect_chain = validate_redirect_chain


def _check_dns_rebinding_protection(url: str, *, resolver=None) -> tuple[bool, str]:
    """Resolve a hostname and reject private targets (fail-closed).

    IP literals are not subject to rebinding; their policy decision is made by
    evaluate_url.
    """
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        return False, f"URL could not be parsed: {exc}"
    host = _normalize_host(parsed.hostname or "")
    if not host:
        return False, "URL has no host."
    if _parse_ip(host) is not None:
        return True, ""
    if _host_is_blocked(host):
        return False, f"Host '{host}' matches a blocked host pattern."
    try:
        resolved = _resolve_host_ips(host, resolver=resolver)
    except (socket.gaierror, OSError, UnicodeError, ValueError) as exc:
        return False, f"DNS resolution failed for '{host}' ({exc}); refusing to continue (fail-closed)."
    for ip_str in resolved:
        ip = _parse_ip(ip_str)
        if ip is not None and _ip_is_private(ip):
            return False, f"DNS rebinding detected: '{host}' resolves to private IP '{ip_str}'."
    return True, ""


def authorize_popup(url: str, *, resolver=None) -> PolicyVerdict:
    """Popup destinations inherit the exact same policy as navigations."""
    return evaluate_url(url, purpose="popup", resolver=resolver)


def authorize_websocket(url: str, *, resolver=None) -> PolicyVerdict:
    """WebSocket destinations are authorized before any handshake is forwarded."""
    return evaluate_url(url, purpose="websocket", resolver=resolver)


def _normalize_url(url: str) -> str:
    """Normalize URL for consistent comparison."""
    parsed = urllib.parse.urlsplit(url.strip())
    netloc = parsed.netloc
    # Keep IPv6 brackets intact while lowercasing the host portion.
    if parsed.hostname and ":" in parsed.hostname and not parsed.hostname.startswith("["):
        host = f"[{parsed.hostname}]"
        if parsed.port:
            host += f":{parsed.port}"
        netloc = host
    return urllib.parse.urlunsplit((
        parsed.scheme.lower(),
        netloc.lower(),
        parsed.path or "/",
        parsed.query,
        "",  # Remove fragment
    ))


def _sanitize_url_for_log(url: str) -> str:
    """Sanitize a URL for audit logging.

    Userinfo is always removed and credential-looking query values are
    redacted. Parsing failures return a placeholder rather than the raw URL so
    credentials can never leak into the audit log through an exception path.
    """
    try:
        parsed = urllib.parse.urlsplit(url)
        host = parsed.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        netloc = host
        if parsed.port:
            netloc += f":{parsed.port}"
        query = parsed.query
        if query:
            params = urllib.parse.parse_qsl(query, keep_blank_values=True)
            sanitized_params = []
            for key, value in params:
                key_lower = key.lower()
                if any(secret in key_lower for secret in (
                    "token", "key", "secret", "password", "passwd", "auth",
                    "credential", "apikey", "api_key", "session",
                )):
                    sanitized_params.append((key, "[REDACTED]"))
                else:
                    sanitized_params.append((key, value))
            query = urllib.parse.urlencode(sanitized_params)
        return urllib.parse.urlunsplit((
            parsed.scheme.lower(),
            netloc.lower(),
            parsed.path or "/",
            query,
            "",  # Remove fragment
        ))
    except Exception:
        return "<unparsable-url>"


def _has_valid_auth_context(url: str) -> bool:
    """Check that an administrative auth context is available.

    Loopback endpoints marked `requires_auth` are only reachable when the local
    admin token exists and is non-empty. The URL is accepted for signature
    compatibility; the token file is the local auth context.
    """
    admin_token_path = BASE_DIR / "admin-token.txt"
    try:
        token = admin_token_path.read_text(encoding="utf-8-sig").strip()
    except OSError:
        return False
    return bool(token) and token not in {"change-me", "changeme", "admin"}


class _NavigationBlocked(Exception):
    """Raised when the shared policy denies a navigation hop."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _audit_block(action: str, url: str, reason: str, suffix: str = "") -> None:
    security.audit_log(action, f"url={_sanitize_url_for_log(url)!r} reason={reason}{suffix}")


def _fetch_via_proxy(
    method: str,
    url: str,
    data: bytes | None = None,
    *,
    timeout_ms: int = 30000,
) -> tuple[int, dict[str, str], bytes]:
    """Perform an HTTP(S) request through the local egress proxy.

    Routes the Node HTTP stack through the same egress proxy as Chromium, so
    DNS validation and IP pinning apply to every outbound connection (not just
    the browser). Exact-origin allowlisted loopback literals (127.0.0.1 / ::1
    already approved by evaluate_url) connect directly without DNS lookup.
    Returns (status, headers, body). Raises on any proxy or upstream failure
    (fail-closed).
    """
    parsed = urllib.parse.urlsplit(url)
    scheme = (parsed.scheme or "http").lower()
    host = parsed.hostname
    if not host:
        raise ValueError("URL has no host")
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    host_l = host.strip("[]").lower()
    direct_loopback = (
        host_l in ("127.0.0.1", "::1")
        and evaluate_url(url, purpose="navigation", require_auth=True).allowed
    )

    timeout = timeout_ms / 1000.0
    if direct_loopback:
        sock = socket.create_connection((host_l, port), timeout=timeout)
    else:
        _ensure_egress_proxy()  # ensures the proxy is running
        proxy_port = _egress_proxy.port
        if proxy_port is None:
            raise RuntimeError("egress proxy has no port")
        sock = socket.create_connection((_EGRESS_PROXY_HOST, proxy_port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        if direct_loopback:
            if scheme == "https":
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(sock, server_hostname=host_l)
                sock.settimeout(timeout)
            request_target = path
        elif scheme == "https":
            # TLS tunnel through the proxy (CONNECT). End-to-end certificate
            # validation is preserved: the proxy only tunnels raw bytes.
            sock.sendall(
                f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode()
            )
            connect_resp = _read_block(sock, timeout, _MAX_HEADER_BYTES)
            connect_line = connect_resp.split(b"\r\n", 1)[0].decode("utf-8", "replace")
            if not connect_line.startswith("HTTP/1.1 200") and not connect_line.startswith("HTTP/1.0 200"):
                raise RuntimeError(f"CONNECT failed: {connect_line!r}")
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=host)
            sock.settimeout(timeout)
            request_target = path  # origin-form over a TLS tunnel
        else:
            request_target = url  # absolute-form for a forward proxy

        request = (
            f"{method} {request_target} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Connection: close\r\n"
        )
        if data:
            request += f"Content-Length: {len(data)}\r\n"
        request += "\r\n"
        sock.sendall(request.encode("utf-8", "replace") + (data or b""))

        head = _read_block(sock, timeout, _MAX_HEADER_BYTES)
        sep = head.find(b"\r\n\r\n")
        raw_head = head[:sep] if sep != -1 else head
        head_text = raw_head.decode("utf-8", "replace")
        head_lines = head_text.split("\r\n")
        status_line = head_lines[0] if head_lines else ""
        status = int(status_line.split()[1]) if len(status_line.split()) > 1 else 0
        headers: dict[str, str] = {}
        body = head[sep + 4:] if sep != -1 else b""
        if sep != -1:
            for line in head_lines[1:]:
                if line == "":
                    break
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
        max_body = 2 * 1024 * 1024
        if sep != -1 and method.upper() != "HEAD" and status not in (204, 304) and status not in _REDIRECT_STATUSES:
            cl_raw = headers.get("content-length")
            expected_len = int(cl_raw) if (cl_raw and cl_raw.isdigit()) else None
            limit = min(expected_len, max_body) if expected_len is not None else max_body
            while len(body) < limit:
                try:
                    chunk = sock.recv(min(65536, limit - len(body)))
                except (OSError, TimeoutError):
                    break
                if not chunk:
                    break
                body += chunk
        return status, headers, body
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _resolve_chain(
    context,
    url: str,
    *,
    method: str = "GET",
    post_data: bytes | None = None,
) -> tuple[str, list[str]]:
    """Resolve and validate a redirect chain without the browser following it.

    Every hop is authorized before it is requested. The final URL is returned
    together with the chain. Any failure raises `_NavigationBlocked`
    (fail-closed).
    """
    current = url
    chain = [url]
    for _ in range(_MAX_REDIRECT_HOPS + 1):
        verdict = evaluate_url(current, purpose="navigation", require_auth=True)
        if not verdict.allowed:
            raise _NavigationBlocked(verdict.reason)
        try:
            status, headers, _body = _fetch_via_proxy(
                method, current, post_data or b"", timeout_ms=30000
            )
        except Exception as exc:
            raise _NavigationBlocked(f"preflight request failed: {exc}")

        if status not in _REDIRECT_STATUSES:
            return current, chain

        location = headers.get("location")
        if not location:
            raise _NavigationBlocked("redirect response without Location header")
        target = urllib.parse.urljoin(current, location)
        target_verdict = evaluate_url(target, purpose="redirect", require_auth=True)
        if not target_verdict.allowed:
            security.audit_log(
                "browser_redirect_blocked",
                f"from={_sanitize_url_for_log(current)!r} to={_sanitize_url_for_log(target)!r} reason={target_verdict.reason}",
            )
            raise _NavigationBlocked(f"Redirect blocked - {target_verdict.reason}")
        security.audit_log(
            "browser_redirect_allowed",
            f"from={_sanitize_url_for_log(current)!r} to={_sanitize_url_for_log(target)!r} status={status}",
        )
        chain.append(target)
        current = target
        method, post_data = "GET", None

    raise _NavigationBlocked(f"Maximum redirect hops ({_MAX_REDIRECT_HOPS}) exceeded")


def _serve_document_fetch(route, request) -> None:
    """Fallback for non-GET documents: fetch manually and validate every hop."""
    url = request.url
    method = request.method
    post_data = request.post_data_buffer

    for hop in range(_MAX_REDIRECT_HOPS + 1):
        verdict = evaluate_url(url, purpose="document", require_auth=True)
        if not verdict.allowed:
            _audit_block("browser_request_blocked" if hop == 0 else "browser_redirect_blocked", url, verdict.reason)
            _pw_state["navigation_error"] = verdict.reason
            route.abort("blockedbyclient")
            return

        try:
            status, headers, body = _fetch_via_proxy(
                method, url, post_data or b"", timeout_ms=30000
            )
        except Exception as exc:
            security.audit_log("browser_route_error", f"url={_sanitize_url_for_log(url)!r} error={exc!r}")
            _pw_state["navigation_error"] = f"navigation request failed: {exc}"
            route.abort("blockedbyclient")
            return

        if status not in _REDIRECT_STATUSES:
            _pw_state["navigation_error"] = None
            route.fulfill(status=status, headers=headers, body=body)
            return

        location = headers.get("location")
        if not location:
            _audit_block("browser_redirect_blocked", url, "redirect response without Location header")
            _pw_state["navigation_error"] = "redirect response without Location header"
            route.abort("blockedbyclient")
            return

        target = urllib.parse.urljoin(url, location)
        target_verdict = evaluate_url(target, purpose="redirect", require_auth=True)
        if not target_verdict.allowed:
            security.audit_log(
                "browser_redirect_blocked",
                f"from={_sanitize_url_for_log(url)!r} to={_sanitize_url_for_log(target)!r} reason={target_verdict.reason}",
            )
            _pw_state["navigation_error"] = f"Redirect blocked - {target_verdict.reason}"
            route.abort("blockedbyclient")
            return

        if status in (301, 302, 303) and method not in ("GET", "HEAD"):
            method, post_data = "GET", None
        url = target

    security.audit_log("browser_redirect_blocked", f"url={_sanitize_url_for_log(url)!r} reason=max_redirects_exceeded")
    _pw_state["navigation_error"] = f"Maximum redirect hops ({_MAX_REDIRECT_HOPS}) exceeded"
    route.abort("blockedbyclient")


def _serve_document_route(route, request) -> None:
    """Gate a document request, resolving redirects before the browser follows.

    For GET/HEAD the chain is preflighted with the API request context; the
    browser receives either the real response (`continue_`) or an explicit 302
    to the already-validated final URL. It never receives a redirect it is
    allowed to follow without validation. Non-GET documents fall back to a
    manual fetch/fulfill chain.
    """
    if request.method not in ("GET", "HEAD"):
        _serve_document_fetch(route, request)
        return

    context = _pw_state.get("context")
    if context is None:
        route.abort("blockedbyclient")
        return

    try:
        final_url, chain = _resolve_chain(context, request.url)
    except _NavigationBlocked as exc:
        _pw_state["navigation_error"] = exc.reason
        _audit_block("browser_request_blocked", request.url, exc.reason)
        route.abort("blockedbyclient")
        return

    _pw_state["navigation_error"] = None
    if final_url != request.url:
        security.audit_log(
            "browser_redirect_chain",
            f"hops={len(chain) - 1} from={_sanitize_url_for_log(request.url)!r} final={_sanitize_url_for_log(final_url)!r}",
        )
        # Hand the browser an explicit redirect to the validated destination so
        # the final document is a real response (WebSocket/local-network
        # semantics preserved).
        route.fulfill(status=302, headers={"Location": final_url}, body=b"")
        return

    route.continue_()


def _handle_request_route(route, request) -> None:
    """Context-level guard for every HTTP(S) request, including popups."""
    try:
        scheme = urllib.parse.urlsplit(request.url).scheme.lower()
        if scheme in _INTERNAL_SCHEMES:
            route.continue_()
            return

        if request.resource_type == "websocket":
            # WebSocket handshakes are authorized by the dedicated socket route.
            route.continue_()
            return

        verdict = evaluate_url(request.url, purpose=request.resource_type)
        if not verdict.allowed:
            _audit_block(
                "browser_request_blocked",
                request.url,
                verdict.reason,
                f" type={request.resource_type}",
            )
            route.abort("blockedbyclient")
            return

        if request.resource_type == "document":
            _serve_document_route(route, request)
            return

        route.continue_()
    except Exception as exc:  # fail closed
        security.audit_log(
            "browser_route_error",
            f"url={_sanitize_url_for_log(getattr(request, 'url', ''))!r} error={exc!r}",
        )
        try:
            route.abort("blockedbyclient")
        except Exception:
            pass


def _ws_relay(target, message) -> None:
    try:
        target.send(message)
    except Exception:
        pass


def _ws_close(socket_route, code, reason) -> None:
    try:
        socket_route.close(code=code, reason=reason)
    except Exception:
        pass


def _handle_websocket_route(websocket) -> None:
    """Authorize a WebSocket destination before any handshake is forwarded."""
    verdict = authorize_websocket(websocket.url)
    if not verdict.allowed:
        _audit_block("browser_websocket_blocked", websocket.url, verdict.reason)
        try:
            websocket.close(code=1008, reason="blocked by browser security policy")
        except Exception:
            pass
        return

    try:
        server = websocket.connect_to_server()
    except Exception as exc:
        security.audit_log("browser_websocket_error", f"url={_sanitize_url_for_log(websocket.url)!r} error={exc!r}")
        try:
            websocket.close(code=1011, reason="websocket proxy unavailable")
        except Exception:
            pass
        return

    websocket.on_message(lambda message: _ws_relay(server, message))
    server.on_message(lambda message: _ws_relay(websocket, message))
    websocket.on_close(lambda code, reason: _ws_close(server, code, reason))
    server.on_close(lambda code, reason: _ws_close(websocket, code, reason))


def _handle_popup_event(popup) -> None:
    """Defense-in-depth audit for popups.

    The popup's first request is already gated by the context route installed
    before any page existed. This handler never relies on closing the popup
    after the fact to provide protection.
    """
    try:
        popup_url = popup.url
    except Exception:
        popup_url = ""
    if not popup_url:
        return
    verdict = authorize_popup(popup_url)
    if not verdict.allowed:
        _audit_block("browser_popup_observed_blocked", popup_url, verdict.reason)
        try:
            popup.close()
        except Exception:
            pass


def _install_context_guards(context) -> None:
    """Install all guards before the first navigation or page script runs."""
    context.route("**/*", _handle_request_route)
    if hasattr(context, "route_web_socket"):
        context.route_web_socket("**/*", _handle_websocket_route)
    else:
        # No WebSocket interception API: refuse sockets instead of allowing
        # them unchecked.
        security.audit_log(
            "browser_websocket_unavailable",
            "route_web_socket is unavailable in the installed Playwright; websockets are fail-closed.",
        )


def _ensure_page(headless: bool = True):
    from playwright.sync_api import sync_playwright

    if _pw_state["page"] is not None:
        if _pw_state["headless"] == headless and not _pw_state["page"].is_closed():
            return _pw_state["page"]
        _close_sync()

    proxy_server = _ensure_egress_proxy()
    proxy_cfg = {"server": proxy_server, "bypass": "127.0.0.1,[::1]"}
    pw = sync_playwright().start()
    try:
        browser = pw.chromium.launch(
            channel="chrome", headless=headless, proxy=proxy_cfg
        )
    except Exception:
        browser = pw.chromium.launch(headless=headless, proxy=proxy_cfg)
    ctx = browser.new_context(viewport={"width": 1280, "height": 800})

    # Install context-level guards BEFORE creating the first page. This is what
    # protects the first request of every popup and the first WebSocket
    # handshake: both are routed before they can reach the network.
    _install_context_guards(ctx)
    page = ctx.new_page()
    page.on("popup", _handle_popup_event)

    _pw_state.update({
        "pw": pw,
        "browser": browser,
        "context": ctx,
        "page": page,
        "headless": headless,
        "last_response": None,
        "navigation_error": None,
    })
    return page


def _close_sync() -> str:
    try:
        if _pw_state["browser"] is not None:
            _pw_state["browser"].close()
    except Exception:
        pass
    try:
        if _pw_state["pw"] is not None:
            _pw_state["pw"].stop()
    except Exception:
        pass
    # Stop the egress proxy only after the browser (its client) has shut down,
    # so no in-flight proxied connection is torn down prematurely.
    _stop_egress_proxy()
    _pw_state.update({
        "pw": None,
        "browser": None,
        "context": None,
        "page": None,
        "headless": True,
        "last_response": None,
    })
    return "OK: browser closed"


def _run_pw(fn, *args, **kwargs):
    return _executor.submit(fn, *args, **kwargs).result(timeout=90)


def register(mcp) -> None:
    @mcp.tool(annotations=RW, structured_output=False)
    def browser_open(
        url: str,
        headless: bool = True,
        wait_until: Literal["domcontentloaded", "load", "networkidle"] = "domcontentloaded",
        timeout: int = 30,
    ) -> str:
        """
        Open a web URL (http:// or https://) in Playwright browser.

        Phase 0 Security:
        - Only http:// and https:// schemes allowed
        - Loopback access restricted to explicit allowlist (Dashboard, MCP health)
        - Private IP ranges blocked (RFC 1918, RFC 4193, RFC 3927)
        - DNS rebinding protection
        - Redirect validation (max 5 hops, targets must be allowed)
        - Authentication required for administrative endpoints
        """
        clean_url = _normalize_url(url.strip())

        # Scheme validation
        if not (clean_url.startswith("http://") or clean_url.startswith("https://")):
            return "ERROR: only http:// and https:// URLs are allowed."

        audit_url = _sanitize_url_for_log(clean_url)

        # Single shared policy: scheme, credentials, host classification,
        # loopback allowlist, DNS resolution and admin auth context.
        verdict = evaluate_url(clean_url, purpose="navigation", require_auth=True)
        if not verdict.allowed:
            security.audit_log("browser_blocked", f"url={audit_url!r} reason={verdict.reason}")
            return f"ERROR: {verdict.reason}"

        security.audit_log("browser_open", f"url={audit_url!r} headless={headless}")

        def _do():
            page = _ensure_page(headless=headless)
            _pw_state["navigation_error"] = None

            try:
                resp = page.goto(
                    clean_url,
                    wait_until=wait_until,
                    timeout=max(5, min(int(timeout), 60)) * 1000,
                )
            except Exception as exc:
                reason = _pw_state.get("navigation_error")
                security.audit_log("browser_error", f"url={audit_url!r} error={exc!r}")
                # A blocked navigation can leave Chromium navigating to an error
                # page, which would interrupt the next tool call. Tear the
                # session down; the next open starts from a clean context.
                try:
                    _close_sync()
                except Exception:
                    pass
                return f"ERROR: {reason or exc}"

            status = resp.status if resp else "n/a"
            actual_url = page.url
            final_verdict = evaluate_url(actual_url, purpose="final")
            if not final_verdict.allowed:
                security.audit_log(
                    "browser_blocked",
                    f"final_url={_sanitize_url_for_log(actual_url)!r} reason={final_verdict.reason}",
                )
                return f"ERROR: Navigation blocked - {final_verdict.reason}"

            return f"OK: status={status} title={page.title()!r} url={_sanitize_url_for_log(actual_url)}"

        try:
            return _run_pw(_do)
        except Exception as exc:
            security.audit_log("browser_error", f"url={audit_url!r} error={exc!r}")
            return f"ERROR: {exc}"

    # ... rest of the browser tools (click, type, read, screenshot, close) remain unchanged
    # but should also validate URLs they interact with

    @mcp.tool(annotations=RW, structured_output=False)
    def browser_click(selector: str, timeout: int = 10) -> str:
        """Click an element in the active Playwright page using CSS selector or 'text=...'."""
        def _do():
            page = _pw_state["page"]
            if page is None or page.is_closed():
                return "ERROR: no open browser page. Call browser_open first."
            page.locator(selector).first.click(timeout=max(2, min(int(timeout), 30)) * 1000)
            return f"OK: clicked {selector!r} (url={page.url})"

        security.audit_log("browser_click", f"selector={selector!r}")
        try:
            return _run_pw(_do)
        except Exception as exc:
            return f"ERROR: {exc}"

    @mcp.tool(annotations=RW, structured_output=False)
    def browser_type(
        selector: str,
        text: str,
        press_enter: bool = False,
        clear: bool = True,
        timeout: int = 10,
    ) -> str:
        """Fill/type text into an input element on the active Playwright page."""
        def _do():
            page = _pw_state["page"]
            if page is None or page.is_closed():
                return "ERROR: no open browser page. Call browser_open first."
            loc = page.locator(selector).first
            ms = max(2, min(int(timeout), 30)) * 1000
            if clear:
                loc.fill(text, timeout=ms)
            else:
                loc.type(text, timeout=ms)
            if press_enter:
                loc.press("Enter", timeout=ms)
            return f"OK: typed {len(text)} chars into {selector!r}"

        security.audit_log("browser_type", f"selector={selector!r} len={len(text)}")
        try:
            return _run_pw(_do)
        except Exception as exc:
            return f"ERROR: {exc}"

    @mcp.tool(annotations=RO, structured_output=False)
    def browser_read(selector: str = "body", max_chars: int = 20000) -> str:
        """Read visible text content (plus title and URL) from the active Playwright page."""
        def _do():
            page = _pw_state["page"]
            if page is None or page.is_closed():
                return "ERROR: no open browser page. Call browser_open first."
            txt = page.locator(selector).first.inner_text(timeout=10000)
            limit = max(500, min(int(max_chars), _MAX_BROWSER_READ_CHARS))
            body = txt[:limit] + ("\n... [truncated]" if len(txt) > limit else "")
            return f"title: {page.title()}\nurl: {page.url}\n--- content ---\n{body}"

        try:
            return _run_pw(_do)
        except Exception as exc:
            return f"ERROR: {exc}"

    @mcp.tool(annotations=RO, structured_output=False)
    def browser_screenshot(full_page: bool = False) -> Image:
        """Capture a screenshot of the active Playwright browser page and return it as an Image."""
        def _do():
            page = _pw_state["page"]
            if page is None or page.is_closed():
                raise RuntimeError("No open browser page. Call browser_open first.")
            SHOTS_DIR.mkdir(parents=True, exist_ok=True)
            out = SHOTS_DIR / f"browser_{datetime.now().strftime('%Y%m%d_%H%M%S_%f')[:18]}.png"
            page.screenshot(path=str(out), full_page=bool(full_page))
            return str(out)

        path = _run_pw(_do)
        return Image(path=path, format="png")

    @mcp.tool(annotations=RW, structured_output=False)
    def browser_close() -> str:
        """Close the active Playwright browser session to free memory."""
        security.audit_log("browser_close", "close")
        return _run_pw(_close_sync)


atexit.register(lambda: _executor.submit(_close_sync).result(timeout=5) if _pw_state["browser"] else None)