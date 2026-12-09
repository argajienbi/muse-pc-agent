"""
Local in-process egress proxy with connection-time DNS validation.

Security purpose (Phase 1): close the DNS rebinding TOCTOU. The browser and
the Node HTTP stack each resolve DNS themselves, so a hostname that resolves
to a public address during policy preflight can resolve to a private address
at connect time. This proxy is the single egress enforcement point: it
resolves DNS, validates EVERY address against the shared security policy,
pins one validated public IP, and connects only to that IP.

Fail-closed: DNS failure, an unsafe/private address, or a connection error
rejects the request. There is never a direct-network fallback, and the proxy
never falls back to resolving the hostname again at connect time.

TLS is not intercepted: for CONNECT (HTTPS/WSS) the proxy tunnels raw bytes
so end-to-end certificate validation between client and destination is
preserved. Loopback/private addresses are rejected by the proxy. Chromium
bypasses its own proxy for loopback, so self-access to 127.0.0.1 stays
direct and is guarded by the loopback allowlist in evaluate_url; the proxy
also blocks loopback as defense in depth.

No credentials, authorization headers, or request bodies are logged.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import socketserver
import threading
import time
import urllib.parse
from typing import Dict, Optional, Tuple

# Private-address policy mirrored from tools.browser.evaluate_url so the proxy
# blocks exactly the same address set as the shared URL policy.
_PRIVATE_IP_NETWORKS: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.88.99.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::ffff:0:0/96"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("100::/64"),
    ipaddress.ip_network("2001::/32"),
    ipaddress.ip_network("2001:10::/28"),
    ipaddress.ip_network("2001:20::/28"),
    ipaddress.ip_network("2001:db8::/32"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
]

_BLOCKED_HOST_PATTERNS = [
    r"^localhost$",
    r"^localhost\.\w+$",
    r"^.*\.local$",
    r"^.*\.internal$",
    r"^.*\.corp$",
    r"^.*\.lan$",
]
_BLOCKED_HOST_RES = [re.compile(p, re.IGNORECASE) for p in _BLOCKED_HOST_PATTERNS]

# Default listen address / port. The port is chosen at start time if 0.
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 0

# Safety limits.
_MAX_HEADER_BYTES = 64 * 1024
_READ_TIMEOUT = 15
_RELAY_TIMEOUT = 30
_MAX_CONNECTIONS = 64
_HTTP_IDLE_TIMEOUT = 30.0
_CONNECT_IDLE_TIMEOUT = 120.0
_WEBSOCKET_IDLE_TIMEOUT = 300.0
_POLL_INTERVAL = 0.5
_OVERLOAD_WRITE_TIMEOUT = 0.5
_OVERLOAD_DRAIN_DEADLINE = 0.04
_OVERLOAD_DRAIN_MAX_BYTES = 65536


def _is_private_ip_obj(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return any(ip in net for net in _PRIVATE_IP_NETWORKS)


def _normalize_host(host: str) -> str:
    host = (host or "").strip().lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    host = host.rstrip(".")
    return host


def validate_destination(
    host: str, port: int, *, resolver=None
) -> Tuple[Optional[str], Optional[str]]:
    """
    Validate and resolve a destination for outbound egress.

    Returns (pinned_ip, None) on success, or (None, error) on any failure
    (fail-closed). When the host is a hostname (not an IP literal), ALL
    resolved addresses are inspected: if any is private/blocked the whole
    destination is rejected (covers mixed public/private DNS records and
    DNS rebinding). On success a single public IP is pinned and returned;
    callers must connect to that IP and never re-resolve the hostname.

    `resolver` is injectable (defaults to socket.getaddrinfo) so tests can
    simulate controlled DNS responses, including public-to-private rebinding.
    It must follow the socket.getaddrinfo signature.
    """
    if not (1 <= port <= 65535):
        return None, f"invalid port {port}"
    host_n = _normalize_host(host)
    if not host_n:
        return None, "empty host"
    for rx in _BLOCKED_HOST_RES:
        if rx.match(host_n):
            return None, f"blocked host {host_n}"
    # IP literal: validate directly, no DNS lookup.
    try:
        lit = ipaddress.ip_address(host_n)
    except ValueError:
        lit = None
    if lit is not None:
        if _is_private_ip_obj(lit):
            return None, f"private IP literal {host_n}"
        return str(lit), None
    # Hostname: resolve and validate every address (fail closed).
    resolve = resolver or socket.getaddrinfo
    try:
        infos = resolve(host_n, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except (socket.gaierror, OSError) as exc:
        return None, f"DNS resolution failed for {host_n}: {exc}"
    public_ips: list[str] = []
    public_v4: list[str] = []
    public_v6: list[str] = []
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except (ValueError, IndexError):
            continue
        if _is_private_ip_obj(ip):
            return None, (
                f"{host_n} resolves to private address {ip} "
                "(DNS rebinding / unsafe record)"
            )
        (public_v4 if ip.version == 4 else public_v6).append(str(ip))
    # Prefer IPv4 for the pinned connection (most reliable on this host), but
    # every resolved address was already validated above.
    public_ips = public_v4 or public_v6
    if not public_ips:
        return None, f"{host_n} resolved to no addresses"
    # Pin the first public IP; never re-resolve at connect time.
    return public_ips[0], None


def _parse_authority(authority: str) -> Tuple[str, int]:
    """Parse a CONNECT authority 'host:port' or '[ipv6]:port' into (host, port)."""
    authority = authority.strip()
    if authority.startswith("["):
        end = authority.find("]")
        if end == -1:
            raise ValueError("malformed IPv6 authority")
        host = authority[1:end]
        rest = authority[end + 1:].lstrip(":")
        port = int(rest) if rest else 443
    else:
        if ":" in authority:
            host, port_s = authority.rsplit(":", 1)
            port = int(port_s) if port_s else 80
        else:
            host = authority
            port = 80
    return host, port


def _read_block(conn: socket.socket, timeout: float, max_size: int) -> bytes:
    conn.settimeout(timeout)
    data = b""
    while b"\r\n\r\n" not in data and len(data) < max_size:
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


def _parse_framing_headers(header_lines: list[str]) -> tuple[int, int | None, str | None]:
    """Validate Content-Length / Transfer-Encoding strictly (fail-closed).

    Returns `(content_length, error_status, error_detail)`.
    """
    te_vals: list[str] = []
    cl_vals: list[str] = []
    for line in header_lines:
        if ":" not in line:
            continue
        name, val = line.split(":", 1)
        lname = name.strip().lower()
        if lname == "transfer-encoding":
            te_vals.append(val.strip())
        elif lname == "content-length":
            cl_vals.append(val.strip())

    if te_vals and cl_vals:
        return 0, 400, "ambiguous framing: Content-Length with Transfer-Encoding"
    if te_vals:
        return 0, 501, "Transfer-Encoding not supported"
    if len(cl_vals) > 1:
        return 0, 400, "duplicate Content-Length"
    if len(cl_vals) == 1:
        raw_cl = cl_vals[0]
        if not raw_cl or not raw_cl.isascii() or not raw_cl.isdigit():
            return 0, 400, "invalid Content-Length"
        return int(raw_cl), None, None
    return 0, None, None


class _ActivityTracker:
    """Thread-safe monotonic activity clock shared across both relay directions."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._last = time.monotonic()

    def touch(self) -> None:
        now = time.monotonic()
        with self._lock:
            self._last = now

    def idle_seconds(self) -> float:
        with self._lock:
            return time.monotonic() - self._last


def _copy(
    src: socket.socket,
    dst: socket.socket,
    stop: threading.Event,
    activity: Optional[_ActivityTracker] = None,
    idle_timeout: float = _CONNECT_IDLE_TIMEOUT,
) -> None:
    """Copy bytes from `src` to `dst` until EOF, `stop`, or monotonic idle deadline."""
    tracker = activity or _ActivityTracker()
    try:
        while not stop.is_set():
            remaining = idle_timeout - tracker.idle_seconds()
            if remaining <= 0:
                break
            try:
                src.settimeout(min(_POLL_INTERVAL, max(0.05, remaining)))
                chunk = src.recv(65536)
            except socket.timeout:
                if tracker.idle_seconds() >= idle_timeout:
                    break
                continue
            except OSError:
                break
            if not chunk:
                break
            tracker.touch()
            try:
                dst.settimeout(max(_POLL_INTERVAL, min(_RELAY_TIMEOUT, idle_timeout)))
                dst.sendall(chunk)
            except OSError:
                break
    except OSError:
        pass
    finally:
        stop.set()


class _ProxyHandler(socketserver.BaseRequestHandler):
    """Handle one proxied client connection."""

    def handle(self) -> None:
        conn = self.request
        conn.settimeout(_READ_TIMEOUT)
        raw = _read_block(conn, _READ_TIMEOUT, _MAX_HEADER_BYTES)
        if not raw:
            return
        try:
            if b"\r\n\r\n" not in raw:
                self._reject(conn, 400, "incomplete request headers")
                return
            head_bytes, body_remainder = raw.split(b"\r\n\r\n", 1)
            header_section = head_bytes.decode("utf-8", "replace")
            header_lines = header_section.split("\r\n")
            first_line = header_lines[0]
            parts = first_line.split(None, 2)
            if len(parts) < 2:
                self._reject(conn, 400, "malformed request line")
                return
            method = parts[0].upper()
            target = parts[1]

            if method == "CONNECT":
                self._handle_connect(conn, target)
                return

            if method not in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
                self._reject(conn, 405, "method not allowed")
                return

            parsed = urllib.parse.urlsplit(target)
            scheme = (parsed.scheme or "http").lower()
            if scheme not in ("http", "https"):
                self._reject(conn, 400, "unsupported scheme")
                return
            host = parsed.hostname
            if not host:
                self._reject(conn, 400, "no host")
                return
            port = parsed.port or (443 if scheme == "https" else 80)
            path = urllib.parse.urlunsplit(
                ("", "", parsed.path or "/", parsed.query, parsed.fragment)
            )
            if not path:
                path = "/"

            pinned_ip, err = validate_destination(host, port)
            if err is not None:
                self._reject(conn, 403, err)
                return

            content_length, frame_err_status, frame_err_detail = _parse_framing_headers(header_lines[1:])
            if frame_err_status is not None:
                self._reject(conn, frame_err_status, frame_err_detail or "invalid framing")
                return

            body = b""
            if content_length > 0:
                body = body_remainder[:content_length]
                if len(body) < content_length:
                    conn.settimeout(_READ_TIMEOUT)
                    while len(body) < content_length:
                        chunk = conn.recv(min(65536, content_length - len(body)))
                        if not chunk:
                            return
                        body += chunk

            req_lines = [f"{method} {path} HTTP/1.1"]
            host_set = False
            is_ws_upgrade = False
            for line in header_lines[1:]:
                low_line = line.lower()
                if low_line.startswith("host:"):
                    req_lines.append(f"Host: {host}" + (f":{port}" if port not in (80, 443) else ""))
                    host_set = True
                else:
                    if low_line.startswith("upgrade:") and "websocket" in low_line:
                        is_ws_upgrade = True
                    req_lines.append(line)
            if not host_set:
                req_lines.insert(1, f"Host: {host}" + (f":{port}" if port not in (80, 443) else ""))
            if not is_ws_upgrade:
                req_lines.append("Connection: close")
            request_head = ("\r\n".join(req_lines) + "\r\n\r\n").encode("utf-8", "replace")

            dest = socket.create_connection((pinned_ip, port), timeout=_READ_TIMEOUT)
            dest.settimeout(_READ_TIMEOUT)
            try:
                dest.sendall(request_head + body)
            except OSError:
                dest.close()
                self._reject(conn, 502, "upstream connect failed")
                return
            http_idle = getattr(self.server, "http_idle_timeout", _HTTP_IDLE_TIMEOUT)
            ws_idle = getattr(self.server, "websocket_idle_timeout", _WEBSOCKET_IDLE_TIMEOUT)
            self._pump_one_way(
                dest,
                conn,
                idle_timeout=http_idle,
                is_ws_upgrade=is_ws_upgrade,
                ws_idle_timeout=ws_idle,
            )
        except (OSError, ValueError) as exc:
            self._reject(conn, 502, f"proxy error: {exc}")
        finally:
            try:
                conn.close()
            except OSError:
                pass

    # -- CONNECT (HTTPS / WSS tunnel) -------------------------------------
    def _handle_connect(self, conn: socket.socket, authority: str) -> None:
        try:
            host, port = _parse_authority(authority)
        except (ValueError, IndexError):
            self._reject(conn, 400, "malformed CONNECT authority")
            return
        pinned_ip, err = validate_destination(host, port)
        if err is not None:
            self._reject(conn, 403, err)
            return
        try:
            dest = socket.create_connection((pinned_ip, port), timeout=_READ_TIMEOUT)
        except OSError:
            self._reject(conn, 502, "upstream connect failed")
            return
        try:
            conn.sendall(b"HTTP/1.1 200 Connection established\r\nProxy-Agent: muse-pc-agent-egress\r\n\r\n")
        except OSError:
            dest.close()
            return
        connect_idle = getattr(self.server, "connect_idle_timeout", _CONNECT_IDLE_TIMEOUT)
        try:
            self._relay(conn, dest, idle_timeout=connect_idle)
        finally:
            try:
                dest.close()
            except OSError:
                pass

    # -- responses ---------------------------------------------------------
    def _reject(self, conn: socket.socket, status: int, detail: str) -> None:
        body = f"proxy error: {detail}\r\n".encode("utf-8", "replace")
        resp = (
            f"HTTP/1.1 {status} {detail}\r\n"
            f"Content-Type: text/plain\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode("utf-8", "replace") + body
        try:
            conn.sendall(resp)
        except OSError:
            pass

    def _relay(
        self,
        client: socket.socket,
        dest: socket.socket,
        *,
        idle_timeout: float = _CONNECT_IDLE_TIMEOUT,
    ) -> None:
        """Bidirectional relay (used for CONNECT tunnels and upgraded WebSockets)."""
        stop = threading.Event()
        activity = _ActivityTracker()
        t1 = threading.Thread(target=_copy, args=(client, dest, stop, activity, idle_timeout), daemon=True)
        t2 = threading.Thread(target=_copy, args=(dest, client, stop, activity, idle_timeout), daemon=True)
        t1.start()
        t2.start()
        while not stop.is_set():
            if activity.idle_seconds() >= idle_timeout:
                stop.set()
                break
            stop.wait(timeout=min(_POLL_INTERVAL, max(0.05, idle_timeout - activity.idle_seconds())))
        try:
            client.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            dest.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        t1.join(timeout=1.5)
        t2.join(timeout=1.5)

    def _pump_one_way(
        self,
        src: socket.socket,
        dst: socket.socket,
        *,
        idle_timeout: float = _HTTP_IDLE_TIMEOUT,
        is_ws_upgrade: bool = False,
        ws_idle_timeout: float = _WEBSOCKET_IDLE_TIMEOUT,
    ) -> None:
        """Pump bytes from `src` to `dst` until EOF or monotonic idle deadline."""
        tracker = _ActivityTracker()
        head_buf = b""
        checked_upgrade = not is_ws_upgrade
        try:
            while True:
                remaining = idle_timeout - tracker.idle_seconds()
                if remaining <= 0:
                    break
                try:
                    src.settimeout(min(_POLL_INTERVAL, max(0.05, remaining)))
                    chunk = src.recv(65536)
                except socket.timeout:
                    if tracker.idle_seconds() >= idle_timeout:
                        break
                    continue
                except OSError:
                    break
                if not chunk:
                    break
                tracker.touch()
                try:
                    dst.settimeout(max(_POLL_INTERVAL, min(_RELAY_TIMEOUT, idle_timeout)))
                    dst.sendall(chunk)
                except OSError:
                    break
                if not checked_upgrade:
                    head_buf += chunk
                    if b"\r\n\r\n" in head_buf:
                        checked_upgrade = True
                        status_line = head_buf.split(b"\r\n", 1)[0]
                        if b" 101 " in status_line:
                            self._relay(dst, src, idle_timeout=ws_idle_timeout)
                            return
                    elif len(head_buf) > _MAX_HEADER_BYTES:
                        checked_upgrade = True
        finally:
            try:
                src.close()
            except OSError:
                pass


class ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    """ThreadingTCPServer with pre-thread admission control and overload 503."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address,
        RequestHandlerClass,
        *,
        max_connections: int = _MAX_CONNECTIONS,
        http_idle_timeout: float = _HTTP_IDLE_TIMEOUT,
        connect_idle_timeout: float = _CONNECT_IDLE_TIMEOUT,
        websocket_idle_timeout: float = _WEBSOCKET_IDLE_TIMEOUT,
    ) -> None:
        self.max_connections = max(1, int(max_connections))
        self.http_idle_timeout = float(http_idle_timeout)
        self.connect_idle_timeout = float(connect_idle_timeout)
        self.websocket_idle_timeout = float(websocket_idle_timeout)
        self._sem = threading.BoundedSemaphore(self.max_connections)
        self._metrics_lock = threading.Lock()
        self._active = 0
        self._accepted = 0
        self._rejected = 0
        self._peak_active = 0
        super().__init__(server_address, RequestHandlerClass)

    def metrics(self) -> Dict[str, int]:
        with self._metrics_lock:
            return {
                "active": self._active,
                "accepted": self._accepted,
                "rejected": self._rejected,
                "peak_active": self._peak_active,
            }

    def _send_overload_503(self, request: socket.socket) -> None:
        resp = (
            b"HTTP/1.1 503 Service Unavailable\r\n"
            b"Content-Length: 0\r\n"
            b"Connection: close\r\n"
            b"\r\n"
        )
        try:
            request.settimeout(_OVERLOAD_WRITE_TIMEOUT)
            request.sendall(resp)
            # Half-close write side first so the client receives the full 503 + FIN,
            # then drain unread request bytes within a strict total monotonic deadline
            # & byte cap so slow-drip clients cannot hold the accept loop while normal
            # loopback clients complete FIN cleanly without Windows Winsock RST.
            request.shutdown(socket.SHUT_WR)
            deadline = time.monotonic() + _OVERLOAD_DRAIN_DEADLINE
            drained = 0
            while drained < _OVERLOAD_DRAIN_MAX_BYTES:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                request.settimeout(remaining)
                chunk = request.recv(65536)
                if not chunk:
                    break
                drained += len(chunk)
        except OSError:
            pass

    def process_request(self, request, client_address) -> None:
        if not self._sem.acquire(blocking=False):
            with self._metrics_lock:
                self._rejected += 1
            self._send_overload_503(request)
            self.shutdown_request(request)
            return

        with self._metrics_lock:
            self._active += 1
            self._accepted += 1
            if self._active > self._peak_active:
                self._peak_active = self._active

        try:
            t = threading.Thread(
                target=self.process_request_thread,
                args=(request, client_address),
                daemon=self.daemon_threads,
            )
            t.start()
        except Exception:
            with self._metrics_lock:
                self._active -= 1
            self._sem.release()
            self.shutdown_request(request)

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._metrics_lock:
                self._active -= 1
            self._sem.release()


class EgressProxy:
    """Local egress proxy with an explicit start/stop lifecycle.

    Use as a context manager or call start()/stop() explicitly. The proxy
    listens on 127.0.0.1 only and never exposes a public port.
    """

    def __init__(
        self,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        *,
        max_connections: int = _MAX_CONNECTIONS,
        http_idle_timeout: float = _HTTP_IDLE_TIMEOUT,
        connect_idle_timeout: float = _CONNECT_IDLE_TIMEOUT,
        websocket_idle_timeout: float = _WEBSOCKET_IDLE_TIMEOUT,
    ):
        self._host = host
        self._port = port
        self._max_connections = max_connections
        self._http_idle_timeout = http_idle_timeout
        self._connect_idle_timeout = connect_idle_timeout
        self._websocket_idle_timeout = websocket_idle_timeout
        self._server: Optional[ThreadingTCPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

    @property
    def port(self) -> Optional[int]:
        if self._server is None:
            return None
        return self._server.server_address[1]

    def metrics(self) -> Dict[str, int]:
        if self._server is None:
            return {"active": 0, "accepted": 0, "rejected": 0, "peak_active": 0}
        return self._server.metrics()

    def start(self) -> int:
        with self._lock:
            if self._server is not None:
                return self.port or 0
            self._server = ThreadingTCPServer(
                (self._host, self._port),
                _ProxyHandler,
                max_connections=self._max_connections,
                http_idle_timeout=self._http_idle_timeout,
                connect_idle_timeout=self._connect_idle_timeout,
                websocket_idle_timeout=self._websocket_idle_timeout,
            )
            self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
            self._thread.start()
            return self.port or 0

    def stop(self, timeout: float = 5.0) -> None:
        with self._lock:
            server = self._server
            self._server = None
            self._thread = None
        if server is not None:
            try:
                server.shutdown()
            except OSError:
                pass
            try:
                server.server_close()
            except OSError:
                pass

    def __enter__(self) -> "EgressProxy":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()
