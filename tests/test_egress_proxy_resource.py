"""Isolated resource management & idle deadline tests for tools/egress_proxy.py (M7 / T-026).

Tests:
  R1. Production defaults (_MAX_CONNECTIONS == 64, distinct HTTP/CONNECT/WebSocket idle policies)
  R2. Pre-thread admission control & 503 overload response (HTTP + CONNECT)
  R3. Burst concurrency & semaphore/slot lifecycle (zero leak on normal, error, disconnect)
  R4. Monotonic idle deadline termination (HTTP & CONNECT)
  R5. Active transfer & bidirectional traffic survival past idle timeout (HTTP, CONNECT, WebSocket)
  R6. Graceful server shutdown while connections are active
"""

from __future__ import annotations

import http.server
import inspect
import socket
import sys
import threading
import time
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import tools.egress_proxy as ep

PASS = 0
FAIL = 0


def _check(name: str, cond: bool, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
    else:
        FAIL += 1
        print(f"  [FAIL] {name}" + (f" ({detail})" if detail else ""))


def _make_proxy(**kwargs):
    sig = inspect.signature(ep.EgressProxy.__init__)
    supported = {k: v for k, v in kwargs.items() if k in sig.parameters}
    return ep.EgressProxy("127.0.0.1", 0, **supported)


def _start_tcp_echo_server():
    """Local TCP echo/silent server for CONNECT tunnel tests."""
    stop_evt = threading.Event()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)
    srv.settimeout(0.2)
    port = srv.getsockname()[1]

    def _serve():
        while not stop_evt.is_set():
            try:
                cli, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            def _handle_cli(c: socket.socket):
                c.settimeout(0.2)
                try:
                    while not stop_evt.is_set():
                        try:
                            data = c.recv(4096)
                        except socket.timeout:
                            continue
                        except OSError:
                            break
                        if not data:
                            break
                        c.sendall(data)
                except OSError:
                    pass
                finally:
                    try:
                        c.close()
                    except OSError:
                        pass

            threading.Thread(target=_handle_cli, args=(cli,), daemon=True).start()

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    return srv, port, stop_evt


def _start_http_sentinel(slow_drip_count: int = 0, slow_drip_interval: float = 0.0, silent_after_head: bool = False):
    class _Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            if self.headers.get("Upgrade", "").lower() == "websocket":
                self.send_response(101, "Switching Protocols")
                self.send_header("Upgrade", "websocket")
                self.send_header("Connection", "Upgrade")
                self.end_headers()
                self.wfile.flush()
                self.connection.settimeout(0.2)
                try:
                    while True:
                        try:
                            data = self.connection.recv(4096)
                        except socket.timeout:
                            continue
                        if not data:
                            break
                        self.connection.sendall(data)
                except OSError:
                    pass
                return

            if silent_after_head:
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", "100")
                self.end_headers()
                self.wfile.flush()
                time.sleep(2.5)
                return

            if slow_drip_count > 0:
                total = slow_drip_count * 4
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(total))
                self.end_headers()
                self.wfile.flush()
                for i in range(slow_drip_count):
                    try:
                        self.wfile.write(f"D{i:03d}".encode("ascii"))
                        self.wfile.flush()
                    except OSError:
                        return
                    time.sleep(slow_drip_interval)
                return

            body = b"OK"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def _recv_until_headers(sock: socket.socket, timeout: float = 3.0) -> bytes:
    sock.settimeout(timeout)
    data = b""
    while b"\r\n\r\n" not in data:
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            break
        if not chunk:
            break
        data += chunk
    return data


def _recv_all(sock: socket.socket, timeout: float = 3.0) -> bytes:
    sock.settimeout(timeout)
    chunks = []
    while True:
        try:
            data = sock.recv(65536)
        except socket.timeout:
            break
        if not data:
            break
        chunks.append(data)
    return b"".join(chunks)


def main() -> int:
    print("=== M7 Package 3 (T-026): Egress Proxy Resource Management ===")

    echo_srv, echo_port, echo_stop = _start_tcp_echo_server()
    http_ok_srv = _start_http_sentinel()
    http_ok_port = http_ok_srv.server_address[1]
    http_silent_srv = _start_http_sentinel(silent_after_head=True)
    http_silent_port = http_silent_srv.server_address[1]
    http_drip_srv = _start_http_sentinel(slow_drip_count=6, slow_drip_interval=0.14)
    http_drip_port = http_drip_srv.server_address[1]

    allowed_ports = {echo_port, http_ok_port, http_silent_port, http_drip_port}
    orig_validate = ep.validate_destination

    def _allow_local(host: str, port: int):
        if host in ("127.0.0.1", "localhost", "sentinel.local") and port in allowed_ports:
            return "127.0.0.1", None
        return orig_validate(host, port)

    try:
        # R1: Defaults
        print("\n[R1] Production Defaults & Separate Policies")
        _check("R1.1: _MAX_CONNECTIONS default == 64", getattr(ep, "_MAX_CONNECTIONS", None) == 64)
        _check(
            "R1.2: separate idle timeouts defined (HTTP < CONNECT <= WebSocket)",
            hasattr(ep, "_HTTP_IDLE_TIMEOUT")
            and hasattr(ep, "_CONNECT_IDLE_TIMEOUT")
            and hasattr(ep, "_WEBSOCKET_IDLE_TIMEOUT")
            and 0 < getattr(ep, "_HTTP_IDLE_TIMEOUT", 0) < getattr(ep, "_CONNECT_IDLE_TIMEOUT", 0) <= getattr(ep, "_WEBSOCKET_IDLE_TIMEOUT", 0),
            f"http={getattr(ep, '_HTTP_IDLE_TIMEOUT', None)} connect={getattr(ep, '_CONNECT_IDLE_TIMEOUT', None)} ws={getattr(ep, '_WEBSOCKET_IDLE_TIMEOUT', None)}",
        )

        # R2: Connection limit & 503 overload (HTTP + CONNECT)
        print("\n[R2] Admission Control & 503 Overload")
        with mock.patch.object(ep, "validate_destination", side_effect=_allow_local), \
             mock.patch.object(ep, "_MAX_CONNECTIONS", 2), \
             _make_proxy(max_connections=2, connect_idle_timeout=5.0, http_idle_timeout=5.0) as proxy:
            p_port = proxy.port
            held: list[socket.socket] = []
            try:
                for _ in range(2):
                    s = socket.create_connection(("127.0.0.1", p_port), timeout=2.0)
                    s.sendall(f"CONNECT sentinel.local:{echo_port} HTTP/1.1\r\nHost: sentinel.local:{echo_port}\r\n\r\n".encode("ascii"))
                    hdr = _recv_until_headers(s, timeout=2.0)
                    assert b"200 Connection established" in hdr, f"unexpected CONNECT hdr: {hdr!r}"
                    held.append(s)

                time.sleep(0.05)

                # 3rd HTTP request should receive 503
                with socket.create_connection(("127.0.0.1", p_port), timeout=2.0) as s3:
                    s3.sendall(f"GET http://sentinel.local:{http_ok_port}/ HTTP/1.1\r\nHost: sentinel.local\r\n\r\n".encode("ascii"))
                    r3 = _recv_all(s3, timeout=1.5)
                _check(
                    "R2.1: 3rd HTTP request rejected with 503 + Connection: close + Content-Length: 0",
                    b"503 Service Unavailable" in r3 and b"Connection: close" in r3 and b"Content-Length: 0" in r3,
                    f"resp={r3[:80]!r}",
                )

                # 4th CONNECT request should receive 503
                with socket.create_connection(("127.0.0.1", p_port), timeout=2.0) as s4:
                    s4.sendall(f"CONNECT sentinel.local:{echo_port} HTTP/1.1\r\nHost: sentinel.local:{echo_port}\r\n\r\n".encode("ascii"))
                    r4 = _recv_all(s4, timeout=1.5)
                _check("R2.2: 4th CONNECT request rejected with 503", b"503 Service Unavailable" in r4, f"resp={r4[:80]!r}")

                # R2.6: Large overload request (> 8192 bytes, 24664B) receives full 503 cleanly
                big_overload_req = (
                    f"POST http://sentinel.local:{http_ok_port}/ HTTP/1.1\r\n"
                    f"Host: sentinel.local\r\n"
                    f"Content-Length: 24576\r\n\r\n"
                ).encode("ascii") + (b"A" * 24576)
                with socket.create_connection(("127.0.0.1", p_port), timeout=2.0) as s_big:
                    s_big.sendall(big_overload_req)
                    r_big = _recv_all(s_big, timeout=1.5)
                _check(
                    "R2.6: large overload request (>24KB) receives full 503 without RST",
                    b"503 Service Unavailable" in r_big and b"Connection: close" in r_big and b"Content-Length: 0" in r_big,
                    f"len={len(big_overload_req)} resp={r_big[:80]!r}",
                )

                # R2.5: Slow-drip overload client (<50ms interval) must not block accept loop
                drip_sock = socket.create_connection(("127.0.0.1", p_port), timeout=2.0)
                drip_sock.settimeout(2.0)

                def _slow_drip():
                    try:
                        drip_sock.sendall(f"GET http://sentinel.local:{http_ok_port}/ HTTP/1.1\r\nHost: sentinel.local\r\n".encode("ascii"))
                        for _ in range(30):
                            time.sleep(0.025)
                            drip_sock.sendall(b"X")
                    except OSError:
                        pass

                new_lat = 99.0
                new_resp = b""

                def _release_and_probe():
                    nonlocal new_lat, new_resp
                    time.sleep(0.10)
                    held.pop().close()
                    time.sleep(0.05)
                    t0 = time.monotonic()
                    with socket.create_connection(("127.0.0.1", p_port), timeout=2.0) as sn:
                        sn.sendall(f"GET http://sentinel.local:{http_ok_port}/ HTTP/1.1\r\nHost: sentinel.local\r\n\r\n".encode("ascii"))
                        new_resp = _recv_all(sn, timeout=2.0)
                    new_lat = time.monotonic() - t0

                td = threading.Thread(target=_slow_drip, daemon=True)
                tp = threading.Thread(target=_release_and_probe, daemon=True)
                td.start()
                tp.start()
                r_drip = _recv_all(drip_sock, timeout=2.0)
                td.join(timeout=2.0)
                tp.join(timeout=3.0)
                try:
                    drip_sock.close()
                except OSError:
                    pass
                _check(
                    "R2.5: slow-drip overload gets 503 & does not block accept loop",
                    b"503 Service Unavailable" in r_drip and b"200 OK" in new_resp and new_lat < 0.5,
                    f"new_conn_latency={new_lat:.3f}s",
                )

                # Release remaining held slot -> new request succeeds (R2.3)
                time.sleep(0.10)
                with socket.create_connection(("127.0.0.1", p_port), timeout=2.0) as s5:
                    s5.sendall(f"GET http://sentinel.local:{http_ok_port}/ HTTP/1.1\r\nHost: sentinel.local\r\n\r\n".encode("ascii"))
                    r5 = _recv_all(s5, timeout=2.0)
                _check("R2.3: slot freed -> next request returns 200 OK", b"200 OK" in r5, f"resp={r5[:60]!r}")
            finally:
                for h in held:
                    try:
                        h.close()
                    except OSError:
                        pass
            time.sleep(0.2)
            if hasattr(proxy, "metrics"):
                m = proxy.metrics()
                _check("R2.4: metrics peak_active <= 2 and active == 0", m["peak_active"] <= 2 and m["active"] == 0 and m["rejected"] >= 2, str(m))
            else:
                _check("R2.4: proxy exposes metrics()", False, "no metrics() method")

        # R3: Burst concurrency & slot lifecycle
        print("\n[R3] Burst Concurrency & Zero Slot Leak")
        with mock.patch.object(ep, "validate_destination", side_effect=_allow_local), \
             _make_proxy(max_connections=3, http_idle_timeout=2.0) as proxy:
            p_port = proxy.port
            results: list[int] = []
            rlock = threading.Lock()
            barrier = threading.Barrier(12)

            def _burst():
                try:
                    barrier.wait(timeout=3.0)
                    with socket.create_connection(("127.0.0.1", p_port), timeout=3.0) as s:
                        s.sendall(f"GET http://sentinel.local:{http_ok_port}/ HTTP/1.1\r\nHost: sentinel.local\r\n\r\n".encode("ascii"))
                        resp = _recv_all(s, timeout=2.5)
                        code = 503 if b"503 " in resp else (200 if b"200 " in resp else 0)
                        with rlock:
                            results.append(code)
                except Exception:
                    with rlock:
                        results.append(-1)

            ts = [threading.Thread(target=_burst) for _ in range(12)]
            for t in ts:
                t.start()
            for t in ts:
                t.join(timeout=6.0)
            time.sleep(0.2)
            m3 = proxy.metrics() if hasattr(proxy, "metrics") else {}
            _check(
                "R3.1: burst of 12 handled cleanly (peak <= 3, active == 0)",
                len(results) == 12 and all(c in (200, 503) for c in results) and m3.get("peak_active", 99) <= 3 and m3.get("active", -1) == 0,
                f"codes={results} metrics={m3}",
            )

        # R4: Monotonic idle termination (HTTP & CONNECT)
        print("\n[R4] Monotonic Idle Termination")
        with mock.patch.object(ep, "validate_destination", side_effect=_allow_local), \
             mock.patch.object(ep, "_RELAY_TIMEOUT", 0.35), \
             _make_proxy(max_connections=8, http_idle_timeout=0.35, connect_idle_timeout=0.4) as proxy:
            p_port = proxy.port

            # Idle CONNECT tunnel must close shortly after 0.4s
            t0 = time.monotonic()
            with socket.create_connection(("127.0.0.1", p_port), timeout=2.0) as s:
                s.sendall(f"CONNECT sentinel.local:{echo_port} HTTP/1.1\r\nHost: sentinel.local:{echo_port}\r\n\r\n".encode("ascii"))
                hdr = _recv_until_headers(s, timeout=2.0)
                assert b"200 Connection established" in hdr
                rest = _recv_all(s, timeout=1.8)
            elapsed_c = time.monotonic() - t0
            _check(
                "R4.1: idle CONNECT closed by idle deadline (< 1.5s)",
                rest == b"" and elapsed_c < 1.5,
                f"elapsed={elapsed_c:.2f}s rest={rest!r}",
            )

            # Idle HTTP response stream must close shortly after 0.35s
            t1 = time.monotonic()
            with socket.create_connection(("127.0.0.1", p_port), timeout=2.0) as s:
                s.sendall(f"GET http://sentinel.local:{http_silent_port}/ HTTP/1.1\r\nHost: sentinel.local\r\n\r\n".encode("ascii"))
                _recv_until_headers(s, timeout=2.0)
                rest_h = _recv_all(s, timeout=1.8)
            elapsed_h = time.monotonic() - t1
            _check(
                "R4.2: idle HTTP stream closed by idle deadline (< 1.5s)",
                rest_h == b"" and elapsed_h < 1.5,
                f"elapsed={elapsed_h:.2f}s",
            )

        # R5: Active transfer & bidirectional survival past idle deadline
        print("\n[R5] Active Transfer & Bidirectional Survival")
        with mock.patch.object(ep, "validate_destination", side_effect=_allow_local), \
             _make_proxy(max_connections=8, http_idle_timeout=0.35, connect_idle_timeout=0.35, websocket_idle_timeout=0.4) as proxy:
            p_port = proxy.port

            # R5.1: Slow HTTP drip (6 x 0.14s = ~0.84s > 0.35s) must complete with all 24 bytes
            with socket.create_connection(("127.0.0.1", p_port), timeout=3.0) as s:
                s.sendall(f"GET http://sentinel.local:{http_drip_port}/ HTTP/1.1\r\nHost: sentinel.local\r\n\r\n".encode("ascii"))
                resp = _recv_all(s, timeout=3.0)
            body = resp.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in resp else b""
            _check("R5.1: active slow HTTP transfer survives > idle timeout", len(body) == 24, f"len={len(body)}")

            # R5.2: Bidirectional CONNECT traffic every 0.15s for 0.75s (> 0.35s) survives
            with socket.create_connection(("127.0.0.1", p_port), timeout=3.0) as s:
                s.sendall(f"CONNECT sentinel.local:{echo_port} HTTP/1.1\r\nHost: sentinel.local:{echo_port}\r\n\r\n".encode("ascii"))
                hdr = _recv_until_headers(s, timeout=2.0)
                assert b"200 Connection established" in hdr
                all_echo_ok = True
                for i in range(5):
                    time.sleep(0.15)
                    msg = f"PING{i}".encode("ascii")
                    s.sendall(msg)
                    s.settimeout(1.5)
                    got = s.recv(len(msg))
                    if got != msg:
                        all_echo_ok = False
                        break
            _check("R5.2: bidirectional CONNECT survives past idle timeout", all_echo_ok)

            # R5.3: WebSocket upgrade keeps bidirectional relay alive with heartbeat
            with socket.create_connection(("127.0.0.1", p_port), timeout=3.0) as s:
                s.sendall(
                    (
                        f"GET http://sentinel.local:{http_ok_port}/ws HTTP/1.1\r\n"
                        f"Host: sentinel.local:{http_ok_port}\r\n"
                        f"Upgrade: websocket\r\n"
                        f"Connection: Upgrade\r\n\r\n"
                    ).encode("ascii")
                )
                ws_hdr = _recv_until_headers(s, timeout=2.0)
                ws_ok = b"101 Switching Protocols" in ws_hdr
                if ws_ok:
                    for i in range(4):
                        time.sleep(0.15)
                        msg = f"WS{i}".encode("ascii")
                        s.sendall(msg)
                        s.settimeout(1.5)
                        if s.recv(len(msg)) != msg:
                            ws_ok = False
                            break
            _check("R5.3: WebSocket upgrade bidirectional heartbeat survives", ws_ok)

        # R6: Graceful shutdown while connections are active
        print("\n[R6] Graceful Shutdown")
        with mock.patch.object(ep, "validate_destination", side_effect=_allow_local):
            proxy6 = _make_proxy(max_connections=4, connect_idle_timeout=5.0)
            p_port6 = proxy6.start()
            s_act = socket.create_connection(("127.0.0.1", p_port6), timeout=2.0)
            s_act.sendall(f"CONNECT sentinel.local:{echo_port} HTTP/1.1\r\nHost: sentinel.local:{echo_port}\r\n\r\n".encode("ascii"))
            _recv_until_headers(s_act, timeout=2.0)
            s_act.close()
            t_stop = time.monotonic()
            proxy6.stop(timeout=2.0)
            _check("R6.1: proxy.stop() completes cleanly without deadlock (< 2s)", (time.monotonic() - t_stop) < 2.0)
    finally:
        echo_stop.set()
        try:
            echo_srv.close()
        except OSError:
            pass
        for srv in (http_ok_srv, http_silent_srv, http_drip_srv):
            srv.shutdown()
            srv.server_close()

    print(f"\n=== M7 Package 3 Results: PASS={PASS} FAIL={FAIL} ===")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
