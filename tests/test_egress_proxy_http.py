"""Isolated HTTP correctness reproduction & regression tests for tools/egress_proxy.py (M7 / T-025).

Covers:
  B1. Header and body in one TCP send
  B2. Header and body in two TCP sends
  B3. Large bodies (4096 B, 8192 B, 65536 + 137 B)
  B4. TCP fragmentation (including split across CRLFCRLF)
  B5. Invalid Content-Length (non-numeric, negative, empty, malformed)
  B6. Duplicate Content-Length (same, different, comma-separated)
  B7. Transfer-Encoding: chunked explicit rejection
  B8. Content-Length + Transfer-Encoding conflict rejection
  B9. Client disconnect mid-body (no partial forwarding)
  B10. Upstream integrity (SHA-256 + zero invalid requests forwarded)
"""

from __future__ import annotations

import hashlib
import http.server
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


class _SentinelRecorder:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.requests: list[dict] = []

    def clear(self) -> None:
        with self.lock:
            self.requests.clear()

    def count(self) -> int:
        with self.lock:
            return len(self.requests)

    def last(self) -> dict | None:
        with self.lock:
            return self.requests[-1] if self.requests else None


def _start_sentinel(recorder: _SentinelRecorder):
    class _Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(length) if length > 0 else b""
            sha = hashlib.sha256(body).hexdigest()
            with recorder.lock:
                recorder.requests.append(
                    {
                        "method": self.command,
                        "path": self.path,
                        "length": len(body),
                        "body": body,
                        "sha256": sha,
                    }
                )
            resp = sha.encode("ascii")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(resp)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(resp)

        def log_message(self, fmt, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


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


def _status_code(raw_resp: bytes) -> int:
    head = raw_resp.split(b"\r\n", 1)[0].decode("ascii", "replace")
    parts = head.split()
    return int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0


def _resp_body(raw_resp: bytes) -> bytes:
    return raw_resp.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in raw_resp else b""


def main() -> int:
    print("=== M7 Package 2 (T-025): Egress Proxy HTTP Correctness ===")
    rec = _SentinelRecorder()
    sentinel = _start_sentinel(rec)
    s_port = sentinel.server_address[1]

    orig_validate = ep.validate_destination

    def _allow_sentinel(host: str, port: int):
        if host in ("127.0.0.1", "localhost", "sentinel.local") and port == s_port:
            return "127.0.0.1", None
        return orig_validate(host, port)

    try:
        with mock.patch.object(ep, "validate_destination", side_effect=_allow_sentinel), \
             ep.EgressProxy("127.0.0.1", 0) as proxy:
            p_port = proxy.port
            target = f"http://sentinel.local:{s_port}/upload"

            # B1: Header and body in one TCP send
            rec.clear()
            body1 = b'{"hello":"world","seq":1}'
            req1 = (
                f"POST {target} HTTP/1.1\r\n"
                f"Host: sentinel.local:{s_port}\r\n"
                f"Content-Length: {len(body1)}\r\n"
                f"\r\n"
            ).encode("ascii") + body1
            with socket.create_connection(("127.0.0.1", p_port), timeout=3.0) as s:
                s.sendall(req1)
                resp1 = _recv_all(s, timeout=2.0)
            last1 = rec.last()
            _check(
                "B1: single TCP send header+body preserved",
                _status_code(resp1) == 200 and last1 is not None and last1["body"] == body1,
                f"status={_status_code(resp1)} upstream_len={last1['length'] if last1 else None} expected={len(body1)}",
            )

            # B2: Header and body in two TCP sends
            rec.clear()
            body2 = b"TWO_SEND_PAYLOAD_0123456789ABCDEF"
            head2 = (
                f"POST {target} HTTP/1.1\r\n"
                f"Host: sentinel.local:{s_port}\r\n"
                f"Content-Length: {len(body2)}\r\n"
                f"\r\n"
            ).encode("ascii")
            with socket.create_connection(("127.0.0.1", p_port), timeout=3.0) as s:
                s.sendall(head2)
                time.sleep(0.05)
                s.sendall(body2)
                resp2 = _recv_all(s, timeout=2.0)
            last2 = rec.last()
            _check(
                "B2: two TCP sends header then body preserved",
                _status_code(resp2) == 200 and last2 is not None and last2["body"] == body2,
                f"status={_status_code(resp2)} upstream_len={last2['length'] if last2 else None} expected={len(body2)}",
            )

            # B3: Large bodies (4096, 8192, 65536+137)
            for sz in (4096, 8192, 65536 + 137):
                rec.clear()
                payload = bytes((i % 251) for i in range(sz))
                exp_sha = hashlib.sha256(payload).hexdigest()
                req = (
                    f"POST {target} HTTP/1.1\r\n"
                    f"Host: sentinel.local:{s_port}\r\n"
                    f"Content-Length: {sz}\r\n"
                    f"\r\n"
                ).encode("ascii") + payload
                with socket.create_connection(("127.0.0.1", p_port), timeout=5.0) as s:
                    s.sendall(req)
                    resp = _recv_all(s, timeout=3.0)
                last = rec.last()
                _check(
                    f"B3: large body {sz}B SHA-256 identical",
                    _status_code(resp) == 200 and last is not None and last["sha256"] == exp_sha and last["length"] == sz,
                    f"status={_status_code(resp)} upstream_len={last['length'] if last else None} expected={sz}",
                )

            # B4: TCP fragmentation (split request line, headers, CRLFCRLF, and body)
            rec.clear()
            body4 = b"FRAGMENTED_BODY_" * 300  # 4800 bytes
            exp_sha4 = hashlib.sha256(body4).hexdigest()
            parts4 = [
                f"POST {target} HTTP/1.1\r\n".encode("ascii"),
                f"Host: sentinel.local:{s_port}\r\n".encode("ascii"),
                f"Content-Length: {len(body4)}\r\n\r".encode("ascii"),
                b"\n" + body4[:500],
                body4[500:2500],
                body4[2500:],
            ]
            with socket.create_connection(("127.0.0.1", p_port), timeout=5.0) as s:
                for p in parts4:
                    s.sendall(p)
                    time.sleep(0.02)
                resp4 = _recv_all(s, timeout=3.0)
            last4 = rec.last()
            _check(
                "B4: fragmented CRLFCRLF + body preserved",
                _status_code(resp4) == 200 and last4 is not None and last4["sha256"] == exp_sha4,
                f"status={_status_code(resp4)} upstream_len={last4['length'] if last4 else None} expected={len(body4)}",
            )

            # B5: Invalid Content-Length
            for label, bad_cl in (("non_numeric", "abc"), ("negative", "-5"), ("empty", ""), ("plus", "+10"), ("space", "10 20")):
                rec.clear()
                req = (
                    f"POST {target} HTTP/1.1\r\n"
                    f"Host: sentinel.local:{s_port}\r\n"
                    f"Content-Length: {bad_cl}\r\n"
                    f"\r\nhello"
                ).encode("ascii")
                with socket.create_connection(("127.0.0.1", p_port), timeout=3.0) as s:
                    s.sendall(req)
                    resp = _recv_all(s, timeout=2.0)
                _check(
                    f"B5: invalid Content-Length ({label}) rejected & not forwarded",
                    _status_code(resp) == 400 and rec.count() == 0,
                    f"status={_status_code(resp)} upstream_count={rec.count()}",
                )

            # B6: Duplicate Content-Length
            for label, hdrs in (
                ("same_value", "Content-Length: 5\r\nContent-Length: 5\r\n"),
                ("diff_value", "Content-Length: 5\r\nContent-Length: 10\r\n"),
                ("comma_sep", "Content-Length: 5, 5\r\n"),
            ):
                rec.clear()
                req = (
                    f"POST {target} HTTP/1.1\r\n"
                    f"Host: sentinel.local:{s_port}\r\n"
                    f"{hdrs}"
                    f"\r\nhello"
                ).encode("ascii")
                with socket.create_connection(("127.0.0.1", p_port), timeout=3.0) as s:
                    s.sendall(req)
                    resp = _recv_all(s, timeout=2.0)
                _check(
                    f"B6: duplicate Content-Length ({label}) rejected & not forwarded",
                    _status_code(resp) == 400 and rec.count() == 0,
                    f"status={_status_code(resp)} upstream_count={rec.count()}",
                )

            # B7: Transfer-Encoding: chunked explicit rejection
            rec.clear()
            req7 = (
                f"POST {target} HTTP/1.1\r\n"
                f"Host: sentinel.local:{s_port}\r\n"
                f"Transfer-Encoding: chunked\r\n"
                f"\r\n5\r\nhello\r\n0\r\n\r\n"
            ).encode("ascii")
            with socket.create_connection(("127.0.0.1", p_port), timeout=3.0) as s:
                s.sendall(req7)
                resp7 = _recv_all(s, timeout=2.0)
            _check(
                "B7: Transfer-Encoding chunked explicitly rejected (501/400) & not forwarded",
                _status_code(resp7) in (400, 501) and rec.count() == 0,
                f"status={_status_code(resp7)} upstream_count={rec.count()}",
            )

            # B8: Content-Length + Transfer-Encoding conflict
            rec.clear()
            req8 = (
                f"POST {target} HTTP/1.1\r\n"
                f"Host: sentinel.local:{s_port}\r\n"
                f"Content-Length: 5\r\n"
                f"Transfer-Encoding: chunked\r\n"
                f"\r\nhello"
            ).encode("ascii")
            with socket.create_connection(("127.0.0.1", p_port), timeout=3.0) as s:
                s.sendall(req8)
                resp8 = _recv_all(s, timeout=2.0)
            _check(
                "B8: CL + TE conflict rejected (400) & not forwarded",
                _status_code(resp8) == 400 and rec.count() == 0,
                f"status={_status_code(resp8)} upstream_count={rec.count()}",
            )

            # B9: Client disconnect mid-body (must not forward partial body)
            rec.clear()
            req9 = (
                f"POST {target} HTTP/1.1\r\n"
                f"Host: sentinel.local:{s_port}\r\n"
                f"Content-Length: 100\r\n"
                f"\r\n"
            ).encode("ascii") + (b"X" * 20)
            with socket.create_connection(("127.0.0.1", p_port), timeout=3.0) as s:
                s.sendall(req9)
            time.sleep(0.2)
            _check(
                "B9: mid-body client disconnect does not forward partial request",
                rec.count() == 0,
                f"upstream_count={rec.count()}",
            )

            # B10: Upstream integrity check after all invalid/disconnect tests
            rec.clear()
            body10 = b"FINAL_INTEGRITY_CHECK"
            req10 = (
                f"POST {target} HTTP/1.1\r\n"
                f"Host: sentinel.local:{s_port}\r\n"
                f"Content-Length: {len(body10)}\r\n"
                f"\r\n"
            ).encode("ascii") + body10
            with socket.create_connection(("127.0.0.1", p_port), timeout=3.0) as s:
                s.sendall(req10)
                resp10 = _recv_all(s, timeout=2.0)
            _check(
                "B10: proxy healthy and upstream SHA-256 matches",
                _status_code(resp10) == 200 and _resp_body(resp10).decode("ascii", "replace") == hashlib.sha256(body10).hexdigest(),
                f"status={_status_code(resp10)}",
            )
    finally:
        sentinel.shutdown()
        sentinel.server_close()

    print(f"\n=== M7 Package 2 Results: PASS={PASS} FAIL={FAIL} ===")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
