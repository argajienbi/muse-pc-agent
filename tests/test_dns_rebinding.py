#!/usr/bin/env python3
"""
DNS Rebinding / Egress Proxy security tests.

Covers the DNS-001..DNS-022 matrix from the Phase 1 hardening plan:

  * evaluate_url / validate_destination with an injectable resolver, so DNS
    rebinding, mixed records and resolution failures are simulated without
    touching the network.
  * The local egress proxy end-to-end: public allowed, private/rebinding
    blocked, proxy-unavailable fails closed.
  * Loopback self-access: exact-origin + policy/auth, unlisted local origin
    blocked.

Run directly:  python tests/test_dns_rebinding.py
Exit code: 0 = all passed, 1 = any failed.
"""

import socket
import threading
import time
from pathlib import Path

import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools.browser import evaluate_url  # noqa: E402
from tools.egress_proxy import EgressProxy, validate_destination  # noqa: E402

_results = []


def check(name, condition, detail=""):
    status = "PASS" if condition else "FAIL"
    _results.append(condition)
    tag = "" if not detail else f" - {detail}"
    print(f"[{status}] {name}{tag}")


# ---------------------------------------------------------------------------
# Injectable resolvers (no real DNS used)
# ---------------------------------------------------------------------------
def _addr(ip, port=80):
    return (ip, port)


def resolver_public(host, port, family, stype):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", _addr("93.184.216.34", port))]


def resolver_private(host, port, family, stype):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", _addr("10.0.0.1", port))]


def resolver_mixed(host, port, family, stype):
    return [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", _addr("93.184.216.34", port)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", _addr("10.0.0.1", port)),
    ]


def resolver_loopback(host, port, family, stype):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", _addr("127.0.0.1", port))]


def resolver_linklocal(host, port, family, stype):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", _addr("169.254.169.254", port))]


def resolver_ipv6_ula(host, port, family, stype):
    return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fc00::1", port, 0, 0))]


def resolver_fail(host, port, family, stype):
    raise socket.gaierror("Temporary failure in name resolution")


def resolver_public_first_private_second(call_counter):
    """Factory: first call returns public, later calls return private (rebinding)."""
    def resolver(host, port, family, stype):
        call_counter["n"] += 1
        if call_counter["n"] == 1:
            return resolver_public(host, port, family, stype)
        return resolver_private(host, port, family, stype)
    return resolver


# ---------------------------------------------------------------------------
# evaluate_url policy tests (injectable resolver)
# ---------------------------------------------------------------------------
def _policy_tests():
    print("\n=== evaluate_url policy (injectable resolver) ===")

    # DNS-001: Public IP target -> ALLOW per policy
    v = evaluate_url("http://93.184.216.34/", resolver=resolver_public)
    check("DNS-001: Public IP target allowed", v.allowed, v.reason)

    # DNS-002: Hostname resolving to private IP -> BLOCK
    v = evaluate_url("http://example.com/", resolver=resolver_private)
    check("DNS-002: Private DNS result blocked", not v.allowed, v.reason)

    # DNS-003: Loopback IP target -> BLOCK unless exact self-access
    v = evaluate_url("http://127.0.0.1:9999/", resolver=resolver_loopback)
    check("DNS-003: Unlisted loopback blocked", not v.allowed, v.reason)

    # DNS-004: Link-local -> BLOCK
    v = evaluate_url("http://169.254.169.254/", resolver=resolver_linklocal)
    check("DNS-004: Link-local blocked", not v.allowed, v.reason)

    # DNS-005: IPv6 private (ULA) -> BLOCK
    v = evaluate_url("http://[fc00::1]/", resolver=resolver_ipv6_ula)
    check("DNS-005: IPv6 private blocked", not v.allowed, v.reason)

    # DNS-006: Mixed public/private DNS records -> BLOCK (any private rejects)
    v = evaluate_url("http://example.com/", resolver=resolver_mixed)
    check("DNS-006: Mixed public/private records blocked", not v.allowed, v.reason)

    # DNS-007: DNS resolution failure -> BLOCK (fail-closed)
    v = evaluate_url("http://example.com/", resolver=resolver_fail)
    check("DNS-007: DNS resolution failure blocked", not v.allowed, v.reason)

    # DNS-008: Public-to-private rebinding -> BLOCK on re-validation
    counter = {"n": 0}
    resolver = resolver_public_first_private_second(counter)
    v1 = evaluate_url("http://rebind.example.com/", resolver=resolver)
    v2 = evaluate_url("http://rebind.example.com/", resolver=resolver)
    check("DNS-008: Public preflight allowed", v1.allowed, v1.reason)
    check("DNS-008: Rebound-to-private blocked", not v2.allowed, v2.reason)

    # DNS-009: DNS changes after policy preflight -> BLOCK (re-resolution)
    v3 = evaluate_url("http://rebind.example.com/", resolver=resolver_private)
    check("DNS-009: Private after preflight blocked", not v3.allowed, v3.reason)

    # DNS-017: Invalid destination port -> BLOCK
    v = evaluate_url("http://example.com:99999/")
    check("DNS-017: Invalid port blocked", not v.allowed, v.reason)

    # DNS-018: IP literal to private address -> BLOCK
    v = evaluate_url("http://10.0.0.1/")
    check("DNS-018: Private IP literal blocked", not v.allowed, v.reason)

    # DNS-019: Public hostname with pinned validated IP -> ALLOW
    v = evaluate_url("http://example.com/", resolver=resolver_public)
    check("DNS-019: Public hostname pinned IP allowed", v.allowed, v.reason)

    # Redirect / popup / websocket to rebounding hostname -> BLOCK
    v = evaluate_url("http://example.com/", purpose="redirect", resolver=resolver_private)
    check("DNS-010: Redirect to rebound hostname blocked", not v.allowed, v.reason)

    v = evaluate_url("http://example.com/", purpose="popup", resolver=resolver_private)
    check("DNS-011: Popup to rebound hostname blocked", not v.allowed, v.reason)

    v = evaluate_url("ws://example.com/", purpose="websocket", resolver=resolver_private)
    check("DNS-012: WebSocket to rebound hostname blocked", not v.allowed, v.reason)

    v = evaluate_url("wss://example.com/", purpose="websocket", resolver=resolver_private)
    check("DNS-013: WSS to rebound hostname blocked", not v.allowed, v.reason)


# ---------------------------------------------------------------------------
# Egress proxy end-to-end tests (real proxy process)
# ---------------------------------------------------------------------------
def _proxy_tests():
    print("\n=== Egress proxy end-to-end ===")

    proxy = EgressProxy()
    port = proxy.start()
    print(f"  proxy listening on 127.0.0.1:{port}")

    def raw_proxy_request(method, target, is_connect=False):
        """Send one raw HTTP/CONNECT request through the proxy; return status line or None."""
        s = None
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=8)
            if is_connect:
                line = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode()
            else:
                line = f"{method} {target} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n".encode()
            s.sendall(line)
            s.settimeout(8)
            head = b""
            while b"\r\n\r\n" not in head:
                c = s.recv(4096)
                if not c:
                    break
                head += c
                if len(head) > 65536:
                    break
            return head.split(b"\r\n")[0] if head else None
        except OSError as exc:
            return f"CONNECTION-FAILED({exc})".encode()
        finally:
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass

    # DNS-014: HTTP client through proxy -> public destination enforced (allowed)
    r = raw_proxy_request("GET", "http://example.com/")
    ok = r is not None and not r.startswith(b"CONNECTION-FAILED") and not r.startswith(b"HTTP/1.1 403")
    check("DNS-014: HTTP client through proxy (public allowed)", ok, r.decode("utf-8","replace") if r else "None")

    # DNS-018b / DNS-002b: IP literal private via proxy -> BLOCK
    r = raw_proxy_request("GET", "http://10.0.0.1/")
    check("DNS-018b: Private IP literal via proxy blocked", r is not None and r.startswith(b"HTTP/1.1 403"), r.decode("utf-8","replace") if r else "None")

    # DNS-002c: Hostname -> private via proxy -> BLOCK (uses nip.io: 127.0.0.1)
    r = raw_proxy_request("GET", "http://127-0-0-1.nip.io/")
    check("DNS-002c: Rebound hostname via proxy blocked", r is not None and r.startswith(b"HTTP/1.1 403"), r.decode("utf-8","replace") if r else "None")

    # DNS-016: Proxy unavailable -> FAIL-CLOSED (connection refused, no direct fallback)
    proxy.stop()
    time.sleep(0.3)
    r = raw_proxy_request("GET", "http://93.184.216.34/")
    check("DNS-016: Proxy unavailable fails closed", r is not None and r.startswith(b"CONNECTION-FAILED"), r.decode("utf-8","replace") if r else "None")
    # Ensure the proxy does not leave a listener open
    listener_still_open = False
    try:
        probe = socket.create_connection(("127.0.0.1", port), timeout=1)
        probe.close()
        listener_still_open = True
    except OSError:
        listener_still_open = False
    check("DNS-016: No listener left open after proxy stop", not listener_still_open)

    # DNS-015 (Chromium through proxy) is covered by the browser SSRF suite which
    # now launches Chromium with the egress proxy; see test_browser_ssrf_runtime.py.


# ---------------------------------------------------------------------------
# Loopback self-access (exact-origin policy)
# ---------------------------------------------------------------------------
def _loopback_tests():
    print("\n=== Loopback self-access (exact-origin policy) ===")

    # DNS-020: Exact-origin self-access (8768 / 8767) allowed by policy shape
    # (auth context absent -> requires_auth endpoints deny without token).
    v = evaluate_url("http://127.0.0.1:8768/health", require_auth=False)
    check("DNS-020: Exact self-access origin shape allowed (no auth)", v.allowed, v.reason)

    v = evaluate_url("http://127.0.0.1:8767/health", require_auth=False)
    check("DNS-020b: MCP health origin allowed", v.allowed, v.reason)

    # DNS-021: Unlisted local origin (different port) -> BLOCK
    v = evaluate_url("http://127.0.0.1:9999/")
    check("DNS-021: Unlisted local origin blocked", not v.allowed, v.reason)

    v = evaluate_url("http://127.0.0.1:8768/admin")
    check("DNS-021b: Non-allowlisted path blocked", not v.allowed, v.reason)

    # DNS-021c: localhost hostname blocked (blocked host pattern)
    v = evaluate_url("http://localhost:8768/health")
    check("DNS-021c: localhost hostname blocked", not v.allowed, v.reason)


def main():
    print("=" * 64)
    print("DNS REBINDING / EGRESS PROXY SECURITY TESTS")
    print("=" * 64)
    _policy_tests()
    _proxy_tests()
    _loopback_tests()

    print()
    passed = sum(_results)
    total = len(_results)
    print(f"TOTAL: {passed}/{total} passed")
    return 0 if all(_results) else 1


if __name__ == "__main__":
    try:
        code = main()
    except Exception as exc:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        code = 1
    sys.exit(code)
