#!/usr/bin/env python3
"""Browser SSRF/runtime regression suite (Phase 0).

Every browser test drives the real production tools (`browser_open`,
`browser_click`, `browser_read`) and the real shared policy in
`tools/browser.py`. The suite does not re-implement any security check: it
imports `evaluate_url`, `validate_redirect_chain`, `authorize_popup` and
`authorize_websocket`, and the production context guards perform the actual
enforcement.

Run with the isolated test venv:

    <test-venv>\\Scripts\\python.exe -m pytest tests/test_browser_ssrf_runtime.py -v

Categories:
    * unit policy checks (no browser)
    * browser runtime checks (real Chromium, local sentinels)
    * end-to-end redirect/popup/WebSocket integration checks
"""

from __future__ import annotations

import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import security  # noqa: E402
from tools import browser  # noqa: E402

try:
    import websockets.sync.server as ws_server_module
except ImportError:  # pragma: no cover - websockets is a runtime dependency
    ws_server_module = None

ASSERTIONS = {"count": 0}


def check(condition: bool, message: str = "") -> None:
    """Assertion helper that also counts executed assertions."""
    ASSERTIONS["count"] += 1
    assert condition, message


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Sentinel:
    """Local HTTP sentinel that records every request it receives."""

    def __init__(self) -> None:
        self.port = _free_port()
        self.hits: list[str] = []
        self.routes: dict[str, callable] = {}
        self._lock = threading.Lock()
        self._server = ThreadingHTTPServer(("127.0.0.1", self.port), self._handler_class())
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def _handler_class(self):
        sentinel = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "BrowserSentinel/1.0"

            def log_message(self, fmt, *args):  # silence test output
                pass

            def do_GET(self):
                path = urlsplit(self.path).path
                with sentinel._lock:
                    sentinel.hits.append(self.path)
                route = sentinel.routes.get(path)
                if route is not None:
                    route(self)
                    return
                sentinel.respond_html(self, "<html><title>sentinel</title><body>sentinel</body></html>")

            do_HEAD = do_GET

        return Handler

    @staticmethod
    def respond_html(handler: BaseHTTPRequestHandler, body: str, status: int = 200, headers: dict | None = None) -> None:
        payload = body.encode("utf-8")
        handler.send_response(status)
        handler.send_header("Content-Type", "text/html; charset=utf-8")
        handler.send_header("Content-Length", str(len(payload)))
        for key, value in (headers or {}).items():
            handler.send_header(key, value)
        handler.end_headers()
        if handler.command != "HEAD":
            handler.wfile.write(payload)

    def html(self, path: str, body: str) -> None:
        self.routes[path] = lambda handler: self.respond_html(handler, body)

    def redirect(self, path: str, location: str, status: int = 302) -> None:
        def route(handler: BaseHTTPRequestHandler) -> None:
            handler.send_response(status)
            handler.send_header("Location", location)
            handler.send_header("Content-Length", "0")
            handler.end_headers()

        self.routes[path] = route

    def url(self, path: str = "/") -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def reset_hits(self) -> None:
        with self._lock:
            self.hits.clear()

    def hits_for(self, path: str | None = None) -> list[str]:
        with self._lock:
            snapshot = list(self.hits)
        if path is None:
            return snapshot
        return [hit for hit in snapshot if urlsplit(hit).path == path]

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


class WSSentinel:
    """Real WebSocket server that counts handshakes and messages."""

    def __init__(self) -> None:
        if ws_server_module is None:
            raise RuntimeError("websockets package is required for WebSocket runtime tests")
        self.port = _free_port()
        self._lock = threading.Lock()
        self.handshakes = 0
        self.messages: list[str] = []
        self.errors: list[str] = []
        self._server = ws_server_module.serve(self._handle, "127.0.0.1", self.port)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def _handle(self, connection) -> None:
        with self._lock:
            self.handshakes += 1
        try:
            for message in connection:
                with self._lock:
                    self.messages.append(str(message))
                connection.send(f"echo:{message}")
        except Exception as exc:  # pragma: no cover - transport failures
            with self._lock:
                self.errors.append(repr(exc))

    def snapshot(self) -> tuple[int, list[str], list[str]]:
        with self._lock:
            return self.handshakes, list(self.messages), list(self.errors)

    def close(self) -> None:
        self._server.shutdown()


@pytest.fixture(scope="session", autouse=True)
def _report_assertion_count(request):
    """Expose the executed assertion count for the final validation report."""
    yield
    try:
        request.config.get_terminal_writer().line(f"BROWSER_SUITE_ASSERTIONS={ASSERTIONS['count']}")
    except Exception:  # pragma: no cover - report is best-effort
        print(f"BROWSER_SUITE_ASSERTIONS={ASSERTIONS['count']}")


class _FakeMCP:
    """Minimal MCP registrar used to obtain the real tool functions."""

    def __init__(self) -> None:
        self.tools: dict[str, callable] = {}

    def tool(self, **kwargs):
        def decorator(function):
            self.tools[function.__name__] = function
            return function

        return decorator


@pytest.fixture(scope="session")
def tools() -> dict[str, callable]:
    registrar = _FakeMCP()
    browser.register(registrar)
    return registrar.tools


def _close_browser() -> None:
    try:
        browser._run_pw(browser._close_sync)
    except Exception:
        pass


@pytest.fixture(autouse=True)
def isolated_runtime(tmp_path, monkeypatch):
    """Redirect every runtime side effect into the pytest temp directory."""
    logs = tmp_path / "logs"
    logs.mkdir()
    monkeypatch.setattr(security, "LOGS_DIR", logs)
    monkeypatch.setattr(security, "ACTION_LOG", logs / "actions.log")
    monkeypatch.setattr(browser, "BASE_DIR", tmp_path)

    baseline = list(browser._BROWSER_LOOPBACK_ALLOWLIST)
    _close_browser()
    try:
        yield logs / "actions.log"
    finally:
        _close_browser()
        browser._BROWSER_LOOPBACK_ALLOWLIST[:] = baseline


def _read_audit(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return ""


def _settle(tools: dict[str, callable], seconds: float = 1.2) -> None:
    """Pump the Playwright dispatcher while asynchronous page work happens."""
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            tools["browser_read"]()
        except Exception:
            pass
        time.sleep(0.05)


def _wait_body(tools: dict[str, callable], needle: str, timeout: float = 6.0) -> tuple[bool, str]:
    deadline = time.time() + timeout
    body = ""
    while time.time() < deadline:
        try:
            body = tools["browser_read"]()
        except Exception as exc:
            body = f"ERROR: {exc}"
        if needle in body:
            return True, body
        time.sleep(0.1)
    return False, body


class _AllowOrigin:
    def __init__(self, port: int, *, requires_auth: bool = False, paths: tuple[str, ...] = ("/*",)):
        self.entry = {
            "description": f"test sentinel 127.0.0.1:{port}",
            "scheme": "http",
            "host": "127.0.0.1",
            "port": port,
            "allowed_paths": list(paths),
            "requires_auth": requires_auth,
        }

    def __enter__(self):
        browser._BROWSER_LOOPBACK_ALLOWLIST.append(self.entry)
        return self.entry

    def __exit__(self, exc_type, exc, tb):
        try:
            browser._BROWSER_LOOPBACK_ALLOWLIST.remove(self.entry)
        except ValueError:
            pass


# ---------------------------------------------------------------------------
# Unit policy checks (no browser, no network)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://0.0.0.0:8768/",
        "http://100.64.0.1:8768/",
        "http://10.0.0.1/",
        "http://127.0.0.1:9999/",
        "http://127.1:8768/",
        "http://2130706433:8768/",
        "http://0x7f000001:8768/",
        "http://169.254.169.254/",
        "http://[::1]:8768/",
        "http://[fc00::1]/",
        "http://localhost:8768/",
    ],
)
def test_policy_blocks_private_and_loopback_aliases(url: str) -> None:
    verdict = browser.evaluate_url(url)
    check(verdict.allowed is False, f"{url} must be blocked, got {verdict}")
    check(bool(verdict.reason), "a denial must carry a reason")


def test_policy_allows_only_exact_allowlisted_origin() -> None:
    port = _free_port()
    with _AllowOrigin(port):
        check(browser.evaluate_url(f"http://127.0.0.1:{port}/").allowed is True)
        check(browser.evaluate_url(f"http://127.0.0.1:{port}/health").allowed is True)
        # Same host, different port is not allowlisted.
        check(browser.evaluate_url(f"http://127.0.0.1:{port + 1}/").allowed is False)
        # Loopback aliases are not equivalent to the exact allowlisted host.
        check(browser.evaluate_url(f"http://127.1:{port}/").allowed is False)
        check(browser.evaluate_url(f"http://2130706433:{port}/").allowed is False)


def test_policy_dns_rebinding_with_controlled_resolver() -> None:
    def resolver(host, port, family, type_):
        if host == "rebind.test":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]
        if host == "public.test":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
        raise socket.gaierror("unknown host")

    rebound = browser.evaluate_url("http://rebind.test/", resolver=resolver)
    check(rebound.allowed is False, f"DNS rebinding must be denied: {rebound}")
    check("rebind" in rebound.reason.lower() or "private" in rebound.reason.lower(), rebound.reason)

    public = browser.evaluate_url("https://public.test/", resolver=resolver)
    check(public.allowed is True, f"public resolution must be allowed: {public}")


def test_policy_dns_failure_fails_closed() -> None:
    def resolver(host, port, family, type_):
        raise socket.gaierror("temporary failure")

    verdict = browser.evaluate_url("https://unresolvable.test/", resolver=resolver)
    check(verdict.allowed is False, "unresolvable destination must fail closed")
    check("fail-closed" in verdict.reason, verdict.reason)


def test_policy_rejects_embedded_credentials_and_non_http_schemes() -> None:
    check(browser.evaluate_url("http://user:pass@127.0.0.1:8768/").allowed is False)
    check(browser.evaluate_url("file:///C:/Windows/win.ini").allowed is False)
    check(browser.evaluate_url("ftp://example.com/").allowed is False)


def test_shared_redirect_validator_denies_private_target() -> None:
    allowed, reason = browser.validate_redirect_chain("http://example.com/", "http://10.0.0.1/", 1)
    check(allowed is False, reason)
    check("Redirect to disallowed URL" in reason, reason)
    allowed, reason = browser.validate_redirect_chain("http://example.com/", "http://example.com/next", 99)
    check(allowed is False and "Maximum redirect hops" in reason, reason)


# ---------------------------------------------------------------------------
# Browser runtime checks
# ---------------------------------------------------------------------------


def test_browser_open_blocks_unlisted_loopback_before_network(tools, isolated_runtime) -> None:
    sentinel = Sentinel()
    try:
        result = tools["browser_open"](sentinel.url("/secret"))
        check(result.startswith("ERROR:"), result)
        check(sentinel.hits_for("/secret") == [], f"forbidden sentinel was hit: {sentinel.hits}")
        audit = _read_audit(isolated_runtime)
        check("browser_blocked" in audit, audit)
    finally:
        sentinel.close()


@pytest.mark.parametrize(
    "url",
    [
        "http://0.0.0.0:8768/",
        "http://100.64.0.1:8768/",
        "http://127.0.0.1:1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://2130706433:8768/",
        "http://[::1]:8768/",
    ],
)
def test_browser_tool_blocks_private_literals(tools, url: str) -> None:
    result = tools["browser_open"](url)
    check(result.startswith("ERROR:"), f"{url} -> {result}")


def test_http_redirect_chain_302_307_to_forbidden_has_zero_hits(tools, isolated_runtime) -> None:
    allowed = Sentinel()
    forbidden = Sentinel()
    try:
        with _AllowOrigin(allowed.port):
            allowed.redirect("/chain/1", allowed.url("/chain/2"), status=302)
            allowed.redirect("/chain/2", forbidden.url("/forbidden"), status=307)
            forbidden.html("/forbidden", "<html><title>forbidden</title><body>forbidden</body></html>")

            result = tools["browser_open"](allowed.url("/chain/1"))

            check(result.startswith("ERROR: Redirect blocked"), result)
            check(forbidden.hits_for("/forbidden") == [], f"forbidden sentinel hits: {forbidden.hits}")
            check(len(allowed.hits_for("/chain/1")) >= 1, f"chain start hits: {allowed.hits}")
            check(len(allowed.hits_for("/chain/2")) >= 1, f"chain middle hits: {allowed.hits}")
            audit = _read_audit(isolated_runtime)
            check("browser_redirect_blocked" in audit, audit)
    finally:
        allowed.close()
        forbidden.close()


def test_http_redirect_chain_allowed_five_hops(tools) -> None:
    allowed = Sentinel()
    try:
        with _AllowOrigin(allowed.port):
            for hop in range(1, 5):
                allowed.redirect(f"/chain-ok/{hop}", allowed.url(f"/chain-ok/{hop + 1}"), status=302)
            allowed.html("/chain-ok/5", "<html><title>redirect-final</title><body>final</body></html>")

            result = tools["browser_open"](allowed.url("/chain-ok/1"))

            check(result.startswith("OK:"), result)
            check("title='redirect-final'" in result, result)
            check(allowed.url("/chain-ok/5") in result, result)
            check(len(allowed.hits_for("/chain-ok/5")) >= 1, f"final hits: {allowed.hits}")
    finally:
        allowed.close()


def test_http_redirect_loop_exceeded(tools) -> None:
    allowed = Sentinel()
    try:
        with _AllowOrigin(allowed.port):
            allowed.redirect("/loop/a", allowed.url("/loop/b"), status=302)
            allowed.redirect("/loop/b", allowed.url("/loop/a"), status=302)
            result = tools["browser_open"](allowed.url("/loop/a"))
            check(result.startswith("ERROR:"), result)
            check("Maximum redirect hops" in result, result)
    finally:
        allowed.close()


def test_popup_window_open_to_forbidden_has_zero_hits(tools, isolated_runtime) -> None:
    allowed = Sentinel()
    forbidden = Sentinel()
    try:
        with _AllowOrigin(allowed.port):
            allowed.html(
                "/opener",
                f"""<html><body>
                <button id="open-popup" onclick="window.open('{forbidden.url('/popup-target')}')">open</button>
                </body></html>""",
            )
            forbidden.html("/popup-target", "<html><title>forbidden-popup</title><body>forbidden</body></html>")

            check(tools["browser_open"](allowed.url("/opener")).startswith("OK:"), "opener must load")
            tools["browser_click"]("#open-popup")
            _settle(tools)

            check(forbidden.hits_for("/popup-target") == [], f"popup sentinel hits: {forbidden.hits}")
            audit = _read_audit(isolated_runtime)
            check("browser_request_blocked" in audit, audit)
            check("type=document" in audit, audit)
    finally:
        allowed.close()
        forbidden.close()


def test_popup_target_blank_to_forbidden_has_zero_hits(tools, isolated_runtime) -> None:
    allowed = Sentinel()
    forbidden = Sentinel()
    try:
        with _AllowOrigin(allowed.port):
            allowed.html(
                "/blank-opener",
                f"""<html><body>
                <a id="blank-link" href="{forbidden.url('/blank-target')}" target="_blank">open</a>
                </body></html>""",
            )
            forbidden.html("/blank-target", "<html><body>forbidden</body></html>")

            check(tools["browser_open"](allowed.url("/blank-opener")).startswith("OK:"), "opener must load")
            tools["browser_click"]("#blank-link")
            _settle(tools)

            check(forbidden.hits_for("/blank-target") == [], f"target=_blank sentinel hits: {forbidden.hits}")
            check("browser_request_blocked" in _read_audit(isolated_runtime))
    finally:
        allowed.close()
        forbidden.close()


def test_popup_to_allowed_origin_still_works(tools) -> None:
    allowed = Sentinel()
    try:
        with _AllowOrigin(allowed.port):
            allowed.html(
                "/allowed-opener",
                f"""<html><body>
                <button id="open-popup" onclick="window.open('{allowed.url('/popup-allowed')}')">open</button>
                </body></html>""",
            )
            allowed.html("/popup-allowed", "<html><title>allowed-popup</title><body>allowed</body></html>")

            check(tools["browser_open"](allowed.url("/allowed-opener")).startswith("OK:"), "opener must load")
            tools["browser_click"]("#open-popup")
            _settle(tools)

            check(len(allowed.hits_for("/popup-allowed")) >= 1, f"allowed popup hits: {allowed.hits}")
    finally:
        allowed.close()


def test_popup_redirect_to_forbidden_has_zero_hits(tools, isolated_runtime) -> None:
    allowed = Sentinel()
    forbidden = Sentinel()
    try:
        with _AllowOrigin(allowed.port):
            allowed.html(
                "/redirect-opener",
                f"""<html><body>
                <button id="open-popup" onclick="window.open('{allowed.url('/popup-redirect')}')">open</button>
                </body></html>""",
            )
            allowed.redirect("/popup-redirect", forbidden.url("/popup-final"), status=302)
            forbidden.html("/popup-final", "<html><body>forbidden</body></html>")

            check(tools["browser_open"](allowed.url("/redirect-opener")).startswith("OK:"), "opener must load")
            tools["browser_click"]("#open-popup")
            _settle(tools)

            check(forbidden.hits_for("/popup-final") == [], f"popup redirect sentinel hits: {forbidden.hits}")
            check(len(allowed.hits_for("/popup-redirect")) >= 1, f"popup redirect hits: {allowed.hits}")
            check("browser_redirect_blocked" in _read_audit(isolated_runtime))
    finally:
        allowed.close()
        forbidden.close()


def test_websocket_forbidden_no_handshake_no_messages(tools, isolated_runtime) -> None:
    allowed = Sentinel()
    ws = WSSentinel()
    try:
        with _AllowOrigin(allowed.port):
            allowed.html(
                "/ws-opener",
                f"""<html><body><div id="ws-status">PENDING</div><script>
                var ws = new WebSocket('ws://127.0.0.1:{ws.port}/');
                ws.onopen = function() {{ document.getElementById('ws-status').textContent = 'WS_OPENED'; ws.send('hello'); }};
                ws.onmessage = function(e) {{ document.getElementById('ws-status').textContent = 'WS_MESSAGE:' + e.data; }};
                ws.onerror = function() {{ document.getElementById('ws-status').textContent = 'WS_ERROR'; }};
                ws.onclose = function() {{ if (document.getElementById('ws-status').textContent === 'PENDING') document.getElementById('ws-status').textContent = 'WS_CLOSED'; }};
                </script></body></html>""",
            )

            check(tools["browser_open"](allowed.url("/ws-opener")).startswith("OK:"), "opener must load")
            found, body = _wait_body(tools, "WS_CLOSED", timeout=6.0)
            if not found:
                found, body = _wait_body(tools, "WS_ERROR", timeout=1.0)

            handshakes, messages, errors = ws.snapshot()
            check(handshakes == 0, f"forbidden WebSocket handshakes: {handshakes}")
            check(messages == [], f"forbidden WebSocket messages: {messages}")
            check(errors == [], f"unexpected server errors: {errors}")
            check(found, f"page did not observe a close/error: {body}")
            check("browser_websocket_blocked" in _read_audit(isolated_runtime))
    finally:
        allowed.close()
        ws.close()


def test_websocket_allowed_handshake_and_echo(tools, monkeypatch) -> None:
    allowed = Sentinel()
    ws = WSSentinel()
    try:
        with _AllowOrigin(allowed.port), _AllowOrigin(ws.port):
            allowed.html(
                "/ws-allowed",
                f"""<html><body><div id="ws-status">PENDING</div><script>
                var ws = new WebSocket('ws://127.0.0.1:{ws.port}/');
                ws.onopen = function() {{
                    document.getElementById('ws-status').textContent = 'WS_OPENED';
                    setTimeout(function() {{ ws.send('hello'); }}, 200);
                }};
                ws.onmessage = function(e) {{ document.getElementById('ws-status').textContent = 'WS_MESSAGE:' + e.data; }};
                ws.onerror = function() {{ document.getElementById('ws-status').textContent = 'WS_ERROR'; }};
                </script></body></html>""",
            )

            calls = {"websocket": 0}
            original = browser.authorize_websocket

            def spy(url, **kwargs):
                calls["websocket"] += 1
                return original(url, **kwargs)

            monkeypatch.setattr(browser, "authorize_websocket", spy)

            check(tools["browser_open"](allowed.url("/ws-allowed")).startswith("OK:"), "opener must load")
            found, body = _wait_body(tools, "WS_MESSAGE:echo:hello", timeout=8.0)

            handshakes, messages, errors = ws.snapshot()
            check(calls["websocket"] >= 1, "production WebSocket authorization hook was not called")
            check(handshakes == 1, f"allowed WebSocket handshakes: {handshakes}")
            check(messages == ["hello"], f"allowed WebSocket messages: {messages}")
            check(errors == [], f"unexpected server errors: {errors}")
            check(found, f"echo was not delivered to the page: {body}")
    finally:
        allowed.close()
        ws.close()


def test_javascript_navigation_to_forbidden_has_zero_hits(tools, isolated_runtime) -> None:
    allowed = Sentinel()
    forbidden = Sentinel()
    try:
        with _AllowOrigin(allowed.port):
            allowed.html(
                "/jsnav",
                f"""<html><body>js nav<script>
                setTimeout(function() {{ window.location.href = '{forbidden.url('/jsnav-target')}'; }}, 100);
                </script></body></html>""",
            )
            forbidden.html("/jsnav-target", "<html><body>forbidden</body></html>")

            check(tools["browser_open"](allowed.url("/jsnav")).startswith("OK:"), "opener must load")
            _settle(tools, 2.0)

            check(forbidden.hits_for("/jsnav-target") == [], f"JS navigation sentinel hits: {forbidden.hits}")
            check("browser_request_blocked" in _read_audit(isolated_runtime))
    finally:
        allowed.close()
        forbidden.close()


def test_iframe_to_forbidden_has_zero_hits(tools, isolated_runtime) -> None:
    allowed = Sentinel()
    forbidden = Sentinel()
    try:
        with _AllowOrigin(allowed.port):
            allowed.html(
                "/iframe-opener",
                f"""<html><body><iframe src="{forbidden.url('/iframe-target')}"></iframe></body></html>""",
            )
            forbidden.html("/iframe-target", "<html><body>forbidden</body></html>")

            check(tools["browser_open"](allowed.url("/iframe-opener")).startswith("OK:"), "opener must load")
            _settle(tools, 1.5)

            check(forbidden.hits_for("/iframe-target") == [], f"iframe sentinel hits: {forbidden.hits}")
            check("browser_request_blocked" in _read_audit(isolated_runtime))
    finally:
        allowed.close()
        forbidden.close()


def test_subresource_to_forbidden_has_zero_hits(tools) -> None:
    allowed = Sentinel()
    forbidden = Sentinel()
    try:
        with _AllowOrigin(allowed.port):
            allowed.html(
                "/subresource-opener",
                f"""<html><body>
                <img src="{forbidden.url('/pixel.png')}">
                <script src="{forbidden.url('/evil.js')}"></script>
                </body></html>""",
            )

            check(tools["browser_open"](allowed.url("/subresource-opener")).startswith("OK:"), "opener must load")
            _settle(tools, 1.5)

            check(forbidden.hits_for("/pixel.png") == [], f"image sentinel hits: {forbidden.hits}")
            check(forbidden.hits_for("/evil.js") == [], f"script sentinel hits: {forbidden.hits}")
    finally:
        allowed.close()
        forbidden.close()


def test_audit_log_redacts_credentials(tools, isolated_runtime) -> None:
    allowed = Sentinel()
    try:
        with _AllowOrigin(allowed.port):
            result = tools["browser_open"](f"http://user:secretpw@{allowed.url('/').split('://', 1)[1]}")
            check(result.startswith("ERROR:"), result)
            check(allowed.hits_for("/") == [], f"credential URL must not be fetched: {allowed.hits}")

            result = tools["browser_open"](allowed.url("/ok?api_key=topsecret&normal=value"))
            check(result.startswith("OK:"), result)
            check(len(allowed.hits_for("/ok")) >= 1, f"query request hits: {allowed.hits}")

            audit = _read_audit(isolated_runtime)
            check("secretpw" not in audit, "userinfo password leaked into audit log")
            check("topsecret" not in audit, "query token leaked into audit log")
            check("REDACTED" in audit, f"redaction marker missing: {audit}")
    finally:
        allowed.close()


def test_auth_required_allowlist_uses_admin_token_file(tools, tmp_path) -> None:
    allowed = Sentinel()
    try:
        with _AllowOrigin(allowed.port, requires_auth=True):
            result = tools["browser_open"](allowed.url("/admin"))
            check("Authentication required" in result, result)
            check(allowed.hits_for("/admin") == [], f"auth-gated sentinel was hit: {allowed.hits}")

            (Path(browser.BASE_DIR) / "admin-token.txt").write_text("fake-admin-token-for-test", encoding="utf-8")
            result = tools["browser_open"](allowed.url("/admin"))
            check(result.startswith("OK:"), result)
            check(len(allowed.hits_for("/admin")) >= 1, f"authorized request hits: {allowed.hits}")
    finally:
        allowed.close()


def test_production_browser_open_uses_shared_policy(tools, monkeypatch) -> None:
    allowed = Sentinel()
    try:
        with _AllowOrigin(allowed.port):
            calls = {"evaluate": 0}
            original = browser.evaluate_url

            def spy(url, **kwargs):
                calls["evaluate"] += 1
                return original(url, **kwargs)

            monkeypatch.setattr(browser, "evaluate_url", spy)
            result = tools["browser_open"](allowed.url("/policy-spy"))
            check(result.startswith("OK:"), result)
            check(calls["evaluate"] > 0, "production browser_open did not call the shared evaluate_url")
    finally:
        allowed.close()
