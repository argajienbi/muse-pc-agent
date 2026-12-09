r"""Verify that MCP endpoint authentication enforces shared secrets correctly.

Default mode (100% isolated in-process ASGI test — ZERO live server calls):
    .\.venv\Scripts\python.exe -u tests/test_auth.py

Optional live mode (read-only against a running server):
    .\.venv\Scripts\python.exe -u tests/test_auth.py --live http://127.0.0.1:8767 <token>
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import server as mcp_server
from tests._isolated_harness import ROOT as HARNESS_ROOT, snapshot_production_state, verify_zero_production_delta


async def _asgi_request(app, path: str, headers: dict[str, str] | None = None, query_string: str = "") -> int:
    status_holder: dict[str, int] = {"status": 500}
    raw_headers = [(k.lower().encode("ascii"), v.encode("ascii")) for k, v in (headers or {}).items()]
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": query_string.encode("ascii"),
        "headers": raw_headers,
        "client": ("127.0.0.1", 50000),
        "server": ("127.0.0.1", 8767),
    }

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        if message["type"] == "http.response.start":
            status_holder["status"] = int(message["status"])

    await app(scope, receive, send)
    return status_holder["status"]


async def isolated_main() -> int:
    prod_before = snapshot_production_state(HARNESS_ROOT)
    fake_tok = "gpa_auth_iso_tok_1234567890"
    seen_paths: list[str] = []

    async def _ok_app(scope, receive, send):
        seen_paths.append(scope.get("path", ""))
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.end", "body": json.dumps({"ok": True}).encode("utf-8")})

    mw = mcp_server.BearerTokenMiddleware(_ok_app, fake_tok)
    cases = [
        ("no token", "/mcp", "", None, 401),
        ("wrong token", "/mcp", "token=wrong-token-value", None, 401),
        ("token in PATH", f"/{fake_tok}/mcp", "", None, 200),
        ("token in QUERY", "/mcp", f"token={fake_tok}", None, 200),
        ("token in HEADER", "/mcp", "", {"Authorization": f"Bearer {fake_tok}"}, 200),
        ("token in X-API-Key", "/mcp", "", {"X-API-Key": fake_tok}, 200),
    ]

    print("=== AUTH ISOLATED SUMMARY ===")
    failures = 0
    for label, path, qs, hdrs, expected in cases:
        status = await _asgi_request(mw, path, headers=hdrs, query_string=qs)
        ok = status == expected
        if not ok:
            failures += 1
        print(f"  {'PASS' if ok else 'FAIL'}  {label:18s} -> status={status} (expected={expected})")

    stripped_ok = "/mcp" in seen_paths and f"/{fake_tok}/mcp" not in seen_paths
    if not stripped_ok:
        failures += 1
    print(f"  {'PASS' if stripped_ok else 'FAIL'}  {'path token strip':18s} -> paths={seen_paths}")

    ok_delta, diffs = verify_zero_production_delta(HARNESS_ROOT, prod_before)
    if not ok_delta:
        failures += 1
    print(f"  {'PASS' if ok_delta else 'FAIL'}  {'zero prod delta':18s} -> diffs={diffs}")
    print(f"Failures: {failures}")
    print("=============")
    return 1 if failures else 0


async def live_main(base: str, token: str) -> int:
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    async def probe(url: str, headers: dict | None = None) -> tuple[bool, str]:
        try:
            async with streamablehttp_client(url, headers=headers) as (read, write, _):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    tools = await session.list_tools()
                    return True, f"{len(tools.tools)} tools"
        except Exception as exc:
            return False, type(exc).__name__ + ": " + str(exc)[:110]

    base = base.rstrip("/")
    cases = [
        ("no token", f"{base}/mcp", None, False),
        ("wrong token", f"{base}/mcp?token=wrong-token-value", None, False),
        ("token in PATH", f"{base}/{token}/mcp", None, True),
        ("token in QUERY", f"{base}/mcp?token={token}", None, True),
        ("token in HEADER", f"{base}/mcp", {"Authorization": f"Bearer {token}"}, True),
    ]

    print("===SUMMARY===")
    failures = 0
    for label, url, headers, should_pass in cases:
        ok, detail = await probe(url, headers)
        verdict = "PASS" if ok == should_pass else "FAIL"
        if ok != should_pass:
            failures += 1
        print(f"  {verdict}  {label:16s} -> {'accepted' if ok else 'rejected'}  ({detail})")

    print(f"Failures: {failures}")
    print("=============")
    return 1 if failures else 0


if __name__ == "__main__":
    if "--live" in sys.argv[1:]:
        args = [a for a in sys.argv[1:] if a != "--live"]
        if len(args) < 2:
            raise SystemExit("Usage: python tests/test_auth.py --live <base_url> <token>")
        sys.exit(asyncio.run(live_main(args[0], args[1])))
    sys.exit(asyncio.run(isolated_main()))
