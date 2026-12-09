r"""Verification suite for Fase 2 Security & Control guardrails (F-201 .. F-209).

Default mode (100% isolated in-process sandbox — ZERO live runtime changes):
    .\.venv\Scripts\python.exe -u tests/test_guardrails.py

Optional live mode (WARNING: mutates live config, TOTP, and undo):
    .\.venv\Scripts\python.exe -u tests/test_guardrails.py --live-mutate
"""

from __future__ import annotations

import asyncio
import copy
import http.cookiejar
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import config as cfg
import security
import server as mcp_server
from mcp.server.fastmcp.exceptions import ToolError
from tests._isolated_harness import (
    extract_tool_text,
    isolated_agent_sandbox,
    snapshot_production_state,
    verify_zero_production_delta,
)

ADMIN_BASE = "http://127.0.0.1:8768"
MCP_BASE = "http://127.0.0.1:8767"


async def isolated_main() -> int:
    prod_before = snapshot_production_state(BASE_DIR)
    failures: list[str] = []

    def check(label: str, cond: bool, detail: str = ""):
        print(f"  {'PASS' if cond else 'FAIL'}  {label:40s} {detail}")
        if not cond:
            failures.append(f"{label}: {detail}")

    with isolated_agent_sandbox(prefix=".gpa_guardrails_iso_") as env:
        rt = env["runtime"]
        ws = env["workspace"]
        test_file = ws / "_guardrail_iso.txt"

        async def call_mcp(name: str, args: dict) -> tuple[bool, str]:
            try:
                res = await mcp_server.mcp.call_tool(name, args)
                return False, extract_tool_text(res)
            except ToolError as exc:
                return True, str(exc)

        # 1. F-209 Hard-protected secret files
        err1, txt1 = await call_mcp("read_file", {"path": str(rt / "secret-token.txt")})
        err2, txt2 = await call_mcp("read_file", {"path": str(rt / "admin-token.txt")})
        check("F-209 block secret-token.txt", err1, txt1[:70])
        check("F-209 block admin-token.txt", err2, txt2[:70])

        # 2. F-202 Path denylist (.git, System32) & allowlist
        err_git, txt_git = await call_mcp("read_file", {"path": str(ws / ".git" / "HEAD")})
        err_sys, txt_sys = await call_mcp("delete_path", {"path": r"C:\Windows\System32\drivers\etc\hosts"})
        check("F-202 block .git path", err_git, txt_git[:70])
        check("F-202 block System32 path", err_sys, txt_sys[:70])

        # 3. F-203 Command regex denylist & secret redaction
        err_cmd, txt_cmd = await call_mcp("run_command", {"command": "diskpart"})
        check("F-203 block denylisted command", err_cmd and "denylist" in txt_cmd.lower(), txt_cmd[:70])
        redacted = security.sanitize_output(f"leaked={env['fake_mcp_token']}")
        check("F-203 secret redaction", env["fake_mcp_token"] not in redacted and "[REDACTED]" in redacted)

        # 4. F-201 Dynamic deny hides tool from list_tools & blocks call_tool
        orig_cfg = copy.deepcopy(cfg.load(force=True))
        c_deny = copy.deepcopy(orig_cfg)
        c_deny["security"]["tool_policy"]["kill_process"] = "deny"
        cfg.save(c_deny)
        listed = {t.name for t in await mcp_server.mcp.list_tools()}
        err_deny, _ = await call_mcp("kill_process", {"pid": 999999})
        check("F-201 deny hides & blocks tool", "kill_process" not in listed and err_deny)
        cfg.save(orig_cfg)

        # 5. F-206 Undo snapshot + restore
        test_file.write_text("original-before-undo", encoding="utf-8")
        err_wr, _ = await call_mcp("write_file", {"path": str(test_file), "content": "new-overwritten"})
        snaps = [s for s in security.list_undo() if Path(s["original_path"]) == test_file.resolve()]
        ok_rest, _ = security.restore_undo(snaps[0]["id"]) if snaps else (False, "no snapshot")
        check(
            "F-206 undo snapshot & restore",
            not err_wr and bool(snaps) and ok_rest and test_file.read_text(encoding="utf-8") == "original-before-undo",
        )

        # 6. F-205 Sliding-window rate limiter
        security.reset_rate_limiter()
        c_rl = copy.deepcopy(orig_cfg)
        c_rl["security"]["rate_limit"] = {"per_minute": 2, "per_hour": 100, "per_day": 1000}
        cfg.save(c_rl)
        r1, _ = security.check_rate_limit("read_file")
        r2, _ = security.check_rate_limit("read_file")
        r3, msg3 = security.check_rate_limit("read_file")
        check("F-205 sliding-window rate limit", r1 and r2 and (not r3), msg3[:70])
        cfg.save(orig_cfg)
        security.reset_rate_limiter()

        # 7. F-207 TOTP setup/verify/clear in isolated runtime
        sec_b32 = security.totp_generate_secret()
        security.save_totp_secret(sec_b32)
        loaded_sec = security.load_totp_secret()
        code_ok = security.totp_code(loaded_sec)
        check(
            "F-207 TOTP verify & clear",
            loaded_sec == sec_b32 and security.totp_verify(loaded_sec, code_ok) and not security.totp_verify(loaded_sec, "000000"),
        )
        security.clear_totp_secret()
        check("F-207 TOTP cleared cleanly", security.load_totp_secret() == "")

    ok_delta, diffs = verify_zero_production_delta(BASE_DIR, prod_before)
    check("Zero production runtime delta", ok_delta, str(diffs))
    print(f"\n===GUARDRAILS ISOLATED SUMMARY: Failures={len(failures)}===")
    return 1 if failures else 0


class AdminClient:
    def __init__(self, token: str):
        self.token = token
        self.cj = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cj))
        self.csrf = ""

    def req(self, method: str, path: str, body=None, *, use_csrf: bool = True):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if use_csrf and method != "GET" and self.csrf:
            headers["X-CSRF-Token"] = self.csrf
        r = urllib.request.Request(ADMIN_BASE + path, data=data, headers=headers, method=method)
        try:
            with self.opener.open(r, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, {"raw": raw}

    def login(self, totp_code: str = ""):
        code, data = self.req("POST", "/api/login", {"token": self.token, "totp_code": totp_code}, use_csrf=False)
        if code == 200:
            self.csrf = data.get("csrf_token", "")
        return code, data


async def live_main() -> int:
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    mcp_token = (BASE_DIR / "secret-token.txt").read_text(encoding="utf-8-sig").strip()
    admin_token = (BASE_DIR / "admin-token.txt").read_text(encoding="utf-8-sig").strip()
    orig_cfg = copy.deepcopy(cfg.load(force=True))
    test_file = BASE_DIR / "logs" / "_guardrail_test.txt"

    admin = AdminClient(admin_token)
    code, _ = admin.login()
    assert code == 200, f"Admin login failed: {code}"

    mcp_url = f"{MCP_BASE}/{mcp_token}/mcp"
    failures: list[str] = []

    def check(label: str, cond: bool, detail: str = ""):
        print(f"  {'PASS' if cond else 'FAIL'}  {label:38s} {detail}")
        if not cond:
            failures.append(f"{label}: {detail}")

    try:
        async with streamablehttp_client(mcp_url) as (read, write, _):
            async with ClientSession(read, write) as session:
                await session.initialize()

                async def call(name: str, args: dict):
                    res = await session.call_tool(name, args)
                    txt = " | ".join(c.text for c in res.content if getattr(c, "type", "") == "text")
                    return res.isError, txt

                err1, txt1 = await call("read_file", {"path": str(BASE_DIR / "secret-token.txt")})
                check("F-209 block secret-token.txt", err1 and "protected" in txt1.lower(), txt1[:80])
                err_cmd, txt_cmd = await call("run_command", {"command": "diskpart /?"})
                check("F-203 block denylisted command", err_cmd and "denylist" in txt_cmd.lower(), txt_cmd[:80])
    finally:
        cfg.save(orig_cfg)
        security.clear_totp_secret()
        test_file.unlink(missing_ok=True)

    return 1 if failures else 0


if __name__ == "__main__":
    if "--live-mutate" in sys.argv[1:]:
        sys.exit(asyncio.run(live_main()))
    sys.exit(asyncio.run(isolated_main()))
