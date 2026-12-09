#!/usr/bin/env python3
"""Isolated regression suite for Milestone M1 — Tailscale Port Isolation (INC-001).

Uses strictly fixture JSON payloads and injected mock CLI runners. Never invokes
a live `tailscale` binary or mutates live system Tailscale configuration.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import admin
import config as cfg
import tailscale_manager as tsm
import watchdog

_RESULTS: list[bool] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    _RESULTS.append(bool(cond))
    tag = "PASS" if cond else "FAIL"
    suffix = f" ({detail})" if detail else ""
    print(f"[{tag}] {name}{suffix}")


class MockTailscaleRunner:
    """In-memory mock for Tailscale CLI commands (`serve/funnel status --json`, apply, off)."""

    def __init__(self, serve_json: dict | None = None, dns_name: str = "pc.tailnet.ts.net.") -> None:
        self.serve_json = copy.deepcopy(serve_json or {"Web": {}, "AllowFunnel": {}})
        self.dns_name = dns_name
        self.calls: list[list[str]] = []
        self.mutating_calls: list[list[str]] = []

    def __call__(self, cmd: list[str], **_kwargs) -> SimpleNamespace:
        self.calls.append(list(cmd))
        # cmd looks like [ts_bin, subcommand, ...]
        args = cmd[1:]
        if args == ["serve", "status", "--json"] or args == ["funnel", "status", "--json"]:
            return SimpleNamespace(returncode=0, stdout=json.dumps(self.serve_json), stderr="")
        if args == ["status", "--json"]:
            payload = {"BackendState": "Running", "Self": {"DNSName": self.dns_name}}
            return SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr="")

        self.mutating_calls.append(list(cmd))
        sub = args[0] if args else ""
        if sub in ("serve", "funnel"):
            https_port = 443
            off_mode = "off" in args
            target = ""
            for a in args[1:]:
                if a.startswith("--https="):
                    https_port = int(a.split("=", 1)[1])
                elif a not in ("--bg", "off"):
                    target = a
            key = f"{self.dns_name.rstrip('.')}:{https_port}"
            if off_mode:
                if sub == "funnel":
                    self.serve_json.setdefault("AllowFunnel", {}).pop(key, None)
                else:
                    self.serve_json.setdefault("Web", {}).pop(key, None)
                    self.serve_json.setdefault("AllowFunnel", {}).pop(key, None)
                return SimpleNamespace(returncode=0, stdout="", stderr="")

            # Apply `--bg --https=<port> <target>`
            if target and "://" not in target:
                target = f"http://{target}"
            self.serve_json.setdefault("Web", {})[key] = {
                "Handlers": {"/": {"Proxy": target}}
            }
            self.serve_json.setdefault("AllowFunnel", {})[key] = (sub == "funnel")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        return SimpleNamespace(returncode=1, stdout="", stderr=f"unexpected cmd: {cmd}")


def _fixture_opencode_on_443(is_funnel: bool = True) -> dict:
    return {
        "Web": {
            "pc.tailnet.ts.net:443": {
                "Handlers": {"/": {"Proxy": "http://127.0.0.1:4096"}}
            }
        },
        "AllowFunnel": {
            "pc.tailnet.ts.net:443": is_funnel
        },
    }


def main() -> int:
    print("=" * 64)
    print("TAILSCALE PORT ISOLATION REGRESSION SUITE (M1 / INC-001)")
    print("=" * 64)

    # 1. Existing OpenCode mapping on port 443 remains untouched
    runner = MockTailscaleRunner(_fixture_opencode_on_443(is_funnel=True))
    res = tsm.safe_apply_tunnel(
        "tailscale",
        https_port=443,
        target_port=8767,
        expose="public",
        force_overwrite=False,
        runner=runner,
    )
    check("AC1: OpenCode on 443 triggers safe abort", (not res["ok"]) and res["action"] == "aborted_conflict", str(res.get("action")))
    check("AC1: Zero mutating Tailscale commands emitted", runner.mutating_calls == [], str(runner.mutating_calls))
    check("AC1: Suggests free ports [8443, 10000]", res.get("available_ports") == [8443, 10000], str(res.get("available_ports")))
    check("AC1: OpenCode mapping still intact on 443", runner.serve_json["Web"]["pc.tailnet.ts.net:443"]["Handlers"]["/"]["Proxy"] == "http://127.0.0.1:4096")

    # 2. Existing private Serve mapping is never converted into public Funnel
    priv_runner = MockTailscaleRunner(_fixture_opencode_on_443(is_funnel=False))
    res_priv = tsm.safe_apply_tunnel(
        "tailscale",
        https_port=443,
        target_port=8767,
        expose="public",
        force_overwrite=True,  # even with force_overwrite=True, foreign private Serve is protected!
        runner=priv_runner,
    )
    check(
        "AC2: Foreign private Serve on 443 protected even with force_overwrite=True",
        (not res_priv["ok"]) and res_priv["action"] == "aborted_private_serve_protected",
        str(res_priv.get("action")),
    )
    check("AC2: No mutation against private Serve mapping", priv_runner.mutating_calls == [])

    # Own private Serve is also NOT escalated to Funnel without force_overwrite=True
    own_priv = MockTailscaleRunner({
        "Web": {"pc.tailnet.ts.net:8443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8767"}}}},
        "AllowFunnel": {"pc.tailnet.ts.net:8443": False},
    })
    res_own_priv = tsm.safe_apply_tunnel(
        "tailscale", https_port=8443, target_port=8767, expose="public", force_overwrite=False, runner=own_priv
    )
    check("AC2b: Own private Serve not escalated without force_overwrite", (not res_own_priv["ok"]) and own_priv.mutating_calls == [])

    # 3. Free 8443 configures with exact flags and formats public-url accurately
    res_8443 = tsm.safe_apply_tunnel(
        "tailscale",
        https_port=8443,
        target_port=8767,
        expose="public",
        force_overwrite=False,
        runner=runner,
    )
    expected_cmd = ["tailscale", "funnel", "--bg", "--https=8443", "127.0.0.1:8767"]
    check("AC3: Free 8443 applied cleanly", res_8443["ok"] and res_8443["action"] == "applied")
    check("AC3: Exact --https=8443 127.0.0.1:8767 command used", expected_cmd in runner.mutating_calls, str(runner.mutating_calls))
    check("AC3: Public URL includes :8443", res_8443.get("public_url") == "https://pc.tailnet.ts.net:8443", str(res_8443.get("public_url")))
    check("AC3: OpenCode on 443 still untouched alongside agent 8443", "http://127.0.0.1:4096" in json.dumps(runner.serve_json))
    check("AC3: is_agent_tunnel_configured verifies exact port/target", tsm.is_agent_tunnel_configured("tailscale", https_port=8443, target_port=8767, expose="public", runner=runner))
    check("AC3: is_agent_tunnel_configured rejects port 443 owned by OpenCode", not tsm.is_agent_tunnel_configured("tailscale", https_port=443, target_port=8767, expose="public", runner=runner))

    # 4. Conflicting 8443 aborts safely without modifying existing service
    conflict_8443 = MockTailscaleRunner({
        "Web": {
            "pc.tailnet.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:4096"}}},
            "pc.tailnet.ts.net:8443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:5050"}}},
        },
        "AllowFunnel": {"pc.tailnet.ts.net:443": True, "pc.tailnet.ts.net:8443": True},
    })
    res_c8443 = tsm.safe_apply_tunnel("tailscale", https_port=8443, target_port=8767, expose="public", force_overwrite=False, runner=conflict_8443)
    check("AC4: Conflicting 8443 triggers safe abort", (not res_c8443["ok"]) and res_c8443["action"] == "aborted_conflict")
    check("AC4: Suggests only free port [10000]", res_c8443.get("available_ports") == [10000], str(res_c8443.get("available_ports")))
    check("AC4: Zero mutations on conflicting 8443", conflict_8443.mutating_calls == [])

    # 5. All permitted ports (443, 8443, 10000) occupied -> safe failure
    full_runner = MockTailscaleRunner({
        "Web": {
            "pc.tailnet.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:4096"}}},
            "pc.tailnet.ts.net:8443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:5050"}}},
            "pc.tailnet.ts.net:10000": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:9000"}}},
        },
        "AllowFunnel": {"pc.tailnet.ts.net:443": True, "pc.tailnet.ts.net:8443": True, "pc.tailnet.ts.net:10000": True},
    })
    res_full = tsm.safe_apply_tunnel("tailscale", https_port=10000, target_port=8767, expose="public", force_overwrite=False, runner=full_runner)
    check("AC5: All permitted ports occupied fails safely", (not res_full["ok"]) and res_full["status"]["all_ports_occupied"] is True)
    check("AC5: No available ports left", res_full.get("available_ports") == [] and full_runner.mutating_calls == [])

    # 6. Agent restart (idempotent check + watchdog integration) preserves unrelated mappings
    before_muts = len(runner.mutating_calls)
    res_restart = tsm.safe_apply_tunnel("tailscale", https_port=8443, target_port=8767, expose="public", force_overwrite=False, runner=runner)
    check("AC6: Restart finds owned_match -> already_configured", res_restart["ok"] and res_restart["action"] == "already_configured")
    check("AC6: Zero redundant CLI mutations on restart", len(runner.mutating_calls) == before_muts)

    with patch.object(watchdog, "_tailscale_bin", return_value="tailscale"), \
         patch("tailscale_manager.subprocess.run", side_effect=runner):
        ok_wd = watchdog.tailscale_funnel_configured(expose="public", https_port=8443, target_port=8767)
        check("AC6b: watchdog.tailscale_funnel_configured checks exact port/target", ok_wd is True)
        bad_wd = watchdog.tailscale_funnel_configured(expose="public", https_port=443, target_port=8767)
        check("AC6b: watchdog rejects OpenCode 443 as agent tunnel", bad_wd is False)
        watchdog.spawn_tunnel("tailscale", 8767, 8767, expose="public", https_port=443, force_overwrite=False)
        check("AC6c: watchdog.spawn_tunnel aborts safely on 443 conflict without mutating", len(runner.mutating_calls) == before_muts)

    # 7. Safe teardown removes ONLY agent-owned mappings and never emits reset
    td_foreign = tsm.safe_teardown_tunnel("tailscale", https_port=443, target_port=8767, runner=runner)
    check("AC7: Teardown on 443 skips foreign OpenCode mapping", td_foreign["ok"] and td_foreign["action"] == "skipped_not_owned")
    check("AC7: OpenCode 443 remains intact after teardown attempt", "pc.tailnet.ts.net:443" in runner.serve_json["Web"])

    td_own = tsm.safe_teardown_tunnel("tailscale", https_port=8443, target_port=8767, runner=runner)
    check("AC7: Teardown on 8443 removes agent-owned mapping", td_own["ok"] and td_own["action"] == "torn_down")
    check("AC7: Agent 8443 removed cleanly", "pc.tailnet.ts.net:8443" not in runner.serve_json["Web"])
    check("AC7: OpenCode 443 still intact after agent 8443 teardown", "pc.tailnet.ts.net:443" in runner.serve_json["Web"])
    check(
        "AC7: Zero `reset` commands ever issued",
        not any("reset" in cmd for cmd in runner.calls + runner.mutating_calls),
    )

    # 8. URL formatting & config validation
    check("URL: port 443 omits :443", tsm.format_public_url("pc.tailnet.ts.net.", 443) == "https://pc.tailnet.ts.net")
    check("URL: port 8443 includes :8443", tsm.format_public_url("pc.tailnet.ts.net:8443", 8443) == "https://pc.tailnet.ts.net:8443")
    check("URL: port 10000 includes :10000", tsm.format_public_url("pc.tailnet.ts.net", 10000) == "https://pc.tailnet.ts.net:10000")

    base_cfg = copy.deepcopy(cfg.DEFAULT_CONFIG)
    check("CFG: default https_port == 443", base_cfg["tunnel"]["https_port"] == 443)
    check("CFG: default force_overwrite == False", base_cfg["tunnel"]["force_overwrite"] is False)
    for valid_p in (443, 8443, 10000):
        c_test = copy.deepcopy(base_cfg)
        c_test["tunnel"]["https_port"] = valid_p
        validated = cfg._validate(c_test)
        check(f"CFG: accepts valid https_port={valid_p}", validated["tunnel"]["https_port"] == valid_p)

    for bad_p in (9999, 80, True):
        c_bad = copy.deepcopy(base_cfg)
        c_bad["tunnel"]["https_port"] = bad_p
        raised = False
        try:
            cfg._validate(c_bad)
        except ValueError:
            raised = True
        check(f"CFG: rejects invalid https_port={bad_p!r}", raised)

    # 9. Admin integration & routes
    check("ADMIN: RESTART_REQUIRED_PATHS contains tunnel.https_port", "tunnel.https_port" in admin.RESTART_REQUIRED_PATHS)
    check("ADMIN: RESTART_REQUIRED_PATHS contains tunnel.force_overwrite", "tunnel.force_overwrite" in admin.RESTART_REQUIRED_PATHS)
    app = admin.build_app()
    inner_app = getattr(app, "app", app)
    route_paths = {getattr(r, "path", "") for r in getattr(inner_app, "routes", [])}
    check("ADMIN: /api/tunnel/status route registered", "/api/tunnel/status" in route_paths, str(sorted(p for p in route_paths if "tunnel" in p)))

    print()
    passed = sum(_RESULTS)
    total = len(_RESULTS)
    print(f"TOTAL: {passed}/{total} passed")
    return 0 if all(_RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
