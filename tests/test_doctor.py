r"""Isolated regression suite for M5 — Self-Diagnostic Mode (--doctor / -Doctor, T-018..T-019).

Covers:
  D1 - Healthy 6-category report (System, Processes, Networking, Security, GUI, Endpoints)
  D2 - Strictly read-only guarantee (zero file creation/mutation across corrupt config, stale jobs, missing logs/)
  D3 - Secret non-disclosure guarantee (tokens scrubbed even if probes/files contain raw secrets)
  D4 - Accurate FAIL/WARN detection (corrupt config, Tailscale port 443 conflict, stale heartbeat/jobs, open unauth, headless GUI, bad mcp)
  D5 - Startup script integration (start.ps1 -Doctor / start.sh --doctor + LF check) & CLI JSON smoke test

Run safely isolated:
    .\.venv\Scripts\python.exe -u tests/test_doctor.py
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import config as cfg
import doctor

FAILS = 0


def check(label: str, cond: bool, detail: str = "") -> None:
    global FAILS
    mark = "PASS" if cond else "FAIL"
    print(f"[{mark}] {label}" + (f" ({detail})" if detail else ""))
    if not cond:
        FAILS += 1


def _snapshot_tree(root_dir: Path) -> dict[str, tuple[int, str]]:
    snap: dict[str, tuple[int, str]] = {}
    if not root_dir.exists():
        return snap
    for p in sorted(root_dir.rglob("*")):
        rel = p.relative_to(root_dir).as_posix()
        if p.is_dir():
            snap[f"D:{rel}"] = (0, "dir")
        elif p.is_file():
            try:
                data = p.read_bytes()
                snap[f"F:{rel}"] = (len(data), hashlib.sha256(data).hexdigest())
            except OSError:
                pass
    return snap


def _snapshot_prod() -> dict[str, Any]:
    state: dict[str, Any] = {}
    for pattern in ["config.json", "memory.md", "prompts.json", "undo/index.json", "logs/actions.log", "logs/runtime.json"]:
        p = ROOT / pattern
        if p.exists():
            try:
                data = p.read_bytes()
                state[pattern] = (len(data), hashlib.sha256(data).hexdigest())
            except OSError:
                pass
    return state


def run_doctor_tests() -> int:
    global FAILS
    prod_before = _snapshot_prod()

    with tempfile.TemporaryDirectory(prefix=".gpa_m5_doctor_", dir=Path.home()) as td:
        tdp = Path(td)

        # === D1: Healthy 6-category scenario ===
        print("\n=== D1: Healthy 6-Category Diagnostic Report ===")
        sb1 = tdp / "healthy"
        (sb1 / "logs").mkdir(parents=True, exist_ok=True)
        (sb1 / ".venv" / ("Scripts" if os.name == "nt" else "bin")).mkdir(parents=True, exist_ok=True)
        py_venv = sb1 / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        py_venv.write_text("", encoding="utf-8")
        (sb1 / "VERSION").write_text("1.5.0-rc1\n", encoding="utf-8")

        fake_mcp_tok = "gpa_m5_secret_mcp_tok_1234567890"
        fake_adm_tok = "gpa_m5_secret_adm_tok_0987654321"
        fake_totp = "JBSWY3DPEHPK3PXP"
        (sb1 / "secret-token.txt").write_text(fake_mcp_tok + "\n", encoding="utf-8")
        (sb1 / "admin-token.txt").write_text(fake_adm_tok + "\n", encoding="utf-8")
        (sb1 / "admin-totp.txt").write_text(fake_totp + "\n", encoding="utf-8")
        (sb1 / "public-url.txt").write_text(f"https://node.example.ts.net:8443/{fake_mcp_tok}/mcp\n", encoding="utf-8")

        c1 = copy.deepcopy(cfg.DEFAULT_CONFIG)
        c1["tunnel"]["https_port"] = 8443
        (sb1 / "config.json").write_text(json.dumps(c1, indent=2) + "\n", encoding="utf-8")

        now_ts = datetime.now()
        (sb1 / "logs" / "heartbeat.json").write_text(
            json.dumps({"alive": True, "timestamp": now_ts.isoformat(timespec="seconds"), "server_pid": 1002, "admin_pid": 1003}),
            encoding="utf-8",
        )
        (sb1 / "logs" / "state.json").write_text(
            json.dumps({"watchdog_pid": 1001, "server_pid": 1002, "admin_pid": 1003}),
            encoding="utf-8",
        )
        (sb1 / "logs" / "jobs.json").write_text(
            json.dumps([{"id": "job_1", "status": "succeeded", "pid": 999999}]),
            encoding="utf-8",
        )

        def _healthy_http(url: str) -> dict[str, Any]:
            if url.endswith("/health"):
                return {"ok": True, "status": 200, "body": '{"status":"ok"}', "error": ""}
            if url.endswith("/mcp") or url.endswith("/api/status"):
                return {"ok": False, "status": 401, "body": "unauthorized", "error": "HTTP 401"}
            return {"ok": False, "status": 404, "body": "", "error": "HTTP 404"}

        healthy_report = doctor.run_doctor(
            sb1,
            dep_checker=lambda: {"mcp": "1.30.0", "starlette": "0.52.1", "uvicorn": "0.42.0", "PyJWT": "2.10.0", "playwright": "1.50.0", "Pillow": "11.0.0"},
            pid_checker=lambda pid: pid in (1001, 1002, 1003),
            tcp_probe=lambda host, port: port in (8767, 8768),
            http_probe=_healthy_http,
            ts_probe=lambda h, t, e: {"available": True, "port_status": "agent_owned", "public_url": f"https://node.example.ts.net:{h}", "available_ports": [443, 10000]},
            perm_checker=lambda p: ("PASS", f"{p.name} restricted"),
            caps_probe=lambda: {"os_label": "Windows", "display_server": "windows", "has_display": True, "uia": True, "screenshot": True, "screenshot_backend": "windows_gdi", "clipboard": True, "clipboard_backend": "windows", "window_backend": "win32", "mouse_keyboard": True, "browser": True},
            now_dt=now_ts,
        )
        txt_healthy = doctor.format_doctor_report(healthy_report)
        present_cats = {c["category"] for c in healthy_report["checks"]}
        check(
            "D1: All 6 categories reported with 0 FAIL and valid summary",
            present_cats == set(doctor.CATEGORIES)
            and healthy_report["summary"]["fail"] == 0
            and healthy_report["overall"] == "PASS"
            and "=== Muse PC Agent Doctor" in txt_healthy,
            f"summary={healthy_report['summary']}",
        )

        # === D2: Strictly read-only guarantee (corrupt config, missing logs/, stale jobs) ===
        print("\n=== D2: Strictly Read-Only Guarantee (Zero Disk Mutations) ===")
        sb2 = tdp / "readonly_corrupt"
        sb2.mkdir(parents=True, exist_ok=True)
        (sb2 / "config.json").write_text("{corrupt-json", encoding="utf-8")
        # Deliberately omit logs/ directory and place jobs history inside logs_custom or existing logs later
        snap_before_2 = _snapshot_tree(sb2)
        rep_corrupt = doctor.run_doctor(
            sb2,
            dep_checker=lambda: {"mcp": "1.30.0", "starlette": "0.52.1", "uvicorn": "0.42.0", "PyJWT": "2.10.0"},
            pid_checker=lambda _: False,
            tcp_probe=lambda *_: False,
            http_probe=lambda _: {"ok": False, "status": None, "body": "", "error": "connection refused"},
            ts_probe=lambda *_: {"available": False, "error": "offline", "port_status": "error"},
            perm_checker=lambda p: ("WARN", p.name),
            caps_probe=lambda: {"os_label": "Linux", "display_server": "headless", "has_display": False, "uia": False, "screenshot": False, "screenshot_backend": "none", "clipboard": False, "clipboard_backend": "none", "window_backend": "none", "mouse_keyboard": False, "browser": True},
        )
        snap_after_2 = _snapshot_tree(sb2)
        corrupt_files = list(sb2.glob("config.json.corrupt.*"))
        check(
            "D2: Zero filesystem mutations even on corrupt config.json & missing logs/",
            snap_before_2 == snap_after_2 and not corrupt_files and not (sb2 / "logs").exists(),
            f"before={len(snap_before_2)} after={len(snap_after_2)}",
        )

        # === D3: Secret non-disclosure guarantee ===
        print("\n=== D3: Secret Non-Disclosure Guarantee ===")
        rep_leak_test = doctor.run_doctor(
            sb1,
            dep_checker=lambda: {"mcp": "1.30.0", "starlette": "0.52.1", "uvicorn": "0.42.0", "PyJWT": "2.10.0"},
            pid_checker=lambda _: True,
            tcp_probe=lambda *_: True,
            http_probe=lambda u: {"ok": False, "status": None, "body": "", "error": f"leaked {fake_mcp_tok} / {fake_adm_tok} / {fake_totp}"},
            ts_probe=lambda *_: {"available": False, "error": f"ts leaked {fake_mcp_tok}", "port_status": "error"},
            perm_checker=lambda p: ("PASS", p.name),
            caps_probe=lambda: {"os_label": "Windows", "display_server": "windows", "has_display": True, "uia": True, "screenshot": True, "screenshot_backend": "windows_gdi", "clipboard": True, "clipboard_backend": "windows", "window_backend": "win32", "mouse_keyboard": True, "browser": True},
        )
        dump_json = json.dumps(rep_leak_test)
        dump_txt = doctor.format_doctor_report(rep_leak_test)
        combined = dump_json + "\n" + dump_txt
        check(
            "D3: Raw secret tokens and TOTP secrets never appear in JSON or text reports",
            fake_mcp_tok not in combined and fake_adm_tok not in combined and fake_totp not in combined and "[REDACTED]" in combined,
        )

        # === D4: Failure & Warning detection across all categories ===
        print("\n=== D4: Category Failure & Warning Detection ===")
        sb3 = tdp / "failures"
        (sb3 / "logs").mkdir(parents=True, exist_ok=True)
        c3 = copy.deepcopy(cfg.DEFAULT_CONFIG)
        c3["tunnel"]["https_port"] = 443
        (sb3 / "config.json").write_text(json.dumps(c3, indent=2) + "\n", encoding="utf-8")
        (sb3 / "secret-token.txt").write_text(fake_mcp_tok, encoding="utf-8")
        (sb3 / "admin-token.txt").write_text(fake_adm_tok, encoding="utf-8")
        stale_ts = (now_ts - timedelta(seconds=200)).isoformat(timespec="seconds")
        (sb3 / "logs" / "heartbeat.json").write_text(json.dumps({"alive": True, "timestamp": stale_ts}), encoding="utf-8")
        (sb3 / "logs" / "jobs.json").write_text(json.dumps([{"id": "job_orphan_m5", "status": "running", "pid": 888888}]), encoding="utf-8")
        snap_before_3 = _snapshot_tree(sb3)

        rep_fail = doctor.run_doctor(
            sb3,
            dep_checker=lambda: {"mcp": "2.0.0", "starlette": "0.52.1", "uvicorn": "0.42.0", "PyJWT": "2.10.0"},
            pid_checker=lambda _: False,
            tcp_probe=lambda host, port: True,
            http_probe=lambda u: {"ok": True, "status": 200, "body": "open", "error": ""},
            ts_probe=lambda h, t, e: {"available": True, "port_status": "conflict", "conflict_detail": {"port": 443, "backend": "http://127.0.0.1:4096"}, "available_ports": [8443, 10000]},
            perm_checker=lambda p: ("WARN", f"{p.name} mode 0o644"),
            caps_probe=lambda: {"os_label": "Linux", "display_server": "headless", "has_display": False, "uia": False, "screenshot": False, "screenshot_backend": "none", "clipboard": False, "clipboard_backend": "none", "window_backend": "none", "mouse_keyboard": False, "browser": True},
            now_dt=now_ts,
        )
        snap_after_3 = _snapshot_tree(sb3)
        by_name = {c["name"]: c for c in rep_fail["checks"]}
        check("D4: Bad mcp major version flagged FAIL in System", by_name["dependencies"]["status"] == "FAIL", by_name["dependencies"]["detail"])
        check("D4: Stale heartbeat flagged FAIL in Processes", by_name["watchdog_heartbeat"]["status"] == "FAIL", by_name["watchdog_heartbeat"]["detail"])
        check("D4: Dead-PID job flagged WARN without modifying jobs.json", by_name["supervisor_jobs"]["status"] == "WARN" and snap_before_3 == snap_after_3, by_name["supervisor_jobs"]["detail"])
        check(
            "D4: Tailscale port 443 conflict flagged FAIL with free ports",
            by_name["tailscale_tunnel"]["status"] == "FAIL" and "8443" in by_name["tailscale_tunnel"]["detail"],
            by_name["tailscale_tunnel"]["detail"],
        )
        check("D4: Unauthenticated 200 flagged FAIL in Endpoints", by_name["auth_health"]["status"] == "FAIL", by_name["auth_health"]["detail"])
        check("D4: Headless GUI flagged WARN read-only", by_name["display_session"]["status"] == "WARN", by_name["display_session"]["detail"])
        check("D4: Corrupt config flagged FAIL in Security", any(c["name"] == "config_schema" and c["status"] == "FAIL" for c in rep_corrupt["checks"]))

        # === D5: Startup script integration & CLI --json smoke test ===
        print("\n=== D5: Startup Scripts Integration & CLI Smoke Test ===")
        ps1_text = (ROOT / "start.ps1").read_text(encoding="utf-8")
        sh_bytes = (ROOT / "start.sh").read_bytes()
        sh_text = sh_bytes.decode("utf-8", errors="replace")
        check(
            "D5: start.ps1 dispatches -Doctor before New-Item $Logs",
            "[switch]$Doctor" in ps1_text
            and ps1_text.index("if ($Doctor)") < ps1_text.index("New-Item -ItemType Directory -Force -Path $Logs"),
        )
        check(
            "D5: start.sh dispatches --doctor before stop_all / mkdir logs and uses LF line endings",
            "--doctor" in sh_text
            and b"\r" not in sh_bytes
            and sh_text.index('if [[ "$ACTION" == "doctor" ]]; then') < sh_text.index("stop_all()"),
        )

        # CLI subprocess smoke check against isolated sb1 (must exit 0 or 1 cleanly, valid JSON, zero secrets, zero writes)
        snap_cli_before = _snapshot_tree(sb1)
        proc = subprocess.run(
            [sys.executable, "-u", str(ROOT / "doctor.py"), "--base-dir", str(sb1), "--json"],
            capture_output=True,
            text=True,
            timeout=20,
        )
        snap_cli_after = _snapshot_tree(sb1)
        parsed_cli = {}
        try:
            parsed_cli = json.loads(proc.stdout)
        except Exception:
            parsed_cli = {}
        check(
            "D5: CLI `doctor.py --base-dir <sb> --json` produces valid 6-category JSON with zero disk delta & zero secrets",
            proc.returncode in (0, 1)
            and set(parsed_cli.get("categories", [])) == set(doctor.CATEGORIES)
            and snap_cli_before == snap_cli_after
            and fake_mcp_tok not in proc.stdout
            and fake_adm_tok not in proc.stdout
            and fake_totp not in proc.stdout,
            f"rc={proc.returncode} keys={list(parsed_cli.keys())}",
        )

        # === D6 & D7: Allowlisted Diagnostic Bundle & Canary Secret Leakage ===
        print("\n=== D6-D7: Diagnostic Bundle Allowlist & Canary Secret Leakage ===")
        sb_bundle = tdp / "bundle_sb"
        (sb_bundle / "logs").mkdir(parents=True, exist_ok=True)
        (sb_bundle / "VERSION").write_text("1.6.0-test\n", encoding="utf-8")
        (sb_bundle / "config.json").write_text(json.dumps(c1, indent=2) + "\n", encoding="utf-8")

        canary_mcp = "CANARY_MCP_SECRET_T030_987654321"
        canary_adm = "CANARY_ADMIN_SECRET_T030_123456789"
        canary_totp = "CANARYTOTPSECRET32"
        canary_mem = "CANARY_MEMORY_PRIVATE_NOTE_T030_DO_NOT_LEAK"
        canary_rules = "CANARY_AGENT_RULES_PRIVATE_T030"
        canary_prompt = "CANARY_PROMPT_PRIVATE_T030"
        canary_env = "CANARY_ENV_TOKEN_T030_XYZ987"
        canary_apikey = "sk-canary1234567890abcdef123456"

        (sb_bundle / "secret-token.txt").write_text(canary_mcp + "\n", encoding="utf-8")
        (sb_bundle / "admin-token.txt").write_text(canary_adm + "\n", encoding="utf-8")
        (sb_bundle / "admin-totp.txt").write_text(canary_totp + "\n", encoding="utf-8")
        (sb_bundle / "memory.md").write_text(canary_mem + "\n", encoding="utf-8")
        (sb_bundle / "AGENT_RULES.md").write_text(canary_rules + "\n", encoding="utf-8")
        (sb_bundle / "prompts.json").write_text(json.dumps({"p": canary_prompt}), encoding="utf-8")

        (sb_bundle / "logs" / "server.err.log").write_text(
            f"MCP initialize ok\nLeaked token {canary_mcp}\nAdmin {canary_adm}\nKey {canary_apikey}\n",
            encoding="utf-8",
        )
        (sb_bundle / "logs" / "watchdog.log").write_text("Watchdog started cleanly\n", encoding="utf-8")
        (sb_bundle / "logs" / "tunnel.log").write_text("Tunnel mode private\n", encoding="utf-8")
        (sb_bundle / "logs" / "actions.log").write_text("NON_ALLOWLISTED_ACTION_LOG\n", encoding="utf-8")

        old_env_tok = os.environ.get("MUSE_AGENT_TOKEN")
        os.environ["MUSE_AGENT_TOKEN"] = canary_env
        try:
            bundle_out_path = tdp / "out" / "diag_bundle.json"
            written_path, bundle_obj = doctor.write_diagnostic_bundle(
                base_dir=sb_bundle,
                output_path=bundle_out_path,
                report=healthy_report,
            )
            bundle_raw = written_path.read_text(encoding="utf-8")
        finally:
            if old_env_tok is None:
                os.environ.pop("MUSE_AGENT_TOKEN", None)
            else:
                os.environ["MUSE_AGENT_TOKEN"] = old_env_tok

        check(
            "D6: Diagnostic bundle uses strict allowlist (version, os, doctor, config, allowlisted logs only)",
            written_path.is_file()
            and bundle_obj.get("schema") == "diagnostic-bundle-v1"
            and bundle_obj.get("version") == "1.6.0-test"
            and set((bundle_obj.get("logs") or {}).keys()) == set(doctor.BUNDLE_ALLOWLIST_LOGS)
            and "NON_ALLOWLISTED_ACTION_LOG" not in bundle_raw
            and "MCP initialize ok" in bundle_raw
            and (bundle_obj.get("config") or {}).get("auth", {}).get("token_present") is True,
        )
        canaries = [canary_mcp, canary_adm, canary_totp, canary_mem, canary_rules, canary_prompt, canary_env, canary_apikey]
        leaked = [c for c in canaries if c in bundle_raw]
        check(
            "D7: Zero canary secret/memory/rules/prompt/env leakage in diagnostic bundle",
            len(leaked) == 0 and "[REDACTED]" in bundle_raw,
            f"leaked={leaked}",
        )

        # === D8: GitHub Issue Templates ===
        print("\n=== D8: GitHub Issue Templates ===")
        bug_tpl = ROOT / ".github" / "ISSUE_TEMPLATE" / "bug_report.yml"
        disc_tpl = ROOT / ".github" / "ISSUE_TEMPLATE" / "mcp_disconnect.yml"
        bug_txt = bug_tpl.read_text(encoding="utf-8") if bug_tpl.is_file() else ""
        disc_txt = disc_tpl.read_text(encoding="utf-8") if disc_tpl.is_file() else ""
        check(
            "D8: Issue templates exist with version/OS/transport/Tailscale fields & secret exclusion warning",
            bug_tpl.is_file()
            and disc_tpl.is_file()
            and "secret-token.txt" in bug_txt
            and "secret-token.txt" in disc_txt
            and "context compression" in disc_txt.lower()
            and "idle" in disc_txt.lower()
            and "restart" in disc_txt.lower()
            and "tailscale" in disc_txt.lower(),
        )

        # === D9: CLI --bundle & Startup Wrapper Integration ===
        print("\n=== D9: CLI --bundle & Wrapper Integration ===")
        check(
            "D9: start.ps1 exposes -Bundle & -Output before New-Item $Logs",
            "[switch]$Bundle" in ps1_text
            and ps1_text.index("if ($Bundle)") < ps1_text.index("New-Item -ItemType Directory -Force -Path $Logs"),
        )
        sh_bytes_now = (ROOT / "start.sh").read_bytes()
        sh_text_now = sh_bytes_now.decode("utf-8", errors="replace")
        check(
            "D9: start.sh exposes --bundle before stop_all() with pure LF",
            "--bundle" in sh_text_now
            and b"\r" not in sh_bytes_now
            and sh_text_now.index('if [[ "$ACTION" == "bundle" ]]; then') < sh_text_now.index("stop_all()"),
        )
        cli_bundle_file = tdp / "cli_bundle.json"
        proc_bundle = subprocess.run(
            [sys.executable, "-u", str(ROOT / "doctor.py"), "--base-dir", str(sb_bundle), "--bundle", "--output", str(cli_bundle_file)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        cli_bundle_raw = cli_bundle_file.read_text(encoding="utf-8") if cli_bundle_file.is_file() else ""
        check(
            "D9: CLI `doctor.py --bundle --output` writes redacted bundle & prompts user to review before sharing",
            proc_bundle.returncode in (0, 1)
            and cli_bundle_file.is_file()
            and "review" in proc_bundle.stdout.lower()
            and all(c not in cli_bundle_raw for c in [canary_mcp, canary_adm, canary_totp, canary_mem, canary_apikey])
            and canary_mcp not in proc_bundle.stdout,
            f"rc={proc_bundle.returncode}",
        )

    check("Zero production runtime delta", prod_before == _snapshot_prod())
    print(f"\n=== M5 Doctor Diagnostic Checks Finished: FAILS={FAILS} ===")
    return FAILS


if __name__ == "__main__":
    raise SystemExit(1 if run_doctor_tests() else 0)
