"""Isolated tests for M7 Package 6 (T-029): Migration Preview, Redaction, Stale Guard & Tool Inventory."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from starlette.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import admin
import capabilities
import config as cfg
import server  # noqa: F401 - populates ToolRegistry
import tool_registry as tr
from tests._isolated_harness import (
    isolated_agent_sandbox,
    snapshot_production_state,
    verify_zero_production_delta,
)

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


def _auth_client(env: dict) -> tuple[TestClient, str]:
    client = TestClient(admin.build_app())
    r = client.post("/api/login", json={"token": env["fake_admin_token"]})
    assert r.status_code == 200, r.text
    csrf = r.json()["csrf_token"]
    return client, csrf


def main() -> int:
    print("=== M7 Package 6 (T-029): Migration Preview & Tool Inventory ===")
    prod_before = snapshot_production_state(ROOT)

    # M5: Canonical ToolRegistry & README consistency
    all_specs = tr.ToolRegistry.list_all()
    uia_tools = {name for name, cap in capabilities.TOOL_CAPABILITY_REQUIREMENTS.items() if cap == "uia"}
    win_only = [s.name for s in all_specs if s.name in uia_tools]
    common = [s.name for s in all_specs if s.name not in uia_tools]
    _check("M5.1: ToolRegistry total == 62", len(all_specs) == 62, f"total={len(all_specs)}")
    _check("M5.2: Windows-only UIA tools == 2 (inspect_ui, click_element)", set(win_only) == {"inspect_ui", "click_element"})
    _check("M5.3: Common tools available on Linux == 60", len(common) == 60)

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    _check("M5.4: README documents 62 Windows / 60 Linux tools", "62 Built-in MCP Tools (Windows) / 60 (Linux)" in readme)
    _check("M5.5: README documents Python 3.11 – 3.13 & security-gate.yml", "Python 3.11 – 3.13" in readme and "security-gate.yml" in readme)
    _check("M5.6: README includes test_migration_preview.py & test_installer_integrity.py", "test_migration_preview.py" in readme and "test_installer_integrity.py" in readme)

    with isolated_agent_sandbox(prefix=".gpa_m7_p6_") as env:
        cfg_path = env["config"]
        v1_cfg = {
            "version": 1,
            "tunnel": {"mode": "tailscale", "target_port": 8767, "expose": "public", "https_port": 8443},
            "security": {
                "default_policy": "allow",
                "require_approval": False,
                "rate_limit": {"per_minute": 120, "per_hour": 300, "per_day": 2000},
                "access_scope": {"mode": "full", "allowed_projects": [], "allowed_apps": []},
            },
            "features": {
                "custom_api_key": "TEST_API_KEY_CANARY_456",
                "webhook_url": "https://example.invalid/hook?token=TEST_SECRET_CANARY_123",
                "nested": {"password": "TEST_PASSWORD_CANARY_789"},
            },
        }
        cfg_path.write_text(json.dumps(v1_cfg, indent=2) + "\n", encoding="utf-8")

        client, csrf = _auth_client(env)

        # M1 & M2: Preview correctness + secret redaction
        st = client.get("/api/config/migration/status")
        _check("M1.1: /api/config/migration/status returns 200 & pending", st.status_code == 200 and st.json().get("migration_pending") is True)
        preview = st.json().get("preview") or {}
        _check("M1.2: preview shows v1 -> v2", preview.get("from_version") == 1 and preview.get("to_version") == 2)
        changed_fields = {c["field"]: c for c in preview.get("changed", [])}
        preserved_fields = {p["field"]: p for p in preview.get("preserved", [])}
        _check("M1.3: security.default_policy changed allow -> deny", changed_fields.get("security.default_policy", {}).get("old") == "allow" and changed_fields.get("security.default_policy", {}).get("new") == "deny")
        _check("M1.4: tunnel.https_port=8443 preserved", "tunnel.https_port" in preserved_fields)
        _check("M1.5: security_impact & backup_info populated", len(preview.get("security_impact", [])) >= 3 and "backup" in preview.get("backup_info", "").lower())

        dumped = json.dumps(st.json())
        _check(
            "M2.1: zero canary secret leakage in migration preview API",
            "TEST_SECRET_CANARY_123" not in dumped and "TEST_API_KEY_CANARY_456" not in dumped and "TEST_PASSWORD_CANARY_789" not in dumped,
        )
        _check("M2.2: sensitive keys marked Preserved (redacted)", preserved_fields.get("features.custom_api_key", {}).get("status") == "Preserved (redacted)")

        # M3: Stale preview rejection
        old_fp = preview.get("source_fingerprint", "")
        mutated_v1 = dict(v1_cfg)
        mutated_v1["tunnel"] = dict(v1_cfg["tunnel"], https_port=10000)
        cfg_path.write_text(json.dumps(mutated_v1, indent=2) + "\n", encoding="utf-8")
        stale_resp = client.post(
            "/api/config/migration/consent",
            headers={"X-CSRF-Token": csrf},
            json={"action": "accept", "preview_fingerprint": old_fp},
        )
        _check("M3.1: stale preview_fingerprint rejected with 409", stale_resp.status_code == 409 and stale_resp.json().get("error") == "stale_preview")

        # M4a: Refresh preview & Accept -> v2 + backup created
        st2 = client.get("/api/config/migration/status")
        new_fp = st2.json()["preview"]["source_fingerprint"]
        acc = client.post(
            "/api/config/migration/consent",
            headers={"X-CSRF-Token": csrf},
            json={"action": "accept", "preview_fingerprint": new_fp},
        )
        backups = list(cfg_path.parent.glob("config.json.backup_v1_*"))
        final_disk = json.loads(cfg_path.read_text(encoding="utf-8"))
        _check("M4.1: valid fingerprint accept upgrades to v2 & creates backup", acc.status_code == 200 and final_disk.get("version") == 2 and len(backups) == 1)

        # M4b: Decline preserves v1 config durably
        cfg_path.write_text(json.dumps(v1_cfg, indent=2) + "\n", encoding="utf-8")
        st3 = client.get("/api/config/migration/status")
        dec = client.post(
            "/api/config/migration/consent",
            headers={"X-CSRF-Token": csrf},
            json={"action": "decline", "preview_fingerprint": st3.json()["preview"]["source_fingerprint"]},
        )
        declined_disk = json.loads(cfg_path.read_text(encoding="utf-8"))
        _check("M4.2: decline preserves v1 config durably", dec.status_code == 200 and declined_disk.get("_migration_declined") is True and declined_disk.get("version") == 1)

    zero_ok, diffs = verify_zero_production_delta(ROOT, prod_before)
    _check("Z1: Zero production delta", zero_ok, str(diffs))

    print(f"\n=== M7 Package 6 Results: PASS={PASS} FAIL={FAIL} ===")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
