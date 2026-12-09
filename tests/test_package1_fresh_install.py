"""Isolated regression tests for M7 Package 1 (T-024): Fresh-Install Defaults & Safe Coding.

Tests:
  A. Fresh install defaults (config.py, config.example.json, setup.ps1, setup.sh)
  B. Existing config & token preservation across upgrades/setup
  C. safe_coding profile (fail-closed, never falls back to full, workspace scope edge cases)
  D. Explicit Tailscale Funnel opt-in (default private, unattended safe, local/private preserved)
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config as cfg
import profiles
import security
import server  # noqa: F401 - populates ToolRegistry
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


def main() -> int:
    print("=== M7 Package 1 (T-024): Fresh-Install Defaults & Safe Coding ===")
    prod_before = snapshot_production_state(ROOT)

    with isolated_agent_sandbox(prefix=".gpa_m7_p1_") as env:
        tmp = env["root"]
        cfg_path = env["config"]

        # --- A. Fresh Install Defaults ---
        print("\n[A] Fresh Install Defaults")
        cfg_path.unlink(missing_ok=True)
        cfg.ensure_exists(cfg_path)
        loaded = cfg.load(cfg_path, force=True)
        _check("A1: ensure_exists schema v2", loaded.get("version") == 2)
        _check("A2: ensure_exists default_policy=deny", loaded["security"]["default_policy"] == "deny")
        _check("A3: ensure_exists require_approval=True", loaded["security"]["require_approval"] is True)
        _check("A4: ensure_exists access_scope.mode=project", loaded["security"]["access_scope"]["mode"] == "project")
        _check("A5: ensure_exists allowed_projects=[]", loaded["security"]["access_scope"]["allowed_projects"] == [])
        _check("A6: ensure_exists tunnel.expose=private", loaded["tunnel"]["expose"] == "private")

        ex = json.loads((ROOT / "config.example.json").read_text(encoding="utf-8"))
        _check("A7: config.example.json version=2", ex.get("version") == 2)
        _check("A8: config.example.json default_policy=deny", ex["security"]["default_policy"] == "deny")
        _check("A9: config.example.json require_approval=True", ex["security"]["require_approval"] is True)
        _check("A10: config.example.json access_scope.mode=project", ex["security"]["access_scope"]["mode"] == "project")
        _check("A11: config.example.json allowed_projects=[]", ex["security"]["access_scope"]["allowed_projects"] == [])
        _check("A12: config.example.json tunnel.expose=private", ex["tunnel"]["expose"] == "private")

        ps1_txt = (ROOT / "setup.ps1").read_text(encoding="utf-8")
        sh_bytes = (ROOT / "setup.sh").read_bytes()
        sh_txt = sh_bytes.decode("utf-8")
        _check("A13: setup.ps1 uses config.ensure_exists()", "config.ensure_exists()" in ps1_txt)
        _check("A14: setup.sh uses config.ensure_exists()", "config.ensure_exists()" in sh_txt)
        _check("A15: setup.sh uses pure LF line endings", b"\r" not in sh_bytes)

        # --- B. Existing Config & Token Preservation ---
        print("\n[B] Existing Config Preservation")
        proj_existing = tmp / "existing_proj"
        proj_existing.mkdir()
        custom_cfg = copy.deepcopy(loaded)
        custom_cfg["security"]["default_policy"] = "allow"
        custom_cfg["security"]["require_approval"] = False
        custom_cfg["security"]["access_scope"]["mode"] = "project"
        custom_cfg["security"]["access_scope"]["allowed_projects"] = [str(proj_existing)]
        custom_cfg["tunnel"]["expose"] = "public"
        cfg.save(custom_cfg, cfg_path)

        cfg.ensure_exists(cfg_path)
        after = cfg.load(cfg_path, force=True)
        _check("B1: ensure_exists keeps existing default_policy", after["security"]["default_policy"] == "allow")
        _check("B2: ensure_exists keeps allowed_projects", after["security"]["access_scope"]["allowed_projects"] == [str(proj_existing)])
        _check("B3: ensure_exists keeps existing tunnel.expose", after["tunnel"]["expose"] == "public")
        _check("B4: setup.ps1 preserves existing config & tokens", "already exists (kept intact)" in ps1_txt and "Test-Path (Join-Path $Root \"secret-token.txt\")" in ps1_txt)
        _check("B5: setup.sh preserves existing config & tokens", "already exists (kept intact)" in sh_txt and "[[ ! -f \"$ROOT/secret-token.txt\" ]]" in sh_txt)

        # --- C. Safe Coding Profile & Workspace Conditions ---
        print("\n[C] Safe Coding Profile & Workspace Conditions")
        fresh_cfg = copy.deepcopy(cfg.DEFAULT_CONFIG)
        cfg.save(fresh_cfg, cfg_path)
        res_empty = profiles.apply_profile("safe_coding")
        c_empty = cfg.load(cfg_path, force=True)
        _check("C1: safe_coding default_policy=deny", c_empty["security"]["default_policy"] == "deny")
        _check("C2: safe_coding require_approval=True", c_empty["security"]["require_approval"] is True)
        _check("C3: safe_coding empty workspace stays project (never full)", c_empty["security"]["access_scope"]["mode"] == "project")
        _check("C4: safe_coding empty workspace returns onboarding_notice", bool(res_empty.get("onboarding_notice")))
        _check("C5: safe_coding allows read_file", security.effective_policy("read_file", c_empty) == "allow")
        _check("C6: safe_coding asks for write_file", security.effective_policy("write_file", c_empty) == "ask")
        _check("C7: safe_coding asks for delete_path", security.effective_policy("delete_path", c_empty) == "ask")
        _check("C8: safe_coding asks for run_command", security.effective_policy("run_command", c_empty) == "ask")
        _check("C9: safe_coding denies unknown/external tool", security.effective_policy("ext__unknown_tool", c_empty) == "deny")

        # Empty workspace denies path access (even home/cwd)
        ok_empty, _, _ = security.check_access_scope("read_file", {"path": str(tmp / "file.txt")})
        _check("C10: empty workspace blocks file path", not ok_empty)
        ok_cwd, _, _ = security.check_access_scope("read_file", {"path": str(ROOT / "README.md")})
        _check("C11: empty workspace does not auto-allow repo/cwd", not ok_cwd)

        # Single project
        p1 = tmp / "proj1"
        p1.mkdir()
        (p1 / "app.py").write_text("print(1)\n", encoding="utf-8")
        c_one = copy.deepcopy(c_empty)
        c_one["security"]["access_scope"]["allowed_projects"] = [str(p1)]
        cfg.save(c_one, cfg_path)
        res_one = profiles.apply_profile("safe_coding")
        c_one_after = cfg.load(cfg_path, force=True)
        _check("C12: single project keeps mode=project", c_one_after["security"]["access_scope"]["mode"] == "project")
        _check("C13: single project omits onboarding_notice", "onboarding_notice" not in res_one)
        ok_in1, _, _ = security.check_access_scope("read_file", {"path": str(p1 / "app.py")})
        _check("C14: single project allows inside-scope file", ok_in1)

        # Multiple projects
        p2 = tmp / "proj2"
        p2.mkdir()
        outside = tmp / "outside_dir"
        outside.mkdir()
        c_multi = copy.deepcopy(c_one_after)
        c_multi["security"]["access_scope"]["allowed_projects"] = [str(p1), str(p2)]
        cfg.save(c_multi, cfg_path)
        ok_m1, _, _ = security.check_access_scope("read_file", {"path": str(p1 / "app.py")})
        ok_m2, _, _ = security.check_access_scope("read_file", {"path": str(p2 / "notes.txt")})
        ok_out, _, _ = security.check_access_scope("read_file", {"path": str(outside / "secret.txt")})
        _check("C15: multi-project allows proj1 & proj2", ok_m1 and ok_m2)
        _check("C16: multi-project denies outside-scope path", not ok_out)

        # Invalid / unavailable project path
        c_bad = copy.deepcopy(c_empty)
        c_bad["security"]["access_scope"]["allowed_projects"] = [str(tmp / "nonexistent_ws")]
        cfg.save(c_bad, cfg_path)
        ok_missing, _, _ = security.check_access_scope("read_file", {"path": str(p1 / "app.py")})
        _check("C17: invalid/missing project does not grant unrelated path", not ok_missing)

        # --- D. Explicit Funnel Opt-In & Modes ---
        print("\n[D] Tailscale Funnel Explicit Opt-In")
        _check("D1: setup.ps1 prompt defaults to N [y/N]", "Enable public Tailscale Funnel now? [y/N]" in ps1_txt and "IsInputRedirected" in ps1_txt)
        _check("D2: setup.sh prompt defaults to N [y/N]", "Enable public Tailscale Funnel now? [y/N]" in sh_txt and "[[ \"$CREATED_FRESH_CONFIG\" == \"1\" && -t 0 ]]" in sh_txt)
        _check("D3: private & none tunnel modes validate cleanly", (
            cfg._validate({**copy.deepcopy(cfg.DEFAULT_CONFIG), "tunnel": {**cfg.DEFAULT_CONFIG["tunnel"], "expose": "private"}})["tunnel"]["expose"] == "private"
            and cfg._validate({**copy.deepcopy(cfg.DEFAULT_CONFIG), "tunnel": {**cfg.DEFAULT_CONFIG["tunnel"], "mode": "none", "expose": "private"}})["tunnel"]["mode"] == "none"
        ))
        app_js = (ROOT / "web" / "app.js").read_text(encoding="utf-8")
        html_txt = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
        _check("D4: Dashboard confirms public Funnel opt-in", "Enable Public Tailscale Funnel?" in app_js)
        _check("D5: Dashboard includes workspace onboarding banner", "workspaceOnboardingBanner" in html_txt and "updateWorkspaceOnboardingBanner" in app_js)

    zero_ok, diffs = verify_zero_production_delta(ROOT, prod_before)
    _check("E1: Zero production state delta", zero_ok, str(diffs))

    print(f"\n=== M7 Package 1 Results: PASS={PASS} FAIL={FAIL} ===")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
