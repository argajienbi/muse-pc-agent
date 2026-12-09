"""Multi-profile preset manager for Muse PC Agent (Tahap 7B).

Stores custom user profiles in ``profiles.json`` alongside 3 built-in presets
so users can hot-swap Access Scope, Tool Policy, and Agent Persona in 1 click.
"""

from __future__ import annotations

import copy
import secrets
from pathlib import Path
from typing import Any

import agent_brain
import config as cfg
import security

BASE_DIR = Path(__file__).resolve().parent
PROFILES_FILE = BASE_DIR / "profiles.json"


def _builtin_profiles() -> list[dict[str, Any]]:
    # Phase 0: read_only uses deny-by-default for ALL tools (built-in + external)
    # Effective policy for unlisted tools becomes 'deny' via security.effective_policy
    read_only_policy = {
        t["name"]: "deny"
        for t in security.TOOL_CATALOG
    }
    # Explicitly allow only read-only tools
    for t in security.TOOL_CATALOG:
        if t.get("read_only"):
            read_only_policy[t["name"]] = "allow"

    # M7-P1 (F-02): safe_coding is fail-closed by default (deny unknown/external tools,
    # allow read-only tools, require approval for mutating/destructive operations, never fallback to full).
    safe_coding_policy = {
        t["name"]: ("allow" if t.get("read_only") else "ask")
        for t in security.TOOL_CATALOG
    }
    return [
        {
            "id": "safe_coding",
            "name": "Safe Coding Agent",
            "description": "Least-privilege coding mode: project scope (never falls back to full), read-only allowed, 'ask' with approval for mutating/destructive tools, Coding persona.",
            "builtin": True,
            "default_policy": "deny",
            "require_approval": True,
            "tool_policy": safe_coding_policy,
            "access_scope_mode": "project",
            "agent_persona": "coding",
        },
        {
            "id": "read_only",
            "name": "Read-Only Explorer",
            "description": "Strict inspection mode: only read-only tools are visible; all mutating/destructive/external tools hidden; Access Scope restrictions preserved; Dashboard manual runs blocked.",
            "builtin": True,
            "default_policy": "deny",
            "require_approval": False,
            "tool_policy": read_only_policy,
            "access_scope_mode": "preserve",  # Phase 0: preserve existing restrictions
            "agent_persona": "assistant",
        },
        {
            "id": "full_control",
            "name": "Full Control",
            "description": "Unrestricted mode: full folder/app access with all built-in tools allowed (core secret & denylist guardrails remain active).",
            "builtin": True,
            "default_policy": "allow",
            "require_approval": False,
            "tool_policy": {},
            "access_scope_mode": "full",
            "agent_persona": "assistant",
        },
    ]


def _load_custom_profiles() -> list[dict[str, Any]]:
    data = security._read_json_retry(PROFILES_FILE, [])
    if not isinstance(data, list):
        return []
    out: list[dict[str, Any]] = []
    for item in data:
        if isinstance(item, dict) and item.get("id") and item.get("name"):
            clean = dict(item)
            clean["builtin"] = False
            out.append(clean)
    return out


def _save_custom_profiles(items: list[dict[str, Any]]) -> None:
    security._write_json_atomic(PROFILES_FILE, items)


def list_profiles() -> dict[str, Any]:
    active = str(cfg.get("security.active_profile", "") or "")
    return {
        "profiles": _builtin_profiles() + _load_custom_profiles(),
        "active_profile": active,
    }


def save_custom_profile(name: str, description: str = "") -> dict[str, Any]:
    clean_name = str(name or "").strip()[:60]
    if not clean_name:
        raise ValueError("Profile name is required.")
    clean_desc = str(description or "").strip()[:240]

    c = cfg.load(force=True)
    sec = copy.deepcopy(c.get("security") or {})
    feat = c.get("features") or {}
    entry: dict[str, Any] = {
        "id": f"prf_{secrets.token_hex(3)}",
        "name": clean_name,
        "description": clean_desc or "Saved custom configuration snapshot",
        "builtin": False,
        "default_policy": str(sec.get("default_policy", "allow")),
        "require_approval": bool(sec.get("require_approval", False)),
        "tool_policy": dict(sec.get("tool_policy") or {}),
        "access_scope": dict(sec.get("access_scope") or {"mode": "full", "allowed_projects": [], "allowed_apps": [], "restrict_global_gui": True}),
        "agent_persona": str(feat.get("agent_persona", "coding") or "coding"),
    }
    customs = _load_custom_profiles()
    customs.append(entry)
    _save_custom_profiles(customs)
    security.audit_log("profile_saved", f"id={entry['id']} name={clean_name!r}")
    return entry


def apply_profile(profile_id: str) -> dict[str, Any]:
    pid = str(profile_id or "").strip()
    all_profs = _builtin_profiles() + _load_custom_profiles()
    target = next((p for p in all_profs if p["id"] == pid), None)
    if not target:
        raise KeyError(f"Profile not found: {pid}")

    c = copy.deepcopy(cfg.load(force=True))
    sec = c.setdefault("security", {})
    feat = c.setdefault("features", {})

    sec["default_policy"] = str(target.get("default_policy", "allow"))
    sec["require_approval"] = bool(target.get("require_approval", False))
    sec["tool_policy"] = copy.deepcopy(target.get("tool_policy") or {})
    sec["active_profile"] = pid

    # Phase 0: read_only preserves existing Access Scope restrictions (does not widen)
    if target.get("builtin"):
        cur_scope = dict(sec.get("access_scope") or {})
        projects = list(cur_scope.get("allowed_projects") or [])
        apps = list(cur_scope.get("allowed_apps") or [])
        mode_rule = str(target.get("access_scope_mode") or "full")
        
        if mode_rule == "preserve":
            # read_only: keep existing mode, do NOT widen to full
            # Only ensure restrict_global_gui is True for safety
            cur_scope.setdefault("restrict_global_gui", True)
            sec["access_scope"] = cur_scope
        elif mode_rule in ("project", "project_if_configured"):
            # M7-P1 (F-02): Never fall back to 'full' when allowed_projects is empty.
            cur_scope["mode"] = "project"
            cur_scope["allowed_projects"] = projects
            cur_scope["allowed_apps"] = apps
            cur_scope.setdefault("restrict_global_gui", True)
            sec["access_scope"] = cur_scope
        else:
            new_mode = mode_rule if mode_rule in ("full", "project", "app", "combined") else "project"
            cur_scope["mode"] = new_mode
            cur_scope["allowed_projects"] = projects
            cur_scope["allowed_apps"] = apps
            cur_scope.setdefault("restrict_global_gui", True)
            sec["access_scope"] = cur_scope
    else:
        saved_scope = target.get("access_scope")
        if isinstance(saved_scope, dict):
            sec["access_scope"] = copy.deepcopy(saved_scope)

    persona = str(target.get("agent_persona") or "").strip().lower()
    if persona:
        feat["agent_persona"] = persona

    cfg.save(c)
    if persona in ("coding", "assistant", "obsidian"):
        agent_brain.apply_persona_preset(persona)
    security.audit_log("profile_applied", f"id={pid} name={target.get('name', pid)!r}")
    out: dict[str, Any] = {"profile": target, "config": cfg.get_redacted()}
    final_scope = sec.get("access_scope") or {}
    if final_scope.get("mode") in ("project", "combined") and not (final_scope.get("allowed_projects") or []):
        out["onboarding_notice"] = (
            "No approved workspace folders configured yet. Project-scoped file, Git, and shell operations "
            "remain restricted until you add allowed project folders in Security -> Profiles & Scope."
        )
    return out


def delete_custom_profile(profile_id: str) -> tuple[bool, str]:
    pid = str(profile_id or "").strip()
    if any(b["id"] == pid for b in _builtin_profiles()):
        return False, "Cannot delete a built-in profile."
    customs = _load_custom_profiles()
    kept = [p for p in customs if p.get("id") != pid]
    if len(kept) == len(customs):
        return False, f"Profile not found: {pid}"
    _save_custom_profiles(kept)
    security.audit_log("profile_deleted", f"id={pid}")
    return True, f"Deleted profile '{pid}'"
