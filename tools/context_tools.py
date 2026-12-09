"""Context & Prompt Library MCP tools for Muse (agent_bootstrap, prompt_list, prompt_get).

Provides Muse with reliable, read-only access to the existing authoritative
sources (`AGENT_RULES.md`, `memory.md`, `prompts.json`, and live runtime OS/environment
detection) through standard MCP tool responses rather than relying on MCP instructions,
resources, or prompts.
"""

from __future__ import annotations

import hashlib
import json
import platform
import socket
import unicodedata
from datetime import datetime
from pathlib import Path
from typing import Any

from mcp.types import ToolAnnotations

import agent_brain
import capabilities
import config as cfg
import platform_os as pos
import security
from tools import productivity as _tools_productivity

BASE_DIR = Path(__file__).resolve().parent.parent
PROMPTS_FILE = BASE_DIR / "prompts.json"

RO = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)

_MAX_BOOTSTRAP_MEMORY_SUMMARY_CHARS = 2000
_MAX_BOOTSTRAP_FULL_MEMORY_CHARS = 16000
_MAX_PROMPT_DESCRIPTION_CHARS = 120
_MEMORY_TRUNCATION_MARKER = "\n\n... [middle truncated — call memory_read for full text] ...\n\n"


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _is_grapheme_extender(ch: str) -> bool:
    cp = ord(ch)
    if ch == "\u200d":  # Zero Width Joiner
        return True
    if 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF:  # Variation selectors
        return True
    if 0x1F3FB <= cp <= 0x1F3FF:  # Emoji Fitzpatrick skin tone modifiers
        return True
    if 0xE0020 <= cp <= 0xE007F:  # Emoji tag sequence characters
        return True
    return unicodedata.category(ch) in ("Mn", "Mc", "Me")


def _is_regional_indicator(ch: str) -> bool:
    cp = ord(ch)
    return 0x1F1E6 <= cp <= 0x1F1FF


def _count_preceding_ri(text: str, idx: int) -> int:
    count = 0
    pos_idx = idx - 1
    while pos_idx >= 0 and _is_regional_indicator(text[pos_idx]):
        count += 1
        pos_idx -= 1
    return count


def _safe_prefix_end(text: str, end: int) -> int:
    """Return largest index <= `end` that does not split a Unicode grapheme cluster."""
    if end <= 0:
        return 0
    if end >= len(text):
        return len(text)
    k = end
    while k > 0:
        if k < len(text) and _is_grapheme_extender(text[k]):
            k -= 1
            continue
        if text[k - 1] == "\u200d":
            k -= 1
            continue
        if k < len(text) and _is_regional_indicator(text[k]) and (_count_preceding_ri(text, k) % 2 == 1):
            k -= 1
            continue
        break
    return k


def _safe_suffix_start(text: str, start: int) -> int:
    """Return smallest index >= `start` that does not start mid-grapheme cluster."""
    n = len(text)
    if start <= 0:
        return 0
    if start >= n:
        return n
    k = start
    while k < n:
        if _is_grapheme_extender(text[k]):
            k += 1
            continue
        if k > 0 and text[k - 1] == "\u200d":
            k += 1
            continue
        if _is_regional_indicator(text[k]) and (_count_preceding_ri(text, k) % 2 == 1):
            k += 1
            continue
        break
    return k


def _slice_head_clean(text: str, max_len: int) -> str:
    if max_len <= 0:
        return ""
    norm = _normalize_newlines(text)
    if len(norm) <= max_len:
        return norm.rstrip()
    raw = norm[:max_len]
    if norm[max_len] == "\n" or raw.endswith("\n"):
        return raw.rstrip()
    min_keep = int(max_len * 0.55)
    para_idx = raw.rfind("\n\n")
    if para_idx >= min_keep:
        return raw[:para_idx].rstrip()
    line_idx = raw.rfind("\n")
    if line_idx >= min_keep:
        return raw[:line_idx].rstrip()
    safe_end = _safe_prefix_end(norm, max_len)
    return norm[:safe_end].rstrip()


def _slice_tail_clean(text: str, max_len: int) -> str:
    if max_len <= 0:
        return ""
    norm = _normalize_newlines(text)
    if len(norm) <= max_len:
        return norm.lstrip()
    start = len(norm) - max_len
    raw = norm[start:]
    if norm[start - 1] == "\n" or raw.startswith("\n"):
        return raw.lstrip()
    max_drop = int(max_len * 0.45)
    para_idx = raw.find("\n\n")
    if 0 <= para_idx <= max_drop:
        return raw[para_idx + 2 :].lstrip()
    line_idx = raw.find("\n")
    if 0 <= line_idx <= max_drop:
        return raw[line_idx + 1 :].lstrip()
    safe_start = _safe_suffix_start(norm, start)
    return norm[safe_start:].lstrip()


def _summarize_memory(text: str, budget: int) -> tuple[str, bool]:
    """Return `(summary, truncated)` using clean head (60%) + tail (40%) slicing within `budget`."""
    norm = _normalize_newlines(text)
    if budget <= 0:
        return "", bool(norm)
    if len(norm) <= budget:
        return norm, False
    avail = budget - len(_MEMORY_TRUNCATION_MARKER)
    if avail <= 20:
        safe_end = _safe_prefix_end(norm, budget)
        return norm[:safe_end], True
    head_budget = int(avail * 0.6)
    tail_budget = avail - head_budget
    head = _slice_head_clean(norm, head_budget)
    tail = _slice_tail_clean(norm, tail_budget)
    summary = f"{head}{_MEMORY_TRUNCATION_MARKER}{tail}"
    if len(summary) > budget:
        summary = summary[: _safe_prefix_end(summary, budget)]
    return summary, True


def _iso_mtime(path: Path) -> str | None:
    if not path.exists():
        return None
    try:
        return datetime.fromtimestamp(path.stat().st_mtime).isoformat(timespec="seconds")
    except OSError:
        return None


def _scrub_secrets(text: str) -> str:
    if not text:
        return text
    return security.sanitize_output(text)


def _prompt_description(raw_text: str) -> str:
    one_line = " ".join(str(raw_text or "").split())
    if len(one_line) <= _MAX_PROMPT_DESCRIPTION_CHARS:
        return one_line
    return one_line[: _MAX_PROMPT_DESCRIPTION_CHARS - 3].rstrip() + "..."


def _prompt_timestamp(item: dict[str, Any], file_mtime: str | None) -> str | None:
    for key in ("updated_at", "last_modified", "created_at"):
        val = item.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return file_mtime


def _load_prompt_items() -> tuple[list[dict[str, Any]], bool, str | None]:
    exists = PROMPTS_FILE.is_file()
    file_mtime = _iso_mtime(PROMPTS_FILE)
    if not exists:
        return [], False, None
    raw = security._read_json_retry(PROMPTS_FILE, [])
    if not isinstance(raw, list):
        return [], True, file_mtime
    return [item for item in raw if isinstance(item, dict) and item.get("id")], True, file_mtime


def _prompt_meta(item: dict[str, Any], file_mtime: str | None) -> dict[str, Any]:
    tags = [str(t).strip() for t in (item.get("tags") or []) if str(t).strip()]
    return {
        "id": str(item.get("id", "")),
        "title": _scrub_secrets(str(item.get("title", ""))),
        "tags": [_scrub_secrets(t) for t in tags],
        "description": _scrub_secrets(_prompt_description(str(item.get("text", "")))),
        "last_modified": _prompt_timestamp(item, file_mtime),
    }


def _detect_runtime_environment() -> dict[str, Any]:
    disp = pos.detect_display_env()
    sys_name = platform.system() or ("Windows" if pos.IS_WINDOWS else "Linux")
    os_family = "windows" if pos.IS_WINDOWS else ("linux" if pos.IS_LINUX else ("macos" if pos.IS_MACOS else "other"))
    c = cfg.load()
    sec = c.get("security", {}) or {}
    feat = c.get("features", {}) or {}
    scope = security.get_access_scope(c)

    if pos.IS_WINDOWS:
        default_shell = "powershell (cmd also supported)"
    else:
        default_shell = "bash (sh also supported)"

    platform_notes = [
        f"Active execution host is {sys_name} ({platform.machine() or 'unknown'}); do not assume another OS.",
        "This repository is cross-platform (Windows + Linux); keep runtime actions aligned with the active execution host.",
    ]
    if not pos.IS_WINDOWS:
        platform_notes.append(
            "Windows-only UI Automation tools (inspect_ui, click_element) are unavailable on non-Windows hosts."
        )
    if disp.get("session_type") == "headless":
        platform_notes.append(
            "Active session is headless (no X11/Wayland/desktop display): GUI screenshot, mouse, keyboard, and window tools are unavailable."
        )

    vault_raw = str(feat.get("obsidian_vault_dir", "") or "").strip()
    caps = capabilities.get_platform_capabilities()
    return {
        "node_name": cfg.get_node_name(c),
        "os_family": os_family,
        "os_name": sys_name,
        "os_release": platform.release(),
        "os_version": platform.version(),
        "architecture": platform.machine() or "unknown",
        "python_version": platform.python_version(),
        "hostname": socket.gethostname(),
        "display_session": disp,
        "capabilities": caps,
        "default_shell": default_shell,
        "working_directory": str(BASE_DIR),
        "access_scope_mode": scope["mode"],
        "active_profile": str(sec.get("active_profile", "") or ""),
        "obsidian_vault_configured": bool(vault_raw and Path(vault_raw).expanduser().is_dir()),
        "platform_notes": platform_notes,
    }


def _build_capability_domains() -> dict[str, Any]:
    caps = capabilities.get_platform_capabilities()
    by_category: dict[str, list[str]] = {}
    blocked: list[str] = []
    unavailable: dict[str, str] = {}
    for meta in security.TOOL_CATALOG:
        name = meta["name"]
        cat = str(meta.get("category", "Other"))
        ok_cap, reason_cap = capabilities.is_tool_available(name, caps)
        if not ok_cap:
            unavailable[name] = reason_cap
            continue
        if security.effective_policy(name) == "deny":
            blocked.append(name)
            continue
        by_category.setdefault(cat, []).append(name)

    domains = [
        {"domain": cat, "tool_count": len(names), "tools": names}
        for cat, names in by_category.items()
    ]
    limitations: list[str] = []
    if not pos.IS_WINDOWS:
        limitations.append("GUI / UIA tools (inspect_ui, click_element) are Windows-only.")
    if caps.get("display_server") == "headless":
        limitations.append("Screen, Mouse, Keyboard, and Window desktop tools require an interactive GUI session.")
    return {
        "total_builtin_catalog": len(security.TOOL_CATALOG),
        "enabled_builtin_count": sum(len(v) for v in by_category.values()),
        "denied_tool_count": len(blocked),
        "unavailable_tool_count": len(unavailable),
        "unavailable_tools": unavailable,
        "domains": domains,
        "platform_limitations": limitations,
    }


def _collect_last_updated(
    rules_mtime: str | None,
    mem_mtime: str | None,
    prompts_mtime: str | None,
    prompt_items: list[dict[str, Any]],
) -> dict[str, Any]:
    candidates = [ts for ts in (rules_mtime, mem_mtime, prompts_mtime) if ts]
    for item in prompt_items:
        ts = _prompt_timestamp(item, None)
        if ts:
            candidates.append(ts)
    latest_component = max(candidates) if candidates else None
    return {
        "latest_context_update": latest_component,
        "agent_rules": rules_mtime,
        "memory_file": mem_mtime,
        "prompts_file": prompts_mtime,
        "generated_at": datetime.now().isoformat(timespec="seconds"),
    }


def register(mcp) -> None:
    """Register Muse context bootstrap and Prompt Library read tools."""

    @mcp.tool(annotations=RO, structured_output=False)
    def agent_bootstrap(include_full_memory: bool = False, max_prompts: int = 50) -> str:
        """Load initial Agentic Brain rules, memory summary, runtime OS/env, and Prompt Library metadata.

        Call this tool at the start of a PC Agent session. Returns context as a standard tool result
        (not a system instruction) from existing authoritative storage without modifying dashboard data.

        Args:
            include_full_memory: Return up to 16000 chars of memory.md instead of the compact 2000-char bootstrap summary.
            max_prompts: Maximum Prompt Library metadata entries to include (1-200, default 50).
        """
        ver = cfg.get_app_version()
        rules_data = agent_brain.load_rules()
        rules_path = agent_brain.RULES_PATH
        rules_mtime = _iso_mtime(rules_path)
        rules_exists = bool(rules_data.get("exists"))
        rules_text = _scrub_secrets(str(rules_data.get("content") or ""))
        if not rules_exists and not rules_text.strip():
            rules_status = "missing"
        elif rules_exists:
            rules_status = "loaded"
        else:
            rules_status = "default_preset"

        mem_path = _tools_productivity._memory_path()
        mem_exists = mem_path.is_file()
        mem_mtime = _iso_mtime(mem_path)
        raw_mem = mem_path.read_text(encoding="utf-8", errors="replace") if mem_exists else ""
        mem_scrubbed = _scrub_secrets(raw_mem)
        mem_budget = _MAX_BOOTSTRAP_FULL_MEMORY_CHARS if include_full_memory else _MAX_BOOTSTRAP_MEMORY_SUMMARY_CHARS
        mem_summary, mem_truncated = _summarize_memory(mem_scrubbed, mem_budget)
        if not mem_exists:
            mem_status = "missing"
        elif not mem_scrubbed.strip():
            mem_status = "empty"
        else:
            mem_status = "loaded"

        prompt_items, prompts_exists, prompts_mtime = _load_prompt_items()
        cap = max(1, min(int(max_prompts), 200))
        prompt_meta = [_prompt_meta(item, prompts_mtime) for item in prompt_items[-cap:]]
        if not prompts_exists:
            prompts_status = "missing"
        elif not prompt_items:
            prompts_status = "empty"
        else:
            prompts_status = "loaded"

        runtime_env = _detect_runtime_environment()
        capability_domains = _build_capability_domains()
        last_updated = _collect_last_updated(rules_mtime, mem_mtime, prompts_mtime, prompt_items)

        digest_src = json.dumps(
            {
                "version": ver,
                "persona": rules_data.get("persona"),
                "rules": rules_text,
                "memory": mem_scrubbed,
                "prompts": [p["id"] for p in prompt_meta],
                "os": runtime_env["os_family"],
                "arch": runtime_env["architecture"],
            },
            sort_keys=True,
        )
        context_version = f"ctx_{ver}_{hashlib.sha256(digest_src.encode('utf-8')).hexdigest()[:12]}"

        payload = {
            "project_identity": {
                "name": "Muse PC Agent",
                "version": ver,
                "delivery_mechanism": "mcp_tool_result",
                "workspace_root": str(BASE_DIR),
                "note": "Context delivered via standard MCP tool result; incorporate into working context.",
            },
            "agent_rules": {
                "status": rules_status,
                "persona": rules_data.get("persona"),
                "file": rules_path.name,
                "exists_on_disk": rules_exists,
                "last_modified": rules_mtime,
                "content": rules_text,
            },
            "memory_context": {
                "status": mem_status,
                "file": mem_path.name,
                "exists_on_disk": mem_exists,
                "last_modified": mem_mtime,
                "total_chars": len(mem_scrubbed),
                "truncated": mem_truncated,
                "summary": mem_summary if mem_scrubbed.strip() else "(memory file is empty or missing)",
                "full_content_available_via": "memory_read",
            },
            "runtime_environment": runtime_env,
            "prompt_catalog": {
                "status": prompts_status,
                "file": PROMPTS_FILE.name,
                "exists_on_disk": prompts_exists,
                "total_count": len(prompt_items),
                "shown_count": len(prompt_meta),
                "items": prompt_meta,
                "full_content_available_via": "prompt_get",
            },
            "available_capability_domains": capability_domains,
            "context_version": context_version,
            "last_updated": last_updated,
        }
        return json.dumps(payload, indent=2, ensure_ascii=False)

    @mcp.tool(annotations=RO, structured_output=False)
    def prompt_list(query: str = "", tag: str = "", limit: int = 50) -> str:
        """List and search saved Prompt Library metadata from prompts.json without loading full bodies.

        Args:
            query: Optional case-insensitive text search across prompt title, tags, and text.
            tag: Optional exact tag filter (case-insensitive).
            limit: Maximum prompt metadata entries to return (1-200, default 50).
        """
        prompt_items, exists, file_mtime = _load_prompt_items()
        q = (query or "").strip().lower()
        t_filter = (tag or "").strip().lower()
        cap = max(1, min(int(limit), 200))

        matched: list[dict[str, Any]] = []
        for item in reversed(prompt_items):
            tags_raw = [str(t).strip() for t in (item.get("tags") or []) if str(t).strip()]
            if t_filter and not any(t.lower() == t_filter for t in tags_raw):
                continue
            if q:
                haystack = " ".join([str(item.get("title", "")), " ".join(tags_raw), str(item.get("text", ""))]).lower()
                if q not in haystack:
                    continue
            matched.append(_prompt_meta(item, file_mtime))
            if len(matched) >= cap:
                break

        return json.dumps(
            {
                "status": "loaded" if exists else "missing",
                "file": PROMPTS_FILE.name,
                "total_saved": len(prompt_items),
                "matched_count": len(matched),
                "query": query.strip(),
                "tag": tag.strip(),
                "items": matched,
                "note": "Use prompt_get(prompt_id) to retrieve the complete reusable prompt text.",
            },
            indent=2,
            ensure_ascii=False,
        )

    @mcp.tool(annotations=RO, structured_output=False)
    def prompt_get(prompt_id: str) -> str:
        """Retrieve the full reusable prompt text and metadata for one prompt ID from prompts.json.

        Args:
            prompt_id: Exact prompt ID returned by agent_bootstrap or prompt_list.
        """
        pid = str(prompt_id or "").strip()
        if not pid:
            return "ERROR: prompt_id must not be empty. Call prompt_list first to find valid prompt IDs."

        prompt_items, exists, file_mtime = _load_prompt_items()
        if not exists:
            return f"ERROR: Prompt Library file '{PROMPTS_FILE.name}' does not exist yet."

        target = next((item for item in prompt_items if str(item.get("id", "")) == pid), None)
        if not target:
            return f"ERROR: Prompt ID '{pid}' not found in '{PROMPTS_FILE.name}'. Call prompt_list to list valid IDs."

        tags = [str(t).strip() for t in (target.get("tags") or []) if str(t).strip()]
        return json.dumps(
            {
                "id": pid,
                "title": _scrub_secrets(str(target.get("title", ""))),
                "tags": [_scrub_secrets(t) for t in tags],
                "text": _scrub_secrets(str(target.get("text", ""))),
                "last_modified": _prompt_timestamp(target, file_mtime),
            },
            indent=2,
            ensure_ascii=False,
        )
