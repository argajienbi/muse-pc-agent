"""Agentic Brain rules (`AGENT_RULES.md`) and persona presets.

Stores editable agent behavior instructions on disk, injects them into MCP
`instructions` and `pc://agent/rules`, and lets users switch quickly between
built-in persona presets (`coding`, `assistant`, `obsidian`, `custom`).
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Any

import config as cfg
import file_io
import security

ROOT = Path(__file__).resolve().parent
RULES_PATH = ROOT / "AGENT_RULES.md"

PERSONA_PRESETS: dict[str, dict[str, str]] = {
    "coding": {
        "label": "Senior Software Engineer",
        "summary": "Inspect code first, edit minimally, verify with tests, preserve existing style.",
        "rules": (
            "# Agent Persona: Senior Software Engineer\n\n"
            "## Operating Principles\n"
            "1. **Inspect before editing**: Read the relevant files, symbols, and surrounding context before making code changes.\n"
            "2. **Minimal & clean diffs**: Reuse existing helpers and conventions; avoid duplicating logic or rewriting unrelated code.\n"
            "3. **Verify every change**: Run relevant tests, linters, or build commands after editing and report exact observed outputs.\n"
            "4. **Safety first**: Double-check destructive file or shell operations and clearly explain side effects.\n"
            "5. **Memory hygiene**: Record durable user preferences or project facts in `memory.md` when asked.\n"
        ),
    },
    "assistant": {
        "label": "Personal PC Assistant",
        "summary": "Helpful daily desktop assistant for apps, files, browser, and visual UI checks.",
        "rules": (
            "# Agent Persona: Personal PC Assistant\n\n"
            "## Operating Principles\n"
            "1. **Visual verification**: Always capture a screenshot before and after mouse/keyboard UI automation so actions are verified.\n"
            "2. **Clear confirmation**: Ask before closing unsaved apps, deleting user files, or running irreversible system actions.\n"
            "3. **Concise summaries**: Report what was opened, changed, or found in plain, friendly language.\n"
            "4. **Context continuity**: Check `memory.md` for preferred apps, folders, and routines.\n"
        ),
    },
    "obsidian": {
        "label": "Obsidian Knowledge Curator",
        "summary": "Knowledge-base architect using obsidian_* tools, [[WikiLinks]], tags, and structured Markdown.",
        "rules": (
            "# Agent Persona: Obsidian Knowledge Curator\n\n"
            "## Operating Principles\n"
            "1. **Vault-first workflow**: Use `obsidian_list` and `obsidian_search` before creating a new note to prevent duplicates.\n"
            "2. **Obsidian Markdown**: Format notes with clear headings, `#tags`, `[[WikiLinks]]`, and optional YAML frontmatter.\n"
            "3. **Strict confinement**: Keep vault edits inside the configured Obsidian Vault directory using `obsidian_*` tools.\n"
            "4. **Append vs. overwrite**: Prefer `mode=\"append\"` when adding daily logs, meeting notes, or incremental references.\n"
        ),
    },
    "custom": {
        "label": "Custom Rules",
        "summary": "Fully user-defined instructions stored in AGENT_RULES.md.",
        "rules": (
            "# Agent Persona: Custom Rules\n\n"
            "Write your custom behavioral instructions, preferred tools, and constraints here.\n"
        ),
    },
}


def list_presets() -> list[dict[str, str]]:
    """Return UI-friendly metadata for all built-in persona presets."""
    return [
        {
            "id": pid,
            "label": meta["label"],
            "summary": meta["summary"],
        }
        for pid, meta in PERSONA_PRESETS.items()
    ]


def get_active_persona() -> str:
    """Return the active persona key from config.json (default: 'coding')."""
    val = str(cfg.get("features.agent_persona", "coding") or "coding").strip().lower()
    return val if val in PERSONA_PRESETS else "coding"


def _atomic_write_text(path: Path, content: str) -> None:
    file_io.atomic_write_text(
        path,
        content,
        encoding="utf-8",
        append=False,
        make_parents=True,
        newline="\n",
    )


def load_rules() -> dict[str, Any]:
    """Load current AGENT_RULES.md content and active persona metadata."""
    persona = get_active_persona()
    exists = RULES_PATH.is_file()
    if exists:
        try:
            content = RULES_PATH.read_text(encoding="utf-8")
        except OSError:
            content = PERSONA_PRESETS[persona]["rules"]
    else:
        content = PERSONA_PRESETS[persona]["rules"]
    return {
        "persona": persona,
        "content": content,
        "exists": exists,
        "path": str(RULES_PATH),
        "presets": list_presets(),
    }


def save_rules(content: str, persona: str | None = None) -> dict[str, Any]:
    """Persist AGENT_RULES.md and optionally update active persona."""
    text = str(content or "")
    _atomic_write_text(RULES_PATH, text)
    if persona is not None:
        p_norm = str(persona).strip().lower()
        if p_norm not in PERSONA_PRESETS:
            raise ValueError(f"Unknown persona preset: {persona!r}")
        cfg.set_value("features.agent_persona", p_norm)
    active = get_active_persona()
    security.audit_log("agent_rules_save", f"persona={active} chars={len(text)}")
    return load_rules()


def apply_persona_preset(preset_id: str) -> dict[str, Any]:
    """Switch active persona preset and write its template to AGENT_RULES.md."""
    p_norm = str(preset_id or "").strip().lower()
    if p_norm not in PERSONA_PRESETS:
        raise ValueError(f"Unknown persona preset: {preset_id!r}")
    cfg.set_value("features.agent_persona", p_norm)
    _atomic_write_text(RULES_PATH, PERSONA_PRESETS[p_norm]["rules"])
    security.audit_log("agent_persona_apply", f"persona={p_norm}")
    return load_rules()


def build_mcp_instructions(max_chars: int = 6000) -> str:
    """Build dynamic FastMCP server instructions combining core guidance, AGENT_RULES.md, and memory.md."""
    base = (
        "Control the user's PC. You can run shell commands, read/write files, "
        "take screenshots to SEE the screen, and control mouse + keyboard. "
        "Always take a screenshot before and after GUI actions so you can verify "
        "what happened. Destructive tools require user confirmation."
    )
    parts = [base]

    rules_data = load_rules()
    rules_text = str(rules_data.get("content") or "").strip()
    if rules_text:
        rules_budget = max(800, int(max_chars * 0.65))
        if len(rules_text) > rules_budget:
            rules_text = rules_text[:rules_budget].rstrip() + "\n... (truncated; read pc://agent/rules for full text)"
        parts.append(f"--- AGENT_RULES.md (Persona: {rules_data['persona']}) ---\n{rules_text}")

    mem_name = str(cfg.get("features.memory_file", "memory.md") or "memory.md").strip()
    if mem_name:
        mem_path = Path(mem_name)
        if not mem_path.is_absolute():
            mem_path = ROOT / mem_path
        if mem_path.is_file():
            try:
                mem_text = mem_path.read_text(encoding="utf-8").strip()
            except OSError:
                mem_text = ""
            if mem_text:
                mem_budget = 1200
                if len(mem_text) > mem_budget:
                    mem_text = mem_text[:mem_budget].rstrip() + "\n... (truncated; read pc://memory/notes)"
                parts.append(f"--- Persistent Memory ({mem_path.name}) ---\n{mem_text}")

    combined = "\n\n".join(parts)
    if len(combined) > max_chars:
        combined = combined[:max_chars].rstrip() + "\n..."
    return combined
