"""
Authoritative Tool Registry for Muse PC Agent (Phase 0 Security Hardening).

Provides a single source of truth for ALL tools (built-in + external MCP) with:
- Explicit risk_tier: "read_only" | "mutating" | "destructive"
- Scope metadata: scope_kind, path_args, mutates_state
- Source tracking: "builtin" | "external_mcp"
- Fail-closed lookup: unknown/unregistered tools evaluate to DENY
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any
import threading


class RiskTier(str, Enum):
    """Tool risk classification — used by read_only profile and policy presets."""
    READ_ONLY = "read_only"
    MUTATING = "mutating"
    DESTRUCTIVE = "destructive"


class ScopeKind(str, Enum):
    """Access Scope enforcement category for the tool."""
    NONE = "none"                    # No path/scope checks (pure metadata)
    FILE = "file"                    # File path arguments checked against allowed_projects
    SHELL = "shell"                  # Shell cwd + command path escape checks
    APP = "app"                      # App/window title checked against allowed_apps
    GUI = "gui"                      # GUI automation (UIA, mouse, keyboard, screenshot)
    NETWORK = "network"              # Network/browser tools (loopback allowed per config)
    EXTERNAL = "external"            # External MCP tools (governed by external MCP policy)


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """Immutable specification for a single tool."""
    name: str
    category: str
    risk_tier: RiskTier
    scope_kind: ScopeKind
    path_args: tuple[str, ...] = field(default_factory=tuple)  # Argument names that are filesystem paths
    mutates_state: bool = False      # Whether the tool mutates persistent state (config, files, memory, etc.)
    source: str = "builtin"          # "builtin" or "external_mcp"
    external_server_id: str | None = None  # For external MCP tools: the server ID prefix
    read_only_hint: bool = True      # Back-compat: matches ToolAnnotations.readOnlyHint


class ToolRegistry:
    """
    Authoritative registry of all tools known to the agent.

    - Thread-safe registration and lookup
    - Fail-closed: any tool not registered evaluates to DENY
    - External MCP tools are registered dynamically via register_external_tools()
    - Built-in tools are registered at module import (see _register_builtins())
    """

    _lock = threading.RLock()
    _tools: dict[str, ToolSpec] = {}
    _external_servers: dict[str, dict[str, Any]] = {}  # server_id -> {enabled, config, ...}

    @classmethod
    def _register_builtins(cls) -> None:
        """Register all 62 built-in tools with explicit risk tiers and scope metadata."""
        builtins: list[ToolSpec] = [
            # System tools
            ToolSpec("get_system_info", "System", RiskTier.READ_ONLY, ScopeKind.NONE, read_only_hint=True),
            ToolSpec("list_processes", "System", RiskTier.READ_ONLY, ScopeKind.NONE, read_only_hint=True),
            ToolSpec("get_battery_info", "System", RiskTier.READ_ONLY, ScopeKind.NONE, read_only_hint=True),
            ToolSpec("kill_process", "System", RiskTier.DESTRUCTIVE, ScopeKind.NONE, mutates_state=True, read_only_hint=False),
            ToolSpec("open_application", "System", RiskTier.MUTATING, ScopeKind.APP, path_args=("target",), mutates_state=False, read_only_hint=False),
            ToolSpec("set_volume", "System", RiskTier.MUTATING, ScopeKind.NONE, mutates_state=True, read_only_hint=False),
            ToolSpec("lock_screen", "System", RiskTier.DESTRUCTIVE, ScopeKind.NONE, mutates_state=True, read_only_hint=False),
            ToolSpec("prevent_sleep", "System", RiskTier.MUTATING, ScopeKind.NONE, mutates_state=True, read_only_hint=False),

            # File tools
            ToolSpec("read_file", "File", RiskTier.READ_ONLY, ScopeKind.FILE, path_args=("path",), read_only_hint=True),
            ToolSpec("write_file", "File", RiskTier.MUTATING, ScopeKind.FILE, path_args=("path",), mutates_state=True, read_only_hint=False),
            ToolSpec("write_template_file", "File", RiskTier.MUTATING, ScopeKind.FILE, path_args=("path",), mutates_state=True, read_only_hint=False),
            ToolSpec("edit_file", "File", RiskTier.MUTATING, ScopeKind.FILE, path_args=("path",), mutates_state=True, read_only_hint=False),
            ToolSpec("list_directory", "File", RiskTier.READ_ONLY, ScopeKind.FILE, path_args=("path",), read_only_hint=True),
            ToolSpec("search_files", "File", RiskTier.READ_ONLY, ScopeKind.FILE, path_args=("root",), read_only_hint=True),
            ToolSpec("delete_path", "File", RiskTier.DESTRUCTIVE, ScopeKind.FILE, path_args=("path",), mutates_state=True, read_only_hint=False),
            ToolSpec("move_path", "File", RiskTier.DESTRUCTIVE, ScopeKind.FILE, path_args=("source", "destination"), mutates_state=True, read_only_hint=False),
            ToolSpec("read_image", "File", RiskTier.READ_ONLY, ScopeKind.FILE, path_args=("path",), read_only_hint=True),

            # Shell / Job tools
            ToolSpec("run_command", "Shell", RiskTier.MUTATING, ScopeKind.SHELL, path_args=("cwd",), mutates_state=True, read_only_hint=False),
            ToolSpec("start_job", "Shell", RiskTier.MUTATING, ScopeKind.SHELL, path_args=("cwd",), mutates_state=True, read_only_hint=False),
            ToolSpec("get_job_output", "Shell", RiskTier.READ_ONLY, ScopeKind.NONE, read_only_hint=True),
            ToolSpec("list_jobs", "Shell", RiskTier.READ_ONLY, ScopeKind.NONE, read_only_hint=True),
            ToolSpec("stop_job", "Shell", RiskTier.MUTATING, ScopeKind.NONE, mutates_state=True, read_only_hint=False),

            # Screen / Window tools
            ToolSpec("take_screenshot", "Screen", RiskTier.READ_ONLY, ScopeKind.GUI, path_args=("window_title",), read_only_hint=True),
            ToolSpec("get_screen_info", "Screen", RiskTier.READ_ONLY, ScopeKind.NONE, read_only_hint=True),
            ToolSpec("list_windows", "Window", RiskTier.READ_ONLY, ScopeKind.NONE, read_only_hint=True),
            ToolSpec("focus_window", "Window", RiskTier.MUTATING, ScopeKind.APP, path_args=("title_filter",), read_only_hint=False),
            ToolSpec("close_window", "Window", RiskTier.MUTATING, ScopeKind.APP, path_args=("title_filter",), read_only_hint=False),
            ToolSpec("wait_for_window", "Window", RiskTier.READ_ONLY, ScopeKind.APP, path_args=("title_filter",), read_only_hint=True),
            ToolSpec("resize_move_window", "Window", RiskTier.MUTATING, ScopeKind.APP, path_args=("title_filter",), read_only_hint=False),
            ToolSpec("set_window_state", "Window", RiskTier.MUTATING, ScopeKind.APP, path_args=("title_filter",), read_only_hint=False),

            # Mouse / Keyboard / Input
            ToolSpec("mouse_move", "Mouse", RiskTier.MUTATING, ScopeKind.GUI, read_only_hint=False),
            ToolSpec("mouse_click", "Mouse", RiskTier.MUTATING, ScopeKind.GUI, read_only_hint=False),
            ToolSpec("mouse_drag", "Mouse", RiskTier.MUTATING, ScopeKind.GUI, read_only_hint=False),
            ToolSpec("mouse_scroll", "Mouse", RiskTier.MUTATING, ScopeKind.GUI, read_only_hint=False),
            ToolSpec("type_text", "Keyboard", RiskTier.MUTATING, ScopeKind.GUI, read_only_hint=False),
            ToolSpec("press_key", "Keyboard", RiskTier.MUTATING, ScopeKind.GUI, read_only_hint=False),
            ToolSpec("clipboard", "Keyboard", RiskTier.READ_ONLY, ScopeKind.NONE, read_only_hint=True),  # read-only by default; write variant is separate

            # GUI / UIA
            ToolSpec("inspect_ui", "GUI / UIA", RiskTier.READ_ONLY, ScopeKind.GUI, path_args=("window_title",), read_only_hint=True),
            ToolSpec("click_element", "GUI / UIA", RiskTier.MUTATING, ScopeKind.GUI, path_args=("window_title",), mutates_state=True, read_only_hint=False),
            ToolSpec("sleep_seconds", "Window", RiskTier.READ_ONLY, ScopeKind.NONE, read_only_hint=True),

            # Productivity
            ToolSpec("notify_user", "Productivity", RiskTier.MUTATING, ScopeKind.NONE, mutates_state=True, read_only_hint=False),
            ToolSpec("memory_read", "Productivity", RiskTier.READ_ONLY, ScopeKind.FILE, path_args=(), mutates_state=False, read_only_hint=True),
            ToolSpec("memory_write", "Productivity", RiskTier.MUTATING, ScopeKind.FILE, path_args=(), mutates_state=True, read_only_hint=False),
            ToolSpec("clipboard_history", "Keyboard", RiskTier.READ_ONLY, ScopeKind.NONE, read_only_hint=True),
            ToolSpec("clipboard_image", "Keyboard", RiskTier.READ_ONLY, ScopeKind.NONE, read_only_hint=True),

            # Browser (Playwright)
            ToolSpec("browser_open", "Browser", RiskTier.MUTATING, ScopeKind.NETWORK, path_args=(), mutates_state=False, read_only_hint=False),
            ToolSpec("browser_click", "Browser", RiskTier.MUTATING, ScopeKind.NETWORK, read_only_hint=False),
            ToolSpec("browser_type", "Browser", RiskTier.MUTATING, ScopeKind.NETWORK, read_only_hint=False),
            ToolSpec("browser_read", "Browser", RiskTier.READ_ONLY, ScopeKind.NETWORK, read_only_hint=True),
            ToolSpec("browser_screenshot", "Browser", RiskTier.READ_ONLY, ScopeKind.NETWORK, path_args=(), read_only_hint=True),
            ToolSpec("browser_close", "Browser", RiskTier.MUTATING, ScopeKind.NETWORK, read_only_hint=False),

            # Git
            ToolSpec("git_status", "Git", RiskTier.READ_ONLY, ScopeKind.FILE, path_args=("repo_path",), read_only_hint=True),
            ToolSpec("git_diff", "Git", RiskTier.READ_ONLY, ScopeKind.FILE, path_args=("repo_path",), read_only_hint=True),
            ToolSpec("git_branch", "Git", RiskTier.MUTATING, ScopeKind.FILE, path_args=("repo_path",), mutates_state=True, read_only_hint=False),
            ToolSpec("git_commit", "Git", RiskTier.MUTATING, ScopeKind.FILE, path_args=("repo_path",), mutates_state=True, read_only_hint=False),

            # Obsidian
            ToolSpec("obsidian_list", "Obsidian", RiskTier.READ_ONLY, ScopeKind.FILE, path_args=("path",), read_only_hint=True),
            ToolSpec("obsidian_search", "Obsidian", RiskTier.READ_ONLY, ScopeKind.FILE, path_args=("query",), read_only_hint=True),
            ToolSpec("obsidian_read", "Obsidian", RiskTier.READ_ONLY, ScopeKind.FILE, path_args=("path",), read_only_hint=True),
            ToolSpec("obsidian_write", "Obsidian", RiskTier.MUTATING, ScopeKind.FILE, path_args=("path",), mutates_state=True, read_only_hint=False),

            # Context / Prompts
            ToolSpec("agent_bootstrap", "Context", RiskTier.READ_ONLY, ScopeKind.NONE, read_only_hint=True),
            ToolSpec("prompt_list", "Context", RiskTier.READ_ONLY, ScopeKind.NONE, read_only_hint=True),
            ToolSpec("prompt_get", "Context", RiskTier.READ_ONLY, ScopeKind.NONE, read_only_hint=True),
        ]

        with cls._lock:
            for spec in builtins:
                cls._tools[spec.name] = spec

    @classmethod
    def get(cls, name: str) -> ToolSpec | None:
        """Get tool spec by name. Returns None if not registered (fail-closed)."""
        with cls._lock:
            return cls._tools.get(name)

    @classmethod
    def is_registered(cls, name: str) -> bool:
        """Check if a tool is registered (fail-closed gate)."""
        with cls._lock:
            return name in cls._tools

    @classmethod
    def get_risk_tier(cls, name: str) -> RiskTier | None:
        """Get risk tier, or None if unregistered."""
        spec = cls.get(name)
        return spec.risk_tier if spec else None

    @classmethod
    def get_scope_kind(cls, name: str) -> ScopeKind | None:
        """Get scope kind, or None if unregistered."""
        spec = cls.get(name)
        return spec.scope_kind if spec else None

    @classmethod
    def list_all(cls) -> list[ToolSpec]:
        """List all registered tools (for Dashboard Tools tab)."""
        with cls._lock:
            return list(cls._tools.values())

    @classmethod
    def list_by_risk(cls, tier: RiskTier) -> list[ToolSpec]:
        """List tools filtered by risk tier."""
        with cls._lock:
            return [t for t in cls._tools.values() if t.risk_tier == tier]

    @classmethod
    def list_by_source(cls, source: str) -> list[ToolSpec]:
        """List tools by source ('builtin' or 'external_mcp')."""
        with cls._lock:
            return [t for t in cls._tools.values() if t.source == source]

    @classmethod
    def register_external_tools(
        cls,
        server_id: str,
        tools: list[dict[str, Any]],
        enabled: bool = True,
        server_config: dict[str, Any] | None = None
    ) -> int:
        """
        Register tools from an external MCP server.

        Args:
            server_id: Unique server identifier (e.g., "obsidian", "sqlite_db")
            tools: List of tool dicts from MCP discovery (must have "name", optional "description")
            enabled: Whether this server's tools are enabled for dispatch
            server_config: Original server config for reference

        Returns:
            Number of tools newly registered.
        """
        registered = 0
        with cls._lock:
            cls._external_servers[server_id] = {
                "enabled": enabled,
                "config": server_config or {},
                "tool_names": [],
            }
            for t in tools:
                name = t.get("name")
                if not name:
                    continue
                prefixed = f"{server_id}__{name}"
                if prefixed in cls._tools:
                    continue  # already registered (idempotent)
                spec = ToolSpec(
                    name=prefixed,
                    category="External MCP",
                    risk_tier=RiskTier.MUTATING,  # default-deny until reviewed
                    scope_kind=ScopeKind.EXTERNAL,
                    source="external_mcp",
                    external_server_id=server_id,
                    read_only_hint=False,
                )
                cls._tools[prefixed] = spec
                cls._external_servers[server_id]["tool_names"].append(prefixed)
                registered += 1
        return registered

    @classmethod
    def unregister_external_server(cls, server_id: str) -> int:
        """Remove all tools from an external MCP server (e.g., when server deleted from config)."""
        removed = 0
        with cls._lock:
            srv = cls._external_servers.pop(server_id, None)
            if srv:
                for tname in srv.get("tool_names", []):
                    cls._tools.pop(tname, None)
                    removed += 1
        return removed

    @classmethod
    def set_external_server_enabled(cls, server_id: str, enabled: bool) -> bool:
        """Enable/disable all tools from an external server."""
        with cls._lock:
            srv = cls._external_servers.get(server_id)
            if not srv:
                return False
            srv["enabled"] = enabled
            # Also update tool specs' read_only_hint for quick policy checks
            for tname in srv.get("tool_names", []):
                spec = cls._tools.get(tname)
                if spec:
                    cls._tools[tname] = ToolSpec(
                        name=spec.name,
                        category=spec.category,
                        risk_tier=spec.risk_tier,
                        scope_kind=spec.scope_kind,
                        path_args=spec.path_args,
                        mutates_state=spec.mutates_state,
                        source=spec.source,
                        external_server_id=spec.external_server_id,
                        read_only_hint=not enabled,  # disabled = hidden from list_tools
                    )
            return True

    @classmethod
    def is_external_server_enabled(cls, server_id: str) -> bool:
        with cls._lock:
            srv = cls._external_servers.get(server_id)
            return srv["enabled"] if srv else False

    @classmethod
    def list_external_servers(cls) -> dict[str, dict[str, Any]]:
        """List all external servers with their status and tool counts."""
        with cls._lock:
            return {k: dict(v) for k, v in cls._external_servers.items()}

    @classmethod
    def get_external_tool_names(cls, server_id: str) -> list[str]:
        with cls._lock:
            srv = cls._external_servers.get(server_id)
            return list(srv.get("tool_names", [])) if srv else []

    @classmethod
    def clear_all_external(cls) -> int:
        """Remove all external MCP tools (used on config reset)."""
        removed = 0
        with cls._lock:
            for srv in cls._external_servers.values():
                for tname in srv.get("tool_names", []):
                    cls._tools.pop(tname, None)
                    removed += 1
            cls._external_servers.clear()
        return removed


# Initialize built-in registry on module import
ToolRegistry._register_builtins()


# Back-compat exports for existing code
TOOL_CATALOG: list[dict[str, Any]] = [
    {"name": t.name, "category": t.category, "read_only": t.read_only_hint}
    for t in ToolRegistry.list_all()
]
TOOL_META_BY_NAME: dict[str, dict[str, Any]] = {t.name: {"read_only": t.read_only_hint} for t in ToolRegistry.list_all()}
