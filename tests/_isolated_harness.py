"""Shared isolation sandbox & zero-production-delta verification helpers for test suites (M6 / T-020)."""

from __future__ import annotations

import copy
import hashlib
import json
import sys
import tempfile
from collections import deque
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import admin
import agent_brain
import config as cfg
import process_supervisor
import profiles
import security
import server as mcp_server
import watchdog
from tools import context_tools, mcp_bridge, productivity

_PROD_TRACKED_FILES = (
    "config.json",
    "memory.md",
    "prompts.json",
    "tasks.json",
    "templates.json",
    "profiles.json",
    "mcp_servers.json",
    "AGENT_RULES.md",
    "undo/index.json",
    "logs/actions.log",
    "logs/runtime.json",
    "logs/jobs.json",
    "admin-totp.txt",
)


def snapshot_production_state(root: Path = ROOT) -> dict[str, tuple[int, str]]:
    """Fingerprint live workspace files before tests so zero-delta can be proven."""
    snap: dict[str, tuple[int, str]] = {}
    for rel in _PROD_TRACKED_FILES:
        p = root / rel
        if p.exists() and p.is_file():
            try:
                data = p.read_bytes()
                h = hashlib.sha256(data).hexdigest() if len(data) < 2_000_000 else "large"
                snap[rel] = (len(data), h)
            except OSError:
                pass
    return snap


def verify_zero_production_delta(root: Path, before: dict[str, tuple[int, str]]) -> tuple[bool, list[str]]:
    """Compare live workspace fingerprints against `before` and list any deltas."""
    after = snapshot_production_state(root)
    diffs: list[str] = []
    for k, old_v in before.items():
        if k not in after:
            diffs.append(f"deleted:{k}")
        elif after[k] != old_v:
            diffs.append(f"modified:{k}")
    for k in after:
        if k not in before:
            diffs.append(f"created:{k}")
    return len(diffs) == 0, diffs


def extract_tool_text(res: Any) -> str:
    """Extract normalized plain text from `PolicyFastMCP.call_tool()` output."""
    if isinstance(res, tuple) and res:
        res = res[0]
    if hasattr(res, "content"):
        res = res.content
    if isinstance(res, (list, tuple)) and res:
        first = res[0]
        if hasattr(first, "text"):
            return str(first.text)
        if isinstance(first, dict) and "text" in first:
            return str(first["text"])
        return str(first)
    return str(res)


@contextmanager
def isolated_agent_sandbox(prefix: str = ".gpa_legacy_iso_"):
    """Redirect config, security, server, admin, tools, and ProcessSupervisor into an isolated temp dir."""
    with tempfile.TemporaryDirectory(prefix=prefix, dir=Path.home()) as td:
        tdp = Path(td)
        runtime_dir = tdp / "runtime"
        workspace_dir = tdp / "workspace"
        vault_dir = tdp / "vault"
        for d in (
            runtime_dir,
            workspace_dir,
            vault_dir,
            runtime_dir / "logs",
            runtime_dir / "shots",
            runtime_dir / "undo",
            runtime_dir / "approvals",
        ):
            d.mkdir(parents=True, exist_ok=True)

        fake_mcp_token = "gpa_iso_mcp_token_9876543210abcdef"
        fake_adm_token = "gpa_iso_adm_token_fedcba0123456789"
        (runtime_dir / "secret-token.txt").write_text(fake_mcp_token + "\n", encoding="utf-8")
        (runtime_dir / "admin-token.txt").write_text(fake_adm_token + "\n", encoding="utf-8")
        (runtime_dir / "AGENT_RULES.md").write_text("# Isolated Test Rules\nVerify safely.\n", encoding="utf-8")
        (runtime_dir / "prompts.json").write_text("[]\n", encoding="utf-8")
        (runtime_dir / "tasks.json").write_text("[]\n", encoding="utf-8")
        (runtime_dir / "templates.json").write_text("[]\n", encoding="utf-8")

        cfg_f = runtime_dir / "config.json"
        base_cfg = copy.deepcopy(cfg.DEFAULT_CONFIG)
        base_cfg["security"]["default_policy"] = "allow"
        base_cfg["security"]["require_approval"] = False
        base_cfg["security"]["undo_enabled"] = True
        base_cfg["security"]["access_scope"]["mode"] = "project"
        base_cfg["security"]["access_scope"]["allowed_projects"] = [str(workspace_dir)]
        base_cfg["security"]["access_scope"]["allowed_apps"] = []
        base_cfg["features"]["memory_file"] = "memory.md"
        base_cfg["features"]["obsidian_vault_dir"] = str(vault_dir)
        cfg_f.write_text(json.dumps(base_cfg, indent=2) + "\n", encoding="utf-8")

        orig_load = cfg.load
        orig_save = cfg.save
        orig_get = cfg.get
        orig_set_value = cfg.set_value

        def _iso_load(path: Path | None = None, *, force: bool = False) -> dict[str, Any]:
            target = cfg_f if path is None or path == cfg.CONFIG_FILE else path
            return orig_load(target, force=force)

        def _iso_save(data: dict[str, Any], path: Path | None = None) -> dict[str, Any]:
            target = cfg_f if path is None or path == cfg.CONFIG_FILE else path
            return orig_save(data, path=target)

        def _iso_get(dotted_key: str, default: Any = None, path: Path | None = None) -> Any:
            target = cfg_f if path is None or path == cfg.CONFIG_FILE else path
            return orig_get(dotted_key, default=default, path=target)

        def _iso_set_value(dotted_key: str, value: Any, path: Path | None = None) -> dict[str, Any]:
            target = cfg_f if path is None or path == cfg.CONFIG_FILE else path
            return orig_set_value(dotted_key, value, path=target)

        sup = process_supervisor.ProcessSupervisor(
            logs_dir=runtime_dir / "logs",
            jobs_file=runtime_dir / "logs" / "jobs.json",
        )

        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(cfg, "BASE_DIR", runtime_dir))
            stack.enter_context(mock.patch.object(cfg, "CONFIG_FILE", cfg_f))
            stack.enter_context(mock.patch.object(cfg, "load", side_effect=_iso_load))
            stack.enter_context(mock.patch.object(cfg, "save", side_effect=_iso_save))
            stack.enter_context(mock.patch.object(cfg, "get", side_effect=_iso_get))
            stack.enter_context(mock.patch.object(cfg, "set_value", side_effect=_iso_set_value))

            stack.enter_context(mock.patch.object(security, "BASE_DIR", runtime_dir))
            stack.enter_context(mock.patch.object(security, "LOGS_DIR", runtime_dir / "logs"))
            stack.enter_context(mock.patch.object(security, "ACTION_LOG", runtime_dir / "logs" / "actions.log"))
            stack.enter_context(mock.patch.object(security, "APPROVALS_DIR", runtime_dir / "approvals"))
            stack.enter_context(mock.patch.object(security, "APPROVALS_FILE", runtime_dir / "approvals" / "pending.json"))
            stack.enter_context(mock.patch.object(security, "UNDO_DIR", runtime_dir / "undo"))
            stack.enter_context(mock.patch.object(security, "UNDO_INDEX_FILE", runtime_dir / "undo" / "index.json"))
            stack.enter_context(mock.patch.object(security, "TOTP_FILE", runtime_dir / "admin-totp.txt"))
            stack.enter_context(mock.patch.object(security, "_call_timestamps", deque()))

            stack.enter_context(mock.patch.object(mcp_server, "BASE_DIR", runtime_dir))
            stack.enter_context(mock.patch.object(mcp_server, "ACTION_LOG", runtime_dir / "logs" / "actions.log"))
            stack.enter_context(mock.patch.object(mcp_server._mcp_bridge, "list_external_tools", side_effect=lambda *a, **k: []))

            stack.enter_context(mock.patch.object(admin, "BASE_DIR", runtime_dir))
            stack.enter_context(mock.patch.object(admin, "LOGS_DIR", runtime_dir / "logs"))
            stack.enter_context(mock.patch.object(admin, "SHOTS_DIR", runtime_dir / "shots"))
            stack.enter_context(mock.patch.object(admin, "PROMPTS_FILE", runtime_dir / "prompts.json"))
            stack.enter_context(mock.patch.object(admin, "TASKS_FILE", runtime_dir / "tasks.json"))
            stack.enter_context(mock.patch.object(admin, "TEMPLATES_FILE", runtime_dir / "templates.json"))
            stack.enter_context(mock.patch.object(admin, "HEARTBEAT_FILE", runtime_dir / "logs" / "heartbeat.json"))
            stack.enter_context(mock.patch.object(admin, "STATE_FILE", runtime_dir / "logs" / "state.json"))
            stack.enter_context(mock.patch.object(admin, "ACTION_LOG", runtime_dir / "logs" / "actions.log"))
            stack.enter_context(mock.patch.object(admin, "URL_FILE", runtime_dir / "public-url.txt"))

            stack.enter_context(mock.patch.object(agent_brain, "ROOT", runtime_dir))
            stack.enter_context(mock.patch.object(agent_brain, "RULES_PATH", runtime_dir / "AGENT_RULES.md"))

            stack.enter_context(mock.patch.object(profiles, "BASE_DIR", runtime_dir))
            stack.enter_context(mock.patch.object(profiles, "PROFILES_FILE", runtime_dir / "profiles.json"))

            stack.enter_context(mock.patch.object(productivity, "BASE_DIR", runtime_dir))
            stack.enter_context(mock.patch.object(productivity, "LOGS_DIR", runtime_dir / "logs"))
            stack.enter_context(mock.patch.object(productivity, "SHOTS_DIR", runtime_dir / "shots"))
            stack.enter_context(mock.patch.object(productivity, "CLIP_HISTORY_FILE", runtime_dir / "logs" / "clipboard-history.json"))

            stack.enter_context(mock.patch.object(context_tools, "BASE_DIR", runtime_dir))
            stack.enter_context(mock.patch.object(context_tools, "PROMPTS_FILE", runtime_dir / "prompts.json"))

            stack.enter_context(mock.patch.object(mcp_bridge, "BASE_DIR", runtime_dir))
            stack.enter_context(mock.patch.object(mcp_bridge, "MCP_SERVERS_FILE", runtime_dir / "mcp_servers.json"))

            stack.enter_context(mock.patch.object(watchdog, "BASE", runtime_dir))
            stack.enter_context(mock.patch.object(watchdog, "LOGS", runtime_dir / "logs"))
            stack.enter_context(mock.patch.object(watchdog, "TASKS_FILE", runtime_dir / "tasks.json"))
            stack.enter_context(mock.patch.object(watchdog, "RUNTIME", runtime_dir / "logs" / "runtime.json"))
            stack.enter_context(mock.patch.object(watchdog, "LOG_FILE", runtime_dir / "logs" / "watchdog.log"))
            stack.enter_context(mock.patch.object(watchdog, "HEARTBEAT", runtime_dir / "logs" / "heartbeat.json"))
            stack.enter_context(mock.patch.object(watchdog, "STATE", runtime_dir / "logs" / "watchdog-state.json"))
            stack.enter_context(mock.patch.object(watchdog, "_TASK_HMAC_KEY_FILE", runtime_dir / "logs" / "task-integrity.key"))

            stack.enter_context(mock.patch.object(process_supervisor, "get_supervisor", return_value=sup))
            try:
                yield {
                    "root": tdp,
                    "runtime": runtime_dir,
                    "workspace": workspace_dir,
                    "vault": vault_dir,
                    "config": cfg_f,
                    "fake_mcp_token": fake_mcp_token,
                    "fake_admin_token": fake_adm_token,
                    "action_log": runtime_dir / "logs" / "actions.log",
                    "supervisor": sup,
                }
            finally:
                try:
                    sup.shutdown()
                except Exception:
                    pass
