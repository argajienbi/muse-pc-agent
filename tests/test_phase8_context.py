r"""Phase 8 verification suite — Muse Context Integration & Memory Head+Tail Bootstrap:
- Default mode (100% isolated inside `tempfile.TemporaryDirectory()`, ZERO production runtime writes):
  1. Unit checks for `_summarize_memory()`, `_slice_head_clean()`, `_slice_tail_clean()`, and `agent_bootstrap()`:
     - Memory under budget, at exact budget, just over budget, and long head+tail (60% / 40%)
     - Budget 0, negative budget, and very small budgets (`avail <= 20` and `avail == 21`)
     - Empty, whitespace-only, and missing memory files
     - Very long single-line text without newlines
     - CRLF (`\r\n`) and CR (`\r`) newline normalization
     - Unicode & combined emoji clusters (ZWJ sequences, skin tones, combining marks, flag pairs)
     - Clean tail/head boundary preservation (no over-trimming when aligned to paragraph/line boundary)
     - Secret sanitization in BOTH head and tail before truncation without modifying original file
     - `_backup_and_restore()` hardening: exception restore, per-file independent restore on lock/OSError,
       non-silenced error reporting, atomic write, and `config.json` restored BEFORE temporary file cleanup
  2. Isolated in-process MCP integration checks via `PolicyFastMCP.list_tools()` / `call_tool()`:
     - Redirects `config.json`, `AGENT_RULES.md`, `memory.md`, `prompts.json`, `undo/`, `undo/index.json`,
       `logs/actions.log`, and synthetic tokens strictly to a temporary directory
     - Verifies all 62 built-in tools, `memory_write`/`memory_read`, secret blocking & read-time redaction,
       head+tail bootstrap after `memory_write(append=True)`, `prompt_list`, and `prompt_get`
     - Proves `memory_write()` undo snapshots and audit logs stay strictly inside temp dir (0 production delta)
- Optional live modes (explicit opt-in only — NEVER executed by default):
  - `--live-readonly`: non-mutating check against a running MCP server (zero file/undo/log writes)
  - `--live-mutate`: legacy live MCP + Admin mutation test with hardened `_backup_and_restore()`;
    only run against a dedicated/idle instance because live `memory_write` appends to the target server's
    `undo/` and `logs/actions.log`.

Run safe isolated verification (default):
  .\.venv\Scripts\python.exe tests/test_phase8_context.py
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import hashlib
import http.cookiejar
import json
import os
import platform
import sys
import tempfile
import time
import urllib.request
from collections import deque
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import agent_brain
import capabilities
import config as cfg
import platform_os as pos
import security
import server as mcp_server
from tools import context_tools, productivity

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

FAILS = 0


def check(label: str, cond: bool, detail: str = "") -> None:
    global FAILS
    mark = "PASS" if cond else "FAIL"
    print(f"[{mark}] {label}" + (f" ({detail})" if detail else ""))
    if not cond:
        FAILS += 1


def _extract_tool_text(res: Any) -> str:
    if isinstance(res, tuple) and res:
        res = res[0]
    if hasattr(res, "content"):
        res = res.content
    if isinstance(res, (list, tuple)) and res:
        first = res[0]
        return str(getattr(first, "text", first))
    return str(res or "")


def _atomic_write_bytes(path: Path, data: bytes, *, retries: int = 8, delay: float = 0.05) -> None:
    """Atomically write raw bytes via a sibling temp file + os.replace() with lock retries."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.restore.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        last_err: OSError | None = None
        for attempt in range(max(1, retries)):
            try:
                os.replace(tmp_path, path)
                return
            except OSError as exc:
                last_err = exc
                if attempt + 1 < retries:
                    time.sleep(delay)
        raise OSError(f"Atomic restore failed for '{path}' after {retries} attempt(s): {last_err}") from last_err
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _unlink_with_retry(path: Path, *, retries: int = 8, delay: float = 0.05) -> None:
    """Delete a file with retry handling for transient Windows locks; never swallow persistent errors."""
    last_err: OSError | None = None
    for attempt in range(max(1, retries)):
        if not path.exists():
            return
        try:
            path.unlink()
            return
        except FileNotFoundError:
            return
        except OSError as exc:
            last_err = exc
            if attempt + 1 < retries:
                time.sleep(delay)
    if path.exists():
        raise OSError(f"Cleanup unlink failed for '{path}' after {retries} attempt(s): {last_err}") from last_err


@contextmanager
def _backup_and_restore(
    paths: list[Path],
    extra_cleanup: list[Path] | None = None,
    *,
    refresh_config: bool = True,
):
    """Snapshot raw bytes of `paths` before yield and restore independently + atomically in `finally:`.

    Guarantees:
    - Each tracked file is restored independently so a failure on one file never aborts restoring others.
    - `config.json` is always restored FIRST (before deleting temporary memory files in `extra_cleanup`).
    - Restored files are verified byte-for-byte immediately after atomic write.
    - Any restore, config-refresh, or cleanup error is collected, printed to stderr, and raised (never hidden).
    """
    backups: dict[Path, bytes | None] = {p: (p.read_bytes() if p.exists() else None) for p in paths}
    # Always restore config.json first so `features.memory_file` points back before temp memory deletion.
    ordered_items = sorted(backups.items(), key=lambda kv: (0 if kv[0].name == "config.json" else 1))
    body_exc: BaseException | None = None
    try:
        yield backups
    except BaseException as exc:
        body_exc = exc
        raise
    finally:
        restore_errors: list[str] = []

        # 1. Restore every tracked file independently using atomic replacement + byte-for-byte check
        for p, orig in ordered_items:
            try:
                if orig is not None:
                    before_mtime = p.stat().st_mtime if p.exists() else None
                    _atomic_write_bytes(p, orig)
                    if p.name == "config.json" and before_mtime is not None:
                        try:
                            cur_mtime = p.stat().st_mtime
                            if cur_mtime == before_mtime:
                                os.utime(p, (time.time(), before_mtime + 0.05))
                        except OSError:
                            pass
                    actual = p.read_bytes()
                    if actual != orig:
                        restore_errors.append(
                            f"Byte-for-byte verification mismatch for '{p}' "
                            f"(expected {len(orig)}B, got {len(actual)}B)"
                        )
                elif p.exists():
                    _unlink_with_retry(p)
                    if p.exists():
                        restore_errors.append(f"Expected newly created file '{p}' to be removed, but it still exists")
            except Exception as exc:
                restore_errors.append(f"Failed to restore '{p}': {exc}")

        # 2. Refresh in-process config cache after restoring config.json
        if refresh_config:
            try:
                cfg.load(force=True)
            except Exception as exc:
                restore_errors.append(f"Failed to refresh config after restore: {exc}")

        # 3. Clean up extra temporary files AFTER config.json & tracked files are restored
        for ep in extra_cleanup or []:
            try:
                if ep.exists():
                    _unlink_with_retry(ep)
                if ep.exists():
                    restore_errors.append(f"Temporary cleanup target '{ep}' still exists")
            except Exception as exc:
                restore_errors.append(f"Failed to remove temporary file '{ep}': {exc}")

        # 4. Never hide restore or cleanup errors
        if restore_errors:
            msg = "Backup/restore errors encountered:\n- " + "\n- ".join(restore_errors)
            print(f"[ERROR] {msg}", file=sys.stderr)
            raise RuntimeError(msg) from body_exc


@contextmanager
def _isolated_runtime_env(tdp: Path, *, fake_mcp_token: str = "test_mcp_tok_isolated_1234567890", fake_admin_token: str = "test_adm_tok_isolated_0987654321"):
    """Redirect ALL config, rules, memory, prompts, undo, audit log, and secret lookups into `tdp`."""
    cfg_f = tdp / "config.json"
    rules_f = tdp / "AGENT_RULES.md"
    prompts_f = tdp / "prompts.json"
    undo_dir = tdp / "undo"
    undo_idx = undo_dir / "index.json"
    logs_dir = tdp / "logs"
    action_log = logs_dir / "actions.log"

    base_cfg = copy.deepcopy(cfg.DEFAULT_CONFIG)
    # Phase 0: Configure conservative defaults for isolated testing
    base_cfg["security"]["default_policy"] = "allow"
    base_cfg["security"]["require_approval"] = False
    base_cfg["security"]["access_scope"]["mode"] = "full"
    base_cfg["security"]["access_scope"]["allowed_projects"] = [str(tdp)]
    base_cfg["security"]["access_scope"]["allowed_apps"] = []
    base_cfg["security"]["undo_enabled"] = True
    base_cfg["features"]["memory_file"] = "memory.md"
    cfg_f.write_text(json.dumps(base_cfg, indent=2) + "\n", encoding="utf-8")
    rules_f.write_text("# Isolated Rules\nAlways verify.\n", encoding="utf-8")
    prompts_f.write_text("[]\n", encoding="utf-8")
    (tdp / "secret-token.txt").write_text(fake_mcp_token, encoding="utf-8")
    (tdp / "admin-token.txt").write_text(fake_admin_token, encoding="utf-8")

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

    async def _no_external_tools():
        return []

    with ExitStack() as stack:
        stack.enter_context(mock.patch.object(cfg, "load", side_effect=_iso_load))
        stack.enter_context(mock.patch.object(cfg, "save", side_effect=_iso_save))
        stack.enter_context(mock.patch.object(cfg, "get", side_effect=_iso_get))
        stack.enter_context(mock.patch.object(cfg, "set_value", side_effect=_iso_set_value))
        stack.enter_context(mock.patch.object(agent_brain, "RULES_PATH", rules_f))
        stack.enter_context(mock.patch.object(productivity, "BASE_DIR", tdp))
        stack.enter_context(mock.patch.object(context_tools, "PROMPTS_FILE", prompts_f))
        stack.enter_context(mock.patch.object(security, "BASE_DIR", tdp))
        stack.enter_context(mock.patch.object(security, "UNDO_DIR", undo_dir))
        stack.enter_context(mock.patch.object(security, "UNDO_INDEX_FILE", undo_idx))
        stack.enter_context(mock.patch.object(security, "LOGS_DIR", logs_dir))
        stack.enter_context(mock.patch.object(security, "ACTION_LOG", action_log))
        stack.enter_context(mock.patch.object(security, "_call_timestamps", deque()))
        stack.enter_context(mock.patch.object(mcp_server, "ACTION_LOG", action_log))
        stack.enter_context(mock.patch.object(mcp_server._mcp_bridge, "list_external_tools", side_effect=_no_external_tools))
        stack.enter_context(mock.patch.dict(os.environ, {"MUSE_AGENT_TOKEN": fake_mcp_token}))
        yield {
            "root": tdp,
            "config": cfg_f,
            "rules": rules_f,
            "memory": tdp / "memory.md",
            "prompts": prompts_f,
            "undo_dir": undo_dir,
            "undo_index": undo_idx,
            "action_log": action_log,
            "mcp_token": fake_mcp_token,
            "admin_token": fake_admin_token,
        }


def _prod_memory_filename() -> str:
    """Resolve production memory filename directly from ROOT/config.json (never patched cfg)."""
    cfg_file = ROOT / "config.json"
    if cfg_file.is_file():
        try:
            raw = json.loads(cfg_file.read_text(encoding="utf-8-sig"))
            if isinstance(raw, dict):
                feat = raw.get("features") or {}
                if isinstance(feat, dict):
                    val = str(feat.get("memory_file") or "").strip()
                    if val:
                        return Path(val).name
        except (OSError, ValueError):
            pass
    return "memory.md"


def _fingerprint_file(path: Path) -> tuple[bool, int, int, int, str | None]:
    """Read-only file fingerprint: (exists, size, mtime_ns, ctime_ns, sha256_hex)."""
    if not path.exists():
        return (False, 0, 0, 0, None)
    st = path.stat()
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return (True, st.st_size, st.st_mtime_ns, st.st_ctime_ns, digest)


def _snapshot_dir_recursive(root_dir: Path) -> dict[str, Any]:
    """Read-only recursive snapshot of a directory tree, including subfolder payload files."""
    if not root_dir.exists():
        return {"exists": False, "entries": {}}
    entries: dict[str, Any] = {}
    for entry in sorted(root_dir.rglob("*"), key=lambda p: p.relative_to(root_dir).as_posix()):
        rel = entry.relative_to(root_dir).as_posix()
        if entry.is_dir():
            st = entry.stat()
            entries[rel] = ("dir", 0, st.st_mtime_ns, None)
        elif entry.is_file():
            st = entry.stat()
            digest = hashlib.sha256(entry.read_bytes()).hexdigest()
            entries[rel] = ("file", st.st_size, st.st_mtime_ns, digest)
        else:
            entries[rel] = ("other", 0, 0, None)
    return {"exists": True, "entries": entries}


def _snapshot_production_state() -> dict[str, Any]:
    """Capture read-only fingerprint of real production runtime files, logs/actions.log, and recursive undo/."""
    prod_files = [
        ROOT / "config.json",
        ROOT / "AGENT_RULES.md",
        ROOT / _prod_memory_filename(),
        ROOT / "prompts.json",
        ROOT / "undo" / "index.json",
    ]
    return {
        "files": {str(p): _fingerprint_file(p) for p in prod_files},
        "action_log": _fingerprint_file(ROOT / "logs" / "actions.log"),
        "undo_tree": _snapshot_dir_recursive(ROOT / "undo"),
    }


def _admin_login(base_url: str, admin_token: str) -> tuple[urllib.request.OpenerDirector, str]:
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    req = urllib.request.Request(
        f"{base_url}/api/login",
        data=json.dumps({"token": admin_token}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with opener.open(req, timeout=8) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return opener, str(data.get("csrf_token", ""))


def _api(
    opener: urllib.request.OpenerDirector,
    base_url: str,
    path: str,
    method: str = "GET",
    csrf: str = "",
    body: dict | None = None,
) -> tuple[int, dict]:
    headers: dict[str, str] = {}
    data = None
    if csrf:
        headers["X-CSRF-Token"] = csrf
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(f"{base_url}{path}", data=data, headers=headers, method=method)
    with opener.open(req, timeout=8) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def run_unit_checks() -> None:
    """Isolated temp-dir unit tests for head+tail truncation, edge cases, secrets, and backup/restore hardening."""
    tm = {t.name: t.fn for t in mcp_server.mcp._tool_manager.list_tools()}
    budget = context_tools._MAX_BOOTSTRAP_MEMORY_SUMMARY_CHARS
    full_budget = context_tools._MAX_BOOTSTRAP_FULL_MEMORY_CHARS
    marker = context_tools._MEMORY_TRUNCATION_MARKER

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        with _isolated_runtime_env(tdp) as env:
            mem_f: Path = env["memory"]

            # A1. Memory below budget
            under_text = "# Identity\nShort persistent memory under budget.\n"
            mem_f.write_text(under_text, encoding="utf-8")
            b_under = json.loads(tm["agent_bootstrap"]())["memory_context"]
            check(
                "Unit A1: memory below budget is not truncated",
                (not b_under["truncated"]) and b_under["summary"] == under_text and len(b_under["summary"]) <= budget,
                f"len={len(b_under['summary'])}",
            )

            # A2. Memory exact at budget boundary (== 2000) and just over (== 2002)
            exact_text = "A" * budget
            mem_f.write_text(exact_text, encoding="utf-8")
            b_exact = json.loads(tm["agent_bootstrap"]())["memory_context"]
            check(
                "Unit A2a: memory exact at budget (2000) is not truncated",
                (not b_exact["truncated"]) and len(b_exact["summary"]) == budget,
                f"len={len(b_exact['summary'])}",
            )

            over_text = ("H" * 1000) + "\n" + ("M" * 500) + "\n" + ("T" * 500)  # 2002 chars
            mem_f.write_text(over_text, encoding="utf-8")
            b_over = json.loads(tm["agent_bootstrap"]())["memory_context"]
            check(
                "Unit A2b: memory just over budget (2002) sets truncated=True and stays <= budget",
                b_over["truncated"] and len(b_over["summary"]) <= budget and "middle truncated" in b_over["summary"],
                f"len={len(b_over['summary'])}",
            )

            # A3. Memory > 2000 chars with Markdown paragraphs, head identity, middle filler, tail latest note, & head+tail secrets
            dummy_head_secret = "ghp_" + "HeadSecretToken1234567890abcd"
            dummy_tail_secret = "sk-proj-" + "TailSecretToken_1234567890abcd"
            head_block = (
                "# Permanent Identity\n"
                "HEAD_CONTEXT_ANCHOR: Primary developer workstation profile.\n"
                f"Accidental head secret: {dummy_head_secret}\n\n"
            )
            mid_blocks = "".join(
                f"## Historical Entry {i}\nRoutine log details for entry {i} spanning a paragraph.\n\n"
                for i in range(1, 40)
            )
            tail_block = (
                "## Latest Session Update\n"
                "TAIL_LATEST_APPEND_MARKER: Just verified Linux deployment.\n"
                f"Accidental tail secret: {dummy_tail_secret}\n"
            )
            long_mem = head_block + mid_blocks + tail_block
            mem_f.write_text(long_mem, encoding="utf-8")
            orig_long_bytes = mem_f.read_bytes()

            b_long = json.loads(tm["agent_bootstrap"]())["memory_context"]
            s_long = b_long["summary"]
            check(
                "Unit A3a: >2000 memory sets truncated=True and len <= 2000",
                b_long["truncated"] and len(s_long) <= budget,
                f"total={len(long_mem)} summary_len={len(s_long)}",
            )
            check("Unit A3b: head identity preserved in summary", "HEAD_CONTEXT_ANCHOR" in s_long)
            check("Unit A3c: latest appended tail note preserved in summary", "TAIL_LATEST_APPEND_MARKER" in s_long)
            check("Unit A3d: middle truncation marker present", "middle truncated" in s_long and "memory_read" in s_long)
            check(
                "Unit A3e: secrets in BOTH head and tail are redacted",
                (dummy_head_secret not in s_long) and (dummy_tail_secret not in s_long) and s_long.count("[REDACTED]") >= 2,
            )
            check("Unit A3f: original memory file untouched by read sanitization", mem_f.read_bytes() == orig_long_bytes)

            # A4. include_full_memory=True over 16000 chars also obeys full_budget and preserves head + tail
            huge_mem = head_block + ("## Filler Paragraph\n" + ("z" * 400) + "\n\n") * 45 + tail_block
            mem_f.write_text(huge_mem, encoding="utf-8")
            b_huge = json.loads(tm["agent_bootstrap"](include_full_memory=True))["memory_context"]
            check(
                "Unit A4: include_full_memory respects 16000 budget with head+tail",
                b_huge["truncated"]
                and len(b_huge["summary"]) <= full_budget
                and "HEAD_CONTEXT_ANCHOR" in b_huge["summary"]
                and "TAIL_LATEST_APPEND_MARKER" in b_huge["summary"],
                f"total={len(huge_mem)} summary_len={len(b_huge['summary'])}",
            )

            # A5 (W2/W6). Budget zero and negative budgets
            s_z_nonempty, t_z_nonempty = context_tools._summarize_memory("non-empty content", 0)
            s_z_empty, t_z_empty = context_tools._summarize_memory("", 0)
            s_neg_nonempty, t_neg_nonempty = context_tools._summarize_memory("non-empty content", -25)
            s_neg_empty, t_neg_empty = context_tools._summarize_memory("", -25)
            check(
                "Unit A5: budget 0 and negative return empty string safely without negative slicing",
                (s_z_nonempty == "" and t_z_nonempty is True)
                and (s_z_empty == "" and t_z_empty is False)
                and (s_neg_nonempty == "" and t_neg_nonempty is True)
                and (s_neg_empty == "" and t_neg_empty is False),
            )

            # A6 (W6). Very small budgets (avail <= 20 vs avail == 21)
            sample_100 = "HEAD_" + ("0123456789" * 9) + "_TAIL"
            s_tiny, t_tiny = context_tools._summarize_memory(sample_100, 10)
            check(
                "Unit A6a: tiny budget (10) truncates cleanly to <= 10 without marker overflow",
                t_tiny is True and len(s_tiny) == 10 and s_tiny == sample_100[:10],
                f"len={len(s_tiny)}",
            )
            b_edge_20 = len(marker) + 20  # avail == 20 -> fallback prefix slice
            s_edge_20, t_edge_20 = context_tools._summarize_memory("X" * 300, b_edge_20)
            check(
                "Unit A6b: budget at avail==20 uses direct prefix slice <= budget",
                t_edge_20 is True and len(s_edge_20) <= b_edge_20 and marker not in s_edge_20,
                f"budget={b_edge_20} len={len(s_edge_20)}",
            )
            b_edge_21 = len(marker) + 21  # avail == 21 -> head (12) + marker + tail (9)
            s_edge_21, t_edge_21 = context_tools._summarize_memory("H" * 100 + "M" * 100 + "T" * 100, b_edge_21)
            check(
                "Unit A6c: budget at avail==21 includes head + marker + tail within exact budget",
                t_edge_21 is True
                and len(s_edge_21) <= b_edge_21
                and marker in s_edge_21
                and s_edge_21.startswith("H")
                and s_edge_21.endswith("T"),
                f"budget={b_edge_21} len={len(s_edge_21)}",
            )

            # A7 (W6). Empty file, whitespace-only file, and missing file
            mem_f.write_text("", encoding="utf-8")
            b_empty = json.loads(tm["agent_bootstrap"]())["memory_context"]
            check(
                "Unit A7a: empty memory file reports status=empty, truncated=False, and fallback summary",
                b_empty["status"] == "empty"
                and (not b_empty["truncated"])
                and b_empty["summary"] == "(memory file is empty or missing)",
            )
            mem_f.write_text("   \t\r\n\n  \r\n", encoding="utf-8")
            b_ws = json.loads(tm["agent_bootstrap"]())["memory_context"]
            check(
                "Unit A7b: whitespace-only memory file reports status=empty and fallback summary",
                b_ws["status"] == "empty"
                and (not b_ws["truncated"])
                and b_ws["summary"] == "(memory file is empty or missing)",
            )
            mem_f.unlink()
            b_miss = json.loads(tm["agent_bootstrap"]())["memory_context"]
            check(
                "Unit A7c: missing memory file reports status=missing and exists_on_disk=False",
                b_miss["status"] == "missing"
                and (not b_miss["exists_on_disk"])
                and (not b_miss["truncated"]),
            )

            # A8 (W6). Very long single-line text with zero newlines
            single_line = "SINGLE_HEAD_START_" + ("a" * 3500) + "_SINGLE_TAIL_END"
            s_single, t_single = context_tools._summarize_memory(single_line, budget)
            check(
                "Unit A8: very long single-line text stays <= budget and preserves head + marker + tail",
                t_single is True
                and len(s_single) <= budget
                and s_single.startswith("SINGLE_HEAD_START_")
                and s_single.endswith("_SINGLE_TAIL_END")
                and marker in s_single,
                f"len={len(s_single)}",
            )

            # A9 (W2/W6). CRLF (\r\n) and CR (\r) paragraph boundaries
            crlf_blocks = (
                "HEAD_CRLF_TITLE\r\nHead line two.\r\n\r\n"
                + "".join(f"Paragraph {i}: detail line for CRLF test.\r\n\r\n" for i in range(1, 70))
                + "TAIL_CRLF_TITLE\r\nLatest CRLF entry preserved."
            )
            s_crlf, t_crlf = context_tools._summarize_memory(crlf_blocks, budget)
            head_part_crlf, _, tail_part_crlf = s_crlf.partition(marker)
            check(
                "Unit A9a: CRLF normalized and respects clean paragraph boundaries within budget",
                t_crlf is True
                and len(s_crlf) <= budget
                and "\r" not in s_crlf
                and "HEAD_CRLF_TITLE" in head_part_crlf
                and "TAIL_CRLF_TITLE" in tail_part_crlf
                and head_part_crlf.endswith("CRLF test.")
                and tail_part_crlf.startswith("Paragraph "),
                f"len={len(s_crlf)} tail_start={tail_part_crlf[:24]!r}",
            )
            cr_blocks = crlf_blocks.replace("\r\n", "\r")
            s_cr, t_cr = context_tools._summarize_memory(cr_blocks, budget)
            check(
                "Unit A9b: bare CR normalized cleanly with head + tail preserved",
                t_cr is True
                and len(s_cr) <= budget
                and "\r" not in s_cr
                and "HEAD_CRLF_TITLE" in s_cr
                and "TAIL_CRLF_TITLE" in s_cr,
            )

            # A10 (W2/W6). Unicode & combined emoji clusters (ZWJ, skin tone, combining accents, flags)
            zwj_family = "\U0001f468\u200d\U0001f469\u200d\U0001f467\u200d\U0001f466"  # 7 code points
            zwj_dev = "\U0001f469\U0001f3fd\u200d\U0001f4bb"  # woman technologist medium skin tone (4 cp)
            flag_id = "\U0001f1ee\U0001f1e9"  # 2 RI code points
            accent_e = "e\u0301"  # base + combining acute (2 cp)
            keycap_1 = "1\ufe0f\u20e3"  # 3 cp
            unit_chunk = f"{zwj_family}{zwj_dev}{flag_id}{accent_e}{keycap_1}"

            # Force mid-cluster cut in tiny budget (avail <= 20)
            s_emoji_tiny, t_emoji_tiny = context_tools._summarize_memory("AB" + zwj_family + "CD", 5)
            check(
                "Unit A10a: tiny budget does not split ZWJ emoji cluster",
                t_emoji_tiny is True and s_emoji_tiny == "AB" and "\u200d" not in s_emoji_tiny,
                f"result={s_emoji_tiny!r}",
            )
            # Force mid-cluster cut in single-line head+tail slicing
            emoji_line = unit_chunk * 200  # 3600 code points, zero newlines
            s_emoji, t_emoji = context_tools._summarize_memory(emoji_line, 200)
            e_head, e_sep, e_tail = s_emoji.partition(marker)
            tail_first = e_tail[0] if e_tail else ""
            head_ri_tail = context_tools._count_preceding_ri(e_head, len(e_head))
            tail_ri_lead = 0
            for ch in e_tail:
                if context_tools._is_regional_indicator(ch):
                    tail_ri_lead += 1
                else:
                    break
            check(
                "Unit A10b: single-line combined emoji head+tail avoids dangling ZWJ, orphan marks, or half-flags",
                t_emoji is True
                and e_sep == marker
                and len(s_emoji) <= 200
                and bool(e_head)
                and bool(e_tail)
                and not e_head.endswith("\u200d")
                and not e_tail.startswith("\u200d")
                and not context_tools._is_grapheme_extender(tail_first)
                and (head_ri_tail % 2 == 0)
                and (tail_ri_lead % 2 == 0)
                and zwj_family in e_head
                and keycap_1 in e_tail,
                f"len={len(s_emoji)} head_len={len(e_head)} tail_len={len(e_tail)}",
            )

            # A11 (W1/W6). Tail slice already aligned to paragraph/line boundary must NOT drop first intact paragraph
            first_tail_para = "## First Tail Para\nKeep this intact."  # short (< 45% of tail_len)
            second_tail_para = "## Second Tail Para\n" + ("Final note content. " * 6)
            exact_tail_body = first_tail_para + "\n\n" + second_tail_para
            aligned_doc = "Old prefix paragraph content.\n\n" + exact_tail_body
            tail_res_exact = context_tools._slice_tail_clean(aligned_doc, len(exact_tail_body))
            check(
                "Unit A11a: _slice_tail_clean preserves first intact paragraph when aligned to \\n\\n boundary",
                tail_res_exact == exact_tail_body and "## First Tail Para" in tail_res_exact,
                f"starts_with={tail_res_exact[:22]!r}",
            )
            # Also when start lands directly on the leading '\n' before first_tail_para
            tail_res_nl = context_tools._slice_tail_clean(aligned_doc, len(exact_tail_body) + 1)
            check(
                "Unit A11b: _slice_tail_clean preserves first intact paragraph when slice starts on leading newline",
                tail_res_nl == exact_tail_body and "## First Tail Para" in tail_res_nl,
            )
            # Conversely, when start lands MID-LINE in prefix, it SHOULD drop the broken prefix fragment
            mid_len = len(exact_tail_body) + 8  # cuts inside "content."
            tail_res_mid = context_tools._slice_tail_clean(aligned_doc, mid_len)
            check(
                "Unit A11c: _slice_tail_clean drops broken mid-line fragment and starts cleanly at next paragraph",
                tail_res_mid == exact_tail_body,
                f"starts_with={tail_res_mid[:22]!r}",
            )
            # Symmetric head boundary preservation when max_len lands right at '\n'
            head_exact_body = "# Para 1\nFirst paragraph.\n\n# Para 2\nSecond paragraph."
            head_doc = head_exact_body + "\n\n# Para 3\nThird paragraph."
            head_res_exact = context_tools._slice_head_clean(head_doc, len(head_exact_body))
            check(
                "Unit A11d: _slice_head_clean preserves intact paragraph when max_len lands exactly at newline",
                head_res_exact == head_exact_body and "# Para 2" in head_res_exact,
            )

        # B (W3/W4). Hardened _backup_and_restore unit checks (outside runtime mocks, inside temp dir)
        sim_a = tdp / "sim_file_a.md"
        sim_b = tdp / "sim_file_b.md"
        sim_cfg = tdp / "config.json"
        sim_temp = tdp / "_phase8_sim_temp.md"
        orig_a = b"ORIGINAL_A_BYTES\r\n"
        orig_b = b"ORIGINAL_B_BYTES\n"
        orig_cfg = b'{"features": {"memory_file": "memory.md"}}\n'
        sim_a.write_bytes(orig_a)
        sim_b.write_bytes(orig_b)
        sim_cfg.write_bytes(orig_cfg)

        # B1. Exception inside with-block still restores exact bytes
        try:
            with _backup_and_restore([sim_a, sim_b], refresh_config=False):
                sim_a.write_bytes(b"CORRUPTED_A")
                sim_b.write_bytes(b"CORRUPTED_B")
                raise RuntimeError("simulated test assertion failure")
        except RuntimeError:
            pass
        check(
            "Unit B1: backup/restore restores exact bytes after test exception",
            sim_a.read_bytes() == orig_a and sim_b.read_bytes() == orig_b,
        )

        # B2. Failure/lock on file A does NOT stop restoring file B, and error is explicitly raised (not hidden)
        orig_atomic = _atomic_write_bytes

        def _flaky_atomic(path: Path, data: bytes, **kwargs) -> None:
            if path == sim_a:
                raise OSError("Simulated Windows file lock on sim_file_a.md")
            orig_atomic(path, data, **kwargs)

        raised_restore_err = ""
        with mock.patch.object(sys.modules[__name__], "_atomic_write_bytes", side_effect=_flaky_atomic):
            try:
                with _backup_and_restore([sim_a, sim_b], refresh_config=False):
                    sim_a.write_bytes(b"MODIFIED_A")
                    sim_b.write_bytes(b"MODIFIED_B")
            except RuntimeError as exc:
                raised_restore_err = str(exc)
        check(
            "Unit B2a: restore failure on one file still restores remaining files byte-for-byte",
            sim_b.read_bytes() == orig_b,
        )
        check(
            "Unit B2b: restore failure is explicitly raised and reported (never silently hidden)",
            "sim_file_a.md" in raised_restore_err and "Simulated Windows file lock" in raised_restore_err,
        )
        sim_a.write_bytes(orig_a)

        # B3. config.json MUST be restored BEFORE extra_cleanup temp memory file is deleted
        event_order: list[str] = []

        def _spy_atomic(path: Path, data: bytes, **kwargs) -> None:
            event_order.append(f"restore:{path.name}")
            orig_atomic(path, data, **kwargs)

        orig_unlink = _unlink_with_retry

        def _spy_unlink(path: Path, **kwargs) -> None:
            event_order.append(f"cleanup:{path.name}")
            orig_unlink(path, **kwargs)

        with mock.patch.object(sys.modules[__name__], "_atomic_write_bytes", side_effect=_spy_atomic), \
             mock.patch.object(sys.modules[__name__], "_unlink_with_retry", side_effect=_spy_unlink):
            with _backup_and_restore([sim_a, sim_cfg], extra_cleanup=[sim_temp], refresh_config=False):
                sim_cfg.write_bytes(b'{"features": {"memory_file": "_phase8_sim_temp.md"}}\n')
                sim_temp.write_text("temporary memory", encoding="utf-8")
        cfg_idx = event_order.index("restore:config.json") if "restore:config.json" in event_order else -1
        tmp_idx = event_order.index("cleanup:_phase8_sim_temp.md") if "cleanup:_phase8_sim_temp.md" in event_order else -1
        check(
            "Unit B3: config.json restored strictly BEFORE temporary memory cleanup",
            0 <= cfg_idx < tmp_idx and sim_cfg.read_bytes() == orig_cfg and (not sim_temp.exists()),
            f"order={event_order}",
        )

        # B4. Persistent cleanup failure is explicitly surfaced
        sim_temp.write_text("locked temp", encoding="utf-8")
        cleanup_err = ""
        with mock.patch.object(sys.modules[__name__], "_unlink_with_retry", side_effect=OSError("Simulated unlink lock")):
            try:
                with _backup_and_restore([sim_a], extra_cleanup=[sim_temp], refresh_config=False):
                    pass
            except RuntimeError as exc:
                cleanup_err = str(exc)
        check(
            "Unit B4: temporary file cleanup failure is explicitly raised (not swallowed)",
            "_phase8_sim_temp.md" in cleanup_err and "Simulated unlink lock" in cleanup_err,
        )
        if sim_temp.exists():
            sim_temp.unlink()


async def run_isolated_integration_checks() -> None:
    """Full in-process PolicyFastMCP workflow checks isolated strictly to a temporary directory (W5)."""
    prod_before = _snapshot_production_state()

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        with _isolated_runtime_env(tdp) as env:
            fake_mcp_token = env["mcp_token"]
            fake_admin_token = env["admin_token"]
            mem_f: Path = env["memory"]
            prompts_f: Path = env["prompts"]
            undo_idx: Path = env["undo_index"]
            action_log: Path = env["action_log"]

            # Seed rules & prompt inside isolated temp storage
            agent_brain.save_rules("# Phase 8 Rules\nAlways verify before reporting.\n", persona="custom")
            long_prompt_marker = "FULL_PROMPT_ONLY_MARKER_XYZ_987654321"
            padded_text = "Inspect host metrics carefully. " + ("x" * 160) + " " + long_prompt_marker
            test_prompt_id = "prm_phase8_iso_1"
            prompts_f.write_text(
                json.dumps(
                    [
                        {
                            "id": test_prompt_id,
                            "title": "Phase8 Diagnostic Prompt",
                            "text": padded_text,
                            "tags": ["phase8", "diag"],
                        }
                    ],
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            # 1. Tool discovery through PolicyFastMCP.list_tools()
            tools = await mcp_server.mcp.list_tools()
            names = {t.name for t in tools}
            expected_names = set(capabilities.filter_available_builtin_names())
            if pos.IS_WINDOWS:
                check("Isolated MCP tool count == 62", len(tools) == 62, f"count={len(tools)}")
            else:
                check("Isolated Linux hides Windows UIA tools", "inspect_ui" not in names and "click_element" not in names)
                check("Isolated MCP tool count matches capabilities", names == expected_names, f"count={len(tools)} expected={len(expected_names)}")
            for required_tool in ("agent_bootstrap", "prompt_list", "prompt_get", "memory_read", "memory_write", "obsidian_list"):
                check(f"Isolated MCP exposes {required_tool}", required_tool in names)

            # 2. memory_write + memory_read + active token blocking
            txt_w = _extract_tool_text(
                await mcp_server.mcp.call_tool("memory_write", {"content": "Phase8 verified memory note.", "append": True})
            )
            check("Isolated memory_write appends safely", txt_w.startswith("OK:"), txt_w)

            txt_bad = _extract_tool_text(
                await mcp_server.mcp.call_tool("memory_write", {"content": f"leak {fake_mcp_token}", "append": True})
            )
            check("Isolated memory_write blocks active token", txt_bad.startswith("ERROR:"), txt_bad)

            txt_r = _extract_tool_text(await mcp_server.mcp.call_tool("memory_read", {}))
            check("Isolated memory_read returns persisted content", "Phase8 verified memory note." in txt_r)

            # 3. agent_bootstrap contract, OS detection, prompt metadata without body
            boot_raw = _extract_tool_text(await mcp_server.mcp.call_tool("agent_bootstrap", {}))
            boot = json.loads(boot_raw)
            for key in (
                "project_identity",
                "agent_rules",
                "memory_context",
                "runtime_environment",
                "prompt_catalog",
                "available_capability_domains",
                "context_version",
                "last_updated",
            ):
                check(f"Isolated agent_bootstrap contains '{key}'", key in boot)

            check("Isolated bootstrap returns rules", "Always verify before reporting." in boot["agent_rules"]["content"])
            check("Isolated bootstrap returns memory", "Phase8 verified memory note." in boot["memory_context"]["summary"])
            expected_family = "windows" if pos.IS_WINDOWS else "linux"
            check(
                "Isolated bootstrap detects host OS & arch",
                boot["runtime_environment"]["os_family"] == expected_family
                and boot["runtime_environment"]["architecture"] == (platform.machine() or "unknown"),
                f"{boot['runtime_environment']['os_family']}/{boot['runtime_environment']['architecture']}",
            )
            found_meta = next((p for p in boot["prompt_catalog"]["items"] if p["id"] == test_prompt_id), None)
            check(
                "Isolated bootstrap includes prompt metadata",
                found_meta is not None and found_meta["title"] == "Phase8 Diagnostic Prompt" and "phase8" in found_meta["tags"],
            )
            check("Isolated bootstrap omits full prompt body", long_prompt_marker not in boot_raw)
            check(
                "Isolated bootstrap leaks zero tokens",
                (fake_mcp_token not in boot_raw) and (fake_admin_token not in boot_raw),
            )

            # 4. >2000-char head+tail bootstrap via memory_write(append=True)
            head_anchor = "# Isolated Head Anchor\nPRIMARY_ISO_HEAD_CONTEXT"
            filler = "\n\n".join(f"Section {i}: " + ("narrative " * 14) for i in range(1, 24))
            await mcp_server.mcp.call_tool("memory_write", {"content": f"{head_anchor}\n\n{filler}", "append": False})
            tail_anchor = "ISO_LATEST_APPEND_NOTE_999"
            await mcp_server.mcp.call_tool("memory_write", {"content": f"## Latest Note\n{tail_anchor}", "append": True})

            boot_long_raw = _extract_tool_text(await mcp_server.mcp.call_tool("agent_bootstrap", {}))
            boot_long_mc = json.loads(boot_long_raw)["memory_context"]
            check(
                "Isolated >2000 memory bootstrap preserves head + latest appended tail within budget",
                boot_long_mc["truncated"]
                and len(boot_long_mc["summary"]) <= context_tools._MAX_BOOTSTRAP_MEMORY_SUMMARY_CHARS
                and "PRIMARY_ISO_HEAD_CONTEXT" in boot_long_mc["summary"]
                and tail_anchor in boot_long_mc["summary"],
                f"summary_len={len(boot_long_mc['summary'])} total={boot_long_mc['total_chars']}",
            )

            # 5. prompt_list & prompt_get
            plist = json.loads(_extract_tool_text(await mcp_server.mcp.call_tool("prompt_list", {"query": "Diagnostic", "tag": "phase8"})))
            check("Isolated prompt_list finds prompt by query+tag", any(p["id"] == test_prompt_id for p in plist.get("items", [])))
            pget = json.loads(_extract_tool_text(await mcp_server.mcp.call_tool("prompt_get", {"prompt_id": test_prompt_id})))
            check("Isolated prompt_get returns full body", pget.get("id") == test_prompt_id and long_prompt_marker in pget.get("text", ""))
            txt_pbad = _extract_tool_text(await mcp_server.mcp.call_tool("prompt_get", {"prompt_id": "prm_does_not_exist_999"}))
            check("Isolated prompt_get rejects unknown ID cleanly", txt_pbad.startswith("ERROR:"), txt_pbad)

            # 6. Shared credential pattern blocking & read-time sanitization + negative cases
            dummy_ghp = "ghp_" + "AbCdEf1234567890GhIjKl"
            dummy_pat = "github_pat_" + "11ABCDEFG_0123456789abcdef"
            dummy_aiza = "AIza" + "SyDummyKeyForTestOnly1234567890ABCD"
            dummy_sk_legacy = "sk-" + "DummyLegacyKeyValue1234567890abcd"
            dummy_sk_proj = "sk-proj-" + "DummyProjectKey_1234567890abcdef"
            dummy_pem = "-----BEGIN RSA PRIVATE KEY-----\nDUMMY_KEY_LINE\n-----END RSA PRIVATE KEY-----"
            dummy_secrets = [dummy_ghp, dummy_pat, dummy_aiza, dummy_sk_legacy, dummy_sk_proj, dummy_pem]
            benign_text = "Branch sk-test-my-local-feature-branch, doc ghp_demo, prefix AIza_short, BEGIN PUBLIC KEY header"

            for idx, sec_val in enumerate(dummy_secrets):
                txt_blk = _extract_tool_text(
                    await mcp_server.mcp.call_tool("memory_write", {"content": f"key={sec_val}", "append": True})
                )
                check(f"Isolated memory_write blocks dummy secret #{idx + 1}", txt_blk.startswith("ERROR:"), txt_blk)

            txt_benign = _extract_tool_text(
                await mcp_server.mcp.call_tool("memory_write", {"content": benign_text, "append": True})
            )
            check("Isolated memory_write allows benign negative-case prefixes", txt_benign.startswith("OK:"), txt_benign)

            secret_doc = (
                f"Rules Header\n"
                f"gh={dummy_ghp}\npat={dummy_pat}\ngoog={dummy_aiza}\n"
                f"oa1={dummy_sk_legacy}\noa2={dummy_sk_proj}\n{dummy_pem}\n"
                f"{benign_text}\n"
            )
            agent_brain.save_rules(secret_doc, persona="custom")
            mem_f.write_text(secret_doc, encoding="utf-8")
            sec_prm_id = "prm_phase8_iso_sec"
            prompts_f.write_text(
                json.dumps(
                    [{"id": sec_prm_id, "title": f"Prompt {dummy_ghp}", "text": secret_doc, "tags": ["sec", dummy_aiza]}],
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            boot_sec_raw = _extract_tool_text(await mcp_server.mcp.call_tool("agent_bootstrap", {"include_full_memory": True}))
            plist_sec_raw = _extract_tool_text(await mcp_server.mcp.call_tool("prompt_list", {"query": "Rules Header"}))
            pget_sec_raw = _extract_tool_text(await mcp_server.mcp.call_tool("prompt_get", {"prompt_id": sec_prm_id}))
            mem_sec_raw = _extract_tool_text(await mcp_server.mcp.call_tool("memory_read", {}))

            for label, payload in [
                ("agent_bootstrap", boot_sec_raw),
                ("prompt_list", plist_sec_raw),
                ("prompt_get", pget_sec_raw),
                ("memory_read", mem_sec_raw),
            ]:
                leaked = [s for s in dummy_secrets if s in payload]
                check(f"Isolated {label} redacts all dummy credentials", len(leaked) == 0, f"leaked={len(leaked)}")
                if label != "prompt_list":
                    check(f"Isolated {label} preserves benign negative cases", benign_text in payload)
                else:
                    check("Isolated prompt_list returns [REDACTED] in title/tags", "[REDACTED]" in payload)

            check("Isolated read sanitization preserves original temp disk file", dummy_ghp in mem_f.read_text(encoding="utf-8"))

            # 7 (W5 proof). Undo snapshots & audit log entries went strictly to temp dir
            iso_undo = json.loads(undo_idx.read_text(encoding="utf-8")) if undo_idx.exists() else []
            iso_log = action_log.read_text(encoding="utf-8") if action_log.exists() else ""
            tdp_norm = str(tdp.resolve()).lower()
            check(
                "Isolation W5a: memory_write undo snapshots captured inside temp dir",
                len(iso_undo) >= 3 and all(tdp_norm in str(Path(str(item.get("original_path", ""))).resolve()).lower() for item in iso_undo),
                f"temp_undo_entries={len(iso_undo)}",
            )
            check(
                "Isolation W5b: audit log entries captured inside temp dir",
                "memory_write" in iso_log and "memory_write_blocked" in iso_log,
            )

    prod_after = _snapshot_production_state()
    log_before = prod_before["action_log"]
    log_after = prod_after["action_log"]
    undo_before = prod_before["undo_tree"]
    undo_after = prod_after["undo_tree"]
    check(
        "Isolation W5c: ZERO production files or undo snapshots modified by isolated suite",
        prod_before == prod_after,
    )
    check(
        "Isolation W5d: production logs/actions.log fingerprint unchanged (exists/size/metadata/content)",
        log_before == log_after,
        f"exists={log_after[0]} size={log_after[1]} sha256={(log_after[4] or '')[:12]}",
    )
    check(
        "Isolation W5e: production undo/ recursive tree and subfolder payloads unchanged",
        undo_before == undo_after,
        f"exists={undo_after['exists']} recursive_entries={len(undo_after['entries'])}",
    )


async def run_live_readonly_checks(mcp_token: str, admin_token: str) -> None:
    """Strictly read-only live MCP check (zero file, undo, or audit-log mutations)."""
    port = int(cfg.get("server.port", 8767))
    url = f"http://127.0.0.1:{port}/mcp?token={mcp_token}"
    async with streamablehttp_client(url, timeout=15) as (read_stream, write_stream, _):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            tools = (await session.list_tools()).tools
            names = {t.name for t in tools}
            expected_min = 62 if pos.IS_WINDOWS else len(capabilities.filter_available_builtin_names())
            check(f"Live RO: MCP tool count >= {expected_min}", len(tools) >= expected_min, f"count={len(tools)}")
            for required_tool in ("agent_bootstrap", "prompt_list", "prompt_get", "memory_read", "memory_write", "obsidian_list"):
                check(f"Live RO: MCP exposes {required_tool}", required_tool in names)

            boot_raw = _extract_tool_text(await session.call_tool("agent_bootstrap", {}))
            boot = json.loads(boot_raw)
            check(
                "Live RO: agent_bootstrap memory summary <= 2000",
                len(boot["memory_context"]["summary"]) <= context_tools._MAX_BOOTSTRAP_MEMORY_SUMMARY_CHARS,
                f"len={len(boot['memory_context']['summary'])}",
            )
            check(
                "Live RO: no active tokens leaked in agent_bootstrap",
                (mcp_token not in boot_raw) and (admin_token not in boot_raw),
            )
            pbad = _extract_tool_text(await session.call_tool("prompt_get", {"prompt_id": "prm_does_not_exist_999"}))
            check("Live RO: unknown prompt_id returns clear ERROR", pbad.startswith("ERROR:"), pbad)


async def run_live_mutate_checks(mcp_token: str, opener, admin_url: str, csrf: str, temp_mem_name: str) -> None:
    """Opt-in live MCP + Admin mutation checks (use ONLY on a dedicated/idle non-production instance)."""
    port = int(cfg.get("server.port", 8767))
    url = f"http://127.0.0.1:{port}/mcp?token={mcp_token}"
    created_prompt_ids: list[str] = []

    try:
        cfg.set_value("features.memory_file", temp_mem_name)
        cfg.load(force=True)

        _, rules_put = _api(
            opener,
            admin_url,
            "/api/agent-rules",
            method="PUT",
            csrf=csrf,
            body={"content": "# Phase 8 Rules\nAlways verify before reporting.\n", "persona": "custom"},
        )
        check("Live Mutate: Dashboard PUT /api/agent-rules succeeds", "Always verify" in rules_put.get("content", ""))

        long_prompt_marker = "FULL_PROMPT_ONLY_MARKER_XYZ_987654321"
        padded_text = "Inspect host metrics carefully. " + ("x" * 160) + " " + long_prompt_marker
        _, prm_post = _api(
            opener,
            admin_url,
            "/api/prompts",
            method="POST",
            csrf=csrf,
            body={"title": "Phase8 Diagnostic Prompt", "text": padded_text, "tags": ["phase8", "diag"]},
        )
        test_prompt_id = str((prm_post.get("item") or {}).get("id", ""))
        if test_prompt_id:
            created_prompt_ids.append(test_prompt_id)
        check("Live Mutate: Dashboard POST /api/prompts creates prompt", bool(test_prompt_id), f"id={test_prompt_id}")

        async with streamablehttp_client(url, timeout=15) as (read_stream, write_stream, _):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                head_anchor = "# Live Head Anchor\nPRIMARY_LIVE_HEAD_CONTEXT"
                filler = "\n\n".join(f"Section {i}: " + ("narrative " * 14) for i in range(1, 24))
                await session.call_tool("memory_write", {"content": f"{head_anchor}\n\n{filler}", "append": False})
                tail_anchor = "LIVE_LATEST_APPEND_NOTE_999"
                await session.call_tool("memory_write", {"content": f"## Latest Note\n{tail_anchor}", "append": True})

                boot_long_raw = _extract_tool_text(await session.call_tool("agent_bootstrap", {}))
                boot_long_mc = json.loads(boot_long_raw)["memory_context"]
                check(
                    "Live Mutate: >2000 memory bootstrap includes head + latest appended tail within budget",
                    boot_long_mc["truncated"]
                    and len(boot_long_mc["summary"]) <= context_tools._MAX_BOOTSTRAP_MEMORY_SUMMARY_CHARS
                    and "PRIMARY_LIVE_HEAD_CONTEXT" in boot_long_mc["summary"]
                    and tail_anchor in boot_long_mc["summary"],
                    f"summary_len={len(boot_long_mc['summary'])} total={boot_long_mc['total_chars']}",
                )
    finally:
        for pid in created_prompt_ids:
            try:
                _api(opener, admin_url, f"/api/prompts/{pid}", method="DELETE", csrf=csrf)
            except Exception as exc:
                print(f"[WARN] Failed to delete temporary live prompt {pid}: {exc}", file=sys.stderr)


def main() -> int:
    parser = argparse.ArgumentParser(description="Phase 8 context bootstrap verification suite")
    parser.add_argument(
        "--live-readonly",
        action="store_true",
        help="Also run strictly read-only checks against the running MCP server (no mutations).",
    )
    parser.add_argument(
        "--live-mutate",
        action="store_true",
        help="Opt-in: run mutating live MCP + Admin checks (ONLY use on an idle/dedicated instance; writes undo/log).",
    )
    args = parser.parse_args()

    run_unit_checks()
    asyncio.run(run_isolated_integration_checks())

    if args.live_readonly:
        mcp_token = (ROOT / "secret-token.txt").read_text(encoding="utf-8").strip()
        admin_token = (ROOT / "admin-token.txt").read_text(encoding="utf-8").strip()
        asyncio.run(run_live_readonly_checks(mcp_token, admin_token))

    if args.live_mutate:
        print(
            "[WARN] --live-mutate enabled: live memory_write appends to target server undo/ and logs/actions.log. "
            "Do not use during an active user session."
        )
        cfg_path = ROOT / "config.json"
        rules_path = ROOT / "AGENT_RULES.md"
        orig_mem_name = Path(str(cfg.get("features.memory_file", "memory.md") or "memory.md")).name
        mem_path = ROOT / orig_mem_name
        prompts_path = ROOT / "prompts.json"
        temp_mem_name = "_phase8_test_memory.md"
        temp_mem_path = ROOT / temp_mem_name

        tracked = [cfg_path, rules_path, mem_path, prompts_path]
        pre_snapshot = {p: (p.read_bytes() if p.exists() else None) for p in tracked}

        with _backup_and_restore(tracked, extra_cleanup=[temp_mem_path]):
            mcp_token = (ROOT / "secret-token.txt").read_text(encoding="utf-8").strip()
            admin_token = (ROOT / "admin-token.txt").read_text(encoding="utf-8").strip()
            admin_url = f"http://127.0.0.1:{int(cfg.get('admin.port', 8768))}"
            opener, csrf = _admin_login(admin_url, admin_token)
            asyncio.run(run_live_mutate_checks(mcp_token, opener, admin_url, csrf, temp_mem_name))

        for p, expected_bytes in pre_snapshot.items():
            actual_bytes = p.read_bytes() if p.exists() else None
            check(f"Post-live restore exact match: {p.name}", actual_bytes == expected_bytes)
        check("Temporary live memory file removed", not temp_mem_path.exists())

    print(f"\nPhase 8 context checks finished: FAILS={FAILS}")
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
