r"""Isolated regression suite for M3 — Muse File-Writing Compatibility (T-013, T-014, INC-004).

Covers:
  T1  - Approved local placeholder substitution via write_template_file
  T2  - No resolved URL / secret echo in MCP return string or actions.log
  T3  - Strict mode rejection of unknown/empty placeholders without creating/mutating files
  T4  - Non-strict mode behavior and prohibition of arbitrary env expansion ($VAR, %VAR%)
  T5  - Custom GPA_CUSTOM_* placeholder validation, keyword blocks, secret blocking, single-pass substitution
  T6  - Rejection of Base64 / non-text obfuscation codecs across write_template_file, write_file, edit_file
  T7  - Security boundary parity (Access Scope, protected paths, traversal, read_only profile)
  T8  - Atomic writes & simulated mid-write failure safety (original preserved, zero .tmp leftovers)
  T9  - Line endings (CRLF/LF preservation), UTF-8 multibyte text, binary edit rejection, parent creation, append, size cap
  T10 - Undo snapshots & accurate raw-byte restoration (overwrite & create)

Run safely isolated:
    .\.venv\Scripts\python.exe -u tests/test_file_writing_compat.py
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import os
import sys
import tempfile
from collections import deque
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import agent_brain
import config as cfg
import file_io
import profiles
import security
import server as mcp_server
from mcp.server.fastmcp.exceptions import ToolError
from tools import obsidian as tools_obsidian
from tools import productivity as tools_productivity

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
        if hasattr(first, "text"):
            return first.text
        if isinstance(first, dict) and "text" in first:
            return first["text"]
        return str(first)
    return str(res)


def _snapshot_production_state() -> dict[str, Any]:
    state: dict[str, Any] = {}
    for pattern in ["config.json", "memory.md", "prompts.json", "undo/index.json", "logs/actions.log"]:
        p = ROOT / pattern
        if p.exists():
            try:
                st = p.stat()
                h = hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() and st.st_size < 1_000_000 else "large"
                state[pattern] = {"size": st.st_size, "mtime": st.st_mtime, "sha256": h}
            except OSError:
                pass
    return state


def _verify_zero_production_delta(prod_before: dict[str, Any]) -> bool:
    prod_after = _snapshot_production_state()
    for k, v in prod_before.items():
        if k not in prod_after or v != prod_after[k]:
            return False
    return True


@contextmanager
def _isolated_sandbox(tdp: Path):
    """Isolate config, runtime state, project workspace, vault, and audit logs under `tdp`."""
    runtime_dir = tdp / "runtime"
    project_dir = tdp / "workspace"
    outside_dir = tdp / "outside"
    vault_dir = tdp / "vault"
    for d in (runtime_dir, project_dir, outside_dir, vault_dir):
        d.mkdir(parents=True, exist_ok=True)

    cfg_f = runtime_dir / "config.json"
    fake_mcp_token = "gpa_m3_fake_mcp_token_9876543210"
    fake_admin_token = "gpa_m3_fake_adm_token_1234567890"
    (runtime_dir / "secret-token.txt").write_text(fake_mcp_token, encoding="utf-8")
    (runtime_dir / "admin-token.txt").write_text(fake_admin_token, encoding="utf-8")
    (runtime_dir / "public-url.txt").write_text(
        f"https://pc-agent.example.ts.net:8443/{fake_mcp_token}/mcp\n",
        encoding="utf-8",
    )

    base_cfg = copy.deepcopy(cfg.DEFAULT_CONFIG)
    base_cfg["server"]["host"] = "127.0.0.1"
    base_cfg["server"]["port"] = 8767
    base_cfg["server"]["max_write_bytes"] = 1048576
    base_cfg["admin"]["port"] = 8768
    base_cfg["tunnel"]["https_port"] = 8443
    base_cfg["security"]["default_policy"] = "allow"
    base_cfg["security"]["require_approval"] = False
    base_cfg["security"]["undo_enabled"] = True
    base_cfg["security"]["access_scope"]["mode"] = "project"
    base_cfg["security"]["access_scope"]["allowed_projects"] = [str(project_dir)]
    base_cfg["features"]["obsidian_vault_dir"] = str(vault_dir)
    base_cfg["features"]["template_placeholders"] = {
        "GPA_CUSTOM_APP_URL": "http://127.0.0.1:3000/callback",
        "INVALID_NO_PREFIX": "http://should-ignore",
        "GPA_CUSTOM_API_TOKEN": "should-block-keyword",
        "GPA_CUSTOM_LEAKY_VAL": f"http://127.0.0.1/?k={fake_mcp_token}",
        "GPA_CUSTOM_NESTED": "prefix-{{GPA_LOCAL_AGENT_URL}}-suffix",
    }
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
        stack.enter_context(mock.patch.object(mcp_server, "ACTION_LOG", runtime_dir / "logs" / "actions.log"))
        stack.enter_context(mock.patch.object(mcp_server._mcp_bridge, "list_external_tools", side_effect=lambda *a, **k: []))
        stack.enter_context(mock.patch.object(tools_productivity, "BASE_DIR", runtime_dir))
        stack.enter_context(mock.patch.object(agent_brain, "RULES_PATH", runtime_dir / "AGENT_RULES.md"))
        stack.enter_context(mock.patch.dict(os.environ, {"MUSE_AGENT_TOKEN": fake_mcp_token}))
        yield {
            "root": tdp,
            "runtime": runtime_dir,
            "project": project_dir,
            "outside": outside_dir,
            "vault": vault_dir,
            "config": cfg_f,
            "action_log": runtime_dir / "logs" / "actions.log",
            "fake_mcp_token": fake_mcp_token,
        }


async def _call_tool_text(name: str, args: dict[str, Any]) -> tuple[bool, str]:
    try:
        res = await mcp_server.mcp.call_tool(name, args)
        return False, _extract_tool_text(res)
    except ToolError as exc:
        return True, str(exc)


async def run_m3_tests() -> int:
    global FAILS
    prod_before = _snapshot_production_state()

    with tempfile.TemporaryDirectory(prefix=".gpa_m3_test_", dir=Path.home()) as td:
        tdp = Path(td)
        with _isolated_sandbox(tdp) as env:
            project = env["project"]
            outside = env["outside"]
            runtime = env["runtime"]
            action_log = env["action_log"]

            # === T1: Approved placeholders substitution ===
            print("\n=== T1: Approved Local Placeholder Substitution ===")
            target_t1 = project / "local-config.env"
            tmpl_t1 = (
                "AGENT={{GPA_LOCAL_AGENT_URL}}\n"
                "MCP={{GPA_LOCAL_MCP_URL}}\n"
                "SSE={{GPA_LOCAL_SSE_URL}}\n"
                "HEALTH={{GPA_LOCAL_HEALTH_URL}}\n"
                "ADMIN={{GPA_LOCAL_ADMIN_URL}}\n"
                "HOST={{GPA_LOCAL_HOST}}\n"
                "PORT={{GPA_LOCAL_PORT}}\n"
                "APORT={{GPA_ADMIN_PORT}}\n"
                "HTTPS={{GPA_TUNNEL_HTTPS_PORT}}\n"
                "PUBLIC={{GPA_PUBLIC_BASE_URL}}\n"
            )
            err, txt = await _call_tool_text(
                "write_template_file",
                {"path": str(target_t1), "template": tmpl_t1},
            )
            check("T1: write_template_file succeeded via PolicyFastMCP", not err and txt.startswith("OK:"), txt)
            written_t1 = target_t1.read_text(encoding="utf-8") if target_t1.exists() else ""
            check("T1: GPA_LOCAL_AGENT_URL substituted", "AGENT=http://127.0.0.1:8767\n" in written_t1, written_t1)
            check("T1: GPA_LOCAL_MCP_URL substituted", "MCP=http://127.0.0.1:8767/mcp\n" in written_t1)
            check("T1: GPA_LOCAL_SSE_URL substituted", "SSE=http://127.0.0.1:8767/sse\n" in written_t1)
            check("T1: GPA_LOCAL_HEALTH_URL substituted", "HEALTH=http://127.0.0.1:8767/health\n" in written_t1)
            check("T1: GPA_LOCAL_ADMIN_URL substituted", "ADMIN=http://127.0.0.1:8768\n" in written_t1)
            check("T1: Host/ports substituted", "HOST=127.0.0.1\nPORT=8767\nAPORT=8768\nHTTPS=8443\n" in written_t1)
            check(
                "T1: GPA_PUBLIC_BASE_URL origin extracted without token path",
                "PUBLIC=https://pc-agent.example.ts.net:8443\n" in written_t1
                and env["fake_mcp_token"] not in written_t1,
                written_t1,
            )

            # === T2: No URL/secret echo in MCP response or audit log ===
            print("\n=== T2: No URL/Secret Echo in Response or Audit Log ===")
            check("T2: Response lists placeholder names", "GPA_LOCAL_AGENT_URL" in txt, txt)
            check("T2: Response does not echo resolved loopback URL", "127.0.0.1" not in txt and ":8767" not in txt, txt)
            check("T2: Response does not echo public host or token", "pc-agent.example.ts.net" not in txt and env["fake_mcp_token"] not in txt, txt)
            log_text = action_log.read_text(encoding="utf-8") if action_log.exists() else ""
            check(
                "T2: Audit log records placeholder names without resolved URLs/tokens",
                "write_template_file" in log_text and "127.0.0.1" not in log_text and env["fake_mcp_token"] not in log_text,
                log_text,
            )

            # === T3: Strict mode rejects unknown/empty placeholders without creating/mutating file ===
            print("\n=== T3: Strict Mode Rejects Unknown Placeholders ===")
            missing_target = project / "should-not-create.txt"
            for label, bad_tmpl in (
                ("unknown placeholder", "url={{UNKNOWN_VAR}}"),
                ("env syntax placeholder", "path={{ENV:PATH}}"),
                ("empty placeholder", "empty={{}}"),
            ):
                err, msg = await _call_tool_text(
                    "write_template_file",
                    {"path": str(missing_target), "template": bad_tmpl, "strict": True},
                )
                check(f"T3: Strict mode returns ERROR for {label}", not err and msg.startswith("ERROR:"), msg)
                check(f"T3: File not created on strict {label} error", not missing_target.exists())

            existing_strict = project / "existing-keep.txt"
            existing_strict.write_text("ORIGINAL_CONTENT", encoding="utf-8")
            _, msg_exist = await _call_tool_text(
                "write_template_file",
                {"path": str(existing_strict), "template": "NEW {{NO_SUCH_KEY}}", "strict": True},
            )
            check(
                "T3: Existing file untouched when strict template fails",
                msg_exist.startswith("ERROR:") and existing_strict.read_text(encoding="utf-8") == "ORIGINAL_CONTENT",
                msg_exist,
            )

            # === T4: Non-strict mode & no env var expansion ===
            print("\n=== T4: Non-Strict Mode & No Arbitrary Env Expansion ===")
            nonstrict_target = project / "non-strict.txt"
            err, msg_ns = await _call_tool_text(
                "write_template_file",
                {
                    "path": str(nonstrict_target),
                    "template": "PORT={{GPA_LOCAL_PORT}} UNK={{UNKNOWN_VAR}} ENV1=$MUSE_AGENT_TOKEN ENV2=%PATH% ENV3=${HOME}",
                    "strict": False,
                },
            )
            ns_body = nonstrict_target.read_text(encoding="utf-8") if nonstrict_target.exists() else ""
            check(
                "T4: Non-strict keeps unknown & env markers literal while replacing approved",
                not err
                and msg_ns.startswith("OK:")
                and ns_body == "PORT=8767 UNK={{UNKNOWN_VAR}} ENV1=$MUSE_AGENT_TOKEN ENV2=%PATH% ENV3=${HOME}",
                ns_body,
            )

            # === T5: Custom placeholders validation & secret blocking & single-pass ===
            print("\n=== T5: Custom Placeholders Validation & Single-Pass Substitution ===")
            cust_ok = project / "custom-ok.txt"
            _, msg_c1 = await _call_tool_text(
                "write_template_file",
                {"path": str(cust_ok), "template": "APP={{GPA_CUSTOM_APP_URL}}"},
            )
            check(
                "T5: Valid GPA_CUSTOM_APP_URL substitutes cleanly",
                msg_c1.startswith("OK:") and cust_ok.read_text(encoding="utf-8") == "APP=http://127.0.0.1:3000/callback",
                msg_c1,
            )

            for label, key in (
                ("missing GPA_CUSTOM_ prefix", "{{INVALID_NO_PREFIX}}"),
                ("forbidden keyword TOKEN", "{{GPA_CUSTOM_API_TOKEN}}"),
                ("secret-containing value", "{{GPA_CUSTOM_LEAKY_VAL}}"),
            ):
                _, msg_bad = await _call_tool_text(
                    "write_template_file",
                    {"path": str(project / "custom-blocked.txt"), "template": f"X={key}"},
                )
                check(f"T5: Blocked custom placeholder ({label})", msg_bad.startswith("ERROR:"), msg_bad)

            nested_f = project / "custom-nested.txt"
            _, msg_nest = await _call_tool_text(
                "write_template_file",
                {"path": str(nested_f), "template": "{{GPA_CUSTOM_NESTED}}"},
            )
            check(
                "T5: Single-pass substitution prevents nested placeholder re-expansion",
                msg_nest.startswith("OK:") and nested_f.read_text(encoding="utf-8") == "prefix-{{GPA_LOCAL_AGENT_URL}}-suffix",
                msg_nest,
            )

            # === T6: Disallow Base64 / non-text obfuscation encodings ===
            print("\n=== T6: Reject Base64 & Non-Text Obfuscation Encodings ===")
            edit_target = project / "editable.txt"
            edit_target.write_text("hello world\n", encoding="utf-8")
            for bad_enc in ("base64", "hex", "rot_13", "zlib"):
                _, m_wt = await _call_tool_text(
                    "write_template_file",
                    {"path": str(project / "enc-bad.txt"), "template": "abc", "encoding": bad_enc},
                )
                _, m_wf = await _call_tool_text(
                    "write_file",
                    {"path": str(project / "enc-bad.txt"), "content": "abc", "encoding": bad_enc},
                )
                _, m_ef = await _call_tool_text(
                    "edit_file",
                    {"path": str(edit_target), "old_text": "hello", "new_text": "hi", "encoding": bad_enc},
                )
                check(
                    f"T6: Codec {bad_enc!r} rejected by write_template_file/write_file/edit_file",
                    m_wt.startswith("ERROR:") and m_wf.startswith("ERROR:") and m_ef.startswith("ERROR"),
                    f"wt={m_wt[:40]} wf={m_wf[:40]} ef={m_ef[:40]}",
                )

            # === T7: Security boundary parity ===
            print("\n=== T7: Security Boundary Parity (Scope, Protected Paths, Traversal, Read-Only) ===")
            err_out, msg_out = await _call_tool_text(
                "write_template_file",
                {"path": str(outside / "escape.txt"), "template": "{{GPA_LOCAL_PORT}}"},
            )
            check("T7: Access Scope blocks write_template_file outside allowed_projects", err_out and not (outside / "escape.txt").exists(), msg_out)

            for prot_path in (runtime / "config.json", runtime / "secret-token.txt", project / ".env"):
                err_p, msg_p = await _call_tool_text(
                    "write_template_file",
                    {"path": str(prot_path), "template": "{{GPA_LOCAL_PORT}}"},
                )
                check(f"T7: Protected path blocked via MCP ({prot_path.name})", err_p, msg_p)

            full_scope_cfg = copy.deepcopy(json.loads(env["config"].read_text(encoding="utf-8")))
            full_scope_cfg["security"]["access_scope"]["mode"] = "full"
            for prot_path in (runtime / "config.json", runtime / "secret-token.txt"):
                ok_prot, msg_prot = security.check_path_access(
                    str(prot_path),
                    tool_name="write_template_file",
                    config_data=full_scope_cfg,
                )
                check(f"T7: Canonical protection blocks {prot_path.name} even in full scope", not ok_prot, msg_prot)

            trav_raw = str(project) + os.sep + "sub" + os.sep + ".." + os.sep + ".." + os.sep + "outside" + os.sep + "trav.txt"
            err_tr, msg_tr = await _call_tool_text(
                "write_template_file",
                {"path": trav_raw, "template": "{{GPA_LOCAL_PORT}}"},
            )
            check("T7: Parent traversal (..) blocked", err_tr, msg_tr)

            # Switch temporarily to read_only profile
            orig_cfg_raw = json.loads(env["config"].read_text(encoding="utf-8"))
            try:
                ro_cfg = copy.deepcopy(orig_cfg_raw)
                ro_prof = next(p for p in profiles._builtin_profiles() if p["id"] == "read_only")
                ro_cfg["security"]["active_profile"] = "read_only"
                ro_cfg["security"]["default_policy"] = ro_prof["default_policy"]
                ro_cfg["security"]["tool_policy"] = ro_prof["tool_policy"]
                env["config"].write_text(json.dumps(ro_cfg, indent=2) + "\n", encoding="utf-8")
                ro_tools = {t.name for t in await mcp_server.mcp.list_tools()}
                err_ro, msg_ro = await _call_tool_text(
                    "write_template_file",
                    {"path": str(project / "ro-block.txt"), "template": "x"},
                )
                check(
                    "T7: read_only profile hides and blocks write_template_file",
                    "write_template_file" not in ro_tools and err_ro and "deny" in msg_ro.lower(),
                    msg_ro,
                )
            finally:
                env["config"].write_text(json.dumps(orig_cfg_raw, indent=2) + "\n", encoding="utf-8")

            # === T8: Atomic writes & failure safety ===
            print("\n=== T8: Atomic Writes & Mid-Write Failure Safety ===")
            atomic_f = project / "atomic-preserve.txt"
            atomic_f.write_bytes(b"CRITICAL_BEFORE\r\n")
            real_os_replace = os.replace

            def _fail_only_target_replace(src, dst):
                if Path(dst) == atomic_f:
                    raise OSError("simulated crash during rename")
                return real_os_replace(src, dst)

            with mock.patch.object(file_io.os, "replace", side_effect=_fail_only_target_replace):
                _, msg_fail_wt = await _call_tool_text(
                    "write_template_file",
                    {"path": str(atomic_f), "template": "CORRUPTED"},
                )
                _, msg_fail_wf = await _call_tool_text(
                    "write_file",
                    {"path": str(atomic_f), "content": "CORRUPTED"},
                )
                _, msg_fail_ef = await _call_tool_text(
                    "edit_file",
                    {"path": str(atomic_f), "old_text": "BEFORE", "new_text": "AFTER"},
                )
            leftovers = [p.name for p in project.glob("*.tmp")]
            check(
                "T8: Mid-write os.replace failures preserve original bytes and leave zero .tmp files",
                msg_fail_wt.startswith("ERROR:")
                and msg_fail_wf.startswith("ERROR:")
                and msg_fail_ef.startswith("ERROR")
                and atomic_f.read_bytes() == b"CRITICAL_BEFORE\r\n"
                and leftovers == [],
                f"wt={msg_fail_wt} wf={msg_fail_wf} ef={msg_fail_ef} bytes={atomic_f.read_bytes()!r} leftovers={leftovers}",
            )

            # Verify obsidian_write & memory_write route atomically through file_io
            replace_calls: list[str] = []
            orig_atomic = file_io.atomic_write_text

            def _spy_atomic(*args, **kwargs):
                replace_calls.append(str(args[0]))
                return orig_atomic(*args, **kwargs)

            with mock.patch.object(file_io, "atomic_write_text", side_effect=_spy_atomic):
                err_obs, msg_obs = await _call_tool_text(
                    "obsidian_write",
                    {"note_path": "m3-note", "content": "Note line 1", "mode": "overwrite"},
                )
                err_mem, msg_mem = await _call_tool_text(
                    "memory_write",
                    {"content": "M3 atomic memory test.", "append": False},
                )
            check(
                "T8: obsidian_write and memory_write write atomically via file_io",
                not err_obs and msg_obs.startswith("OK:")
                and not err_mem and msg_mem.startswith("OK:")
                and any("m3-note.md" in c for c in replace_calls)
                and any("memory.md" in c for c in replace_calls),
                f"obs={msg_obs}, mem={msg_mem}",
            )

            # === T9: Line endings, UTF-8, binary guard, parents, append, size cap ===
            print("\n=== T9: Line Endings, UTF-8, Binary Guard, Parents, Append, Size Limits ===")
            crlf_f = project / "crlf-file.txt"
            lf_f = project / "lf-file.txt"
            await _call_tool_text("write_file", {"path": str(crlf_f), "content": "A=1\r\nB={{x}}\r\n"})
            await _call_tool_text("write_template_file", {"path": str(lf_f), "template": "U={{GPA_LOCAL_PORT}}\nV=2\n"})
            check("T9: write_file preserves CRLF raw bytes", crlf_f.read_bytes() == b"A=1\r\nB={{x}}\r\n")
            check("T9: write_template_file preserves LF raw bytes", lf_f.read_bytes() == b"U=8767\nV=2\n")

            # Edit CRLF file using LF old_text -> CRLF should be preserved
            _, msg_ed_crlf = await _call_tool_text(
                "edit_file",
                {"path": str(crlf_f), "old_text": "A=1\nB={{x}}", "new_text": "A=10\nB={{y}}"},
            )
            check(
                "T9: edit_file preserves CRLF when matching with LF old_text",
                msg_ed_crlf.startswith("OK:") and crlf_f.read_bytes() == b"A=10\r\nB={{y}}\r\n",
                repr(crlf_f.read_bytes()),
            )

            # UTF-8 multibyte preservation
            utf8_f = project / "utf8.txt"
            utf8_sample = "Halo Dunia — café 🚀 {{GPA_LOCAL_PORT}}\n"
            await _call_tool_text("write_template_file", {"path": str(utf8_f), "template": utf8_sample})
            check(
                "T9: UTF-8 multibyte characters preserved",
                utf8_f.read_text(encoding="utf-8") == "Halo Dunia — café 🚀 8767\n",
            )

            # Binary guard on edit_file
            bin_f = project / "blob.bin"
            bin_f.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00hello")
            _, msg_bin = await _call_tool_text(
                "edit_file",
                {"path": str(bin_f), "old_text": "hello", "new_text": "world"},
            )
            check(
                "T9: edit_file rejects binary file with NUL bytes",
                msg_bin.startswith("ERROR") and "NUL" in msg_bin,
                msg_bin,
            )

            # make_parents=False vs True
            no_parent_f = project / "missing_dir" / "child.txt"
            _, msg_nopar = await _call_tool_text(
                "write_template_file",
                {"path": str(no_parent_f), "template": "hi", "make_parents": False},
            )
            _, msg_mkpar = await _call_tool_text(
                "write_template_file",
                {"path": str(no_parent_f), "template": "hi", "make_parents": True},
            )
            check(
                "T9: make_parents=False fails cleanly and make_parents=True creates parents",
                msg_nopar.startswith("ERROR:") and msg_mkpar.startswith("OK:") and no_parent_f.read_text(encoding="utf-8") == "hi",
            )

            # append=True for write_file and write_template_file
            app_f = project / "append.txt"
            await _call_tool_text("write_file", {"path": str(app_f), "content": "L1\n"})
            await _call_tool_text("write_template_file", {"path": str(app_f), "template": "L2={{GPA_LOCAL_PORT}}\n", "append": True})
            check("T9: append=True appends rendered template cleanly", app_f.read_text(encoding="utf-8") == "L1\nL2=8767\n")

            # max_write_bytes size cap enforced cleanly
            big_payload = "A" * (file_io.MIN_WRITE_BYTES + 100)
            orig_cap_cfg = json.loads(env["config"].read_text(encoding="utf-8"))
            try:
                small_cap_cfg = copy.deepcopy(orig_cap_cfg)
                small_cap_cfg["server"]["max_write_bytes"] = file_io.MIN_WRITE_BYTES
                env["config"].write_text(json.dumps(small_cap_cfg, indent=2) + "\n", encoding="utf-8")
                _, msg_big = await _call_tool_text(
                    "write_template_file",
                    {"path": str(project / "too-big.txt"), "template": big_payload},
                )
                check(
                    "T9: max_write_bytes limit enforced on write_template_file",
                    msg_big.startswith("ERROR:") and not (project / "too-big.txt").exists(),
                    msg_big,
                )
            finally:
                env["config"].write_text(json.dumps(orig_cap_cfg, indent=2) + "\n", encoding="utf-8")

            # === T10: Undo snapshots & restoration ===
            print("\n=== T10: Undo Snapshots & Restoration ===")
            undo_existing = project / "undo-existing.txt"
            undo_existing.write_bytes(b"BEFORE_UNDO\r\n")
            _, msg_u1 = await _call_tool_text(
                "write_template_file",
                {"path": str(undo_existing), "template": "AFTER={{GPA_LOCAL_AGENT_URL}}"},
            )
            snaps = security.list_undo()
            snap_over = next((s for s in snaps if Path(s["original_path"]) == undo_existing.resolve()), None)
            ok_rest1, rest_msg1 = security.restore_undo(snap_over["id"]) if snap_over else (False, "missing snapshot")
            check(
                "T10: Overwrite via write_template_file restores exact CRLF bytes via Undo",
                msg_u1.startswith("OK:") and ok_rest1 and undo_existing.read_bytes() == b"BEFORE_UNDO\r\n",
                rest_msg1,
            )

            undo_new = project / "undo-brand-new.txt"
            _, msg_u2 = await _call_tool_text(
                "write_template_file",
                {"path": str(undo_new), "template": "BRAND_NEW={{GPA_LOCAL_PORT}}"},
            )
            snaps2 = security.list_undo()
            snap_new = next((s for s in snaps2 if Path(s["original_path"]) == undo_new.resolve()), None)
            ok_rest2, rest_msg2 = security.restore_undo(snap_new["id"]) if snap_new else (False, "missing snapshot")
            check(
                "T10: New file created via write_template_file is removed on Undo restore",
                msg_u2.startswith("OK:") and ok_rest2 and not undo_new.exists(),
                rest_msg2,
            )

            check("Zero production runtime delta", _verify_zero_production_delta(prod_before))

    print(f"\n=== M3 File-Writing Compatibility Checks Finished: FAILS={FAILS} ===")
    return FAILS


if __name__ == "__main__":
    raise SystemExit(1 if asyncio.run(run_m3_tests()) else 0)
