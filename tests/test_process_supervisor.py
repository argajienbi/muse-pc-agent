#!/usr/bin/env python3
"""Isolated regression suite for Milestone M2 — Process Supervisor & Non-Blocking Execution.

Covers all 10 M2 Acceptance Criteria (`INC-002`, `INC-003`, `INC-006`) plus
concurrency capping, startup orphan reconciliation, and config schema bounds.
Runs 100% isolated inside temporary directories with zero live MCP/Admin delta.
"""

from __future__ import annotations

import asyncio
import copy
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import config as cfg
import platform_os as pos
import process_supervisor as ps
import security
import watchdog

_RESULTS: list[bool] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    _RESULTS.append(bool(cond))
    tag = "PASS" if cond else "FAIL"
    suffix = f" ({detail})" if detail else ""
    print(f"[{tag}] {name}{suffix}", flush=True)


def _py_shell_cmd(script_path: Path, *args: str) -> str:
    quoted_args = " ".join(f'"{a}"' for a in args)
    if pos.IS_WINDOWS:
        return f'& "{sys.executable}" "{script_path}" {quoted_args}'.strip()
    return f'"{sys.executable}" "{script_path}" {quoted_args}'.strip()


def _wait_for_file(path: Path, timeout: float = 5.0) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            txt = path.read_text(encoding="utf-8", errors="replace").strip()
            if txt:
                return txt
        time.sleep(0.05)
    return ""


async def _run_async_checks(td: Path) -> None:
    sup = ps.ProcessSupervisor(
        logs_dir=td / "logs",
        max_concurrent=4,
        max_log_bytes=32768,
        grace_seconds=0.8,
    )
    try:
        # ------------------------------------------------------------------
        # AC1 & AC2: Long command runs while async loop remains responsive
        # ------------------------------------------------------------------
        sleep_script = td / "sleep_ok.py"
        sleep_script.write_text("import time; print('START', flush=True); time.sleep(2.5); print('DONE', flush=True)\n", encoding="utf-8")
        meta1 = sup.start_job(_py_shell_cmd(sleep_script), cwd=str(td), label="ac1_nonblock", hard_timeout=15)

        t0 = time.monotonic()
        ticks: list[int] = []

        async def _probe(idx: int) -> None:
            await asyncio.sleep(0.01)
            ticks.append(idx)

        wait_coro = asyncio.create_task(sup.wait_job_async(meta1["id"], timeout=6.0))
        await asyncio.gather(*(_probe(i) for i in range(20)))
        probe_elapsed = time.monotonic() - t0
        check("AC1/AC2: 20 async probes complete < 0.6s while command runs", probe_elapsed < 0.6 and len(ticks) == 20, f"elapsed={probe_elapsed:.3f}s")

        snap1 = await wait_coro
        check("AC1: Long command completes cleanly via async waiter", snap1 is not None and snap1["status"] == "succeeded", str(snap1 and snap1["status"]))

        # ------------------------------------------------------------------
        # AC3 & AC4: Simulated hanging SFTP-like tree killed with zero survivors
        # ------------------------------------------------------------------
        child_pid_file = td / "grandchild.pid"
        grandchild_script = td / "grandchild_hang.py"
        grandchild_script.write_text("import time\nwhile True:\n    time.sleep(0.5)\n", encoding="utf-8")

        parent_script = td / "parent_sftp_sim.py"
        parent_script.write_text(
            "import subprocess, sys, time\n"
            f"p = subprocess.Popen([sys.executable, r'{grandchild_script}'])\n"
            f"open(r'{child_pid_file}', 'w', encoding='utf-8').write(str(p.pid))\n"
            "print('SFTP_WAITING', flush=True)\n"
            "p.wait()\n",
            encoding="utf-8",
        )

        meta_hang = sup.start_job(_py_shell_cmd(parent_script), cwd=str(td), label="ac3_sftp_hang", hard_timeout=30)
        grandchild_pid_txt = _wait_for_file(child_pid_file, timeout=8.0)
        grandchild_pid = int(grandchild_pid_txt) if grandchild_pid_txt.isdigit() else 0
        parent_pid = int((sup.get_job_detail(meta_hang["id"]) or {}).get("pid") or 0)

        check("AC3: Hanging SFTP simulation spawned parent + grandchild PID", parent_pid > 0 and grandchild_pid > 0 and pos.pid_exists(grandchild_pid), f"parent={parent_pid} child={grandchild_pid}")

        ok_cancel, cancel_msg = sup.cancel_job(meta_hang["id"])
        # Give OS a short moment to finalize handle teardown
        deadline = time.monotonic() + 3.0
        while (pos.pid_exists(parent_pid) or pos.pid_exists(grandchild_pid)) and time.monotonic() < deadline:
            time.sleep(0.05)

        snap_hang = sup.get_job_detail(meta_hang["id"])
        check("AC3: Cancel returns ok and status=='cancelled'", ok_cancel and snap_hang is not None and snap_hang["status"] == "cancelled", str(snap_hang and snap_hang["status"]))
        check("AC4: Parent PID terminated", not pos.pid_exists(parent_pid), f"parent_alive={pos.pid_exists(parent_pid)}")
        check("AC4: Grandchild PID terminated (zero survivors)", not pos.pid_exists(grandchild_pid), f"child_alive={pos.pid_exists(grandchild_pid)}")

        # ------------------------------------------------------------------
        # AC5, AC6, AC7: Soft-timeout handoff, background completion & sanitized tail
        # ------------------------------------------------------------------
        soft_script = td / "soft_handoff.py"
        dummy_tok = "ghp_" + ("AbCdEf1234567890" * 2) + "XyZ1"
        soft_script.write_text(
            "import time\n"
            "print('PHASE1_PARTIAL', flush=True)\n"
            "time.sleep(2.4)\n"
            f"print('PHASE2_FINAL token={dummy_tok}', flush=True)\n",
            encoding="utf-8",
        )
        meta_soft = sup.start_job(_py_shell_cmd(soft_script), cwd=str(td), label="ac5_soft_timeout", hard_timeout=20)

        t_soft0 = time.monotonic()
        early_snap = await sup.wait_job_async(meta_soft["id"], timeout=1.0)
        soft_elapsed = time.monotonic() - t_soft0
        check("AC5: Soft timeout returns early with running status", soft_elapsed < 1.9 and early_snap is not None and early_snap["status"] in ("queued", "running"), f"elapsed={soft_elapsed:.2f}s status={early_snap and early_snap['status']}")

        # Wait until natural background completion
        final_snap = await sup.wait_job_async(meta_soft["id"], timeout=10.0)
        detail_soft = sup.get_job_detail(meta_soft["id"], tail_lines=50)
        check("AC6: Background job continues and succeeds cleanly", final_snap is not None and final_snap["status"] == "succeeded", str(final_snap and final_snap["status"]))
        check(
            "AC7: get_job_detail returns partial & final output with secret redacted",
            detail_soft is not None
            and "PHASE1_PARTIAL" in detail_soft["output_tail"]
            and "PHASE2_FINAL" in detail_soft["output_tail"]
            and dummy_tok not in detail_soft["output_tail"],
            detail_soft["output_tail"] if detail_soft else "",
        )

        # ------------------------------------------------------------------
        # AC8: Hard timeout termination sets timed_out and kills tree
        # ------------------------------------------------------------------
        hard_script = td / "hard_timeout_hang.py"
        hard_script.write_text("import time; print('BEFORE_TIMEOUT', flush=True); time.sleep(15)\n", encoding="utf-8")
        meta_to = sup.start_job(_py_shell_cmd(hard_script), cwd=str(td), label="ac8_hard_timeout", hard_timeout=1)
        snap_to = await sup.wait_job_async(meta_to["id"], timeout=8.0)
        check("AC8: Hard timeout kills process and sets status=='timed_out'", snap_to is not None and snap_to["status"] == "timed_out", str(snap_to and snap_to["status"]))

        # ------------------------------------------------------------------
        # AC9: Pipe deadlock prevention & bounded log / RAM growth
        # ------------------------------------------------------------------
        flood_script = td / "flood_pipes.py"
        flood_script.write_text(
            "import sys\n"
            "line = 'O' * 200 + '\\n'\n"
            "err_line = 'E' * 200 + '\\n'\n"
            "for i in range(900):\n"
            "    sys.stdout.write(f'{i:04d}:' + line)\n"
            "    sys.stderr.write(f'{i:04d}:' + err_line)\n"
            "sys.stdout.write('FLOOD_END\\n')\n"
            "sys.stdout.flush()\n"
            "sys.stderr.flush()\n",
            encoding="utf-8",
        )
        meta_flood = sup.start_job(_py_shell_cmd(flood_script), cwd=str(td), label="ac9_pipe_flood", hard_timeout=20)
        snap_flood = await sup.wait_job_async(meta_flood["id"], timeout=12.0)
        log_size = Path(meta_flood["log_file"]).stat().st_size if Path(meta_flood["log_file"]).exists() else -1
        tail_flood = ps.tail_log_file(meta_flood["log_file"], tail_lines=10)
        check("AC9: >350KB interleaved stdout+stderr completes without pipe deadlock", snap_flood is not None and snap_flood["status"] == "succeeded", str(snap_flood and snap_flood["status"]))
        check("AC9: Log file bounded near max_log_bytes and marked truncated", snap_flood is not None and snap_flood["truncated_log"] is True and 0 < log_size <= 33280, f"log_size={log_size} truncated={snap_flood and snap_flood['truncated_log']}")
        check("AC9: tail_log_file seeks cleanly without reading unbounded buffer", "trunc" in tail_flood.lower() or len(tail_flood) > 0)

        # ------------------------------------------------------------------
        # Lifecycle extras: Concurrency cap ('queued' -> 'succeeded') & Orphans
        # ------------------------------------------------------------------
        cap_sup = ps.ProcessSupervisor(logs_dir=td / "cap_logs", max_concurrent=1)
        try:
            q_script = td / "quick_sleep.py"
            q_script.write_text("import time; time.sleep(0.8); print('QOK', flush=True)\n", encoding="utf-8")
            m_a = cap_sup.start_job(_py_shell_cmd(q_script), cwd=str(td), label="cap1", hard_timeout=10)
            m_b = cap_sup.start_job(_py_shell_cmd(q_script), cwd=str(td), label="cap2", hard_timeout=10)
            check("LIFE: 2nd job starts in queued state under max_concurrent=1", m_b["status"] == "queued", m_b["status"])
            s_a = await cap_sup.wait_job_async(m_a["id"], timeout=8.0)
            s_b = await cap_sup.wait_job_async(m_b["id"], timeout=8.0)
            check("LIFE: Both serialized jobs succeed", s_a["status"] == "succeeded" and s_b["status"] == "succeeded")
        finally:
            cap_sup.shutdown()

        orphan_dir = td / "orphan_logs"
        orphan_dir.mkdir(parents=True, exist_ok=True)
        orphan_jobs = orphan_dir / "jobs.json"
        orphan_jobs.write_text(
            json.dumps([
                {"id": "job_orphan_1", "status": "running", "pid": 99999999, "command": "echo old"},
                {"id": "job_done_1", "status": "succeeded", "pid": 99999998, "command": "echo done"},
            ]),
            encoding="utf-8",
        )
        orphan_sup = ps.ProcessSupervisor(logs_dir=orphan_dir, jobs_file=orphan_jobs)
        try:
            reconciled_count = orphan_sup.reconcile_orphans()
            loaded = orphan_sup.list_jobs()
            orphan_rec = next((x for x in loaded if x["id"] == "job_orphan_1"), {})
            check("LIFE: Startup orphan reconciliation marks dead-PID running job as failed", reconciled_count == 1 and orphan_rec.get("status") == "failed" and orphan_rec.get("reconciled") is True, str(orphan_rec))
        finally:
            orphan_sup.shutdown()

    finally:
        sup.shutdown()


def _run_scheduler_integration_checks(td: Path) -> None:
    # ------------------------------------------------------------------
    # AC10: Watchdog scheduled tasks route via Process Supervisor + Phase 0 policy
    # ------------------------------------------------------------------
    sched_logs = td / "sched_logs"
    sched_logs.mkdir(parents=True, exist_ok=True)
    sched_cfg_path = td / "sched_config.json"
    sched_actions = sched_logs / "actions.log"
    sched_tasks = td / "tasks.json"
    sched_key = sched_logs / "task-integrity.key"

    test_cfg = copy.deepcopy(cfg.DEFAULT_CONFIG)
    test_cfg["security"]["default_policy"] = "allow"
    test_cfg["security"]["require_approval"] = False

    safe_parent = td
    for cand in (Path.home(), ROOT, td):
        ok_cand, _ = security.check_path_access(str(cand), tool_name="task_scheduler", config_data=test_cfg)
        if ok_cand:
            safe_parent = cand
            break

    with tempfile.TemporaryDirectory(prefix="gpa_m2_sched_", dir=safe_parent) as sched_proj_tmp:
        proj_dir = Path(sched_proj_tmp)
        test_cfg["security"]["access_scope"] = {
            "mode": "project",
            "allowed_projects": [str(proj_dir)],
            "allowed_apps": [],
            "restrict_global_gui": True,
        }
        sched_cfg_path.write_text(json.dumps(test_cfg), encoding="utf-8")

        task_script = proj_dir / "sched_ok.py"
        tok = "AIzaSy" + ("DummyTestKey12345" * 2)
        task_script.write_text(f"print('SCHED_OK {tok}')\n", encoding="utf-8")

        active_cfg = test_cfg

        iso_sup = ps.ProcessSupervisor(logs_dir=sched_logs)
        try:
            with patch.object(cfg, "load", side_effect=lambda *a, **kw: copy.deepcopy(active_cfg)), \
                 patch.object(security, "ACTION_LOG", sched_actions), \
                 patch.object(watchdog, "LOGS", sched_logs), \
                 patch.object(watchdog, "LOG_FILE", sched_logs / "watchdog.log"), \
                 patch.object(watchdog, "TASKS_FILE", sched_tasks), \
                 patch.object(watchdog, "_TASK_HMAC_KEY_FILE", sched_key), \
                 patch.object(watchdog, "_TASK_HMAC_KEY", None), \
                 patch.object(watchdog, "_TASK_HMAC_KEY_ID", None), \
                 patch.object(watchdog, "_KEY_FILE_MTIME", None), \
                 patch("process_supervisor.get_supervisor", return_value=iso_sup):

                py_bin = "python" if pos.IS_WINDOWS else "python3"
                spec = {
                    "id": "tsk_m2_ok",
                    "name": "m2_valid",
                    "command": f"{py_bin} {task_script.name}",
                    "cwd": str(proj_dir),
                    "schedule_type": "interval",
                    "interval_minutes": 60,
                    "daily_time": "09:00",
                    "enabled": True,
                }
                spec["hmac"] = watchdog._compute_task_hmac(spec)

                rc, out_tail = watchdog.execute_task_with_security(spec, skip_hmac=False)
                check("AC10: Scheduled task runs via Process Supervisor & redacts secret", rc == 0 and "SCHED_OK" in out_tail and tok not in out_tail, f"rc={rc} out={out_tail!r}")

                # Tampered HMAC blocked
                bad_hmac = dict(spec, command="echo tampered")
                raised_hmac = False
                try:
                    watchdog.execute_task_with_security(bad_hmac, skip_hmac=False)
                except ValueError:
                    raised_hmac = True
                check("AC10: Tampered HMAC blocked", raised_hmac)

                # read_only blocks execution
                ro_cfg = copy.deepcopy(test_cfg)
                ro_cfg["security"]["active_profile"] = "read_only"
                active_cfg = ro_cfg
                raised_ro = False
                try:
                    watchdog.execute_task_with_security(spec, skip_hmac=False)
                except ValueError as exc:
                    raised_ro = "read_only" in str(exc)
                check("AC10: read_only profile blocks scheduled/manual execution", raised_ro)
        finally:
            iso_sup.shutdown()


def _run_config_checks() -> None:
    base = copy.deepcopy(cfg.DEFAULT_CONFIG)
    check("CFG: default sync_command_soft_timeout == 12", base["server"]["sync_command_soft_timeout"] == 12)
    check("CFG: default max_concurrent_jobs == 8", base["server"]["max_concurrent_jobs"] == 8)
    check("CFG: default max_job_log_bytes == 5242880", base["server"]["max_job_log_bytes"] == 5242880)

    c_clamp = copy.deepcopy(base)
    c_clamp["server"]["sync_command_soft_timeout"] = 999
    c_clamp["server"]["max_concurrent_jobs"] = 0
    v = cfg._validate(c_clamp)
    check("CFG: clamps soft_timeout to 60 and max_concurrent_jobs to 1", v["server"]["sync_command_soft_timeout"] == 60 and v["server"]["max_concurrent_jobs"] == 1)


def main() -> int:
    print("=" * 64)
    print("PROCESS SUPERVISOR & NON-BLOCKING EXECUTION SUITE (M2)")
    print("=" * 64)

    _run_config_checks()
    with tempfile.TemporaryDirectory(prefix="gpa_m2_") as tmp_dir:
        td = Path(tmp_dir)
        asyncio.run(_run_async_checks(td))
        _run_scheduler_integration_checks(td)

    print()
    passed = sum(_RESULTS)
    total = len(_RESULTS)
    print(f"TOTAL: {passed}/{total} passed")
    return 0 if all(_RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
