"""Background job queue & long-running command manager (F-305 / Milestone M2).

Delegates lifecycle management, concurrent stream draining, process-tree
termination, bounded log streaming, and orphan reconciliation to the shared
`process_supervisor` subsystem.
"""

from __future__ import annotations

from typing import Any, Literal

from mcp.types import ToolAnnotations

import process_supervisor
import security

RO = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
RW = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True)


def start_background_job(
    command: str,
    *,
    shell: str = "",
    cwd: str | None = None,
    label: str = "",
    timeout: int = 900,
) -> dict[str, Any]:
    """Launch a managed background command and stream stdout+stderr to logs/job_<id>.log."""
    sup = process_supervisor.get_supervisor()
    meta = sup.start_job(
        command,
        shell=shell,
        cwd=cwd,
        label=label,
        hard_timeout=timeout,
        check_security=True,
    )
    security.audit_log("start_job", f"id={meta['id']} pid={meta.get('pid')} cmd={command[:140]!r}")
    return meta


def list_all_jobs() -> list[dict[str, Any]]:
    return process_supervisor.get_supervisor().list_jobs()


def get_job_detail(job_id: str, tail_lines: int = 80) -> dict[str, Any] | None:
    return process_supervisor.get_supervisor().get_job_detail(job_id, tail_lines=tail_lines)


def stop_background_job(job_id: str) -> tuple[bool, str]:
    ok, msg = process_supervisor.get_supervisor().cancel_job(job_id)
    if ok:
        security.audit_log("stop_job", f"id={job_id}")
    return ok, msg


def register(mcp) -> None:
    @mcp.tool(annotations=RW, structured_output=False)
    def start_job(
        command: str,
        shell: Literal["", "powershell", "cmd", "bash", "sh"] = "",
        cwd: str | None = None,
        label: str = "",
        timeout: int = 900,
    ) -> str:
        """Start a long-running shell command in the background (non-blocking).

        Use get_job_output(job_id) to monitor progress and stop_job(job_id) to cancel.
        """
        try:
            meta = start_background_job(command, shell=shell, cwd=cwd, label=label, timeout=timeout)
        except Exception as exc:
            return f"ERROR: {exc}"
        return f"OK: started {meta['id']} (status={meta['status']})\nlog: {meta['log_file']}"

    @mcp.tool(annotations=RO, structured_output=False)
    def get_job_output(job_id: str, tail_lines: int = 80) -> str:
        """Check status and recent output of a background job."""
        detail = get_job_detail(job_id, tail_lines=tail_lines)
        if not detail:
            return f"ERROR: job not found: {job_id}"
        return (
            f"job: {detail['id']}  status: {detail['status']}  exit_code: {detail['exit_code']}\n"
            f"started: {detail['started_at']}  finished: {detail['finished_at']}\n"
            f"--- output (last {tail_lines} lines) ---\n{detail['output_tail']}"
        )

    @mcp.tool(annotations=RO, structured_output=False)
    def list_jobs() -> str:
        """List recent and currently running background jobs."""
        items = list_all_jobs()
        if not items:
            return "No background jobs recorded."
        rows = [
            f"{j['id']}  [{j['status']:9s}]  pid={j.get('pid')}  {j.get('label', '')}"
            for j in items[:30]
        ]
        return "\n".join(rows)

    @mcp.tool(annotations=RW, structured_output=False)
    def stop_job(job_id: str) -> str:
        """Terminate a running or queued background job by job_id."""
        ok, msg = stop_background_job(job_id)
        return f"OK: {msg}" if ok else f"ERROR: {msg}"
