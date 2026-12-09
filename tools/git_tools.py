"""Git-aware MCP tools (F-503): git_status, git_diff, git_branch, git_commit."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Literal

from mcp.types import ToolAnnotations

import security

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
RO = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
RW = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)


def _run_git(repo_path: str, args: list[str], timeout: int = 30) -> tuple[int, str]:
    p = Path(repo_path).expanduser().resolve()
    if not p.is_dir():
        return -1, f"ERROR: directory not found: {p}"
    proc = subprocess.run(
        ["git", *args],
        cwd=str(p),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
    )
    out = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    return proc.returncode, security.sanitize_output(out.strip())


def register(mcp) -> None:
    @mcp.tool(annotations=RO, structured_output=False)
    def git_status(repo_path: str = ".") -> str:
        """Show current Git branch and short working-tree status."""
        rc, out = _run_git(repo_path, ["status", "--short", "--branch"])
        return out if rc == 0 else f"ERROR (exit={rc}): {out}"

    @mcp.tool(annotations=RO, structured_output=False)
    def git_diff(repo_path: str = ".", staged: bool = False, path: str = "") -> str:
        """Show Git diff (unstaged by default, or staged=true), clipped to 40,000 chars."""
        args = ["diff"]
        if staged:
            args.append("--cached")
        if path.strip():
            args.extend(["--", path.strip()])
        rc, out = _run_git(repo_path, args)
        if rc != 0:
            return f"ERROR (exit={rc}): {out}"
        if not out:
            return "(no diff)"
        return out[:40000] + ("\n... [truncated]" if len(out) > 40000 else "")

    @mcp.tool(annotations=RW, structured_output=False)
    def git_branch(
        repo_path: str = ".",
        action: Literal["list", "create", "checkout"] = "list",
        name: str = "",
    ) -> str:
        """List branches, create a new branch, or checkout an existing branch."""
        if action == "list":
            rc, out = _run_git(repo_path, ["branch", "-a", "-v"])
            return out if rc == 0 else f"ERROR (exit={rc}): {out}"
        clean = name.strip()
        if not clean:
            return "ERROR: branch name is required for create/checkout."
        args = ["checkout", "-b", clean] if action == "create" else ["checkout", clean]
        security.audit_log("git_branch", f"repo={repo_path} action={action} name={clean!r}")
        rc, out = _run_git(repo_path, args)
        return f"OK: {out}" if rc == 0 else f"ERROR (exit={rc}): {out}"

    @mcp.tool(annotations=RW, structured_output=False)
    def git_commit(repo_path: str = ".", message: str = "", add_all: bool = False) -> str:
        """Commit staged changes (or stage all tracked/untracked files first when add_all=true)."""
        msg = message.strip()
        if not msg:
            return "ERROR: commit message must not be empty."
        security.audit_log("git_commit", f"repo={repo_path} add_all={add_all} msg={msg[:100]!r}")
        if add_all:
            rc_add, out_add = _run_git(repo_path, ["add", "-A"])
            if rc_add != 0:
                return f"ERROR staging files: {out_add}"
        rc, out = _run_git(repo_path, ["commit", "-m", msg])
        return f"OK:\n{out}" if rc == 0 else f"ERROR (exit={rc}): {out}"
