"""Native Obsidian Vault Markdown tools: list, search, read, and write.

All operations are strictly confined to `features.obsidian_vault_dir` from
config.json. Symlink escapes, parent traversal (`..`), absolute/drive paths,
and sensitive folders (`.obsidian`, `.git`, `.ssh`, token files) are blocked.
"""

from __future__ import annotations

import os
from pathlib import Path

from mcp.types import ToolAnnotations

import config as cfg
import file_io
import security

RO = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
RW = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)

_PROTECTED_SEGMENTS = {
    ".git",
    ".ssh",
    ".obsidian",
    ".gnupg",
    ".env",
    "secret-token.txt",
    "admin-token.txt",
    "admin-totp.txt",
}


def _get_vault_root() -> Path:
    raw = str(cfg.get("features.obsidian_vault_dir", "") or "").strip()
    if not raw:
        raise ValueError(
            "Obsidian vault directory is not configured. Set features.obsidian_vault_dir in Dashboard Settings."
        )
    root = Path(raw).expanduser().resolve(strict=False)
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Configured Obsidian vault directory does not exist: {root}")
    return root


def _validate_rel_parts(rel_input: str, allow_empty: bool = False) -> list[str]:
    if "\x00" in rel_input:
        raise ValueError("Invalid path: NUL byte is not allowed.")
    trimmed = rel_input.strip()
    if not trimmed:
        if allow_empty:
            return []
        raise ValueError("Note path must not be empty.")
    if trimmed.startswith(("/", "\\")) or (len(trimmed) >= 2 and trimmed[1] == ":"):
        raise ValueError("Absolute or drive-prefixed paths are not allowed; use a vault-relative path.")

    norm = trimmed.replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    if not parts:
        if allow_empty:
            return []
        raise ValueError("Note path must not be empty.")

    for seg in parts:
        if seg in (".", ".."):
            raise ValueError("Path traversal segments ('.' or '..') are not allowed.")
        low = seg.lower()
        if low in _PROTECTED_SEGMENTS or low.startswith(".obsidian"):
            raise ValueError(f"Access to protected path segment '{seg}' is blocked.")
    return parts


def _resolve_vault_subdir(subdir: str = "") -> tuple[Path, Path]:
    vault_root = _get_vault_root()
    parts = _validate_rel_parts(subdir, allow_empty=True)
    target = vault_root.joinpath(*parts) if parts else vault_root
    resolved = target.resolve(strict=False)
    if not security._is_within(resolved, vault_root):
        raise ValueError("Subdirectory escapes the configured Obsidian vault.")
    if not resolved.exists() or not resolved.is_dir():
        raise ValueError(f"Vault subdirectory not found: {subdir or '.'}")
    return vault_root, resolved


def _resolve_vault_note(note_path: str, must_exist: bool = False, write_mode: bool = False) -> tuple[Path, Path]:
    vault_root = _get_vault_root()
    parts = _validate_rel_parts(note_path, allow_empty=False)

    leaf = parts[-1]
    suffix = Path(leaf).suffix.lower()
    if write_mode:
        if suffix == "":
            parts[-1] = f"{leaf}.md"
        elif suffix != ".md":
            raise ValueError(f"Only Markdown (.md) notes can be written in the vault (got '{suffix}').")

    candidate = vault_root.joinpath(*parts)
    if not write_mode and suffix == "" and not candidate.exists():
        md_parts = list(parts)
        md_parts[-1] = f"{leaf}.md"
        md_cand = vault_root.joinpath(*md_parts)
        if md_cand.exists():
            candidate = md_cand

    resolved = candidate.resolve(strict=False)
    if not security._is_within(resolved, vault_root):
        raise ValueError("Path escapes the configured Obsidian vault.")
    if resolved == vault_root:
        raise ValueError("Target must be a note file inside the vault, not the vault root.")

    if must_exist:
        if not resolved.exists() or not resolved.is_file():
            raise FileNotFoundError(f"Note not found in vault: {note_path}")
    return vault_root, resolved


def _iter_vault_markdown(vault_root: Path, search_root: Path):
    for dirpath, dirnames, filenames in os.walk(search_root, followlinks=False):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if not d.startswith(".")
            and d.lower() not in _PROTECTED_SEGMENTS
            and not (Path(dirpath) / d).is_symlink()
        )
        for fn in sorted(filenames):
            if not fn.lower().endswith(".md"):
                continue
            fp = Path(dirpath) / fn
            if fp.is_symlink():
                continue
            resolved = fp.resolve(strict=False)
            if security._is_within(resolved, vault_root):
                yield resolved


def _atomic_write_utf8(target: Path, content: str) -> None:
    file_io.atomic_write_text(
        target,
        content,
        encoding="utf-8",
        append=False,
        make_parents=True,
        newline="",
    )


def register(mcp) -> None:
    """Register Obsidian Vault tools (`obsidian_list`, `obsidian_search`, `obsidian_read`, `obsidian_write`)."""

    @mcp.tool(annotations=RO, structured_output=False)
    def obsidian_list(subdir: str = "", limit: int = 200) -> str:
        """List Markdown (.md) notes inside the configured Obsidian Vault.

        Args:
            subdir: Optional vault-relative subfolder (default: entire vault).
            limit: Maximum notes to return (1-500, default 200).
        """
        try:
            vault_root, search_root = _resolve_vault_subdir(subdir)
        except Exception as exc:
            return f"ERROR: {exc}"

        cap = max(1, min(int(limit), 500))
        notes: list[str] = []
        total = 0
        for fp in _iter_vault_markdown(vault_root, search_root):
            total += 1
            if len(notes) < cap:
                rel = fp.relative_to(vault_root).as_posix()
                try:
                    sz = fp.stat().st_size
                except OSError:
                    sz = 0
                notes.append(f"- {rel} ({sz} B)")

        if not notes:
            scope_lbl = subdir.strip() or "(vault root)"
            return f"No Markdown notes found in {scope_lbl}."
        header = f"Obsidian notes ({len(notes)} shown, {total} total in scope):"
        return header + "\n" + "\n".join(notes)

    @mcp.tool(annotations=RO, structured_output=False)
    def obsidian_search(query: str, subdir: str = "", max_results: int = 20) -> str:
        """Search Markdown notes inside the configured Obsidian Vault by filename or content.

        Args:
            query: Case-insensitive search text.
            subdir: Optional vault-relative subfolder to narrow search.
            max_results: Maximum matching notes/snippets to return (1-100, default 20).
        """
        q = (query or "").strip()
        if not q:
            return "ERROR: query must not be empty."
        try:
            vault_root, search_root = _resolve_vault_subdir(subdir)
        except Exception as exc:
            return f"ERROR: {exc}"

        q_low = q.lower()
        cap = max(1, min(int(max_results), 100))
        hits: list[str] = []

        for fp in _iter_vault_markdown(vault_root, search_root):
            if len(hits) >= cap:
                break
            rel = fp.relative_to(vault_root).as_posix()
            matched = False
            if q_low in rel.lower():
                hits.append(f"- {rel} [filename match]")
                matched = True
            try:
                text = fp.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for idx, line in enumerate(text.splitlines(), 1):
                if q_low in line.lower():
                    snippet = line.strip()
                    if len(snippet) > 160:
                        snippet = snippet[:157] + "..."
                    hits.append(f"- {rel}:{idx}: {snippet}")
                    matched = True
                    break
            if matched and len(hits) >= cap:
                break

        if not hits:
            return f"No Obsidian matches found for {q!r}."
        return f"Obsidian search results for {q!r} ({len(hits)}):\n" + "\n".join(hits)

    @mcp.tool(annotations=RO, structured_output=False)
    def obsidian_read(note_path: str, max_chars: int = 24000) -> str:
        """Read a Markdown note from the configured Obsidian Vault.

        Args:
            note_path: Vault-relative path to the note ('.md' optional if omitted).
            max_chars: Maximum characters to return (500-100000, default 24000).
        """
        try:
            vault_root, resolved = _resolve_vault_note(note_path, must_exist=True, write_mode=False)
        except Exception as exc:
            return f"ERROR: {exc}"

        try:
            content = resolved.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return f"ERROR reading note: {exc}"

        cap = max(500, min(int(max_chars), 100000))
        truncated = ""
        if len(content) > cap:
            truncated = f"\n\n... [truncated {len(content) - cap} chars; total={len(content)}]"
            content = content[:cap]

        rel = resolved.relative_to(vault_root).as_posix()
        return f"# {rel}\n\n{content}{truncated}"

    @mcp.tool(annotations=RW, structured_output=False)
    def obsidian_write(note_path: str, content: str, mode: str = "overwrite") -> str:
        """Create, overwrite, or append to a Markdown (.md) note inside the Obsidian Vault.

        Args:
            note_path: Vault-relative path (auto-appends '.md' if omitted).
            content: Markdown content to write or append.
            mode: 'overwrite' (replace/create), 'append' (add to end), or 'create' (fail if exists).
        """
        mode_norm = (mode or "overwrite").strip().lower()
        if mode_norm not in {"overwrite", "append", "create"}:
            return f"ERROR: Invalid mode '{mode}'. Use 'overwrite', 'append', or 'create'."

        try:
            vault_root, resolved = _resolve_vault_note(note_path, must_exist=False, write_mode=True)
        except Exception as exc:
            return f"ERROR: {exc}"

        if mode_norm == "create" and resolved.exists():
            return f"ERROR: Note already exists: {resolved.relative_to(vault_root).as_posix()}"

        try:
            resolved.parent.mkdir(parents=True, exist_ok=True)
            parent_resolved = resolved.parent.resolve(strict=True)
            if not security._is_within(parent_resolved, vault_root):
                return "ERROR: Target parent directory escapes the configured Obsidian vault."
        except OSError as exc:
            return f"ERROR creating note folder: {exc}"

        final_content = content
        if mode_norm == "append" and resolved.exists():
            try:
                existing = resolved.read_bytes().decode("utf-8", errors="replace")
            except OSError as exc:
                return f"ERROR reading existing note for append: {exc}"
            if existing and not existing.endswith(("\n", "\r")):
                sep = "\r\n" if "\r\n" in existing else "\n"
                final_content = existing + sep + content
            else:
                final_content = existing + content

        security.snapshot_for_undo("write_file", str(resolved))
        try:
            _atomic_write_utf8(resolved, final_content)
        except OSError as exc:
            return f"ERROR writing note: {exc}"

        rel = resolved.relative_to(vault_root).as_posix()
        security.audit_log("obsidian_write", f"note={rel} mode={mode_norm} chars={len(final_content)}")
        return f"OK: wrote Obsidian note '{rel}' (mode={mode_norm}, {len(final_content)} chars)"
