"""File & image productivity tools (F-310 / M3): edit_file, write_template_file, read_image."""

from __future__ import annotations

from pathlib import Path

from mcp.server.fastmcp import Image
from mcp.types import ToolAnnotations

import file_io
import security

IMAGE_MIME_MAP = {
    ".png": "png",
    ".jpg": "jpeg",
    ".jpeg": "jpeg",
    ".webp": "webp",
    ".bmp": "bmp",
    ".gif": "gif",
}

RO = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
RW = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)


def register(mcp) -> None:
    @mcp.tool(annotations=RW, structured_output=False)
    def edit_file(
        path: str,
        old_text: str,
        new_text: str,
        replace_all: bool = False,
        encoding: str = "utf-8",
    ) -> str:
        """Edit part of a text file by replacing an exact text block without rewriting the whole file.

        Args:
            path: Target file path.
            old_text: Exact substring to find.
            new_text: Replacement text.
            replace_all: Replace every occurrence instead of requiring a unique match.
            encoding: File encoding (default utf-8).
        """
        p = Path(path).expanduser()
        if not p.exists():
            return f"ERROR: file not found: {p}"
        if p.is_dir():
            return f"ERROR: path is a directory: {p}"
        if not old_text:
            return "ERROR: old_text must not be empty."

        try:
            enc = file_io.validate_text_encoding(encoding)
            max_bytes = file_io.get_max_write_bytes()
            content = file_io.read_text_preserve_newlines(
                p,
                encoding=enc,
                reject_binary=True,
                max_bytes=max_bytes,
            )
        except Exception as exc:
            return f"ERROR reading {p}: {security.sanitize_output(str(exc))}"

        target_old = old_text
        target_new = new_text
        count = content.count(target_old)
        if count == 0 and "\r\n" in content and "\r\n" not in old_text and "\n" in old_text:
            crlf_old = old_text.replace("\n", "\r\n")
            crlf_count = content.count(crlf_old)
            if crlf_count > 0:
                target_old = crlf_old
                target_new = new_text if "\r\n" in new_text else new_text.replace("\n", "\r\n")
                count = crlf_count

        if count == 0:
            return f"ERROR: old_text not found in {p}."
        if count > 1 and not replace_all:
            return (
                f"ERROR: old_text matched {count} times in {p}. "
                "Provide more surrounding context or set replace_all=true."
            )

        updated = content.replace(target_old, target_new) if replace_all else content.replace(target_old, target_new, 1)
        try:
            file_io.atomic_write_text(
                p,
                updated,
                encoding=enc,
                append=False,
                make_parents=False,
                newline="",
                max_bytes=max_bytes,
            )
        except Exception as exc:
            return f"ERROR writing {p}: {security.sanitize_output(str(exc))}"

        replaced = count if replace_all else 1
        security.audit_log("edit_file", security.sanitize_output(f"path={p} replacements={replaced}"))
        return f"OK: edited {p} ({replaced} replacement(s))"

    @mcp.tool(annotations=RW, structured_output=False)
    def write_template_file(
        path: str,
        template: str,
        append: bool = False,
        make_parents: bool = True,
        strict: bool = True,
        encoding: str = "utf-8",
    ) -> str:
        """Write text atomically to a file after substituting approved non-secret local placeholders.

        Approved built-in placeholders:
            {{GPA_LOCAL_AGENT_URL}}, {{GPA_LOCAL_MCP_URL}}, {{GPA_LOCAL_SSE_URL}},
            {{GPA_LOCAL_HEALTH_URL}}, {{GPA_LOCAL_ADMIN_URL}}, {{GPA_LOCAL_HOST}},
            {{GPA_LOCAL_PORT}}, {{GPA_ADMIN_PORT}}, {{GPA_TUNNEL_HTTPS_PORT}},
            {{GPA_PUBLIC_BASE_URL}} (sanitized origin only), plus non-secret
            features.template_placeholders keys matching GPA_CUSTOM_*.

        Unknown placeholders are rejected when strict=True. Arbitrary environment
        variables and Base64/non-text obfuscation encodings are strictly prohibited.

        Args:
            path: Absolute or relative target file path.
            template: Template text containing {{PLACEHOLDER}} tokens.
            append: Append rendered output instead of overwriting.
            make_parents: Create missing parent directories.
            strict: Reject unknown or unavailable placeholders before writing (default True).
            encoding: Real text encoding (default utf-8).
        """
        p = Path(path).expanduser()
        try:
            enc = file_io.validate_text_encoding(encoding)
            rendered, used_names = file_io.render_template_strict(template, strict=strict)
            written_bytes = file_io.atomic_write_text(
                p,
                rendered,
                encoding=enc,
                append=append,
                make_parents=make_parents,
                newline="",
            )
        except Exception as exc:
            return f"ERROR: {security.sanitize_output(str(exc))}"

        used_summary = ",".join(used_names) if used_names else "none"
        security.audit_log(
            "write_template_file",
            security.sanitize_output(
                f"path={p} append={append} strict={strict} chars={len(rendered)} "
                f"bytes={written_bytes} placeholders={used_summary}"
            ),
        )
        return (
            f"OK: {'appended to' if append else 'wrote'} {p} "
            f"({len(rendered)} chars, {written_bytes} bytes, placeholders={used_summary})"
        )

    @mcp.tool(annotations=RO, structured_output=False)
    def read_image(path: str) -> Image:
        """Read a local image file from disk so you can visually inspect it.

        Args:
            path: Path to a .png, .jpg, .jpeg, .webp, .bmp, or .gif file.
        """
        p = Path(path).expanduser()
        if not p.exists() or p.is_dir():
            raise FileNotFoundError(f"Image file not found: {p}")
        fmt = IMAGE_MIME_MAP.get(p.suffix.lower())
        if not fmt:
            raise ValueError(f"Unsupported image extension '{p.suffix}'. Supported: {', '.join(IMAGE_MIME_MAP)}")
        if p.stat().st_size > 15 * 1024 * 1024:
            raise ValueError("Image exceeds 15 MB limit.")
        return Image(path=str(p), format=fmt)
