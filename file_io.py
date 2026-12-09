"""Atomic file I/O and strict local template placeholder substitution (M3 / INC-004).

Provides:
- Cross-platform crash-safe atomic file replacement via temporary files + ``os.replace``.
- Text encoding validation (explicitly disallowing Base64/hex/codec obfuscation).
- Strictly allowlisted, non-secret local template placeholders for ``write_template_file``.
"""

from __future__ import annotations

import codecs
import os
import re
import stat
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import config as cfg
import security

DEFAULT_MAX_WRITE_BYTES = 10 * 1024 * 1024  # 10 MiB
MIN_WRITE_BYTES = 65536
MAX_WRITE_BYTES_CAP = 52428800  # 50 MiB

CUSTOM_PLACEHOLDER_RE = re.compile(r"^GPA_CUSTOM_[A-Z0-9_]{1,48}$")
FORBIDDEN_PLACEHOLDER_KEYWORDS = (
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "API_KEY",
    "APIKEY",
    "PRIVATE",
    "CREDENTIAL",
    "AUTH",
    "TOTP",
    "COOKIE",
    "BEARER",
)
PLACEHOLDER_TOKEN_RE = re.compile(r"\{\{([^{}]*)\}\}")

_DISALLOWED_CODEC_NAMES = frozenset(
    {
        "base64",
        "base64_codec",
        "hex",
        "hex_codec",
        "rot_13",
        "rot13",
        "quopri",
        "quopri_codec",
        "uu",
        "uu_codec",
        "bz2",
        "bz2_codec",
        "zlib",
        "zlib_codec",
        "raw_unicode_escape",
        "unicode_escape",
    }
)


def validate_text_encoding(encoding: str) -> str:
    """Validate that `encoding` is a real text encoding and not a binary/obfuscation transform."""
    if not isinstance(encoding, str) or not encoding.strip():
        raise ValueError("Unsupported or disallowed non-text encoding: empty encoding")
    enc = encoding.strip()
    if enc.lower().replace("-", "_") in _DISALLOWED_CODEC_NAMES:
        raise ValueError(f"Unsupported or disallowed non-text encoding: {encoding!r}")
    try:
        info = codecs.lookup(enc)
    except LookupError as exc:
        raise ValueError(f"Unsupported or disallowed non-text encoding: {encoding!r}") from exc
    codec_name = str(getattr(info, "name", "") or "").lower().replace("-", "_")
    if not getattr(info, "_is_text_encoding", True) or codec_name in _DISALLOWED_CODEC_NAMES:
        raise ValueError(f"Unsupported or disallowed non-text encoding: {encoding!r}")
    return enc


def get_max_write_bytes(config_data: dict[str, Any] | None = None) -> int:
    """Return configured `server.max_write_bytes` clamped to [64 KiB, 50 MiB]."""
    c = config_data if config_data is not None else cfg.load()
    srv = (c.get("server") or {}) if isinstance(c, dict) else {}
    raw = srv.get("max_write_bytes", DEFAULT_MAX_WRITE_BYTES)
    if isinstance(raw, bool):
        return DEFAULT_MAX_WRITE_BYTES
    try:
        val = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_MAX_WRITE_BYTES
    return max(MIN_WRITE_BYTES, min(val, MAX_WRITE_BYTES_CAP))


def atomic_write_bytes(
    path: Path,
    data: bytes,
    *,
    make_parents: bool = False,
    max_bytes: int | None = None,
    preserve_mode: bool = True,
) -> int:
    """Atomically write `data` to `path` via temp file in the same directory + `os.replace`."""
    p = Path(path)
    if p.exists() and p.is_dir():
        raise IsADirectoryError(f"Target path is a directory: {p}")
    if max_bytes is not None and len(data) > max_bytes:
        raise ValueError(f"Write size ({len(data)} bytes) exceeds max_write_bytes limit ({max_bytes} bytes).")

    if make_parents:
        p.parent.mkdir(parents=True, exist_ok=True)
    elif not p.parent.exists():
        raise FileNotFoundError(f"Parent directory does not exist: {p.parent}")

    orig_mode: int | None = None
    if preserve_mode and p.exists():
        try:
            orig_mode = p.stat().st_mode
        except OSError:
            orig_mode = None

    fd, tmp_name = tempfile.mkstemp(prefix=f".{p.name}.", suffix=".tmp", dir=str(p.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass

        if os.name != "nt" and orig_mode is not None:
            try:
                os.chmod(tmp_name, stat.S_IMODE(orig_mode))
            except OSError:
                pass

        last_err: OSError | None = None
        for _ in range(8):
            try:
                os.replace(tmp_name, p)
                last_err = None
                break
            except OSError as exc:
                last_err = exc
                time.sleep(0.03)
        if last_err is not None:
            raise last_err
    finally:
        if os.path.exists(tmp_name):
            try:
                os.remove(tmp_name)
            except OSError:
                pass

    return len(data)


def atomic_write_text(
    path: Path,
    content: str,
    *,
    encoding: str = "utf-8",
    append: bool = False,
    make_parents: bool = False,
    newline: str | None = "",
    max_bytes: int | None = None,
) -> int:
    """Atomically write or append text with validated encoding, newline preservation, and size limits."""
    p = Path(path)
    enc = validate_text_encoding(encoding)
    if p.exists() and p.is_dir():
        raise IsADirectoryError(f"Target path is a directory: {p}")

    text = content
    if newline in ("\n", "\r\n"):
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        if newline == "\r\n":
            text = text.replace("\n", "\r\n")

    new_bytes = text.encode(enc)
    limit = get_max_write_bytes() if max_bytes is None else max_bytes

    if append and p.exists():
        try:
            cur_size = p.stat().st_size
        except OSError:
            cur_size = 0
        if cur_size + len(new_bytes) > limit:
            raise ValueError(
                f"Combined append size ({cur_size + len(new_bytes)} bytes) exceeds max_write_bytes limit ({limit} bytes)."
            )
        existing = p.read_bytes()
        if len(existing) + len(new_bytes) > limit:
            raise ValueError(
                f"Combined append size ({len(existing) + len(new_bytes)} bytes) exceeds max_write_bytes limit ({limit} bytes)."
            )
        payload = existing + new_bytes
    else:
        payload = new_bytes

    return atomic_write_bytes(p, payload, make_parents=make_parents, max_bytes=limit)


def read_text_preserve_newlines(
    path: Path,
    *,
    encoding: str = "utf-8",
    reject_binary: bool = False,
    max_bytes: int | None = None,
) -> str:
    """Read raw file bytes and decode without altering CRLF/LF newlines."""
    p = Path(path)
    enc = validate_text_encoding(encoding)
    if max_bytes is not None:
        sz = p.stat().st_size
        if sz > max_bytes:
            raise ValueError(f"File size ({sz} bytes) exceeds limit ({max_bytes} bytes).")
    raw = p.read_bytes()
    if max_bytes is not None and len(raw) > max_bytes:
        raise ValueError(f"File size ({len(raw)} bytes) exceeds limit ({max_bytes} bytes).")
    if reject_binary and b"\x00" in raw:
        raise ValueError(f"Refusing to edit binary file (NUL bytes detected): {p}")
    return raw.decode(enc)


def _extract_public_base_url(base_dir: Path) -> str | None:
    """Extract sanitized `scheme://host[:port]` origin from `public-url.txt`, stripping token paths."""
    pub_file = Path(base_dir) / "public-url.txt"
    if not pub_file.is_file():
        return None
    try:
        lines = pub_file.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    raw = next((ln.strip() for ln in lines if ln.strip()), "")
    if not raw:
        return None
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return None
    scheme = (parsed.scheme or "").lower()
    hostname = parsed.hostname
    if scheme not in ("http", "https") or not hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    host_fmt = f"[{hostname}]" if ":" in hostname else hostname
    origin = f"{scheme}://{host_fmt}" + (f":{port}" if port else "")
    if security.detect_secret_reason(origin) is not None:
        return None
    return origin


def get_allowed_template_placeholders(
    config_data: dict[str, Any] | None = None,
    base_dir: Path | None = None,
) -> tuple[dict[str, str], dict[str, str]]:
    """Return `(resolved_placeholders, unavailable_reasons)` from non-secret config state."""
    c = config_data if config_data is not None else cfg.load()
    srv = (c.get("server") or {}) if isinstance(c, dict) else {}
    adm = (c.get("admin") or {}) if isinstance(c, dict) else {}
    tun = (c.get("tunnel") or {}) if isinstance(c, dict) else {}
    feat = (c.get("features") or {}) if isinstance(c, dict) else {}

    server_host = str(srv.get("host", "127.0.0.1") or "127.0.0.1")
    try:
        server_port = int(srv.get("port", 8767) or 8767)
    except (TypeError, ValueError):
        server_port = 8767
    admin_host = "127.0.0.1"
    try:
        admin_port = int(adm.get("port", 8768) or 8768)
    except (TypeError, ValueError):
        admin_port = 8768
    try:
        tunnel_https_port = int(tun.get("https_port", 443) or 443)
    except (TypeError, ValueError):
        tunnel_https_port = 443

    host_fmt = f"[{server_host}]" if ":" in server_host and not server_host.startswith("[") else server_host
    resolved: dict[str, str] = {
        "GPA_LOCAL_AGENT_URL": f"http://{host_fmt}:{server_port}",
        "GPA_LOCAL_MCP_URL": f"http://{host_fmt}:{server_port}/mcp",
        "GPA_LOCAL_SSE_URL": f"http://{host_fmt}:{server_port}/sse",
        "GPA_LOCAL_HEALTH_URL": f"http://{host_fmt}:{server_port}/health",
        "GPA_LOCAL_ADMIN_URL": f"http://{admin_host}:{admin_port}",
        "GPA_LOCAL_HOST": server_host,
        "GPA_LOCAL_PORT": str(server_port),
        "GPA_ADMIN_PORT": str(admin_port),
        "GPA_TUNNEL_HTTPS_PORT": str(tunnel_https_port),
    }
    unavailable: dict[str, str] = {}

    pub_origin = _extract_public_base_url(base_dir if base_dir is not None else cfg.BASE_DIR)
    if pub_origin:
        resolved["GPA_PUBLIC_BASE_URL"] = pub_origin
    else:
        unavailable["GPA_PUBLIC_BASE_URL"] = "public-url.txt is not present or has no valid http(s) origin"

    custom_raw = feat.get("template_placeholders") or {}
    if isinstance(custom_raw, dict):
        for raw_k, raw_v in custom_raw.items():
            if not isinstance(raw_k, str) or not isinstance(raw_v, str):
                continue
            key = raw_k.strip()
            if not CUSTOM_PLACEHOLDER_RE.match(key):
                unavailable[key or "<invalid>"] = "invalid custom placeholder name (must match GPA_CUSTOM_[A-Z0-9_]+)"
                continue
            if any(kw in key for kw in FORBIDDEN_PLACEHOLDER_KEYWORDS):
                unavailable[key] = "blocked: forbidden keyword in placeholder name"
                continue
            if len(raw_v) > 2048:
                unavailable[key] = "blocked: custom placeholder value exceeds 2048 chars"
                continue
            if security.detect_secret_reason(raw_v) is not None:
                unavailable[key] = "blocked: value matches secret/credential pattern"
                continue
            resolved[key] = raw_v

    return resolved, unavailable


def render_template_strict(
    template: str,
    *,
    strict: bool = True,
    config_data: dict[str, Any] | None = None,
    base_dir: Path | None = None,
) -> tuple[str, list[str]]:
    """Render `{{PLACEHOLDER}}` tokens in a single pass against the strict non-secret allowlist."""
    if not isinstance(template, str):
        raise ValueError("Template must be a string.")

    allowed, unavailable = get_allowed_template_placeholders(config_data=config_data, base_dir=base_dir)
    unknown: list[str] = []
    blocked: list[str] = []
    used: list[str] = []

    def _replace(match: re.Match[str]) -> str:
        raw_name = match.group(1).strip()
        if raw_name in allowed:
            val = allowed[raw_name]
            if security.detect_secret_reason(val) is not None:
                blocked.append(f"{raw_name} (blocked: value matches secret/credential pattern)")
                return match.group(0)
            used.append(raw_name)
            return val
        if raw_name in unavailable:
            blocked.append(f"{raw_name} ({unavailable[raw_name]})")
            return match.group(0)
        if strict:
            unknown.append(raw_name or "<empty>")
        return match.group(0)

    rendered = PLACEHOLDER_TOKEN_RE.sub(_replace, template)

    if blocked:
        raise ValueError("Blocked/unavailable template placeholder(s): " + ", ".join(blocked))
    if strict and unknown:
        raise ValueError(
            f"Unknown template placeholder(s): {', '.join(sorted(set(unknown)))}. "
            f"Allowed placeholders: {', '.join(sorted(allowed.keys()))}"
        )

    return rendered, sorted(set(used))
