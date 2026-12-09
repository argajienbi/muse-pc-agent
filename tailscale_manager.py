"""Cross-platform Tailscale Serve/Funnel inspection, ownership verification, and safe lifecycle manager.

Addresses INC-001 (Tailscale HTTPS port isolation):
  - Enforces explicit HTTPS port selection (443, 8443, 10000).
  - Never executes `tailscale serve reset` or `tailscale funnel reset`.
  - Inspects active mappings before applying or tearing down; leaves unrelated
    services (such as OpenCode on port 443) and foreign private Serve mappings
    untouched unless explicitly permitted by ownership and safety rules.
  - Supports dependency injection (`runner`) so all behaviors are 100% unit- and
    fixture-testable without invoking a live Tailscale daemon.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Callable

import platform_os as pos

ALLOWED_HTTPS_PORTS: tuple[int, ...] = (443, 8443, 10000)
ALLOWED_EXPOSE_MODES: tuple[str, ...] = ("public", "private")
_LOCAL_BACKEND_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})


def validate_https_port(port: Any) -> int:
    """Validate that an HTTPS port is one of the supported Tailscale ports."""
    if isinstance(port, bool):
        raise ValueError(f"tunnel.https_port must be one of {ALLOWED_HTTPS_PORTS}, got {port!r}")
    try:
        p = int(port)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"tunnel.https_port must be one of {ALLOWED_HTTPS_PORTS}, got {port!r}") from exc
    if p not in ALLOWED_HTTPS_PORTS:
        raise ValueError(f"tunnel.https_port must be one of {ALLOWED_HTTPS_PORTS}, got {p}")
    return p


def validate_expose(expose: Any) -> str:
    """Validate tunnel exposure mode ('public' for Funnel, 'private' for Serve)."""
    mode = str(expose or "public").strip().lower()
    if mode not in ALLOWED_EXPOSE_MODES:
        raise ValueError(f"tunnel.expose must be one of {ALLOWED_EXPOSE_MODES}, got {expose!r}")
    return mode


def format_public_url(hostname: str, https_port: int) -> str:
    """Build base HTTPS URL, omitting :443 and including non-443 ports."""
    port = validate_https_port(https_port)
    host = str(hostname or "").strip()
    if "://" in host:
        host = urllib.parse.urlsplit(host).netloc or host
    host = host.rstrip("/")
    # Strip trailing :port if caller passed a Serve map key like host.ts.net:8443
    if ":" in host and not host.startswith("["):
        maybe_host, maybe_port = host.rsplit(":", 1)
        if maybe_port.isdigit():
            host = maybe_host
    host = host.rstrip(".")
    if not host:
        return ""
    if port == 443:
        return f"https://{host}"
    return f"https://{host}:{port}"


def _extract_local_target_port(proxy_value: str) -> int | None:
    """Extract local backend TCP port from a Tailscale Proxy string."""
    raw = str(proxy_value or "").strip()
    if not raw:
        return None
    if raw.isdigit():
        p = int(raw)
        return p if 1 <= p <= 65535 else None

    candidate = raw if "://" in raw else f"http://{raw}"
    try:
        parsed = urllib.parse.urlsplit(candidate)
    except ValueError:
        return None
    host = (parsed.hostname or "").strip().lower()
    if host not in _LOCAL_BACKEND_HOSTS:
        return None
    try:
        return parsed.port
    except ValueError:
        return None


def _split_web_key(key: str) -> tuple[str, int]:
    raw = str(key or "").strip()
    if ":" in raw and not raw.endswith("]"):
        host_part, port_part = raw.rsplit(":", 1)
        if port_part.isdigit():
            return host_part.rstrip("."), int(port_part)
    return raw.rstrip("."), 443


def parse_tailscale_serve_json(data: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Normalize `tailscale serve/funnel status --json` output into mapping dicts."""
    if not isinstance(data, dict):
        return []
    web = data.get("Web")
    if not isinstance(web, dict):
        web = {}
    allow_funnel = data.get("AllowFunnel")
    if not isinstance(allow_funnel, dict):
        allow_funnel = {}

    # Preserve lookup by exact key as well as normalized host:port
    funnel_flags: dict[str, bool] = {}
    for fk, fv in allow_funnel.items():
        funnel_flags[str(fk)] = bool(fv)
        fh, fp = _split_web_key(str(fk))
        funnel_flags[f"{fh}:{fp}"] = bool(fv)

    mappings: list[dict[str, Any]] = []
    for key, entry in web.items():
        if not isinstance(entry, dict):
            continue
        handlers = entry.get("Handlers")
        if not isinstance(handlers, dict) or not handlers:
            continue

        host, https_port = _split_web_key(str(key))
        root_handler = handlers.get("/")
        backend = ""
        if isinstance(root_handler, dict):
            backend = str(root_handler.get("Proxy") or root_handler.get("Text") or root_handler.get("Path") or "")
        elif len(handlers) == 1:
            first_h = next(iter(handlers.values()))
            if isinstance(first_h, dict):
                backend = str(first_h.get("Proxy") or first_h.get("Text") or first_h.get("Path") or "")

        target_port = _extract_local_target_port(backend)
        is_funnel = bool(funnel_flags.get(str(key), funnel_flags.get(f"{host}:{https_port}", False)))
        mappings.append(
            {
                "key": str(key),
                "hostname": host,
                "https_port": https_port,
                "backend": backend,
                "target_port": target_port,
                "is_funnel": is_funnel,
                "exposure": "public" if is_funnel else "private",
                "handlers": handlers,
            }
        )
    mappings.sort(key=lambda item: (item["https_port"], item["key"]))
    return mappings


def is_agent_owned_mapping(mapping: dict[str, Any], target_port: int) -> bool:
    """Return True only if mapping cleanly forwards `/` to this agent's local port."""
    if not isinstance(mapping, dict):
        return False
    handlers = mapping.get("handlers")
    if not isinstance(handlers, dict) or set(handlers.keys()) != {"/"}:
        return False
    root = handlers.get("/")
    if not isinstance(root, dict) or "Proxy" not in root:
        return False
    return mapping.get("target_port") == int(target_port)


def inspect_tailscale_ports(
    serve_json: dict[str, Any] | None,
    *,
    desired_https_port: int,
    target_port: int,
    desired_expose: str = "public",
    dns_name: str = "",
) -> dict[str, Any]:
    """Evaluate active Tailscale mappings against desired agent port & exposure."""
    port = validate_https_port(desired_https_port)
    expose = validate_expose(desired_expose)
    target = int(target_port)

    mappings = parse_tailscale_serve_json(serve_json)
    annotated: list[dict[str, Any]] = []
    occupied_ports: set[int] = set()
    existing_on_desired: dict[str, Any] | None = None

    for item in mappings:
        owned = is_agent_owned_mapping(item, target)
        entry = {**item, "owned_by_agent": owned}
        annotated.append(entry)
        occupied_ports.add(int(entry["https_port"]))
        if int(entry["https_port"]) == port and existing_on_desired is None:
            existing_on_desired = entry

    available_ports = [p for p in ALLOWED_HTTPS_PORTS if p not in occupied_ports]

    conflict = False
    conflict_reason = ""
    private_serve_protected = False
    active_agent_mapping: dict[str, Any] | None = None

    if existing_on_desired is None:
        port_status = "free"
    elif existing_on_desired["owned_by_agent"]:
        if existing_on_desired["exposure"] == expose:
            port_status = "owned_match"
            active_agent_mapping = existing_on_desired
        elif existing_on_desired["exposure"] == "private" and expose == "public":
            port_status = "owned_mode_mismatch"
            conflict = True
            conflict_reason = (
                f"Existing private Serve mapping on port {port} will not be escalated to "
                f"public Funnel without explicit force_overwrite."
            )
        else:
            port_status = "owned_mode_mismatch"
    else:
        port_status = "conflict"
        conflict = True
        private_serve_protected = existing_on_desired["exposure"] == "private"
        conflict_reason = (
            f"Port {port} is occupied by another service "
            f"({existing_on_desired['backend'] or 'unknown'}, {existing_on_desired['exposure']})."
        )

    all_ports_occupied = len(available_ports) == 0 and port_status == "conflict"
    resolved_dns = str(dns_name or "").strip().rstrip(".")
    if not resolved_dns and active_agent_mapping:
        resolved_dns = str(active_agent_mapping.get("hostname") or "").strip().rstrip(".")

    public_url: str | None = None
    if active_agent_mapping and resolved_dns:
        public_url = format_public_url(resolved_dns, port)

    return {
        "desired_https_port": port,
        "target_port": target,
        "desired_expose": expose,
        "dns_name": resolved_dns,
        "port_status": port_status,
        "conflict": conflict,
        "conflict_reason": conflict_reason,
        "private_serve_protected": private_serve_protected,
        "all_ports_occupied": all_ports_occupied,
        "available_ports": available_ports,
        "existing_mapping": existing_on_desired,
        "active_agent_mapping": active_agent_mapping,
        "public_url": public_url,
        "mappings": annotated,
    }


def build_spawn_cmd(ts_bin: str, *, https_port: int, target_port: int, expose: str) -> list[str]:
    """Build an explicit non-destructive `tailscale serve/funnel --bg --https=...` command."""
    port = validate_https_port(https_port)
    mode = validate_expose(expose)
    sub = "serve" if mode == "private" else "funnel"
    return [str(ts_bin), sub, "--bg", f"--https={port}", f"127.0.0.1:{int(target_port)}"]


def build_teardown_cmds(
    ts_bin: str,
    serve_json: dict[str, Any] | None,
    *,
    https_port: int,
    target_port: int,
) -> list[list[str]]:
    """Return off-commands ONLY when `https_port` is positively owned by Muse PC Agent."""
    port = validate_https_port(https_port)
    target = int(target_port)
    mappings = parse_tailscale_serve_json(serve_json)
    match = next((m for m in mappings if int(m["https_port"]) == port), None)
    if not match or not is_agent_owned_mapping(match, target):
        return []
    cmds: list[list[str]] = []
    if match["is_funnel"]:
        cmds.append([str(ts_bin), "funnel", f"--https={port}", "off"])
    cmds.append([str(ts_bin), "serve", f"--https={port}", "off"])
    return cmds


def _run_cli(cmd: list[str], *, runner: Callable[..., Any] | None = None, timeout: int = 15):
    exec_fn = runner if runner is not None else subprocess.run
    return exec_fn(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        **pos.subprocess_popen_kwargs(detached=False, no_window=True),
    )


def _merge_serve_dicts(primary: dict[str, Any], secondary: dict[str, Any]) -> dict[str, Any]:
    merged: dict[str, Any] = {
        "Web": dict(primary.get("Web") or {}),
        "AllowFunnel": dict(primary.get("AllowFunnel") or {}),
    }
    for k, v in (secondary.get("Web") or {}).items():
        merged["Web"].setdefault(k, v)
    for k, v in (secondary.get("AllowFunnel") or {}).items():
        if v or k not in merged["AllowFunnel"]:
            merged["AllowFunnel"][k] = v
    return merged


def query_serve_json(
    ts_bin: str, *, runner: Callable[..., Any] | None = None
) -> tuple[dict[str, Any], str | None]:
    """Read-only query of active Tailscale Serve & Funnel mappings."""
    try:
        res_serve = _run_cli([str(ts_bin), "serve", "status", "--json"], runner=runner)
    except (OSError, subprocess.SubprocessError) as exc:
        return {}, f"tailscale serve status failed: {exc}"

    if res_serve.returncode != 0:
        err = (res_serve.stderr or res_serve.stdout or "").strip()
        return {}, err or f"tailscale serve status exited {res_serve.returncode}"

    try:
        serve_data = json.loads(res_serve.stdout or "{}")
    except ValueError as exc:
        return {}, f"invalid serve status JSON: {exc}"

    # Funnel status supplements AllowFunnel if Tailscale separates it on older builds.
    try:
        res_funnel = _run_cli([str(ts_bin), "funnel", "status", "--json"], runner=runner)
        if res_funnel.returncode == 0:
            funnel_data = json.loads(res_funnel.stdout or "{}")
            if isinstance(funnel_data, dict):
                serve_data = _merge_serve_dicts(serve_data, funnel_data)
    except (OSError, ValueError, subprocess.SubprocessError):
        pass

    return serve_data if isinstance(serve_data, dict) else {}, None


def query_dns_name(ts_bin: str, *, runner: Callable[..., Any] | None = None) -> str:
    """Read-only lookup of this host's Tailscale MagicDNS name."""
    try:
        res = _run_cli([str(ts_bin), "status", "--json"], runner=runner)
        if res.returncode != 0:
            return ""
        data = json.loads(res.stdout or "{}")
        return str((data.get("Self") or {}).get("DNSName") or "").strip().rstrip(".")
    except (OSError, ValueError, subprocess.SubprocessError):
        return ""


def get_live_status(
    ts_bin: str,
    *,
    desired_https_port: int,
    target_port: int,
    desired_expose: str = "public",
    runner: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Read-only live inspection combining serve/funnel status and MagicDNS name."""
    serve_json, err = query_serve_json(ts_bin, runner=runner)
    dns_name = query_dns_name(ts_bin, runner=runner) if err is None else ""
    if err is not None:
        return {
            "available": False,
            "error": err,
            "desired_https_port": validate_https_port(desired_https_port),
            "target_port": int(target_port),
            "desired_expose": validate_expose(desired_expose),
            "port_status": "error",
            "conflict": False,
            "available_ports": [],
            "mappings": [],
            "public_url": None,
        }
    status = inspect_tailscale_ports(
        serve_json,
        desired_https_port=desired_https_port,
        target_port=target_port,
        desired_expose=desired_expose,
        dns_name=dns_name,
    )
    status["available"] = True
    status["error"] = None
    return status


def is_agent_tunnel_configured(
    ts_bin: str,
    *,
    https_port: int,
    target_port: int,
    expose: str = "public",
    runner: Callable[..., Any] | None = None,
) -> bool:
    """Return True ONLY when `https_port` actively forwards to this agent's target_port and mode."""
    serve_json, err = query_serve_json(ts_bin, runner=runner)
    if err is not None:
        return False
    status = inspect_tailscale_ports(
        serve_json,
        desired_https_port=https_port,
        target_port=target_port,
        desired_expose=expose,
    )
    return status["port_status"] == "owned_match"


def safe_apply_tunnel(
    ts_bin: str,
    *,
    https_port: int,
    target_port: int,
    expose: str = "public",
    force_overwrite: bool = False,
    runner: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Safely configure Tailscale Serve/Funnel on `https_port` after pre-flight conflict checks."""
    port = validate_https_port(https_port)
    mode = validate_expose(expose)
    target = int(target_port)

    status = get_live_status(
        ts_bin,
        desired_https_port=port,
        target_port=target,
        desired_expose=mode,
        runner=runner,
    )
    if not status.get("available"):
        return {
            "ok": False,
            "action": "error_query",
            "error": status.get("error") or "failed to inspect tailscale status",
            "status": status,
        }

    port_status = status["port_status"]
    existing = status.get("existing_mapping")

    if port_status == "owned_match":
        return {
            "ok": True,
            "action": "already_configured",
            "public_url": status.get("public_url"),
            "status": status,
        }

    if status.get("conflict"):
        # Hard invariant: never escalate another service's private Serve mapping to public Funnel.
        if (
            isinstance(existing, dict)
            and not existing.get("owned_by_agent")
            and existing.get("exposure") == "private"
            and mode == "public"
        ):
            return {
                "ok": False,
                "action": "aborted_private_serve_protected",
                "error": (
                    f"Refusing to overwrite private Tailscale Serve mapping on port {port} "
                    f"({existing.get('backend')}) with public Funnel."
                ),
                "available_ports": status["available_ports"],
                "status": status,
            }

        if not force_overwrite:
            avail = status["available_ports"]
            hint = (
                f"Free alternative HTTPS ports: {avail}"
                if avail
                else "All permitted HTTPS ports (443, 8443, 10000) are occupied."
            )
            return {
                "ok": False,
                "action": "aborted_conflict",
                "error": f"{status['conflict_reason']} {hint}".strip(),
                "available_ports": avail,
                "status": status,
            }

    executed: list[list[str]] = []
    # Downgrading our own Funnel -> Serve requires turning Funnel off on that HTTPS port first.
    if (
        isinstance(existing, dict)
        and existing.get("owned_by_agent")
        and existing.get("is_funnel")
        and mode == "private"
    ):
        off_cmd = [str(ts_bin), "funnel", f"--https={port}", "off"]
        res_off = _run_cli(off_cmd, runner=runner, timeout=20)
        executed.append(off_cmd)
        if res_off.returncode != 0:
            err = (res_off.stderr or res_off.stdout or "").strip()
            return {
                "ok": False,
                "action": "error_apply",
                "commands": executed,
                "error": err or f"funnel off exited {res_off.returncode}",
                "status": status,
            }

    cmd = build_spawn_cmd(ts_bin, https_port=port, target_port=target, expose=mode)
    res = _run_cli(cmd, runner=runner, timeout=25)
    executed.append(cmd)
    if res.returncode != 0:
        err = (res.stderr or res.stdout or "").strip()
        return {
            "ok": False,
            "action": "error_apply",
            "commands": executed,
            "error": err or f"command exited {res.returncode}",
            "status": status,
        }

    refreshed = get_live_status(
        ts_bin,
        desired_https_port=port,
        target_port=target,
        desired_expose=mode,
        runner=runner,
    )
    return {
        "ok": True,
        "action": "applied",
        "commands": executed,
        "public_url": refreshed.get("public_url") or (
            format_public_url(status.get("dns_name", ""), port) if status.get("dns_name") else None
        ),
        "status": refreshed,
    }


def safe_teardown_tunnel(
    ts_bin: str,
    *,
    https_port: int,
    target_port: int,
    runner: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Turn off Serve/Funnel ONLY on `https_port` and ONLY when owned by Muse PC Agent."""
    port = validate_https_port(https_port)
    target = int(target_port)

    serve_json, err = query_serve_json(ts_bin, runner=runner)
    if err is not None:
        return {"ok": False, "action": "error_query", "commands": [], "error": err}

    cmds = build_teardown_cmds(ts_bin, serve_json, https_port=port, target_port=target)
    if not cmds:
        return {"ok": True, "action": "skipped_not_owned", "commands": []}

    for cmd in cmds:
        res = _run_cli(cmd, runner=runner, timeout=20)
        if res.returncode != 0:
            msg = (res.stderr or res.stdout or "").strip()
            return {
                "ok": False,
                "action": "error_teardown",
                "commands": cmds,
                "error": msg or f"command exited {res.returncode}",
            }

    return {"ok": True, "action": "torn_down", "commands": cmds}


def _find_tailscale() -> str | None:
    return pos.find_binary("tailscale", (r"C:\Program Files\Tailscale\tailscale.exe",))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Safe Tailscale port isolation manager")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--inspect", action="store_true", help="Inspect Tailscale port status (read-only)")
    group.add_argument("--apply", action="store_true", help="Safely apply Serve/Funnel mapping")
    group.add_argument("--teardown", action="store_true", help="Safely tear down agent-owned mapping")
    group.add_argument("--public-url", action="store_true", help="Print active public URL for agent mapping")

    parser.add_argument("--https-port", type=int, default=443)
    parser.add_argument("--target-port", type=int, default=8767)
    parser.add_argument("--expose", default="public", choices=list(ALLOWED_EXPOSE_MODES))
    parser.add_argument("--force-overwrite", action="store_true")
    parser.add_argument("--ts-bin", default="")
    args = parser.parse_args(argv)

    try:
        https_port = validate_https_port(args.https_port)
        expose = validate_expose(args.expose)
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 1

    ts_bin = args.ts_bin or _find_tailscale()
    if not ts_bin:
        msg = "tailscale executable not found"
        if args.public_url:
            return 1
        print(json.dumps({"ok": False, "error": msg}), file=sys.stderr)
        return 1

    if args.inspect:
        res = get_live_status(
            ts_bin,
            desired_https_port=https_port,
            target_port=args.target_port,
            desired_expose=expose,
        )
        print(json.dumps(res, indent=2))
        return 0 if res.get("available") else 1

    if args.public_url:
        res = get_live_status(
            ts_bin,
            desired_https_port=https_port,
            target_port=args.target_port,
            desired_expose=expose,
        )
        url = res.get("public_url")
        if url:
            print(url)
            return 0
        return 1

    if args.apply:
        res = safe_apply_tunnel(
            ts_bin,
            https_port=https_port,
            target_port=args.target_port,
            expose=expose,
            force_overwrite=bool(args.force_overwrite),
        )
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1

    if args.teardown:
        res = safe_teardown_tunnel(
            ts_bin,
            https_port=https_port,
            target_port=args.target_port,
        )
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
