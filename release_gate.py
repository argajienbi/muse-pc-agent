"""Strictly read-only CI & Release Gate validator for Muse PC Agent (M6 / T-021..T-022).

Verifies:
  1. `config.example.json` validity & security invariants (`admin.host == 127.0.0.1`, port non-collision, `tunnel.https_port`).
  2. All shell scripts (`*.sh`) exist, start with a shebang, and use pure LF line endings (no CRLF).
  3. All Python sources (root `*.py`, `tools/*.py`, `tests/*.py`) parse cleanly via `ast.parse` with zero conflict markers.
  4. `VERSION` follows SemVer (`X.Y.Z` or `X.Y.Z-rc.N`) and matches optional `--tag v...`.
  5. `.github/workflows/release.yml` preserves `"$TAG - Muse Agent"` release title and invokes `release_gate.py`.
"""

from __future__ import annotations

import argparse
import ast
import copy
import json
import re
import sys
from pathlib import Path
from typing import Any

import config as cfg

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-(?:rc|alpha|beta)\.\d+)?$")
REQUIRED_CONFIG_SECTIONS = ("server", "tunnel", "auth", "admin", "security", "features", "logging")
REQUIRED_SHELL_SCRIPTS = ("install.sh", "setup.sh", "start.sh", "new-token.sh", "install-autostart.sh")
_CONFLICT_LINE_RE = re.compile(r"^(?:<{7}|>{7}|={7})(?:\s|$)")


def validate_config_example(base_dir: Path) -> tuple[bool, str]:
    p = Path(base_dir) / "config.example.json"
    if not p.is_file():
        return False, f"Missing {p.name}"
    try:
        raw = json.loads(p.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        return False, f"Invalid JSON in config.example.json: {exc}"
    if not isinstance(raw, dict):
        return False, "config.example.json root must be a JSON object"
    if raw.get("version") != cfg.SCHEMA_VERSION:
        return False, f"config.example.json version ({raw.get('version')}) must match SCHEMA_VERSION ({cfg.SCHEMA_VERSION})"
    missing = [k for k in REQUIRED_CONFIG_SECTIONS if not isinstance(raw.get(k), dict)]
    if missing:
        return False, f"config.example.json missing section(s): {', '.join(missing)}"
    try:
        merged = cfg._validate(cfg._deep_merge(cfg.DEFAULT_CONFIG, raw))
    except Exception as exc:
        return False, f"config.example.json failed schema validation: {exc}"
    if (merged.get("admin") or {}).get("host") != "127.0.0.1":
        return False, "config.example.json admin.host must be 127.0.0.1"
    return True, f"config.example.json valid (https_port={merged['tunnel']['https_port']}, max_write_bytes={merged['server']['max_write_bytes']})"


def validate_shell_scripts(base_dir: Path) -> tuple[bool, str]:
    base = Path(base_dir)
    found = sorted(base.glob("*.sh"))
    found_names = {p.name for p in found}
    missing = [name for name in REQUIRED_SHELL_SCRIPTS if name not in found_names]
    if missing:
        return False, f"Missing required shell script(s): {', '.join(missing)}"
    bad_crlf: list[str] = []
    bad_shebang: list[str] = []
    for p in found:
        raw = p.read_bytes()
        if b"\r" in raw:
            bad_crlf.append(p.name)
        first_line = raw.decode("utf-8", errors="replace").splitlines()[0] if raw else ""
        if not first_line.startswith("#!"):
            bad_shebang.append(p.name)
    if bad_crlf:
        return False, f"CRLF line endings detected in shell script(s): {', '.join(bad_crlf)}"
    if bad_shebang:
        return False, f"Missing shebang (#!) in shell script(s): {', '.join(bad_shebang)}"
    return True, f"All {len(found)} shell script(s) have valid shebangs and LF line endings"


def validate_python_sources(base_dir: Path) -> tuple[bool, str]:
    base = Path(base_dir)
    py_files: list[Path] = sorted(base.glob("*.py"))
    for sub in ("tools", "tests"):
        sub_dir = base / sub
        if sub_dir.is_dir():
            py_files.extend(sorted(sub_dir.glob("*.py")))
    if not py_files:
        return False, "No Python source files found"
    for p in py_files:
        try:
            src = p.read_text(encoding="utf-8-sig")
            for idx, line in enumerate(src.splitlines(), 1):
                if _CONFLICT_LINE_RE.match(line):
                    return False, f"Git conflict marker detected in {p.name}:{idx}"
            ast.parse(src, filename=str(p))
        except SyntaxError as exc:
            return False, f"SyntaxError in {p.name}:{exc.lineno}: {exc.msg}"
        except Exception as exc:
            return False, f"Failed to parse {p.name}: {exc}"
    return True, f"All {len(py_files)} Python source file(s) parsed cleanly with zero conflict markers"


def validate_version_and_tag(base_dir: Path, tag: str = "") -> tuple[bool, str, dict[str, Any]]:
    vp = Path(base_dir) / "VERSION"
    if not vp.is_file():
        return False, "Missing VERSION file", {"version": "", "tag": tag, "prerelease": False}
    ver = vp.read_text(encoding="utf-8-sig").strip()
    if not SEMVER_RE.match(ver):
        return False, f"Invalid VERSION format {ver!r} (expected X.Y.Z or X.Y.Z-rc.N)", {"version": ver, "tag": tag, "prerelease": "-" in ver}
    prerelease = "-" in ver
    clean_tag = tag.strip()
    if clean_tag:
        if not clean_tag.startswith("v"):
            return False, f"Release tag {clean_tag!r} must start with 'v'", {"version": ver, "tag": clean_tag, "prerelease": prerelease}
        tag_ver = clean_tag[1:]
        if tag_ver != ver:
            return False, f"VERSION ({ver}) does not match release tag ({clean_tag})", {"version": ver, "tag": clean_tag, "prerelease": "-" in tag_ver}
        prerelease = "-" in tag_ver
        return True, f"VERSION ({ver}) matches tag ({clean_tag}), prerelease={prerelease}", {"version": ver, "tag": clean_tag, "prerelease": prerelease}
    return True, f"VERSION valid ({ver}, prerelease={prerelease})", {"version": ver, "tag": "", "prerelease": prerelease}


def validate_release_workflow(base_dir: Path) -> tuple[bool, str]:
    rw = Path(base_dir) / ".github" / "workflows" / "release.yml"
    if not rw.is_file():
        return False, "Missing .github/workflows/release.yml"
    text = rw.read_text(encoding="utf-8")
    if '"$TAG - Muse Agent"' not in text:
        return False, '.github/workflows/release.yml must preserve --title "$TAG - Muse Agent"'
    if "release_gate.py" not in text:
        return False, ".github/workflows/release.yml must invoke release_gate.py gate check"
    return True, '.github/workflows/release.yml preserves "$TAG - Muse Agent" title and enforces release_gate.py'


def run_release_gate(base_dir: Path | str | None = None, *, tag: str = "") -> dict[str, Any]:
    base = Path(base_dir).resolve() if base_dir is not None else cfg.BASE_DIR
    results: list[dict[str, Any]] = []

    for name, fn in (
        ("config_example_schema", lambda: validate_config_example(base)),
        ("shell_scripts_lf", lambda: validate_shell_scripts(base)),
        ("python_ast_hygiene", lambda: validate_python_sources(base)),
        ("release_workflow_policy", lambda: validate_release_workflow(base)),
    ):
        ok, detail = fn()
        results.append({"check": name, "status": "PASS" if ok else "FAIL", "detail": detail})

    ok_ver, ver_detail, ver_meta = validate_version_and_tag(base, tag=tag)
    results.append({"check": "version_and_tag", "status": "PASS" if ok_ver else "FAIL", "detail": ver_detail})

    passed = all(r["status"] == "PASS" for r in results)
    return {
        "passed": passed,
        "version": ver_meta["version"],
        "tag": ver_meta["tag"],
        "prerelease": ver_meta["prerelease"],
        "checks": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Muse PC Agent Release Gate validator")
    parser.add_argument("--base-dir", default="", help="Repository root directory")
    parser.add_argument("--tag", default="", help="Optional Git release tag (e.g. v1.5.0 or v1.5.0-rc.1)")
    parser.add_argument("--json", action="store_true", help="Output structured JSON")
    args = parser.parse_args(argv)

    base = Path(args.base_dir) if args.base_dir else cfg.BASE_DIR
    report = run_release_gate(base_dir=base, tag=args.tag)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for item in report["checks"]:
            print(f"[{item['status']}] {item['check']}: {item['detail']}")
        print(f"RELEASE_GATE={'PASS' if report['passed'] else 'FAIL'} version={report['version']} tag={report['tag'] or '(none)'}")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
