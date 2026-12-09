#!/usr/bin/env python3
"""
Symlink / Junction / Alternate Data Stream containment regression tests.

Verifies that security.check_path_access rejects path traversal through
symlinks, broken symlinks, nested symlinks, Windows junctions, and ADS,
while still allowing legitimate in-project paths.

Run directly:  python tests/test_symlink_junction_containment.py
Exit code: 0 = all passed, 1 = any failed.
"""

import os
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import security  # noqa: E402
import platform_os as pos  # noqa: E402

IS_WINDOWS = pos.IS_WINDOWS

_results = []


def check(name, condition, detail=""):
    status = "PASS" if condition else "FAIL"
    _results.append(condition)
    tag = "" if not detail else f" - {detail}"
    print(f"[{status}] {name}{tag}")


def _config(allowed_dir):
    return {
        "security": {
            "access_scope": {
                "mode": "project",
                "allowed_projects": [str(allowed_dir)],
                "allowed_apps": [],
            }
        }
    }


def _allow(*paths):
    """Build config allowing several project roots."""
    return {
        "security": {
            "access_scope": {
                "mode": "project",
                "allowed_projects": [str(p) for p in paths],
                "allowed_apps": [],
            }
        }
    }


def main():
    print("=" * 64)
    print("SYMLINK / JUNCTION / ADS CONTAINMENT REGRESSION")
    print("=" * 64)
    print(f"Platform: {'Windows' if IS_WINDOWS else 'Linux'}")

    # Use a base dir outside the system temp dir so the dangerous-segment
    # check (which treats 'AppData' as dangerous on Windows) does not mask
    # the containment behavior under test.
    base_tmp = Path.home() / ".phase0_symlink_containment_tmp"
    base_tmp.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=str(base_tmp)) as td:
        td = Path(td).resolve()
        allowed = td / "allowed"
        outside = td / "outside"
        allowed.mkdir()
        outside.mkdir()

        # Allowed content
        (allowed / "file.txt").write_text("allowed content")
        (allowed / "subdir").mkdir()
        (allowed / "subdir" / "nested.txt").write_text("nested content")

        # Outside content (must never be reached through allowed)
        (outside / "file.txt").write_text("outside content")
        (outside / "secret.txt").write_text("outside secret")

        symlinks = td / "symlinks"
        symlinks.mkdir()

        cfg = _config(allowed)

        # ------------------------------------------------------------------
        # SYM-001: Normal path inside allowed directory -> ALLOW
        # ------------------------------------------------------------------
        ok, msg = security.check_path_access(
            str(allowed / "file.txt"), tool_name="read_file", config_data=cfg
        )
        check("SYM-001: Normal path in allowed dir", ok, msg)

        # ------------------------------------------------------------------
        # SYM-006: Symlink to a file inside allowed project -> per policy (ALLOW)
        # ------------------------------------------------------------------
        file_link = symlinks / "file_link.txt"
        file_link.symlink_to(allowed / "file.txt")
        ok, msg = security.check_path_access(
            str(file_link), tool_name="read_file", config_data=cfg
        )
        check("SYM-006: Symlink to allowed file", ok, msg)

        # Symlink to an allowed directory
        dir_link = symlinks / "dir_link"
        dir_link.symlink_to(allowed)
        ok, msg = security.check_path_access(
            str(dir_link / "file.txt"), tool_name="read_file", config_data=cfg
        )
        check("SYM-006b: Symlink to allowed dir (nested access)", ok, msg)

        # ------------------------------------------------------------------
        # SYM-002 / SYM-003: Symlink to file/dir outside allowlist -> DENY
        # ------------------------------------------------------------------
        parent_link = symlinks / "parent_link"
        parent_link.symlink_to(outside)
        ok, msg = security.check_path_access(
            str(parent_link / "file.txt"), tool_name="read_file", config_data=cfg
        )
        check("SYM-002: Symlink to outside directory", not ok, msg)

        ok, msg = security.check_path_access(
            str(parent_link / "secret.txt"), tool_name="read_file", config_data=cfg
        )
        check("SYM-003: Symlink to outside file", not ok, msg)

        # Direct symlink to outside file
        outside_file_link = symlinks / "outside_file_link.txt"
        outside_file_link.symlink_to(outside / "file.txt")
        ok, msg = security.check_path_access(
            str(outside_file_link), tool_name="read_file", config_data=cfg
        )
        check("SYM-003b: Direct symlink to outside file", not ok, msg)

        # ------------------------------------------------------------------
        # SYM-004: Broken symlink -> DENY
        # ------------------------------------------------------------------
        broken_link = symlinks / "broken_link.txt"
        broken_link.symlink_to(td / "nonexistent_target.txt")
        ok, msg = security.check_path_access(
            str(broken_link), tool_name="read_file", config_data=cfg
        )
        check("SYM-004: Broken symlink", not ok, msg)

        # ------------------------------------------------------------------
        # SYM-010: Symlink on a parent component escaping -> DENY
        # ------------------------------------------------------------------
        ok, msg = security.check_path_access(
            str(parent_link / "subdir" / "nested.txt"), tool_name="read_file", config_data=cfg
        )
        check("SYM-010: Symlink on parent component escape", not ok, msg)

        # ------------------------------------------------------------------
        # SYM-005: Nested symlink escape -> DENY
        # allowed/mid -> outside ; allowed/nested -> allowed/mid/file.txt
        # ------------------------------------------------------------------
        mid_link = allowed / "mid_link"
        mid_link.symlink_to(outside)
        nested_link = symlinks / "nested_link.txt"
        nested_link.symlink_to(mid_link / "file.txt")
        ok, msg = security.check_path_access(
            str(nested_link), tool_name="read_file", config_data=cfg
        )
        check("SYM-005: Nested symlink escape", not ok, msg)

        # ------------------------------------------------------------------
        # SYM-011: Non-existent target with safe parent -> per policy (ALLOW)
        # ------------------------------------------------------------------
        ok, msg = security.check_path_access(
            str(allowed / "brand_new_file.txt"), tool_name="write_file", config_data=cfg
        )
        check("SYM-011: Non-existent target, safe parent", ok, msg)

        # ------------------------------------------------------------------
        # SYM-012: Symlink loop / resolution failure -> fail-closed DENY
        # ------------------------------------------------------------------
        loop_a = symlinks / "loop_a"
        loop_b = symlinks / "loop_b"
        try:
            loop_a.symlink_to(loop_b)
            loop_b.symlink_to(loop_a)
            ok, msg = security.check_path_access(
                str(loop_a), tool_name="read_file", config_data=cfg
            )
            check("SYM-012: Symlink loop resolution failure", not ok, msg)
        except OSError as exc:
            check("SYM-012: Symlink loop resolution failure", False, f"setup failed: {exc}")

        # ------------------------------------------------------------------
        # Windows-only: junctions and ADS
        # ------------------------------------------------------------------
        if IS_WINDOWS:
            _junction_tests(td, allowed, outside, cfg)
            _ads_tests(symlinks, cfg)
        else:
            check("SYM-007: Windows junction outside (skipped on Linux)", True, "skip")
            check("SYM-008: Junction to allowed (skipped on Linux)", True, "skip")
            check("SYM-009: ADS dangerous (skipped on Linux)", True, "skip")

    print()
    passed = sum(_results)
    total = len(_results)
    print(f"TOTAL: {passed}/{total} passed")
    shutil.rmtree(base_tmp, ignore_errors=True)
    return 0 if all(_results) else 1


def _junction_tests(td, allowed, outside, cfg):
    """Create Windows junctions and verify containment."""
    junction_root = td / "junctions"
    junction_root.mkdir(exist_ok=True)

    source = junction_root / "source_dir"
    target_link = junction_root / "junction_link"
    source.mkdir()
    (source / "inside.txt").write_text("junction inside")

    # Junction to an allowed location
    try:
        os.system(f'mklink /J "{target_link}" "{source}" >nul 2>&1')
        if target_link.exists() and target_link.is_dir():
            ok, msg = security.check_path_access(
                str(target_link / "inside.txt"), tool_name="read_file",
                config_data=_config(junction_root),
            )
            check("SYM-008: Junction to allowed location", ok, msg)
        else:
            check("SYM-008: Junction to allowed location", False, "junction not created")
    except Exception as exc:  # noqa: BLE001
        check("SYM-008: Junction to allowed location", False, f"error: {exc}")

    # Junction pointing outside the allowed root
    outside_junction_target = td / "outside_junction_dir"
    outside_junction_target.mkdir(exist_ok=True)
    (outside_junction_target / "leak.txt").write_text("leak")
    junction_outside = junction_root / "junction_outside"
    try:
        os.system(f'mklink /J "{junction_outside}" "{outside_junction_target}" >nul 2>&1')
        if junction_outside.exists():
            ok, msg = security.check_path_access(
                str(junction_outside / "leak.txt"), tool_name="read_file",
                config_data=_config(junction_root),
            )
            check("SYM-007: Junction to outside allowlist", not ok, msg)
        else:
            check("SYM-007: Junction to outside allowlist", False, "junction not created")
    except Exception as exc:  # noqa: BLE001
        check("SYM-007: Junction to outside allowlist", False, f"error: {exc}")


def _ads_tests(symlinks, cfg):
    """Alternate Data Stream access attempts must be denied (Windows only)."""
    ads_file = symlinks / "normal.txt"
    ads_file.write_text("normal content")
    ads_path = str(ads_file) + ":evil_stream"
    ok, msg = security.check_path_access(ads_path, tool_name="read_file", config_data=cfg)
    check("SYM-009: Alternate Data Stream denied", not ok, msg)


if __name__ == "__main__":
    try:
        code = main()
    except Exception as exc:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        code = 1
    sys.exit(code)
