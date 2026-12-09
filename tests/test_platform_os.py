"""Cross-platform unit tests for platform_os.py (Windows + Linux)."""

from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import platform_os as pos

FAILS = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global FAILS
    tag = "PASS" if cond else "FAIL"
    if not cond:
        FAILS += 1
    print(f"  {tag:4s}  {name:<42s} {detail}")


def main() -> int:
    # 1. OS detection, venv_python, subprocess_popen_kwargs
    check("OS detection mutually exclusive", pos.IS_WINDOWS != pos.IS_LINUX or pos.IS_MACOS, sys.platform)
    vpy = pos.venv_python(BASE_DIR)
    check("venv_python returns Path", isinstance(vpy, Path) and len(str(vpy)) > 0, str(vpy))
    pkw = pos.subprocess_popen_kwargs(detached=True, no_window=True)
    if pos.IS_WINDOWS:
        check("subprocess_popen_kwargs Windows", "creationflags" in pkw and pkw["creationflags"] > 0, str(pkw))
    else:
        check("subprocess_popen_kwargs POSIX", pkw.get("start_new_session") is True, str(pkw))

    # 2. detect_display_env & gui_env
    disp = pos.detect_display_env()
    check(
        "detect_display_env valid session_type",
        disp.get("session_type") in ("windows", "wayland", "x11", "headless"),
        str(disp),
    )
    if pos.IS_LINUX and Path("/tmp/.X11-unix/X0").exists() and not os.environ.get("WAYLAND_DISPLAY"):
        check("Linux X0 socket auto-detected", disp.get("session_type") == "x11" and bool(disp.get("display")), str(disp))
    genv = pos.gui_env()
    check("gui_env returns dict", isinstance(genv, dict) and len(genv) > 0, f"DISPLAY={genv.get('DISPLAY', '')}")

    # 3. default_shell & build_shell_argv
    sh_name = pos.default_shell()
    check("default_shell valid", sh_name in ("powershell", "bash", "sh"), sh_name)
    argv, norm_sh = pos.build_shell_argv("echo hello_platform_os", sh_name)
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=10, **pos.subprocess_popen_kwargs(no_window=True))
    check(
        "build_shell_argv executes echo",
        proc.returncode == 0 and "hello_platform_os" in proc.stdout,
        f"shell={norm_sh} out={proc.stdout.strip()!r}",
    )

    # 4. restrict_file_permissions on temporary file
    with tempfile.NamedTemporaryFile("w", delete=False) as tf:
        tf.write("secret-test")
        tmp_path = Path(tf.name)
    try:
        ok_perm = pos.restrict_file_permissions(tmp_path)
        if pos.IS_WINDOWS:
            check("restrict_file_permissions Windows", ok_perm, str(tmp_path))
        else:
            mode = stat.S_IMODE(tmp_path.stat().st_mode)
            check("restrict_file_permissions POSIX 0600", ok_perm and mode == 0o600, oct(mode))
    finally:
        tmp_path.unlink(missing_ok=True)

    # 5. collect_system_sample (2 samples 150ms apart)
    s1 = pos.collect_system_sample()
    time.sleep(0.15)
    s2 = pos.collect_system_sample()
    check(
        "collect_system_sample schema & ranges",
        s2["ram_total_gb"] > 0
        and 0 <= s2["ram_pct"] <= 100
        and 0.0 <= s2["cpu_pct"] <= 100.0
        and len(s2["disks"]) >= 1,
        f"cpu={s2['cpu_pct']}% ram={s2['ram_pct']}%/{s2['ram_total_gb']}GB disks={list(s2['disks'].keys())}",
    )

    # 6. pid_exists & list_processes
    check("pid_exists(self) is True", pos.pid_exists(os.getpid()), f"pid={os.getpid()}")
    check("pid_exists(99999999) is False", not pos.pid_exists(99999999))
    procs = pos.list_processes(limit=15)
    check("list_processes returns entries", isinstance(procs, list) and len(procs) > 0, f"count={len(procs)}")

    # 7. list_windows & open_apps_summary
    wins = pos.list_windows()
    apps = pos.open_apps_summary(limit=20)
    check("list_windows & open_apps_summary safe", isinstance(wins, list) and isinstance(apps, list), f"wins={len(wins)} apps={len(apps)}")

    # 8. autostart_status (read-only)
    ast = pos.autostart_status(BASE_DIR)
    check(
        "autostart_status structure",
        isinstance(ast.get("enabled"), bool) and bool(ast.get("path")) and bool(ast.get("backend")),
        str(ast),
    )

    # 9. default_path_denylist & default_command_denylist_regex
    pdeny = pos.default_path_denylist()
    if pos.IS_WINDOWS:
        check("default_path_denylist Windows", "C:\\Windows\\System32" in pdeny and "secret-token.txt" in pdeny)
    else:
        check("default_path_denylist POSIX", "/etc/shadow" in pdeny and ".ssh" in pdeny and "secret-token.txt" in pdeny)

    cdeny = pos.default_command_denylist_regex()
    compiled = [re.compile(pat) for pat in cdeny]
    samples_blocked = [
        "diskpart /s wipe.txt",
        "format C: /fs:ntfs",
        "rm -rf /",
        "mkfs.ext4 /dev/sda1",
        "dd if=/dev/zero of=/dev/sda bs=1M",
    ]
    all_matched = all(any(r.search(s) for r in compiled) for s in samples_blocked)
    check("default_command_denylist_regex blocks Win+Linux", all_matched, f"patterns={len(compiled)}")

    print(f"\n===PLATFORM_OS TEST SUMMARY===\nFailures: {FAILS}\n=============================")
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
