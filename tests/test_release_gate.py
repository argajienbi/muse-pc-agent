r"""Isolated unit checks for M6 Release Gate validator (release_gate.py).

Run safely:
    .\.venv\Scripts\python.exe -u tests/test_release_gate.py
"""

from __future__ import annotations

import copy
import json
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config as cfg
import release_gate

FAILS = 0


def check(label: str, cond: bool, detail: str = "") -> None:
    global FAILS
    print(f"[{'PASS' if cond else 'FAIL'}] {label}" + (f" ({detail})" if detail else ""))
    if not cond:
        FAILS += 1


def _seed_minimal_repo(dst: Path, *, version: str = "1.5.0") -> None:
    (dst / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
    (dst / "tools").mkdir(parents=True, exist_ok=True)
    (dst / "tests").mkdir(parents=True, exist_ok=True)
    (dst / "VERSION").write_text(version + "\n", encoding="utf-8")
    shutil.copy2(ROOT / "config.example.json", dst / "config.example.json")
    for sh_name in release_gate.REQUIRED_SHELL_SCRIPTS:
        (dst / sh_name).write_bytes(b"#!/usr/bin/env bash\necho ok\n")
    (dst / "sample.py").write_text("x = 1\n", encoding="utf-8")
    (dst / ".github" / "workflows" / "release.yml").write_text(
        'run: python release_gate.py\nrun: gh release create "$TAG" --title "$TAG - Muse Agent"\n',
        encoding="utf-8",
    )


def run_tests() -> int:
    print("\n=== G1: Repository Release Gate Check ===")
    repo_rep = release_gate.run_release_gate(ROOT)
    check("G1: Repository passes release_gate cleanly", repo_rep["passed"] is True, str(repo_rep["checks"]))

    with tempfile.TemporaryDirectory(prefix=".gpa_relgate_", dir=Path.home()) as td:
        base = Path(td)
        _seed_minimal_repo(base, version="1.5.0")

        print("\n=== G2: Version & Tag Matching (-rc and stable) ===")
        rep_stable = release_gate.run_release_gate(base, tag="v1.5.0")
        check("G2: Exact stable tag matches VERSION", rep_stable["passed"] and not rep_stable["prerelease"])

        rep_mismatch = release_gate.run_release_gate(base, tag="v1.5.1")
        check("G2: Mismatched tag fails gate", not rep_mismatch["passed"])

        (base / "VERSION").write_text("1.5.0-rc.1\n", encoding="utf-8")
        rep_rc = release_gate.run_release_gate(base, tag="v1.5.0-rc.1")
        check("G2: Matching -rc tag passes as prerelease", rep_rc["passed"] and rep_rc["prerelease"] is True)

        print("\n=== G3: Schema, CRLF, Syntax & Title Checks ===")
        bad_cfg = copy.deepcopy(json.loads((base / "config.example.json").read_text(encoding="utf-8")))
        bad_cfg["tunnel"]["https_port"] = 9999
        (base / "config.example.json").write_text(json.dumps(bad_cfg), encoding="utf-8")
        ok_cfg, _ = release_gate.validate_config_example(base)
        check("G3: Invalid https_port in config.example.json rejected", not ok_cfg)

        (base / "start.sh").write_bytes(b"#!/usr/bin/env bash\r\necho bad\r\n")
        ok_sh, _ = release_gate.validate_shell_scripts(base)
        check("G3: CRLF in .sh rejected", not ok_sh)

        (base / "broken.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
        ok_py, _ = release_gate.validate_python_sources(base)
        check("G3: Python SyntaxError rejected", not ok_py)

        (base / ".github" / "workflows" / "release.yml").write_text(
            'gh release create "$TAG" --title "Custom Wrong Title"',
            encoding="utf-8",
        )
        ok_rw, _ = release_gate.validate_release_workflow(base)
        check("G3: Release workflow without '$TAG - Muse Agent' rejected", not ok_rw)

    print(f"\n=== M6 Release Gate Checks Finished: FAILS={FAILS} ===")
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(run_tests())
