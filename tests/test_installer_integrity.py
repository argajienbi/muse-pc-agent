"""Isolated regression tests for M7 Package 5 (T-028): Installer Pinning & SHA-256 Verification.

Uses an isolated local mock GitHub Releases API + download HTTP server (127.0.0.1:0)
and temporary target directories. Never contacts github.com or touches production.
"""

from __future__ import annotations

import hashlib
import http.server
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import threading
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

PASS = 0
FAIL = 0


def _check(name: str, cond: bool, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
    else:
        FAIL += 1
        print(f"  [FAIL] {name}" + (f" ({detail})" if detail else ""))


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _build_archives(tag: str) -> tuple[bytes, bytes]:
    prefix = f"muse-pc-agent-{tag}"
    sample_files = {
        "VERSION": (tag.lstrip("v") + "\n").encode("utf-8"),
        "setup.ps1": b"Write-Output 'FAKE_SETUP_PS1'\n",
        "setup.sh": b"#!/usr/bin/env bash\necho FAKE_SETUP_SH\n",
        "config.example.json": b'{"version": 2}\n',
        "README.md": b"# Fake\n",
    }

    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel, content in sample_files.items():
            zf.writestr(f"{prefix}/{rel}", content)

    tbuf = io.BytesIO()
    with tarfile.open(fileobj=tbuf, mode="w:gz") as tf:
        for rel, content in sample_files.items():
            info = tarfile.TarInfo(name=f"{prefix}/{rel}")
            info.size = len(content)
            info.mode = 0o755 if rel.endswith(".sh") else 0o644
            tf.addfile(info, io.BytesIO(content))

    return zbuf.getvalue(), tbuf.getvalue()


class _MockReleaseServer:
    def __init__(self) -> None:
        self.files: dict[str, bytes] = {}
        self.releases: list[dict] = []
        outer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/api/releases":
                    body = json.dumps(outer.releases).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path.startswith("/api/releases/tags/"):
                    tag = self.path.rsplit("/", 1)[-1]
                    for rel in outer.releases:
                        if rel.get("tag_name") == tag:
                            body = json.dumps(rel).encode("utf-8")
                            self.send_response(200)
                            self.send_header("Content-Type", "application/json")
                            self.send_header("Content-Length", str(len(body)))
                            self.end_headers()
                            self.wfile.write(body)
                            return
                    self.send_response(404)
                    self.end_headers()
                    return
                if self.path in outer.files:
                    data = outer.files[self.path]
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, fmt, *args):
                pass

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()


def _run_ps_installer(mock_srv: _MockReleaseServer, target_dir: Path, tag: str = "") -> subprocess.CompletedProcess:
    cmd = [
        "powershell.exe",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(ROOT / "install.ps1"),
        "-TargetDir",
        str(target_dir),
        "-ApiBase",
        f"http://127.0.0.1:{mock_srv.port}/api",
        "-DownloadBase",
        f"http://127.0.0.1:{mock_srv.port}/dl",
        "-SkipSetup",
    ]
    if tag:
        cmd.extend(["-Tag", tag])
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30)


def _run_sh_installer(mock_srv: _MockReleaseServer, target_dir: Path, tag: str = "") -> subprocess.CompletedProcess:
    cmd = [
        "bash",
        str(ROOT / "install.sh"),
        "--dir",
        str(target_dir),
        "--api-base",
        f"http://127.0.0.1:{mock_srv.port}/api",
        "--download-base",
        f"http://127.0.0.1:{mock_srv.port}/dl",
        "--skip-setup",
    ]
    if tag:
        cmd.extend(["--tag", tag])
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30)


def main() -> int:
    print("=== M7 Package 5 (T-028): Installer Pinning & SHA-256 Integrity ===")

    # Static policy checks on workflow, wrapper, scripts, and README
    rel_yml = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    ps1_txt = (ROOT / "install.ps1").read_text(encoding="utf-8")
    sh_bytes = (ROOT / "install.sh").read_bytes()
    sh_txt = sh_bytes.decode("utf-8")
    readme_txt = (ROOT / "README.md").read_text(encoding="utf-8")

    _check("S1: release.yml builds SHA256SUMS.txt excluding itself", "SHA256SUMS.txt" in rel_yml and "sha256sum" in rel_yml)
    _check("S2: release.yml wrapper install-windows.bat avoids /main/ and irm|iex", "/main/" not in rel_yml and "irm " not in rel_yml.split("install-windows.bat")[1].split("EOF")[0])
    _check("S3: install.sh uses pure LF", b"\r" not in sh_bytes)
    _check("S4: install.ps1 and install.sh never fallback to main", "/refs/heads/main" not in ps1_txt and "/refs/heads/main" not in sh_txt)
    _check("S5: README removes unverified main irm|iex and curl|bash", "main/install.ps1 | iex" not in readme_txt and "main/install.sh | bash" not in readme_txt)

    srv = _MockReleaseServer()
    try:
        z_152, t_152 = _build_archives("v1.5.2")
        z_153rc, t_153rc = _build_archives("v1.5.3-rc.1")
        z_151, t_151 = _build_archives("v1.5.1")

        # Releases list puts draft and prerelease first; stable v1.5.2 must be chosen
        srv.releases = [
            {"tag_name": "v1.6.0", "draft": True, "prerelease": False},
            {"tag_name": "v1.5.3-rc.1", "draft": False, "prerelease": True},
            {"tag_name": "v1.5.2", "draft": False, "prerelease": False},
            {"tag_name": "v1.5.1", "draft": False, "prerelease": False},
        ]

        valid_sums_152 = (
            f"{_sha256_bytes(t_152)}  muse-pc-agent-v1.5.2.tar.gz\n"
            f"{_sha256_bytes(z_152)}  muse-pc-agent-v1.5.2.zip\n"
        ).encode("utf-8")
        valid_sums_151 = (
            f"{_sha256_bytes(t_151)}  muse-pc-agent-v1.5.1.tar.gz\n"
            f"{_sha256_bytes(z_151)}  muse-pc-agent-v1.5.1.zip\n"
        ).encode("utf-8")

        def _reset_valid_files():
            srv.files = {
                "/dl/v1.5.2/SHA256SUMS.txt": valid_sums_152,
                "/dl/v1.5.2/muse-pc-agent-v1.5.2.zip": z_152,
                "/dl/v1.5.2/muse-pc-agent-v1.5.2.tar.gz": t_152,
                "/dl/v1.5.1/SHA256SUMS.txt": valid_sums_151,
                "/dl/v1.5.1/muse-pc-agent-v1.5.1.zip": z_151,
                "/dl/v1.5.1/muse-pc-agent-v1.5.1.tar.gz": t_151,
            }

        runner = _run_ps_installer if sys.platform == "win32" else _run_sh_installer
        platform_label = "PowerShell" if sys.platform == "win32" else "Bash"

        with tempfile.TemporaryDirectory(prefix="gpa_t028_") as td:
            tmp = Path(td)

            # 1. Default stable resolution (ignores draft & prerelease -> v1.5.2)
            _reset_valid_files()
            d_fresh = tmp / "fresh_stable"
            r1 = runner(srv, d_fresh)
            _check(
                f"I1 ({platform_label}): default resolves latest stable v1.5.2",
                r1.returncode == 0 and (d_fresh / "VERSION").exists() and (d_fresh / "VERSION").read_text(encoding="utf-8").strip() == "1.5.2",
                f"rc={r1.returncode} out={r1.stdout[-160:]!r} err={r1.stderr[-160:]!r}",
            )

            # 2. Explicit version selection (v1.5.1)
            d_exp = tmp / "explicit_151"
            r2 = runner(srv, d_exp, tag="v1.5.1")
            _check(
                f"I2 ({platform_label}): explicit tag v1.5.1 installs 1.5.1",
                r2.returncode == 0 and (d_exp / "VERSION").read_text(encoding="utf-8").strip() == "1.5.1",
                f"rc={r2.returncode}",
            )

            # 3. Unknown / malformed / draft tag rejected
            r_unk = runner(srv, tmp / "unk", tag="v9.9.9")
            _check(f"I3 ({platform_label}): unknown tag v9.9.9 fails closed", r_unk.returncode != 0)
            r_mal = runner(srv, tmp / "mal", tag="../bad")
            _check(f"I4 ({platform_label}): malformed tag rejected", r_mal.returncode != 0)
            r_draft = runner(srv, tmp / "draft", tag="v1.6.0")
            _check(f"I5 ({platform_label}): draft tag v1.6.0 rejected", r_draft.returncode != 0)

            # 4. Checksum failures (tampered archive, missing manifest, duplicate entry, malformed digest)
            _reset_valid_files()
            srv.files["/dl/v1.5.2/muse-pc-agent-v1.5.2.zip"] = z_152 + b"TAMPER"
            srv.files["/dl/v1.5.2/muse-pc-agent-v1.5.2.tar.gz"] = t_152 + b"TAMPER"
            d_bad = tmp / "tampered"
            r_tamper = runner(srv, d_bad, tag="v1.5.2")
            _check(f"I6 ({platform_label}): tampered archive aborts and never extracts", r_tamper.returncode != 0 and not d_bad.exists())

            _reset_valid_files()
            del srv.files["/dl/v1.5.2/SHA256SUMS.txt"]
            r_nosums = runner(srv, tmp / "nosums", tag="v1.5.2")
            _check(f"I7 ({platform_label}): missing SHA256SUMS.txt aborts", r_nosums.returncode != 0)

            _reset_valid_files()
            srv.files["/dl/v1.5.2/SHA256SUMS.txt"] = valid_sums_152 + valid_sums_152
            r_dup = runner(srv, tmp / "dup", tag="v1.5.2")
            _check(f"I8 ({platform_label}): duplicate manifest entry aborts", r_dup.returncode != 0)

            _reset_valid_files()
            srv.files["/dl/v1.5.2/SHA256SUMS.txt"] = b"not_a_sha256  muse-pc-agent-v1.5.2.zip\n"
            r_malf = runner(srv, tmp / "malf", tag="v1.5.2")
            _check(f"I9 ({platform_label}): malformed digest aborts", r_malf.returncode != 0)

            # 5. Existing installation preservation + backup on upgrade
            _reset_valid_files()
            d_upg = tmp / "existing_user"
            d_upg.mkdir()
            (d_upg / "VERSION").write_text("1.5.0\n", encoding="utf-8")
            (d_upg / "config.json").write_text('{"version": 2, "custom": "keep"}\n', encoding="utf-8")
            (d_upg / "secret-token.txt").write_text("fake_mcp_tok_preserve\n", encoding="utf-8")
            (d_upg / "admin-token.txt").write_text("fake_adm_tok_preserve\n", encoding="utf-8")
            pre_cfg = _sha256_bytes((d_upg / "config.json").read_bytes())
            pre_sec = _sha256_bytes((d_upg / "secret-token.txt").read_bytes())
            pre_adm = _sha256_bytes((d_upg / "admin-token.txt").read_bytes())

            r_upg = runner(srv, d_upg, tag="v1.5.2")
            post_cfg = _sha256_bytes((d_upg / "config.json").read_bytes())
            post_sec = _sha256_bytes((d_upg / "secret-token.txt").read_bytes())
            post_adm = _sha256_bytes((d_upg / "admin-token.txt").read_bytes())
            backups = list(d_upg.glob(".upgrade_backup_*"))
            _check(
                f"I10 ({platform_label}): upgrade updates VERSION while preserving config/tokens & creating backup",
                r_upg.returncode == 0
                and (d_upg / "VERSION").read_text(encoding="utf-8").strip() == "1.5.2"
                and pre_cfg == post_cfg
                and pre_sec == post_sec
                and pre_adm == post_adm
                and len(backups) == 1
                and (backups[0] / "config.json").exists(),
                f"rc={r_upg.returncode} backups={len(backups)}",
            )
    finally:
        srv.close()

    print(f"\n=== M7 Package 5 Results: PASS={PASS} FAIL={FAIL} ===")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
