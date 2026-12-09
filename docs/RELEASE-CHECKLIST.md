# Release Checklist — Muse PC Agent (`G7`)

> All development occurs in the Windows workspace (`wt-phase1` / feature branch).
> Linux hosts (`<linux-deploy-dir>`) always deploy cleanly from GitHub Releases — never edit source files directly on Linux.

## 1. Pre-Release Gate (`M6`)
- [ ] All isolated test suites pass 100% locally (`py_compile`, core `M0`–`M6` suites, security suites, and isolated legacy suites).
- [ ] `python release_gate.py --tag v<VERSION>` passes (`VERSION == tag`, valid `config.example.json`, LF shell scripts, clean AST, `"$TAG - Muse Agent"` title preserved).
- [ ] `git status` is clean in `D:\jalal\Muse-PC-Agent-wt-phase1`, and unrelated local files on `main` are never staged or overwritten.
- [ ] GitHub Actions `Cross-Platform CI` (`ubuntu-latest` + `windows-latest`) is green on `main`.

## 2. Release Candidate Verification (`-rc`)
- [ ] Optionally set `VERSION` to `<X.Y.Z>-rc.1`, commit, and tag `v<X.Y.Z>-rc.1`.
- [ ] Verify `.github/workflows/release.yml` builds pre-release assets cleanly.
- [ ] Run `./start.sh --doctor` and `.\start.ps1 -Doctor` on target staging nodes without service conflicts.

## 3. Production Release (`v<X.Y.Z>`)
- [ ] Explicit user approval obtained (`G7` + `ADR-002` Option B).
- [ ] Update `VERSION` and `CHANGELOG.md`, merge verified changes to `main`, create annotated tag `v<X.Y.Z>` (`git tag -a v<X.Y.Z> -m "v<X.Y.Z> - Muse Agent"`).
- [ ] Push `main` and `v<X.Y.Z>` to `origin`.
- [ ] Verify GitHub Release title strictly follows `<tag> - Muse Agent` and attach copy-paste GitHub Release Notes (`**Full Changelog:** ...`).
