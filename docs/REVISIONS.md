# Revisions Log — Muse PC Agent

> Protocol: Log all user change requests or UI/UX/behavior revisions here as `Queued` first (no immediate coding). Ask if there are more revisions, draft one consolidated batch plan (`Planned`), obtain explicit user approval, then implement, verify, and update to `Done`.

## Revision Queue & History

| ID | Date | Area / Screen | Revision Summary | Batch Ref | Status | Verification / Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| REV-001 | 2026-12-07 | Admin Dashboard (`web/`) | Simplify & deduplicate dashboard into 7 main tabs with sub-tabs (remove Quick Controls, duplicate Restart/Check Public/Security Profile/Default Policy/actions.log) | B-001 | Done | Verified locally (`node --check`, DOM ID check `MISSING: []`, `tests/test_auth.py` `Failures: 0`); uncommitted. |
| REV-002 | 2026-12-07 | Admin Dashboard (`web/app.js`) | Persist active tab, sub-tab, and selected log file in `localStorage` + URL hash across page refresh | B-001 | Done | Verified locally (`node --check`, DOM ID check `MISSING: []`); uncommitted. |
| REV-003 | 2026-12-07 | Logs Tab (`web/index.html`, `web/app.js`) | Add realtime live auto-refresh (2s polling + auto-scroll for System Logs, live SSE append for Audit Log) | B-001 | Done | Verified locally (`node --check`, DOM ID check `MISSING: []`); uncommitted. |
| REV-004 | 2026-12-07 | Fresh Install / Config (`config.example.json`, `release_gate.py`) | Fix Issue #1 fresh-install bug: update `config.example.json` to `"version": 2`, enforce `version == SCHEMA_VERSION` in `release_gate.py`, and reply to GitHub Issue #1 | B-002 | Done | Verified via `release_gate.py`, `test_release_gate.py`, `test_phase0_security.py`. |

**Allowed Statuses:** `Queued` | `Planned` | `In Progress` | `Done` | `Deferred` | `Rejected`

---

## Consolidated Batch Plans

### Batch `B-001` — Admin Dashboard Simplification & Realtime Logs
- **Items**: `REV-001`, `REV-002`, `REV-003`
- **Files**: `web/index.html`, `web/app.js`, `web/style.css`, `web/i18n.js`
- **Status**: `Done` (committed & pushed in `2eb5bee`, released in `v1.5.1`).

### Batch `B-002` — Fresh-Install Schema Version Fix (Issue #1)
- **Items**: `REV-004`
- **Files**: `config.example.json`, `release_gate.py`, `docs/REVISIONS.md`
- **Status**: `Done` (verified via `release_gate.py`, `test_release_gate.py`, and `test_phase0_security.py`).
