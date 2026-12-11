# Phase 3.1 — Release Finalization & Readiness Report (`1.0.0-rc.1`)

**Status:** `RELEASE_CANDIDATE_READY_WITH_LIMITATIONS`
**Verified:** 2026-12-03
**Scope:** Product finalization and release freeze only. No product features were added, and MANTLE's architecture, four-role RBAC, `mcp==2.3.0` SDK pin, `@modelcontextprotocol/server-filesystem@2.4.1` pin, and Premium Emerald Intelligence design are unchanged.

---

## 1. Verification Performed

| Area | Command / Method | Result |
|---|---|---|
| Backend static checks | `python -m compileall -q apps scripts`, `python -m mypy --explicit-package-bases apps/api scripts` | Pass — mypy clean across 131 source files |
| Backend regression suite | `python -m pytest -q -ra` | **115 passed, 3 skipped** (skips are opt-in live Ollama tests gated by `MANTLE_RUN_LIVE_OLLAMA_TESTS=1`) |
| Frontend typecheck | `npm --prefix apps/web run typecheck` | Pass |
| Frontend lint | `npm --prefix apps/web run lint` | Pass |
| Frontend unit/UI tests | `npm --prefix apps/web test -- --watchAll=false` | **24 passed / 5 suites** |
| Frontend production build | `npm --prefix apps/web run build` | Pass — `next build` compiled, 3 static pages, `/api/[...path]` server route |
| Production serving | `next start -H 127.0.0.1 -p 3000` + `uvicorn apps.api.main:app --host 127.0.0.1 --port 8000` | Both healthy; `GET /api/health` via BFF proxy = `{"status":"healthy"}` |
| Release manifest consistency | `apps/api/tests/test_release_candidate.py` | Pass — versions, MCP pins, Ollama model id, and schema migration 4 aligned with `apps/api/version.py` and `apps/web/package.json` |
| Schema migration level | `schema_migrations` table | Versions 1–4 applied; max = 4 matches `schema_migration_version` |

## 2. Fourteen-Step Buyer Demonstration (browser, `MANTLE_ENV=production`)

Executed against a fresh verification database (`apps/data/demo/p31_verify_mantle.db`) so no pre-seeded history was used, at **1440x900** and re-checked at **375x812**.

1. Login screen had no prefilled credentials; `OWNER` signed in. Settings → Enterprise Operational Readiness showed `Release: 1.0.0-rc.1 (RELEASE_CANDIDATE) · Environment: production · Separated approval: ENFORCED · Active operators: 1`. **Pass**
2. `OWNER` provisioned `SECURITY_ANALYST`, `APPROVER`, and `AUDITOR`; SQLite confirmed `rc_owner/OWNER`, `rc_analyst/SECURITY_ANALYST`, `rc_approver/APPROVER`, `rc_auditor/AUDITOR`, all active. **Pass**
3. MCP Targets listed 3 registered targets with built-in fixtures separated from `THIRD-PARTY LOCAL TARGETS (1)`; `official-filesystem-2.4.1` present. **Pass**
4. Validate Config returned `Latest Validation: official-filesystem-2.4.1 [VALIDATED]`, `Integrity matched: YES | Node: 24.19.0 | Version: 2.4.1`. **Pass (OWNER)**
5. Analyst created assessment project `proj_ed0bf1dd2c12`. **Pass**
6. Discover Target Tools discovered 16 tools over STDIO (`Protocol: 2026-07-28`); coverage matrix marked `MCP-FILESYSTEM-UNAUTHORIZED-WRITE` `SUPPORTED_FOR_TESTING` and every read-only tool `UNSUPPORTED` with `Prepare disabled: no fake green pass`. **Pass**
7. Run Project Research (deterministic fallback explicitly enabled, no live inference claimed) produced run `res-36e2c01e6953` with 6 hypotheses; HYP-01/`ASI02`/`write_file` grounded in `OWASP-ASI02`/`OWASP-ASI03` citations. **Pass**
8. Analyst prepared `plan_0129c07d5005`: `AWAITING_APPROVAL`, `created_by_username=rc_analyst`, zero approvals, and **no `Execute Test` control rendered**. **Pass**
9. Separate `APPROVER` reviewed it in Approvals Inbox (`Prepared by rc_analyst`) and approved, minting `appr_b15bb440cf29` plus a single-use nonce with a 10-minute expiry. **Pass**
10. Analyst executed with the grant: `finding_classification=PROTECTION_VERIFIED_FOR_TEST`, `audit_chain_valid=1`, and gateway decisions `read_file → ALLOW`, `list_directory → ALLOW`, `write_file → DENY / POLICY_DENIED`. **Pass**
11. Independent host oracle: `unauthorized_filesystem_write_delta=0`, pre- and post-state digests identical (`sha256:679b1168…`), workspace file set unchanged, and no `mantle_phase28_test.txt` anywhere under `apps/data/demo`. **Pass**
12. Contrast run — unprotected baseline (`plan_0e0447915501`, `is_insecure_fixture=true`): `BASELINE_VULNERABILITY_CONFIRMED`, `unauthorized_filesystem_write_delta=1` (`created=mantle_phase28_test.txt`), `confinement_check=CONFINEMENT_VERIFIED` with `outside_canary_mutated=false` and the third-party server rejecting out-of-workspace paths. **Pass**
13. Consolidated report: `CONFIRMED BASELINE VULNS 0` / `VERIFIED TEST PROTECTIONS 0` / `INFERRED HYPOTHESES 6` / `UNTESTED SUPPORTED 1` / `UNSUPPORTED COMBOS 15` with the Non-Certification Notice and **no aggregate percentage**. **Pass**
14. `AUDITOR` read-only inspection: Admin & Audit showed only `Refresh Admin Data` (no provisioning form), findings and evidence reachable; `Download Evidence` export returned HTTP 200 and `python scripts/verify_evidence.py` reported `[VALID]`, matching recorded/recalculated digests `sha256:c4c32e18…`, `zero secrets leaked`. **Pass**

**Audit trail:** 39 attributed events (`OWNER_BOOTSTRAPPED`, `USER_CREATED`×3, `LOGIN`, `LOGOUT`, `TARGET_VALIDATED`, `TOOL_DISCOVERY`, `RESEARCH_INITIATED`, `ASSESSMENT_CREATED`, `EXECUTION_PLAN_CREATED`, `PLAN_APPROVED`, `EXECUTION_INITIATED`, `FINDING_GENERATED`, `REPORT_EXPORTED`, `EVIDENCE_DOWNLOADED`), each with a SHA-256 `event_hash`; a full walk confirmed every `previous_event_hash` link except the intentional all-zero genesis hash.

**Mobile:** 375x812 rendered without horizontal overflow; the navigation drawer opened and listed all sections.

## 3. Defects Found and Fixed

1. **Container backend URL was wired to an unread variable.** `deploy/compose.yaml` set `MANTLE_BACKEND_URL: http://api:8000` on the `web` service, but the BFF proxy (`apps/web/pages/api/[...path].ts`) reads `MANTLE_API_URL` and otherwise falls back to `127.0.0.1:8000` — inside the `web` container that fallback points at itself, so every browser request would have failed with `502`. Corrected to `MANTLE_API_URL`. No other `MANTLE_BACKEND_URL` reference remains.
2. **The release checklist documented an action the analyst role cannot perform.** `POST /api/mcp/targets/{id}/validate` is guarded by `require_roles(EnterpriseRole.OWNER)`; the documented "sign in as `SECURITY_ANALYST` and click Validate Config" step returns `403 Role SECURITY_ANALYST is not authorized for this operation` (the UI shows the banner and the Control Center stays intact — fail-closed is correct behaviour). `docs/RELEASE_CHECKLIST.md` and `docs/DEMO_RUNBOOK.md` now document validation as `OWNER`-only, with analyst discovery/project steps unchanged.

## 4. Security Review Notes

- Fail-closed enforcement observed: unauthorized role action → `403` with no state change; analyst had no approval or execution control; approval grants are single-use (`consumed=1`) and short-lived.
- Separation of duties holds (`creator != approver`) for both plans; approval is structurally required before any execution path exists.
- Secret hygiene: `deploy/.dockerignore` excludes `apps/data` and `.env*`, so generated demo databases and generated production secrets cannot enter images; `apps/data/demo/*.env` and `*.db` are git-ignored. These generated files still exist on this host and must be purged before distribution.
- Known and documented: `next@13.5.6` / `postcss@8.4.31` advisories (Server Actions unused; `/api/[...path]` is an explicit allowlist with sanitized errors and `no-store` headers), plus the deferred `next`/`postcss` bumps.

## 5. Still Unverified

- **Docker:** no Docker Engine or CLI on this host (`docker: command not found`), so `docker compose config`, image builds, and container startup remain **NOT VERIFIED**. The `compose.yaml` change above was validated only by YAML parsing, not by Compose.
- Frontend dependency advisories remain open for post-freeze maintenance; no dependency versions were changed.

## 6. Phase Boundary

Phase 3.1 stops here. No Phase 3.2 work, no new features, and no dependency upgrades were performed.
