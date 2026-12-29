# MANTLE RedTeam — Project Development Handoff

Project-level continuity doc. One source of truth. Updated 2026-12-23.

## Identity & architecture
- MANTLE RedTeam: FastAPI backend (`apps/api`) + Next.js frontend (`apps/web`), persistent SQLite DB at `apps/data/mantle.db`.
- AI advisory: Ollama provider, default `MANTLE_AI_PROVIDER=none` (offline deterministic; no Ollama needed to boot).
- Agent execution: TrueForge 0.188.0 + pinned SDK. Do NOT replace or rewrite the TrueForge/security architecture.
- Security stack (preserve, do not weaken): Better Auth + FastAPI JWT, org membership/roles, PolicyEngine, ToolGateway, mediated MCP, human single-use approvals.

## Current stable state
- Branch `main`, HEAD `2a0fb67` ("finalize phase 2.11 restart-safe execution and recovery"). Checkpoint `2a0fb67` is an ancestor of the current branch.
- Uncommitted Phase 2.11.1C work is present (modified + untracked files). Do NOT commit, push, reset, or discard without explicit permission.
- Milestone: Phase 2.11 (restart-safe execution & approval recovery) complete and committed. Phase 2.11.1C (PostgreSQL foundation + real RLS security) foundation code is complete and reviewed. Phase 2.11.1D.1 (PostgreSQL migration diagnosis & repair) complete: runner transaction bug fixed and regression-tested; live RLS persistence proof remains BLOCKED on user creating `mantle_rls_test` (see below).

## Verified test results (Python 3.11.9, venv)
- Interpreter: `C:\Users\BINIT\AppData\Local\MANTLE\venv-py311\Scripts\python.exe` (Python 3.11.9).
  - NOTE: PATH python is 3.14.6 — wrong for MANTLE. Always use the venv python.
- Backend full suite: `168 passed, 13 skipped, 0 errors` (exit 0). All `apps/api/tests/test_trueforge_day5.py` tests pass under the full suite.
  - Baseline was 167 passed / 13 skipped (2.11.1C). +1 = new regression test `test_runner_persists_migrations_via_committed_blocks` in `test_postgres_migration_runner.py` (guards the `autocommit=True` fix in `migrations_pg.py`).
  - Root cause of the previous 4 day5 setup errors (now fixed): the module-scoped `real_trueforge_harness` fixture waited for a cold standalone TrueForge start that takes ~20s before its TCP port accepts connections; under full-suite contention that crossed the old 25s deadline. Fixed by extending the fixture deadline 25s→90s and the TrueForge per-probe timeout 1.5s→5.0s (API `/health` probe and all 200-status assertions unchanged).
- PG test files: `6 passed, 8 skipped` (exit 0). The 8 skips are live-PG-gated (no `MANTLE_PG_TEST_DATABASE_URL` set) — they skip honestly, no fake pass. The 1 new passing test is the 2.11.1D.1 regression test.
- Frontend (re-verified 2026-12-23, all exit 0): TypeScript `tsc --noEmit` clean; ESLint clean; Jest `55 passed, 0 failed` (10/10 suites); `next build` production bundle builds clean.

## Database
- Real running DB: SQLite `apps/data/mantle.db`. The live app MUST stay on SQLite in Phase 2.11.1C. Do NOT switch the running app to PostgreSQL.
- NEVER use the demo DB (`apps/data/demo/demo_mantle.db`), never substitute SQLite to simulate PostgreSQL, never migrate SQLite data to PG yet.
- Demo launcher `scripts/run_demo.ps1` targets the demo DB; real launcher `scripts/start-mantle.ps1` targets `apps/data/mantle.db` and hard-rejects the demo path.

## PostgreSQL status: INSTALLED & RUNNING (live work BLOCKED on user creating `mantle_rls_test`)
- PostgreSQL 17.12 (EDB Windows) installed and running: `C:\Program Files\PostgreSQL\17\`, service Running, port 5432. CLI executables in `...\17\bin\` are NOT on PATH — use absolute paths, `psql -w -X`.
- Superuser `postgres` is unreachable: scram-sha-256 auth, no trust rule, password not stored in repo. Three MANTLE application roles exist (`mantle_app`, `mantle_auth_migrator`, `mantle_identity_reader`), all NOCREATEDB.
- `mantle_rls_test` database does NOT exist. Creating it requires a CREATEDB-capable role (superuser or `CREATEDB` privilege). No MANTLE role has this. → User decision required (see "Next exact task").
- **Phase 2.11.1D.1 root causes (both fixed/diagnosed):**
  1. **DSN mismatch (config-side, not repo code):** The orchestrator temp file `mantle_pg_ops.py` hard-coded `DB="postgres"` for all four DSNs, so `MANTLE_PG_TEST_DATABASE_URL` and `MIGRATION_OWNER_DSN` pointed at the `postgres` database instead of `mantle_rls_test`. The repo migration runner and `db_pg.py` read DSNs only from env vars — they cannot choose the wrong database; the wrong DSN came from the test harness that set the env var.
  2. **Runner transaction-lifecycle bug (repo code, fixed):** `migrations_pg.py` opened a psycopg connection without `autocommit=True`. The bare catalog read (`_applied_versions`, L84) pinned an implicit top-level transaction while IDLE→INTRANS, causing every subsequent `conn.transaction()` block to demote to a nested savepoint. The savepoint's `RELEASE` does NOT commit; `conn.close()` rolled back all DDL and the version INSERT. The runner reported "applied:001…/applied:002…" after the RELEASE but before the rollback. Fix: one kwarg `autocommit=True` on the `psycopg.connect(...)` call (L75 of `migrations_pg.py`), making each block a real top-level COMMIT and making "applied:" accurate.

## Environment requirements
- Windows 11. Node v24.x / npm 11.x. Python via the 3.11.9 venv (path above).
- Dev mode needs no secrets. Production fails closed without PG `DATABASE_URL` / JWKS / JWT vars.

## Start / stop / status (real app)
```
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/start-mantle.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/status-mantle.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/stop-mantle.ps1
```
- URLs: web `http://127.0.0.1:3000`, API `http://127.0.0.1:8000`, docs `http://127.0.0.1:8000/docs`.
- `start-mantle.ps1` builds the Next.js production bundle before `next start` (`.next` is dev-only, no `BUILD_ID`), pins the venv python, writes PID manifest + logs to `apps/data/mantle_runtime/`, and refuses to start if the DB path is the demo DB.
- `stop-mantle.ps1` only kills launcher-tracked PIDs (PID/name-mismatch guard). `status-mantle.ps1` is read-only, prints no secrets.

## Mandatory incremental testing
- After EVERY development task: run the focused test, the regression set, and record Development task | Focused test | Regression | Result.
- Full backend: `& "$env:LOCALAPPDATA\MANTLE\venv-py311\Scripts\python.exe" -m pytest apps/api/tests -q` then echo `PYTEST_EXIT_CODE=$LASTEXITCODE`.
- Report PostgreSQL results separately from SQLite results. No fabricated results; if PG is unavailable, the gated tests must SKIP, never fake-pass.

## Preview + manual-approval gate
- After development, start the REAL app via `scripts/start-mantle.ps1` on `apps/data/mantle.db` and keep it running for manual inspection. Do NOT use demo data, fabricated investigations, fake users, mock services, or placeholder auth.
- STOP after the working preview is available for manual inspection. Do not begin Phase 2.12 until the user reviews and approves.

## Next exact task
Phase 2.11.1D.1 is complete: both root causes diagnosed (DSN mismatch + runner transaction bug), fix applied (`autocommit=True`), regression test added and A/B-proven, full regression green. Remaining items are the user's:
1. **Create `mantle_rls_test` database** — requires a CREATEDB-capable role. Options: (a) run `psql -U postgres` and `CREATE DATABASE mantle_rls_test;` using the superuser credential you already have; (b) grant `CREATEDB` to `mantle_auth_migrator` so the migrator role can create it. Do not use a passwordless trust rule.
2. Fill `CHANGE_ME_*` placeholders in `deploy/postgres/001_roles_and_schemas.sql` with the actual role passwords from the secrets file.
3. Run `apply_postgres_migrations` with `MIGRATION_OWNER_DSN` pointing at `mantle_rls_test` (NOT `postgres`) to create schemas, tables, RLS policies, and the tracking catalog.
4. Set `MANTLE_PG_TEST_DATABASE_URL` and `MANTLE_PG_APP_ROLE_DSN` (both pointing at `mantle_rls_test`) in local secret storage, then re-run the 8 live-gated PG tests and confirm they PASS (not skip).
5. Verify real RLS isolation under `mantle_app` (non-superuser, no BYPASSRLS).
Only then is a production-readiness / release-ready claim valid. Do NOT start Phase 2.12 without explicit approval.

## Known blockers
- `mantle_rls_test` does not exist; all MANTLE roles are NOCREATEDB; superuser `postgres` is unreachable (scram auth, no trust rule, password not in repo). Live PG RLS / concurrency / migration-runner tests remain SKIP until the user creates the database (see "Next exact task"). Do NOT count skipped tests as passing.
- Ollama not running → `ollama_availability` / `model_availability` report WARN and overall operations status is DEGRADED (expected, AI provider is `none`; do NOT claim AI inference works).
- `nonexistent.json` and `ponytail_audit_report.md` are untracked; do NOT delete without confirming purpose.

## Verification classification (Phase 2.11.1C + 2.11.1D.1 closeout, 2026-12-23)
- **VERIFIED (live):** SQLite real-app lifecycle — `start/stop/status-mantle.ps1` 12-step test green; `/health`+web both 200; real DB `PRAGMA integrity_check` = ok; runtime DB path is `apps/data/mantle.db`; demo DB byte-for-byte untouched. Backend full suite 168 passed / 13 skipped / 0 errors (exit 0); frontend TS/lint/Jest/build all exit 0. No `MANTLE_PG_*` / `MANTLE_IDENTITY_READ_*` / `MIGRATION_OWNER_*` env vars present in the app process env (confirmed at all scopes: Process/User/Machine).
- **DIAGNOSED + FIXED (source + runtime-verified):**
  - Root cause 1 — DSN mismatch: orchestrator `mantle_pg_ops.py` set `DB="postgres"` for all four DSNs, so `MANTLE_PG_TEST_DATABASE_URL` and `MIGRATION_OWNER_DSN` targeted the wrong database. Repo code reads DSNs only from env — the wrong database choice was a config error, not a code bug.
  - Root cause 2 — Runner transaction-lifecycle bug: `migrations_pg.py` opened a psycopg connection without `autocommit=True`. The bare catalog read (L84) pinned an implicit top-level transaction; every subsequent `conn.transaction()` block demoted to a nested savepoint whose `RELEASE` does not commit; `conn.close()` rolled back all DDL and version INSERTs. Fix: one kwarg `autocommit=True` on the `psycopg.connect()` call. Regression test `test_runner_persists_migrations_via_committed_blocks` fails without the kwarg and passes with it (A/B-proven).
- **IMPLEMENTED BUT NOT LIVE-VERIFIED:** PG RLS + tenant-GUC + least-privilege role model. Code is written, statically reviewed, and the runner is now correct — RLS is `ENABLE`+`FORCE` on all 26 tenant tables with a `tenant_isolation` policy scoped to `NULLIF(current_setting('app.current_organization_id', true), '')` (unset/empty GUC → NULL → zero rows = fail-closed). No live assertion of RLS isolation has been made against a real server (blocked on `mantle_rls_test` creation).
- **BLOCKED:** creating `mantle_rls_test`. No MANTLE role is CREATEDB; superuser `postgres` is unreachable (scram auth, no trust rule, password not in repo). Live PG RLS / concurrency / migration-runner tests remain SKIP (8 tests) and must not be counted as passing. No production-readiness / release-ready claim is valid until `mantle_rls_test` exists, migrations are applied to it, and the 8 gated tests are confirmed PASS.
- **NOT STARTED:** Phase 2.12.

## No secrets here
This file intentionally contains no passwords, tokens, or credentials.
