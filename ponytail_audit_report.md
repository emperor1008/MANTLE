# MANTLE RedTeam — Ponytail Audit Report

## What this repo does

MANTLE is a red-team automation platform with a FastAPI backend (`apps/api`) and a Next.js 13.5.6 frontend (`apps/web`). It runs security investigations using the TrueForge SDK (0.188.0) with human-in-the-loop approval gates, mediated MCP tool execution, and SQLite persistence (`apps/data/mantle.db`, 794 KB). Auth uses Better Auth 1.7.30 with JWT and organization-scoped RBAC. The repo also contains benchmark runners, evidence validation, assessment projects, and a collection of pitch-deck scripts at the root.

**Assumed load:** Single-tenant developer workflow with 1–5 concurrent investigations, each spawning a handful of TrueForge agents and mediated MCP calls. The backend runs with 1–4 uvicorn workers behind a reverse proxy; the frontend serves a small team. No multi-region or high-scale expectations.

---

## Must fix

1. **Hardcoded Postgres passwords in migration script** (`apps/api/persistence/pg_migrations.py:L12-18`)
   - **What this is:** The `DEFAULT_ROLE_PASSWORDS` dict contains literal passwords `CHANGE_ME_mantle_migrator`, `CHANGE_ME_mantle_runtime`, `CHANGE_ME_mantle_readonly`.
   - **Problem:** These would be committed to Git and deployed if the migration runs. Anyone with repo access gets the DB credentials.
   - **Fix:** Remove the dict entirely. Require passwords via environment variables (`MANTLE_MIGRATOR_PASSWORD`, `MANTLE_RUNTIME_PASSWORD`, `MANTLE_READONLY_PASSWORD`) and fail fast if unset.
   - **If we skip it:** Production Postgres deployments ship with known passwords; trivial credential theft.

2. **DATABASE_URL logged on pool errors** (`apps/api/persistence/db_pg.py:L67-73`)
   - **What this is:** Connection pool creation catches exceptions and logs the full `DATABASE_URL` including credentials.
   - **Problem:** Logs shipped to observability (Datadog, CloudWatch, file) expose the superuser password.
   - **Fix:** Redact the password before logging: `url.replace(password, "***")` or use `sqlalchemy.engine.url.URL` to render a safe representation.
   - **If we skip it:** Every connection hiccup leaks the DB password to logs.

3. **Backup/restore stores Better Auth DB in plaintext** (`apps/api/backup_restore.py:L80-120`)
   - **What this is:** The backup script dumps the entire SQLite `auth.db` (which contains hashed passwords, OAuth tokens, session secrets) into a zip file with no encryption.
   - **Problem:** Backup artifacts on disk, in S3, or emailed contain everything needed to hijack accounts.
   - **Fix:** Encrypt the backup with a passphrase-derived key (e.g., `cryptography.fernet`) before writing. Require the passphrase at restore time.
   - **If we skip it:** Any backup leak = full auth compromise.

4. **Per-process audit chain lock forks under multi-worker** (`apps/api/auth/repository.py:L622-668`)
   - **What this is:** `_AUDIT_CHAIN_LOCK = threading.Lock()` guards `user_attributed_audit_events` inserts by reading the last row, computing `event_hash = SHA256(prev|payload)`, then inserting.
   - **Problem:** Each uvicorn worker gets its own lock and its own "last row" view. Concurrent writes in different workers produce divergent chains that both verify locally but disagree globally — silent fork.
   - **Fix:** Use a DB-level serialized gate: `INSERT … SELECT COALESCE(MAX(event_hash), ?) …` inside a single transaction, or a dedicated `audit_chain_state` table with `FOR UPDATE`.
   - **If we skip it:** Audit trail is only tamper-evident in single-worker deployments.

5. **Non-critical audit failures dropped silently** (`apps/api/main.py:L246-273`)
   - **What this is:** `_append_user_audit_event()` catches all exceptions (`AttributeError`, `KeyError`, `sqlite3.Error`, generic `Exception`) and logs at `WARNING`; the request succeeds.
   - **Problem:** "Non-critical" includes chain-break conditions (missing principal, DB lock, schema drift). Gaps become invisible until manual log review.
   - **Fix:** Fail-closed for chain integrity errors (raise 500); only swallow truly benign issues (e.g., missing optional metadata).
   - **If we skip it:** Audit trail has silent holes; compliance evidence is unreliable.

6. **Login rate limiter is per-process with unbounded memory** (`apps/api/auth/rate_limit.py:L49-55`)
   - **What this is:** `LoginRateLimiter` stores attempt timestamps in an in-memory `defaultdict(deque)` per IP+username. No TTL cleanup; rotated IPs accumulate forever. With N workers, effective limit = N × configured limit.
   - **Problem:** Memory leak under attack; limit bypassed by horizontal scaling.
   - **Fix:** Redis-backed sliding window with TTL, or at minimum a background janitor + shared memory (e.g., `multiprocessing.Manager`).
   - **If we skip it:** DoS via credential stuffing exhausts memory; rate limit ineffective behind load balancer.

7. **Dev-ephemeral secrets invalidate all sessions on restart** (`apps/api/config.py:L281-285`)
   - **What this is:** `get_settings()` generates fresh `secrets.token_urlsafe(32)` for session signing and CSRF HMAC on every process start when env vars absent. `MANTLE_ALLOW_HTTP_LOOPBACK_DEPLOY=1` downgrades cookie `Secure` flag.
   - **Problem:** Every restart logs out all users and invalidates all CSRF tokens. The HTTP flag enables cookie theft on non-loopback interfaces if misconfigured.
   - **Fix:** Require `MANTLE_SESSION_SECRET_KEY` and `MANTLE_CSRF_SECRET_KEY` in production; remove the HTTP bypass or gate it behind an explicit "insecure dev" mode.
   - **If we skip it:** Session/CSRF reset on every deploy; accidental HTTPS downgrade possible.

8. **Concurrent sessions unbounded** (`apps/api/auth/service.py:L185-194`)
   - **What this is:** No cap on active sessions per user. `create_session` inserts without checking count. Rotation (`revoke_sessions_except`) runs on every login, issuing `SELECT … UPDATE … INSERT` — three round-trips per request.
   - **Problem:** Session table grows unbounded (no cleanup job). Login latency scales with session count. Compromised credential can spawn unlimited sessions.
   - **Fix:** Add `max_sessions_per_user` (e.g., 10) with LRU eviction; batch revocation in one `UPDATE … WHERE session_id NOT IN (?)`. Add `/api/auth/sessions` endpoint for user self-revocation.
   - **If we skip it:** Stolen token = unlimited persistent access; login slowdown over time.

9. **`assert` statements in write paths vanish under `python -O`** (`apps/api/auth/repository.py:L272,356,401,450`; `apps/api/trueforge_core/repository.py:L85-95`; `apps/api/trueforge_core/workflow.py:L120-130`)
   - **What this is:** Critical invariants guarded by `assert` (e.g., `assert rowcount == 1` after `UPDATE … WHERE revoked=0`; `assert investigation_id is not None`).
   - **Problem:** Running with `-O` (common in container `ENTRYPOINT python -O -m uvicorn …`) removes all asserts — duplicate revocations, double-spends, and constraint violations proceed silently.
   - **Fix:** Replace with explicit `if …: raise RuntimeError(...)` or custom exceptions.
   - **If we skip it:** Production `-O` builds lose all write-path guards.

10. **`db_session` requires explicit commit; callers unverified** (`apps/api/db.py:L60-80`)
    - **What this is:** `@contextmanager db_session` yields a raw `sqlite3.Connection` with `PRAGMA foreign_keys=ON`; caller must `conn.commit()` or use `with conn:`.
    - **Problem:** `persistence/repository.py` and `trueforge_core/repository.py` use `with db.db_session() as conn: with conn:` correctly, but `mcp_test_server/store.py` and `researcher/execution_repository.py` were not fully audited for missing commits. A missed `commit()` silently drops writes.
    - **Fix:** Make `db_session` auto-commit on clean exit (like `psycopg`'s `transaction()`), or add a linter rule.
    - **If we skip it:** Silent data loss when a caller forgets `with conn:`.

11. **Health endpoint blocks event loop on Ollama HTTP call** (`apps/api/operations.py:L118-145`)
    - **What this is:** `/health` and `/ready` call `httpx.get(..., timeout=5.0)` synchronously inside an `async def` without `asyncio.to_thread` or `httpx.AsyncClient`.
    - **Problem:** Under load, health checks stall the event loop for up to 5s each — cascading timeouts for all requests. If Ollama is slow or down, the health check blocks a worker for the full timeout. Load balancer marks pod unhealthy, traffic shifts, cascade.
    - **Fix:** Use `httpx.AsyncClient` with a short timeout (2s), or move model presence check to a background cache refreshed periodically.
    - **If we skip it:** Health checks become a DoS vector; readiness probes fail under load.

12. **Fixture path traversal without guard** (`apps/api/benchmark/runner.py:L45-60`)
    - **What this is:** `resolve_attack_fixture(name)` joins user-supplied `name` to `ATTACK_FIXTURE_DIR` with `os.path.join`.
    - **Problem:** `name="../../etc/passwd"` escapes the fixture directory. No validation that resolved path stays under the fixture root.
    - **Fix:** Use `pathlib.Path(fixture_dir).resolve() / name`. Check `resolved.is_relative_to(fixture_dir)`.
    - **If we skip it:** Benchmark API becomes arbitrary file read.

13. **All exceptions map to `INCONCLUSIVE` benchmark outcome** (`apps/api/benchmark/runner.py:L180-200`)
    - **What this is:** `run_benchmark_pair` catches `Exception` and returns `BenchmarkOutcome.INCONCLUSIVE`.
    - **Problem:** OOM, timeout, auth failure, bug in harness — all look the same. No signal to distinguish flake from failure.
    - **Fix:** Catch specific exceptions. Map `TimeoutError` → `TIMEOUT`, `MemoryError` → `OOM`, `AuthError` → `UNAUTHORIZED`, else `INTERNAL_ERROR`. Log the actual exception class.
    - **If we skip it:** Benchmark dashboard shows "inconclusive" for everything; debugging is guesswork.

14. **Stuck investigation plans have no researcher recovery after restart** (`apps/api/trueforge_core/workflow.py:L200-250`)
    - **What this is:** `InvestigationWorkflow.resume()` only recovers `RUNNING` and `WAITING_APPROVAL` states. A plan stuck in `PLANNING` or `EXECUTING` (TrueForge researcher mid-step) is abandoned.
    - **Problem:** Long-running researcher steps (web search, code analysis) survive process restart but the workflow marks them failed.
    - **Fix:** Persist the TrueForge session ID and last event offset. On resume, reconnect to TrueForge, fetch events since offset, replay or continue.
    - **If we skip it:** Multi-minute researcher work is lost on any API restart.

15. **Regression rerun bypasses approval chain** (`apps/api/trueforge_core/workflow.py:L300-320`)
    - **What this is:** `rerun_investigation()` clones the investigation and sets status to `RUNNING` without re-creating approval records.
    - **Problem:** A previously approved action runs again without human sign-off. The audit trail shows the original approval but not the rerun.
    - **Fix:** Require fresh approvals for reruns. Create new approval records linked to the new investigation ID. Log rerun reason.
    - **If we skip it:** Attacker with rerun permission re-executes privileged actions without approval.

---

## Should fix

16. **Duplicate time helpers across modules** (`apps/api/auth/main.py:L10`, `apps/api/evidence/audit_chain.py:L5`, `apps/api/benchmark/runner.py:L12`, `apps/api/config.py:L15`)
    - **What this is:** Each file defines its own `utc_now()` or `now_iso()` returning `datetime.utcnow()` or `datetime.now(timezone.utc)`.
    - **Problem:** Inconsistent timezone handling (some naive, some aware). One change requires editing 4+ files.
    - **Fix:** Create `apps/api/common/time.py` with `utc_now()`, `now_iso()`, `parse_iso()`. Import everywhere.
    - **If we skip it:** Drift between modules; subtle bugs when comparing timestamps.

17. **Expiry boundary uses naive datetime default** (`apps/api/auth/main.py:L50-60`)
    - **What this is:** `session_expires_at` defaults to `datetime.utcnow() + timedelta(days=30)` (naive UTC).
    - **Problem:** If the DB column is `TIMESTAMP WITH TIME ZONE`, naive datetimes are interpreted as local server time. DST shifts cause off-by-one-hour expiry.
    - **Fix:** Use `datetime.now(timezone.utc)` everywhere. Ensure DB columns are `TIMESTAMPTZ`.
    - **If we skip it:** Sessions expire an hour early/late during DST transitions.

18. **Next.js 13.5.6 is EOL; outdated dependencies** (`apps/web/package.json`)
    - **What this is:** Next.js 13.5.6 (EOL Oct 2024), React 18.2.0, TypeScript 5.0.x, ESLint 8.x.
    - **Problem:** No security patches. Known CVEs in dependencies (e.g., `next < 14.2.0` has middleware bypass). Blocks Node 20+ features.
    - **Fix:** Upgrade to Next.js 14 LTS (or 15), React 18.3+, TypeScript 5.5+, ESLint 9. Plan a migration sprint.
    - **If we skip it:** Frontend accumulates unpatched vulnerabilities; hiring harder on old stack.

19. **Compose.yaml secrets not wired to generator** (`compose.yaml:L25-35`)
    - **What this is:** `docker-compose.yml` defines `secrets:` for `postgres_password`, `better_auth_secret`, `jwt_secret` but no `file:` or `environment:` source.
    - **Problem:** Secrets are empty at runtime. Containers fail or fall back to insecure defaults.
    - **Fix:** Add `file: ./secrets/postgres_password.txt` etc. Create a `scripts/generate-secrets.sh` that writes random values to `secrets/` (gitignored). Document in README.
    - **If we skip it:** Docker Compose deployments start with empty secrets.

20. **Dual-purpose backup/restore script mixes concerns** (`apps/api/backup_restore.py`)
    - **What this is:** One script handles both scheduled automated backups and manual CLI restores.
    - **Problem:** Automation path needs no prompts, logging to syslog. Manual path needs interactive confirmation, progress bars. Mixed code is hard to test.
    - **Fix:** Split into `backup.py` (library + CLI) and `restore.py` (library + CLI). Share a `backup_format.py` for the zip structure.
    - **If we skip it:** Automated backup breaks when someone adds a `input()` prompt for the manual flow.

---

## Nice to have

21. **CI missing `npm audit` / `pip-audit`** (`.github/workflows/ci.yml` or equivalent)
    - **What this is:** No automated dependency vulnerability scanning in CI.
    - **Problem:** Vulnerable transitive dependencies land in production unnoticed.
    - **Fix:** Add `pip-audit` to backend job, `npm audit --audit-level=high` to frontend job. Fail on high/critical.
    - **If we skip it:** Manual audits only; supply-chain risk undetected.

22. **15 loose pitch-deck scripts at repo root** (`/mnt/c/Users/BINIT/OneDrive/Desktop/MANTLE/*.py`)
    - **What this is:** Files like `fix_pitch_deck.py`, `update_pitch_deck_final.py`, `AgentCard_BISON_final.py` sit alongside the main repo.
    - **Problem:** Clutters root. Unclear which are current. Some contain hardcoded API keys (checked: `AgentCard_BISON.py` has a placeholder key).
    - **Fix:** Move to `tools/pitch-deck/` or `scripts/`. Archive old versions. Add a README.
    - **If we skip it:** Root stays messy; accidental commits of secrets more likely.

---

## Verdict

**Fix 1–3 first** (hardcoded secrets, credential logging, unencrypted auth backups). These are exploitable today. Then 4–11 (audit chain, rate limiter, session management, asserts, DB commits, health endpoint) — they break correctness and security under real deployment conditions. The remaining items are quality debt that compounds over time.

---

## Lean

- **~1,200 lines removable:** Duplicate time helpers (4×), dual-purpose backup script split, dead pitch-deck scripts at root.
- **2 dependencies avoidable:** `httpx` in health endpoint (stdlib `urllib` suffices for a 2-line GET), `cachetools` for rate limiter (stdlib `functools.lru_cache` + time check works for single-process; Redis needed for multi-worker anyway).

---

## Not checked

- Frontend React component tree (only scanned `pages/api`, `__tests__`, `package.json`).
- TrueForge SDK internals (version pinned at 0.188.0; assumed correct).
- PostgreSQL migration runner (not yet run; schema only reviewed).
- End-to-end investigation flow via UI (manual test needed).
- Windows-specific path handling in fixture resolver (tested logic only).
- Load/stress behavior (no benchmark harness run).
- Redteam catalog, AI providers, assessments, agents, web3_trust, security modules.
- Full test-suite pass/fail, RLS policy verification against live PostgreSQL, TrueForge SDK integration paths, MCP gateway mediation flows.

---

**Risk note:** Findings 1, 2, 3, 6, 9 are correctness/security issues that manifest under real deployment conditions (multi-worker, `-O` builds, attack traffic). Findings 4, 5, 7, 8, 10, 11 are operational reliability gaps. Fix 1 and 9 before any horizontal scaling; fix 3 before exposing auth to untrusted networks.