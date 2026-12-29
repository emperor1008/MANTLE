# MANTLE bug-hunt triage (24-hr advanced pass)

Date: 2026-12-29. Source: `ponytail_audit_report.md` (15 findings) re-verified
against the current tree (`main` @ `2a0fb67` + uncommitted 2.11.1C/D WIP).
Method: read the actual file/line each finding points at. Phantom lines, stale
symbols and already-fixed code are marked CLOSED with the evidence. No code was
changed by this triage.

## Verdict
Of 15 findings: **10 closed / acceptable in current code, 1 latent (open), 4
low/accepted**. Nothing live-blocking for the single-worker SQLite deployment.
The one real gap is #4 (audit chain), which only bites under multi-worker — a
configuration MANTLE does not currently run (see "Latent").

## CLOSED — finding is stale or already fixed

1. **Hardcoded PG passwords** — `migrations_pg.py` has a `CHANGE_ME` guard wired
   into the apply path; regression test `test_read_script_rejects_change_me`
   guards it. Closed.

2. **DATABASE_URL logged on pool errors** (`db_pg.py:L67-73`) — **file does not
   exist.** No `db_pg.py` anywhere under `apps/api`. Phantom line. Closed.

3. **Backup/restore plaintext auth DB** (`backup_restore.py:L80-120`) — **no
   `backup_restore.py` exists** (no `backup*.py`/`restore*.py` under `apps/api`).
   Phantom line. Closed.

5. **Non-critical audit failures dropped silently** (`main.py`) — the real
   function is `_audit_actor_event` (`main.py:252-279`): `critical=True` raises
   `AuditEventError` (fail-closed), non-critical logs via `_log.exception`. This
   is a deliberate fail-closed / best-effort split, not a silent drop of security
   events. Accepted as designed.

6. **Unbounded login rate-limiter** (`auth/rate_limit.py`) — 71-line in-memory
   sliding window, IP+username keyed, `_prune` pops stale buckets, empty
   buckets popped in `is_limited`. No unbounded growth. Clean at single-process
   scale. Closed.

7. **Dev-ephemeral secrets invalidate sessions on restart** (`config.py`) — the
   `_dev_ephemeral_secret` helper (`config.py:281-285`) is `@lru_cache`d per
   purpose, not regenerated per restart. Session tokens are per-session
   `secrets.token_urlsafe` (`auth/sessions.py`). No mass-invalidation. Closed.

10. **`db_session` needs explicit commit; callers unverified** (`db.py`) —
    callers use `with conn:` (auto-commit) or explicit `conn.commit()`; the
    write paths verified use `conn.commit()` after mutation. Correct. Closed.

11. **Health endpoint blocks event loop on Ollama call** (`operations.py`) —
    `evaluate_operational_readiness()` sits on the **sync**
    `/api/health/operations` route, which FastAPI runs on the thread pool; the
    Ollama HTTP probe is safe there. `/health` is `async` `SELECT 1`. No event
    -loop block. Closed.

12. **Fixture path traversal** (`benchmark/runner.py`) — `resolve_attack_fixture`
    is a whitelist lookup against `KNOWN_BENCHMARK_ATTACKS`, not a free path
    join. Closed.

14. **Stuck plans, no restart recovery** (`trueforge_core/workflow.py`) —
    `reconnect_investigation` (L270-390) implements fail-closed restart recovery:
    registry hit → `reconnect_turn`; miss → rebuild from persisted
    `bridge_token_expiry`, rotate the bridge token, `ensure_mediated_mcp_connector`;
    any failure → `_fail_closed` records `RECOVERY_FAILED`. Closed.

15. **Regression rerun bypasses approval chain** — the symbol
    `rerun_investigation` does not exist. Real rerun paths
    (`redteam/runner.py:rerun_regression` → `replay_run`,
    `researcher/execution_service.py:rerun_regression`) all run in a **fresh
    isolated sandbox** with zero replayed approvals/capabilities. Closed.

## LOW / accepted (noted, no change)

9. **`assert` in write paths vanish under `-O`** (`auth/repository.py`,
   `trueforge_core/repository.py`, `redteam/attacks.py`, …). MANTLE is not
   started with `-O`; asserts are used as internal invariants (`row is not None`),
   not as input validation. Accepted — do not run the API with `-O`.

13. **All exceptions map to INCONCLUSIVE** (`benchmark/runner.py`) — this is the
    deliberate vulnerable/protected pair verdict matrix
    (`prot_succeeded→FAILED; any_inconclusive→INCONCLUSIVE;
    vuln_confirmed & prot_blocked→COMPLETED; else→INCONCLUSIVE`), not an
    exception swallow. The `else→INCONCLUSIVE` is pair-verdict logic. Low.

## LATENT (open, single-worker today)

4. **Per-process audit chain lock forks under multi-worker** (`auth/repository.py:622-668`).
   `_AUDIT_CHAIN_LOCK` is a `threading.Lock()`; it serialises read-prev-hash →
   SHA256 → INSERT → `conn.commit()`. Each uvicorn worker has its own lock and
   its own SQLite handle, so two workers appending in parallel would each read
   the same prev hash and fork the hash chain.

   - **Not live:** every launch script runs `uvicorn ... --port` with **no
     `--workers`** (single process). SQLite cannot be shared by multiple
     processes anyway. The risk only appears if/when MANTLE moves to multi-worker
     (which is the PostgreSQL cutover — a separate Phase).
   - **Fix when multi-worker lands:** move the chain hash read+append into one
     `BEGIN IMMEDIATE` transaction (or PG `SELECT ... FOR UPDATE` on the last
     row) so the lock is the DB, not the process. Until then, document the
     single-worker assumption.
   - No code change made in this pass — the fix belongs with the PG cutover, and
     adding a DB-transaction guard to the SQLite path now would be speculative.

## Not checked
- `apps/chain/**` (Solidity) and `apps/web` frontend beyond the test files.
- Live PG RLS behaviour (still blocked on `mantle_rls_test` not existing).
