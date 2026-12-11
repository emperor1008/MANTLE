# MANTLE Production Phase 2 — Authentication & Database Baseline Audit

**Date:** 2026-12-10
**Repository:** `C:\Users\BINIT\OneDrive\Desktop\MANTLE\mantle-redteam`
**Scope:** Phase Zero inspection of existing authentication, authorization, persistence, migrations, Next.js proxy routing, and local PostgreSQL/Docker availability before introducing Better Auth, PostgreSQL, Organization RBAC, and tenant isolation.

---

## 1. Executive Summary of Current Baseline

1. **Existing Enterprise Auth (Phase 2.10)**: MANTLE already includes an internal single-tenant username/password authentication system in `apps/api/auth/` (`Argon2id` password hashing, HMAC-SHA256 `mantle_session` + `mantle_csrf` cookies, login rate limiting, `OWNER` / `SECURITY_ANALYST` / `APPROVER` / `AUDITOR` RBAC, and `/api/auth/login`, `/api/auth/logout`, `/api/auth/session`, `/api/admin/*`). It does **not** use Better Auth, does **not** provide self-serve signup, email verification, password reset, MFA/TOTP, JWKS/JWT issuance, customer organisations, invitations, or multi-tenant data isolation.
2. **Persistence Abstraction**: FastAPI uses direct `sqlite3` connections via `apps/api/db.py` (`db_session()`, `sqlite3.Row`, `PRAGMA foreign_keys = ON`, SQLite `FTS5`, `?` positional parameters, `INSERT OR IGNORE`/`INSERT OR REPLACE`, and `sqlite_master` introspection).
3. **Next.js Proxy (`apps/web/pages/api/[...path].ts`)**: Currently forwards `Accept`, `Content-Type`, filtered `mantle_session`/`mantle_csrf` cookies, and `X-MANTLE-CSRF` to `MANTLE_API_URL` (`http://127.0.0.1:8000`). It does **not** currently forward `Authorization: Bearer <jwt>` headers to FastAPI.
4. **PostgreSQL & Docker Availability**:
   - Local PostgreSQL (`psql`, `pg_ctl`, Windows `postgres*` service): **Not installed** on this host.
   - Docker Desktop CLI (`v29.7.2`) is installed (`C:\Program Files\Docker\Docker\resources\bin\docker.exe`), but the Docker Engine daemon is **not running** (`open //./pipe/docker_engine: The system cannot find the file specified`).
   - Python drivers (`psycopg` / `psycopg2`) and Node packages (`better-auth`, `pg`) are not yet installed.

---

## 2. Detailed Audit Responses

### Q1. Does MANTLE already have any login implementation?
- **Yes** — internal username/password authentication (`apps/api/auth/service.py`, `password.py`, `sessions.py`, `csrf.py`, `rate_limit.py`, and `apps/web/components/views/LoginView.tsx`), seeded via CLI (`apps/api/auth/bootstrap_admin.py`).
- In development mode (`MANTLE_ENV=development` and `MANTLE_AUTH_REQUIRED=false`), `apps/api/auth/dependencies.py` automatically yields `_DEV_FALLBACK_PRINCIPAL` (`role=OWNER`) when no session cookie is presented.

### Q2. Does it currently store users?
- **Yes** — SQLite tables `users`, `user_sessions`, `user_audit_events`, and `organization_settings` created by `AuthRepository.ensure_tables()` in `apps/api/auth/repository.py`. Zero Better Auth schema tables exist yet.

### Q3. Does it have application roles?
- **Yes** — `EnterpriseRole` (`OWNER`, `SECURITY_ANALYST`, `APPROVER`, `AUDITOR`) in `apps/api/auth/models.py`, enforced via `require_roles(...)` in `apps/api/main.py`.
- It lacks multi-tenant customer organisation roles (`OWNER`, `ADMIN`, `SECURITY_ENGINEER`, `APPROVER`, `AUDITOR`, `VIEWER`) bound to an active organisation membership.

### Q4. Which database abstraction is used by FastAPI?
- Direct standard-library `sqlite3` (`apps/api/db.py`). `SQLAlchemy==2.0.54` and `alembic==1.20.0` are present in the Python environment, though existing domain repositories execute raw SQL against `db_session()`.

### Q5. How difficult is PostgreSQL support in the current persistence layer?
- **Moderate complexity**: All existing domain tables, foreign keys, and queries target SQLite syntax, and none of the domain tables currently include a customer `organization_id` tenant boundary or PostgreSQL Row-Level Security (RLS).
- Adding PostgreSQL requires: (a) logical separation (`auth` schema owned by Better Auth, `app` schema owned by MANTLE domain tables), (b) fail-closed production enforcement refusing SQLite fallback when `MANTLE_ENV=production`, (c) parameter-style & upsert dialect handling cleanly in a dedicated PostgreSQL persistence/repository layer, and (d) explicit `organization_id` scoping + PostgreSQL RLS policies.

### Q6. Are any existing records dependent on SQLite-specific SQL?
- **Yes**:
  - `apps/api/schema.sql` & `apps/api/persistence/migrations.py`: `INSERT OR IGNORE`, `INSERT OR REPLACE`, `INTEGER` booleans, ISO-8601 `TEXT` timestamps.
  - `apps/api/security_knowledge/repository.py`: SQLite `FTS5` virtual table with deterministic keyword fallback.
  - `apps/api/operations.py`: checks `sqlite_master`.
  - `scripts/backup_mantle.ps1` / `scripts/restore_mantle.ps1`: file-level SQLite backup/restore.

### Q7. Is Docker or a local PostgreSQL server available?
- **No live PostgreSQL server or running Docker Engine daemon is currently accessible** on this Windows host. Live PostgreSQL migration/RLS execution must therefore be flagged as **BLOCKED** until PostgreSQL/Docker Engine is started, while full DDL, compose definitions, Better Auth PG pool configuration, Python PG repositories, and deterministic + opt-in live PG test suites can be built and verified locally.

### Q8. Which API routes expose sensitive data?
- Protected application routes in `apps/api/main.py`:
  - Admin & Auth: `/api/admin/users/*`, `/api/admin/audit`, `/api/admin/settings*`, `/api/health/operations`
  - Red-Team & Evidence: `/api/redteam/*`, `/api/regressions*`, `/api/evidence/*`
  - AI Researcher & Approvals: `/api/research/*`, `/api/approvals/*`, `/api/executions/*`, `/api/research-regressions*`
  - MCP Targets & Assessments: `/api/mcp/*`, `/api/external-mcp/*`, `/api/targets*`, `/api/projects/*`
  - Web3 Trust: `/api/web3/*`
  - TrueForge Agent Core: `/api/trueforge/status`, `/api/trueforge/capabilities`, `/api/trueforge/investigations*`, `/api/trueforge/memory`
- Intentionally public / distinct auth routes:
  - `GET /health` (public DB/API health check)
  - `POST /api/trueforge/mcp` (per-investigation loopback bearer bridge token, not customer browser traffic)

### Q9. How does the current Next.js proxy forward authorization headers?
- **It strips them.** `apps/web/pages/api/[...path].ts` (`lines 866–880`) explicitly constructs `upstreamHeaders` containing only `Accept`, `Content-Type`, filtered `mantle_session`/`mantle_csrf` cookies, and `X-MANTLE-CSRF`. `Authorization` bearer headers from the browser are dropped before calling FastAPI.
- For Phase 2 JWT integration:
  - `pages/api/auth/[...all].ts` must handle Better Auth (`toNodeHandler(auth)`, `bodyParser: false`) and NEVER be routed through `pages/api/[...path].ts`.
  - `pages/api/[...path].ts` must forward valid `Authorization: Bearer <jwt>` headers to FastAPI while **NOT** forwarding Better Auth session cookies as FastAPI credentials, and rejecting unauthenticated calls to protected API routes in customer-auth mode.

---

## 3. Target Production Phase 2 Architecture Summary

- **Auth Plane (Next.js Pages Router + Better Auth `auth` schema)**:
  - Email + password signup, verification, reset, sessions, built-in rate limiting, TOTP MFA (`twoFactor`), short-lived asymmetric `JWT` / `JWKS` (`/api/auth/token`, `/api/auth/jwks`), and `organization` plugin (`OWNER`, `ADMIN`, `SECURITY_ENGINEER`, `APPROVER`, `AUDITOR`, `VIEWER`) with custom `createAccessControl`.
- **API Plane (FastAPI Backend + `app` schema + JWKS Verifier)**:
  - Validates Better Auth JWTs (`PyJWT` + `cryptography`, EdDSA/RS256/ES256, `iss`, `aud`, `exp`, `nbf`, `sub`, `kid`, bounded JWKS cache + rotation refresh).
  - Resolves authoritative active organisation membership & role from database records on every request (never trusts client-supplied `organization_id` or role claims).
  - Scopes workspaces, targets, investigations, runs, events, approvals, findings, evidence, audit events, and integrations to verified `organization_id` (plus PostgreSQL RLS).
  - Preserves existing SQLite local development & deterministic test workflows unchanged.
