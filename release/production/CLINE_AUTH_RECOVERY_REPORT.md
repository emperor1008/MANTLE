# MANTLE — CLINE AUTH RECOVERY REPORT

**Status: IN PROGRESS** (checkpoint created before fixes)

## Workspace Recovery Findings

- Repository: `C:\Users\BINIT\OneDrive\Desktop\MANTLE\mantle-redteam`
- Branch: `main` (no commits yet — all changes are staged/new files)
- 36 files previously modified, ~4,910 additions, ~149 deletions
- All previous modifications are preserved and intact

## Existing Modifications Preserved

| Area | Files | Status |
|------|-------|--------|
| Better Auth Pages Router handler | `apps/web/pages/api/auth/[...all].ts` | Present, uses `toNodeHandler` + `bodyParser: false` |
| Auth configuration | `apps/web/lib/auth.ts` | Present — email/password, verification, 2FA, org plugin, JWT plugin |
| Auth client | `apps/web/lib/auth-client.ts` | Present — `createAuthClient` with org/jwt/2FA plugins |
| Access control | `apps/web/lib/access-control.ts` | Present — 6 roles (OWNER, ADMIN, SECURITY_ENGINEER, APPROVER, AUDITOR, VIEWER) |
| Mailer | `apps/web/lib/mailer.ts` | Present — SMTP + memory mode |
| FastAPI JWT verifier | `apps/api/auth/jwt_verifier.py` | Present — JWKS caching, algorithm allowlist, key rotation |
| FastAPI dependencies | `apps/api/auth/dependencies.py` | Present — Bearer token, CSRF, role-based access |
| Customer RBAC | `apps/api/auth/customer_rbac.py` | Present — org isolation, permissions, membership |
| PostgreSQL support | `apps/api/db_pg.py` | Present — psycopg, tenant sessions, RLS |
| PostgreSQL schemas | `deploy/postgres/001_*.sql`, `002_*.sql` | Present — auth/app schemas, RLS policies |
| Docker compose | `deploy/compose.postgres.yaml` | Present — PostgreSQL 16 |
| Auth pages | `apps/web/pages/login.tsx`, `signup.tsx`, `forgot-password.tsx`, `reset-password.tsx`, `verify-email.tsx`, `two-factor.tsx`, `onboarding.tsx`, `console.tsx` | Present |
| API client | `apps/web/lib/api.ts` | Present — missing `createCustomerOrg` method |

## Identified Blockers

### 1. TypeScript Error: `apps/web/pages/api/auth/[...all].ts:20`
- `for await (const chunk of req)` fails because `NextApiRequest` does not implement `[Symbol.asyncIterator]()`.
- Fix: Replace with Node.js stream event-based body reading (`req.on('data')` / `req.on('end')`).

### 2. TypeScript Error: `apps/web/pages/onboarding.tsx:79,81`
- `mantleApi.createCustomerOrg` does not exist on the `mantleApi` type.
- Fix: Add `createCustomerOrg` method to `apps/web/lib/api.ts`.

### 3. Better Auth Compatibility
- Installed: `better-auth: 1.7.30`, `next: 13.5.6`
- Peer dependencies of `@better-auth/core@1.7.30` are installed (`@better-auth/utils`, `better-call`, `jose`, `kysely`, `nanostores`, `@better-fetch/fetch`).
- Need to verify Pages Router compatibility with Next.js 13.5.6.

### 4. psycopg Installation
- psycopg 3.3.10 and psycopg-binary 3.3.10 are installed and importable.

### 5. Environment Configuration
- `.env.example` exists but lacks auth/PostgreSQL variables (BETTER_AUTH_SECRET, DATABASE_URL, SMTP settings, etc.)

## Next Steps

1. Fix `readRawBody` in `[...all].ts` (TypeScript error #1)
2. Add `createCustomerOrg` to `mantleApi` in `api.ts` (TypeScript error #2)
3. Update `onboarding.tsx` to not pass bearer token directly
4. Verify and document Better Auth/Next.js compatibility
5. Update `.env.example` with auth variables
6. Run typecheck, lint, tests, build
7. Verify PostgreSQL connectivity
8. Run organization isolation tests
