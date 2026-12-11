-- =============================================================================
-- MANTLE Production Phase 2 — PostgreSQL Schemas & Least-Privilege Roles
-- =============================================================================
-- Logical cluster separation:
--   * auth schema: Better Auth identity, sessions, organizations, memberships,
--     invitations, 2FA secrets, password hashes, and JWKS private keys.
--   * app schema:  MANTLE application records scoped strictly by organization_id
--     and enforced with PostgreSQL Row-Level Security (RLS).
--
-- IMPORTANT: Substitute strong generated passwords via deployment secrets before
-- executing in staging/production. Never reuse placeholder credentials.
-- =============================================================================

CREATE SCHEMA IF NOT EXISTS auth;
CREATE SCHEMA IF NOT EXISTS app;

-- 1. Role creation (idempotent, without BYPASSRLS so RLS always applies)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mantle_auth_migrator') THEN
        CREATE ROLE mantle_auth_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD 'CHANGE_ME_AUTH_MIGRATOR';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mantle_app') THEN
        CREATE ROLE mantle_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD 'CHANGE_ME_MANTLE_APP';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mantle_identity_reader') THEN
        CREATE ROLE mantle_identity_reader LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD 'CHANGE_ME_IDENTITY_READER';
    END IF;
END
$$;

-- 2. Lock down default public schema grants
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA auth FROM PUBLIC;
REVOKE ALL ON SCHEMA app FROM PUBLIC;

-- 3. Better Auth runtime / migration role owns `auth` schema only
GRANT USAGE, CREATE ON SCHEMA auth TO mantle_auth_migrator;
ALTER SCHEMA auth OWNER TO mantle_auth_migrator;
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA auth TO mantle_auth_migrator;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA auth TO mantle_auth_migrator;
ALTER DEFAULT PRIVILEGES FOR ROLE mantle_auth_migrator IN SCHEMA auth
    GRANT ALL PRIVILEGES ON TABLES TO mantle_auth_migrator;
ALTER DEFAULT PRIVILEGES FOR ROLE mantle_auth_migrator IN SCHEMA auth
    GRANT ALL PRIVILEGES ON SEQUENCES TO mantle_auth_migrator;

-- 4. MANTLE application role (`mantle_app`) owns `app` schema only
GRANT USAGE, CREATE ON SCHEMA app TO mantle_app;
ALTER SCHEMA app OWNER TO mantle_app;
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA app TO mantle_app;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA app TO mantle_app;
ALTER DEFAULT PRIVILEGES FOR ROLE mantle_app IN SCHEMA app
    GRANT ALL PRIVILEGES ON TABLES TO mantle_app;
ALTER DEFAULT PRIVILEGES FOR ROLE mantle_app IN SCHEMA app
    GRANT ALL PRIVILEGES ON SEQUENCES TO mantle_app;

-- Explicit barrier: FastAPI (`mantle_app`) MUST NOT read Better Auth secrets
-- (password hashes in auth.account, TOTP secrets in auth."twoFactor",
-- verification tokens in auth.verification, session tokens in auth.session,
-- or private signing keys in auth.jwks).
REVOKE ALL ON SCHEMA auth FROM mantle_app;

-- 5. Least-privilege identity reader (`mantle_identity_reader`)
-- Can ONLY query non-secret identity/membership lookup columns if auth tables exist.
GRANT USAGE ON SCHEMA auth TO mantle_identity_reader;

-- Safe non-secret view helper (created/updated after Better Auth tables exist).
-- Execute the companion block below once Better Auth migrations have populated `auth.*`:
--
--   CREATE OR REPLACE VIEW auth.v_member_authorizations AS
--   SELECT
--       m.id            AS membership_id,
--       m."organizationId" AS organization_id,
--       o.name          AS organization_name,
--       o.slug          AS organization_slug,
--       m."userId"      AS user_id,
--       u.email         AS email,
--       u."emailVerified" AS email_verified,
--       u."twoFactorEnabled" AS two_factor_enabled,
--       m.role          AS org_role,
--       m."createdAt"   AS created_at
--   FROM auth.member m
--   JOIN auth.user u ON u.id = m."userId"
--   JOIN auth.organization o ON o.id = m."organizationId";
--
--   GRANT SELECT ON auth.v_member_authorizations TO mantle_identity_reader;
--   GRANT SELECT (id, "organizationId", "userId", role, "createdAt") ON auth.member TO mantle_identity_reader;
--   GRANT SELECT (id, name, slug, "createdAt") ON auth.organization TO mantle_identity_reader;
--   GRANT SELECT (id, email, name, "emailVerified", "twoFactorEnabled") ON auth."user" TO mantle_identity_reader;
--   GRANT SELECT (id, "userId", "expiresAt", "activeOrganizationId") ON auth.session TO mantle_identity_reader;
