import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { betterAuth } from 'better-auth';
import { jwt, organization, twoFactor } from 'better-auth/plugins';
import { Pool } from 'pg';
import { mantleAc, mantleRoles } from './access-control';
import {
  sendOrganizationInviteEmailMessage,
  sendPasswordResetEmailMessage,
  sendVerificationEmailMessage,
} from './mailer';

let cachedEphemeralDevSecret: string | null = null;
let cachedAuthInstance: ReturnType<typeof createAuthInstance> | null = null;
let sqliteMigrationsPromise: Promise<void> | null = null;

function isProductionEnv(): boolean {
  return (
    process.env.MANTLE_ENV === 'production' ||
    process.env.NODE_ENV === 'production'
  );
}

function resolveBetterAuthSecret(): string {
  const configured = (process.env.BETTER_AUTH_SECRET || '').trim();
  if (configured.length >= 32) {
    return configured;
  }
  if (isProductionEnv()) {
    throw new Error(
      'BETTER_AUTH_SECRET must be configured with at least 32 characters in production.'
    );
  }
  if (!cachedEphemeralDevSecret) {
    cachedEphemeralDevSecret = crypto.randomBytes(32).toString('hex');
  }
  return cachedEphemeralDevSecret;
}

function resolveBaseUrl(): string {
  return (
    process.env.BETTER_AUTH_URL ||
    process.env.NEXT_PUBLIC_APP_URL ||
    'http://127.0.0.1:3000'
  )
    .trim()
    .replace(/\/+$/, '');
}

function resolveTrustedOrigins(baseUrl: string): string[] {
  const raw = (
    process.env.BETTER_AUTH_TRUSTED_ORIGINS ||
    'http://127.0.0.1:3000,http://localhost:3000'
  )
    .split(',')
    .map((item) => item.trim().replace(/\/+$/, ''))
    .filter(Boolean);
  if (!raw.includes(baseUrl)) {
    raw.push(baseUrl);
  }
  return Array.from(new Set(raw));
}

function createSqliteAuthDb(): unknown {
  const defaultPath = path.resolve(
    process.cwd(),
    '..',
    'data',
    'mantle-better-auth.db'
  );
  const targetPath = path.resolve(
    (process.env.BETTER_AUTH_SQLITE_PATH || '').trim() || defaultPath
  );
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  // Load built-in Node 24+ node:sqlite only in explicit non-production/local SQLite mode.
  const dynamicRequire = eval('require') as (id: string) => {
    DatabaseSync: new (filePath: string) => unknown;
  };
  const { DatabaseSync } = dynamicRequire('node:sqlite');
  return new DatabaseSync(targetPath);
}

function resolveDatabaseConfig(): Pool | unknown {
  const databaseUrl = (process.env.DATABASE_URL || '').trim();
  if (databaseUrl) {
    if (
      !databaseUrl.startsWith('postgresql://') &&
      !databaseUrl.startsWith('postgres://')
    ) {
      throw new Error(
        'DATABASE_URL must be a postgresql:// or postgres:// URI.'
      );
    }
    return new Pool({
      connectionString: databaseUrl,
      options: '-c search_path=auth',
      max: 10,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 5_000,
    });
  }

  if (
    isProductionEnv() &&
    process.env.MANTLE_ALLOW_SQLITE_LOCAL_AUTH !== 'true'
  ) {
    throw new Error(
      'DATABASE_URL is required in production for Better Auth PostgreSQL storage.'
    );
  }

  return createSqliteAuthDb();
}

function buildAuthOptions() {
  const baseUrl = resolveBaseUrl();
  const isProd = isProductionEnv();
  const useSecureCookies =
    baseUrl.startsWith('https://') ||
    process.env.MANTLE_DEPLOYMENT_HTTPS === 'true';

  return {
    appName: 'MANTLE',
    baseURL: baseUrl,
    secret: resolveBetterAuthSecret(),
    trustedOrigins: resolveTrustedOrigins(baseUrl),
    database: resolveDatabaseConfig(),
    emailAndPassword: {
      enabled: true,
      requireEmailVerification: true,
      minPasswordLength: 12,
      maxPasswordLength: 128,
      async sendResetPassword(data: { user: { email: string; name?: string }; url: string }) {
        await sendPasswordResetEmailMessage({
          email: data.user.email,
          name: data.user.name,
          url: data.url,
        });
      },
    },
    emailVerification: {
      sendOnSignUp: true,
      autoSignInAfterVerification: true,
      async sendVerificationEmail(data: { user: { email: string; name?: string }; url: string }) {
        await sendVerificationEmailMessage({
          email: data.user.email,
          name: data.user.name,
          url: data.url,
        });
      },
    },
    session: {
      expiresIn: 60 * 60 * 8,
      updateAge: 60 * 15,
    },
    rateLimit: {
      enabled: true,
      window: 60,
      max: 60,
      customRules: {
        '/sign-in/email': {
          window: 60,
          max: 8,
        },
        '/sign-up/email': {
          window: 300,
          max: 10,
        },
        '/request-password-reset': {
          window: 300,
          max: 6,
        },
      },
    },
    advanced: {
      useSecureCookies,
      defaultCookieAttributes: {
        httpOnly: true,
        sameSite: 'lax' as const,
        path: '/',
        secure: isProd && useSecureCookies,
      },
    },
    plugins: [
      organization({
        ac: mantleAc,
        roles: mantleRoles,
        creatorRole: 'OWNER',
        organizationLimit: 10,
        requireEmailVerificationOnInvitation: true,
        async sendInvitationEmail(data) {
          const inviteUrl = `${baseUrl}/onboarding?invitationId=${encodeURIComponent(data.id)}`;
          await sendOrganizationInviteEmailMessage({
            email: data.email,
            organizationName: data.organization.name,
            inviterName: data.inviter.user.name || data.inviter.user.email,
            role: data.role,
            inviteUrl,
          });
        },
      }),
      jwt({
        jwks: {
          keyPairConfig: {
            alg: 'RS256',
          },
        },
        jwt: {
          issuer: (process.env.MANTLE_JWT_ISSUER || baseUrl).trim(),
          audience: (process.env.MANTLE_JWT_AUDIENCE || 'mantle-api').trim(),
          expirationTime: '15m',
          definePayload: ({ user, session }) => ({
            email: user.email,
            email_verified: Boolean(user.emailVerified),
            name: user.name,
            active_organization_id:
              ((session as Record<string, unknown>).activeOrganizationId as
                | string
                | null
                | undefined) ?? null,
            session_id: session.id,
          }),
        },
      }),
      twoFactor({
        issuer: 'MANTLE',
        skipVerificationOnEnable: false,
      }),
    ],
  };
}

function createAuthInstance() {
  const options = buildAuthOptions();
  return betterAuth(options);
}

export function getAuth() {
  if (!cachedAuthInstance) {
    cachedAuthInstance = createAuthInstance();
  }
  return cachedAuthInstance;
}

export async function ensureLocalSqliteAuthSchemaReady(): Promise<void> {
  if ((process.env.DATABASE_URL || '').trim()) {
    return;
  }
  if (!sqliteMigrationsPromise) {
    sqliteMigrationsPromise = (async () => {
      const { getMigrations } = await import('better-auth/db/migration');
      const { runMigrations } = await getMigrations(getAuth().options);
      await runMigrations();
    })();
  }
  await sqliteMigrationsPromise;
}

export function resetAuthForTests(): void {
  cachedAuthInstance = null;
  sqliteMigrationsPromise = null;
}

export type MantleAuth = ReturnType<typeof createAuthInstance>;
