import type { NextPage } from 'next';
import Link from 'next/link';
import { useRouter } from 'next/router';
import React, { useState } from 'react';
import { AuthLayout } from '@/components/auth/AuthLayout';
import { authClient } from '@/lib/auth-client';

const LoginPage: NextPage = () => {
  const router = useRouter();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [rememberMe, setRememberMe] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [needsVerification, setNeedsVerification] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setNeedsVerification(false);
    setSubmitting(true);

    try {
      const result = await authClient.signIn.email({
        email: email.trim(),
        password,
        rememberMe,
      });

      if (result.error) {
        const msg = result.error.message || 'Sign in failed. Verify your credentials.';
        if (/verif/i.test(msg) || result.error.status === 403) {
          setNeedsVerification(true);
        }
        setErrorMsg(msg);
        return;
      }

      const data = result.data as { twoFactorRedirect?: boolean } | null;
      if (data?.twoFactorRedirect) {
        await router.push('/two-factor');
        return;
      }

      const orgsResult = await authClient.organization.list();
      const orgList = Array.isArray(orgsResult.data) ? orgsResult.data : [];
      if (orgList.length === 0) {
        await router.push('/onboarding');
        return;
      }
      await authClient.organization.setActive({
        organizationId: orgList[0].id,
      });
      await router.push('/console');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to complete sign in.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthLayout
      title="Sign In"
      eyebrow="WORKSTATION ACCESS"
      heading="Sign in to MANTLE"
      subtitle="Authenticate with your verified customer account to access your security organization."
      footer={
        <span>
          New to MANTLE?{' '}
          <Link href="/signup" className="font-semibold text-[hsl(var(--primary))] hover:underline">
            Create an account
          </Link>
        </span>
      }
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        {errorMsg ? (
          <div
            role="alert"
            className="rounded-lg border border-rose-500/40 bg-rose-950/40 px-3.5 py-2.5 text-xs text-rose-200"
          >
            <p>{errorMsg}</p>
            {needsVerification ? (
              <p className="mt-1.5">
                <Link
                  href={`/verify-email?email=${encodeURIComponent(email.trim())}`}
                  className="font-semibold text-[hsl(var(--primary))] underline"
                >
                  Open email verification
                </Link>
              </p>
            ) : null}
          </div>
        ) : null}

        <div>
          <label
            htmlFor="login-email"
            className="block text-xs font-semibold uppercase tracking-wider text-[hsl(var(--muted-foreground))]"
          >
            Work Email
          </label>
          <input
            id="login-email"
            type="email"
            required
            autoComplete="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="operator@company.com"
            className="mt-1.5 w-full rounded-lg border border-white/15 bg-[hsl(var(--background))] px-3.5 py-2.5 text-sm text-[hsl(var(--foreground))] placeholder:text-[hsl(var(--muted-foreground))] focus:border-[hsl(var(--primary))] focus:outline-none"
          />
        </div>

        <div>
          <div className="flex items-center justify-between">
            <label
              htmlFor="login-password"
              className="block text-xs font-semibold uppercase tracking-wider text-[hsl(var(--muted-foreground))]"
            >
              Password
            </label>
            <Link
              href="/forgot-password"
              className="text-xs text-[hsl(var(--primary))] hover:underline"
            >
              Forgot password?
            </Link>
          </div>
          <input
            id="login-password"
            type="password"
            required
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="mt-1.5 w-full rounded-lg border border-white/15 bg-[hsl(var(--background))] px-3.5 py-2.5 text-sm text-[hsl(var(--foreground))] focus:border-[hsl(var(--primary))] focus:outline-none"
          />
        </div>

        <label className="flex items-center gap-2 text-xs text-[hsl(var(--muted-foreground))]">
          <input
            type="checkbox"
            checked={rememberMe}
            onChange={(e) => setRememberMe(e.target.checked)}
            className="h-3.5 w-3.5 rounded border-white/20 bg-transparent accent-[hsl(var(--primary))]"
          />
          Keep authenticated session active on this workstation
        </label>

        <button
          type="submit"
          disabled={submitting}
          className="mantle-btn-press w-full rounded-lg bg-[hsl(var(--primary))] px-4 py-2.5 text-sm font-semibold text-[hsl(var(--primary-foreground))] shadow-[0_0_24px_-6px_hsla(119,99%,46%,0.5)] transition hover:brightness-110 disabled:opacity-50"
        >
          {submitting ? 'Signing in...' : 'Sign In'}
        </button>
      </form>
    </AuthLayout>
  );
};

export default LoginPage;
