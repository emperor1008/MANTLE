import type { NextPage } from 'next';
import Link from 'next/link';
import { useRouter } from 'next/router';
import React, { useEffect, useState } from 'react';
import { AuthLayout } from '@/components/auth/AuthLayout';
import { authClient } from '@/lib/auth-client';

const ResetPasswordPage: NextPage = () => {
  const router = useRouter();
  const [token, setToken] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  useEffect(() => {
    if (!router.isReady) return;
    const raw = typeof router.query.token === 'string' ? router.query.token : '';
    if (raw) setToken(raw);
  }, [router.isReady, router.query.token]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    if (!token.trim()) {
      setErrorMsg('A valid password reset token is required.');
      return;
    }
    if (newPassword.length < 12) {
      setErrorMsg('Password must be at least 12 characters long.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setErrorMsg('Passwords do not match.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await authClient.resetPassword({
        newPassword,
        token: token.trim(),
      });
      if (res.error) {
        setErrorMsg(res.error.message || 'Password reset failed.');
        return;
      }
      setDone(true);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Password reset failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthLayout
      title="Set New Password"
      eyebrow="PASSWORD RECOVERY"
      heading="Choose a new password"
      subtitle="Passwords require at least 12 characters."
      footer={
        <Link href="/login" className="font-semibold text-[hsl(var(--primary))] hover:underline">
          Return to Sign In
        </Link>
      }
    >
      {done ? (
        <div className="space-y-4">
          <div
            role="status"
            className="rounded-lg border border-[hsl(var(--primary))]/50 bg-[#0D2B23] p-4 text-xs text-[#B8E3C6]"
          >
            Your password has been updated. Sign in with your new credentials.
          </div>
          <Link
            href="/login"
            className="block w-full rounded-lg bg-[hsl(var(--primary))] px-4 py-2.5 text-center text-sm font-semibold text-[hsl(var(--primary-foreground))]"
          >
            Sign In
          </Link>
        </div>
      ) : (
        <form onSubmit={handleSubmit} className="space-y-4">
          {errorMsg ? (
            <div
              role="alert"
              className="rounded-lg border border-rose-500/40 bg-rose-950/40 px-3.5 py-2.5 text-xs text-rose-200"
            >
              {errorMsg}
            </div>
          ) : null}

          <div>
            <label
              htmlFor="reset-token"
              className="block text-xs font-semibold uppercase tracking-wider text-[hsl(var(--muted-foreground))]"
            >
              Reset Token
            </label>
            <input
              id="reset-token"
              type="text"
              required
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder="Token from email link"
              className="mt-1.5 w-full rounded-lg border border-white/15 bg-[hsl(var(--background))] px-3.5 py-2.5 font-mono text-xs text-[hsl(var(--foreground))] focus:border-[hsl(var(--primary))] focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="reset-password"
              className="block text-xs font-semibold uppercase tracking-wider text-[hsl(var(--muted-foreground))]"
            >
              New Password (12+ chars)
            </label>
            <input
              id="reset-password"
              type="password"
              required
              minLength={12}
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-white/15 bg-[hsl(var(--background))] px-3.5 py-2.5 text-sm text-[hsl(var(--foreground))] focus:border-[hsl(var(--primary))] focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="reset-confirm"
              className="block text-xs font-semibold uppercase tracking-wider text-[hsl(var(--muted-foreground))]"
            >
              Confirm Password
            </label>
            <input
              id="reset-confirm"
              type="password"
              required
              minLength={12}
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-white/15 bg-[hsl(var(--background))] px-3.5 py-2.5 text-sm text-[hsl(var(--foreground))] focus:border-[hsl(var(--primary))] focus:outline-none"
            />
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded-lg bg-[hsl(var(--primary))] px-4 py-2.5 text-sm font-semibold text-[hsl(var(--primary-foreground))] disabled:opacity-50"
          >
            {submitting ? 'Updating...' : 'Reset Password'}
          </button>
        </form>
      )}
    </AuthLayout>
  );
};

export default ResetPasswordPage;
