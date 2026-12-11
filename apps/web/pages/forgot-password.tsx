import type { NextPage } from 'next';
import Link from 'next/link';
import React, { useState } from 'react';
import { AuthLayout } from '@/components/auth/AuthLayout';
import { authClient } from '@/lib/auth-client';

const ForgotPasswordPage: NextPage = () => {
  const [email, setEmail] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [submitted, setSubmitted] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSubmitting(true);

    try {
      const res = await authClient.requestPasswordReset({
        email: email.trim(),
        redirectTo: '/reset-password',
      });
      if (res.error) {
        setErrorMsg(res.error.message || 'Unable to process password reset request.');
        return;
      }
      setSubmitted(true);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : 'Unable to process password reset request.'
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthLayout
      title="Forgot Password"
      eyebrow="ACCOUNT RECOVERY"
      heading="Reset your password"
      subtitle="Enter your account email to receive a single-use password reset link."
      footer={
        <Link href="/login" className="font-semibold text-[hsl(var(--primary))] hover:underline">
          Back to Sign In
        </Link>
      }
    >
      {submitted ? (
        <div
          role="status"
          className="space-y-4 rounded-lg border border-[hsl(var(--primary))]/50 bg-[#0D2B23] p-4 text-xs text-[#B8E3C6]"
        >
          <p>
            If an account is registered for that email address, a single-use password
            reset link has been dispatched.
          </p>
          <Link
            href="/reset-password"
            className="inline-block font-semibold text-[hsl(var(--primary))] underline"
          >
            Enter reset token manually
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
              htmlFor="forgot-email"
              className="block text-xs font-semibold uppercase tracking-wider text-[hsl(var(--muted-foreground))]"
            >
              Work Email
            </label>
            <input
              id="forgot-email"
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="operator@company.com"
              className="mt-1.5 w-full rounded-lg border border-white/15 bg-[hsl(var(--background))] px-3.5 py-2.5 text-sm text-[hsl(var(--foreground))] focus:border-[hsl(var(--primary))] focus:outline-none"
            />
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="mantle-btn-press w-full rounded-lg bg-[hsl(var(--primary))] px-4 py-2.5 text-sm font-semibold text-[hsl(var(--primary-foreground))] disabled:opacity-50"
          >
            {submitting ? 'Sending link...' : 'Send Reset Link'}
          </button>
        </form>
      )}
    </AuthLayout>
  );
};

export default ForgotPasswordPage;
