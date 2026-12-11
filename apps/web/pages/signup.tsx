import type { NextPage } from 'next';
import Link from 'next/link';
import { useRouter } from 'next/router';
import React, { useState } from 'react';
import { AuthLayout } from '@/components/auth/AuthLayout';
import { authClient } from '@/lib/auth-client';

const SignupPage: NextPage = () => {
  const router = useRouter();
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);

    if (password.length < 12) {
      setErrorMsg('Password must be at least 12 characters long.');
      return;
    }
    if (password !== confirmPassword) {
      setErrorMsg('Passwords do not match.');
      return;
    }

    setSubmitting(true);
    try {
      const result = await authClient.signUp.email({
        name: name.trim(),
        email: email.trim(),
        password,
        callbackURL: '/verify-email',
      });

      if (result.error) {
        setErrorMsg(result.error.message || 'Unable to register account.');
        return;
      }

      await router.push(`/verify-email?email=${encodeURIComponent(email.trim())}`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to register account.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthLayout
      title="Create Account"
      eyebrow="CUSTOMER ONBOARDING"
      heading="Create your MANTLE account"
      subtitle="Register with a strong password (12+ characters). Email verification is required before organization creation."
      footer={
        <span>
          Already have an account?{' '}
          <Link href="/login" className="font-semibold text-[hsl(var(--primary))] hover:underline">
            Sign in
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
            {errorMsg}
          </div>
        ) : null}

        <div>
          <label
            htmlFor="signup-name"
            className="block text-xs font-semibold uppercase tracking-wider text-[hsl(var(--muted-foreground))]"
          >
            Full Name
          </label>
          <input
            id="signup-name"
            type="text"
            required
            minLength={2}
            autoComplete="name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Alex Rivera"
            className="mt-1.5 w-full rounded-lg border border-white/15 bg-[hsl(var(--background))] px-3.5 py-2.5 text-sm text-[hsl(var(--foreground))] placeholder:text-[hsl(var(--muted-foreground))] focus:border-[hsl(var(--primary))] focus:outline-none"
          />
        </div>

        <div>
          <label
            htmlFor="signup-email"
            className="block text-xs font-semibold uppercase tracking-wider text-[hsl(var(--muted-foreground))]"
          >
            Work Email
          </label>
          <input
            id="signup-email"
            type="email"
            required
            autoComplete="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="alex@company.com"
            className="mt-1.5 w-full rounded-lg border border-white/15 bg-[hsl(var(--background))] px-3.5 py-2.5 text-sm text-[hsl(var(--foreground))] placeholder:text-[hsl(var(--muted-foreground))] focus:border-[hsl(var(--primary))] focus:outline-none"
          />
        </div>

        <div>
          <label
            htmlFor="signup-password"
            className="block text-xs font-semibold uppercase tracking-wider text-[hsl(var(--muted-foreground))]"
          >
            Password (12+ chars)
          </label>
          <input
            id="signup-password"
            type="password"
            required
            minLength={12}
            autoComplete="new-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="mt-1.5 w-full rounded-lg border border-white/15 bg-[hsl(var(--background))] px-3.5 py-2.5 text-sm text-[hsl(var(--foreground))] focus:border-[hsl(var(--primary))] focus:outline-none"
          />
        </div>

        <div>
          <label
            htmlFor="signup-confirm"
            className="block text-xs font-semibold uppercase tracking-wider text-[hsl(var(--muted-foreground))]"
          >
            Confirm Password
          </label>
          <input
            id="signup-confirm"
            type="password"
            required
            minLength={12}
            autoComplete="new-password"
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
            className="mt-1.5 w-full rounded-lg border border-white/15 bg-[hsl(var(--background))] px-3.5 py-2.5 text-sm text-[hsl(var(--foreground))] focus:border-[hsl(var(--primary))] focus:outline-none"
          />
        </div>

        <button
          type="submit"
          disabled={submitting}
          className="mantle-btn-press w-full rounded-lg bg-[hsl(var(--primary))] px-4 py-2.5 text-sm font-semibold text-[hsl(var(--primary-foreground))] shadow-[0_0_24px_-6px_hsla(119,99%,46%,0.5)] transition hover:brightness-110 disabled:opacity-50"
        >
          {submitting ? 'Creating account...' : 'Create Account'}
        </button>
      </form>
    </AuthLayout>
  );
};

export default SignupPage;
