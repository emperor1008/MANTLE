import type { NextPage } from 'next';
import Link from 'next/link';
import { useRouter } from 'next/router';
import React, { useEffect, useState } from 'react';
import { AuthLayout } from '@/components/auth/AuthLayout';
import { authClient } from '@/lib/auth-client';

const VerifyEmailPage: NextPage = () => {
  const router = useRouter();
  const [tokenInput, setTokenInput] = useState('');
  const [emailInput, setEmailInput] = useState('');
  const [status, setStatus] = useState<'idle' | 'verifying' | 'verified' | 'error'>('idle');
  const [message, setMessage] = useState<string | null>(null);
  const [resending, setResending] = useState(false);

  useEffect(() => {
    if (!router.isReady) return;
    const rawEmail = typeof router.query.email === 'string' ? router.query.email : '';
    if (rawEmail && !emailInput) {
      setEmailInput(rawEmail);
    }
    const rawToken = typeof router.query.token === 'string' ? router.query.token : '';
    if (!rawToken) return;

    setStatus('verifying');
    setMessage('Validating verification token...');
    void (async () => {
      const res = await authClient.verifyEmail({ query: { token: rawToken } });
      if (res.error) {
        setStatus('error');
        setMessage(res.error.message || 'Verification token is invalid or expired.');
      } else {
        setStatus('verified');
        setMessage('Email address verified. Continue to organization onboarding.');
      }
    })();
  }, [router.isReady, router.query.email, router.query.token, emailInput]);

  const handleManualVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!tokenInput.trim()) return;
    setStatus('verifying');
    setMessage(null);
    const res = await authClient.verifyEmail({ query: { token: tokenInput.trim() } });
    if (res.error) {
      setStatus('error');
      setMessage(res.error.message || 'Verification token is invalid or expired.');
      return;
    }
    setStatus('verified');
    setMessage('Email address verified. Continue to organization onboarding.');
  };

  const handleResend = async () => {
    if (!emailInput.trim()) {
      setStatus('error');
      setMessage('Enter your account email address to resend verification.');
      return;
    }
    setResending(true);
    setMessage(null);
    try {
      const res = await authClient.sendVerificationEmail({
        email: emailInput.trim(),
        callbackURL: '/verify-email',
      });
      if (res.error) {
        setStatus('error');
        setMessage(res.error.message || 'Unable to send verification email.');
      } else {
        setStatus('idle');
        setMessage('Verification email sent if an unverified account exists.');
      }
    } finally {
      setResending(false);
    }
  };

  return (
    <AuthLayout
      title="Verify Email"
      eyebrow="EMAIL VERIFICATION"
      heading="Verify your email address"
      subtitle="Open the single-use verification link delivered to your inbox or paste the token below."
      footer={
        <Link href="/login" className="font-semibold text-[hsl(var(--primary))] hover:underline">
          Return to Sign In
        </Link>
      }
    >
      <div className="space-y-5">
        {message ? (
          <div
            role={status === 'error' ? 'alert' : 'status'}
            className={`rounded-lg border px-3.5 py-2.5 text-xs ${
              status === 'verified'
                ? 'border-[hsl(var(--primary))]/50 bg-[#0D2B23] text-[#B8E3C6]'
                : status === 'error'
                ? 'border-rose-500/40 bg-rose-950/40 text-rose-200'
                : 'border-white/15 bg-white/5 text-[hsl(var(--foreground))]'
            }`}
          >
            {message}
          </div>
        ) : null}

        {status === 'verified' ? (
          <Link
            href="/onboarding"
            className="mantle-btn-press block w-full rounded-lg bg-[hsl(var(--primary))] px-4 py-2.5 text-center text-sm font-semibold text-[hsl(var(--primary-foreground))]"
          >
            Continue to Onboarding
          </Link>
        ) : (
          <>
            <form onSubmit={handleManualVerify} className="space-y-3">
              <div>
                <label
                  htmlFor="verify-token"
                  className="block text-xs font-semibold uppercase tracking-wider text-[hsl(var(--muted-foreground))]"
                >
                  Verification Token
                </label>
                <input
                  id="verify-token"
                  type="text"
                  value={tokenInput}
                  onChange={(e) => setTokenInput(e.target.value)}
                  placeholder="Paste verification token"
                  className="mt-1.5 w-full rounded-lg border border-white/15 bg-[hsl(var(--background))] px-3.5 py-2.5 font-mono text-xs text-[hsl(var(--foreground))] focus:border-[hsl(var(--primary))] focus:outline-none"
                />
              </div>
              <button
                type="submit"
                disabled={status === 'verifying' || !tokenInput.trim()}
                className="w-full rounded-lg bg-[hsl(var(--primary))] px-4 py-2 text-sm font-semibold text-[hsl(var(--primary-foreground))] disabled:opacity-50"
              >
                {status === 'verifying' ? 'Verifying...' : 'Verify Token'}
              </button>
            </form>

            <div className="border-t border-white/10 pt-4">
              <label
                htmlFor="resend-email"
                className="block text-xs font-semibold uppercase tracking-wider text-[hsl(var(--muted-foreground))]"
              >
                Resend Verification Email
              </label>
              <div className="mt-1.5 flex gap-2">
                <input
                  id="resend-email"
                  type="email"
                  value={emailInput}
                  onChange={(e) => setEmailInput(e.target.value)}
                  placeholder="operator@company.com"
                  className="flex-1 rounded-lg border border-white/15 bg-[hsl(var(--background))] px-3 py-2 text-xs text-[hsl(var(--foreground))] focus:border-[hsl(var(--primary))] focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => void handleResend()}
                  disabled={resending}
                  className="rounded-lg border border-white/15 bg-[hsl(var(--nav-button))] px-3 py-2 text-xs font-semibold text-[hsl(var(--foreground))] hover:border-[hsl(var(--primary))]/50 disabled:opacity-50"
                >
                  {resending ? 'Sending...' : 'Resend'}
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </AuthLayout>
  );
};

export default VerifyEmailPage;
