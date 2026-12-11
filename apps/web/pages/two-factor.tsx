import type { NextPage } from 'next';
import Link from 'next/link';
import { useRouter } from 'next/router';
import React, { useState } from 'react';
import { AuthLayout } from '@/components/auth/AuthLayout';
import { authClient } from '@/lib/auth-client';

const TwoFactorPage: NextPage = () => {
  const router = useRouter();
  const [mode, setMode] = useState<'totp' | 'backup'>('totp');
  const [code, setCode] = useState('');
  const [trustDevice, setTrustDevice] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSubmitting(true);

    try {
      const res =
        mode === 'totp'
          ? await authClient.twoFactor.verifyTotp({
              code: code.trim(),
              trustDevice,
            })
          : await authClient.twoFactor.verifyBackupCode({
              code: code.trim(),
              trustDevice,
            });

      if (res.error) {
        setErrorMsg(res.error.message || 'Invalid verification code.');
        return;
      }

      const orgsRes = await authClient.organization.list();
      const orgs = Array.isArray(orgsRes.data) ? orgsRes.data : [];
      if (orgs.length === 0) {
        await router.push('/onboarding');
        return;
      }
      await authClient.organization.setActive({ organizationId: orgs[0].id });
      await router.push('/console');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Two-factor check failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthLayout
      title="Two-Factor Authentication"
      eyebrow="MFA VERIFICATION"
      heading="Confirm your identity"
      subtitle="Enter the 6-digit authenticator code or a single-use backup recovery code."
      footer={
        <Link href="/login" className="font-semibold text-[hsl(var(--primary))] hover:underline">
          Use another account
        </Link>
      }
    >
      <div className="space-y-4">
        <div className="grid grid-cols-2 gap-2 rounded-lg border border-white/10 bg-[hsl(var(--background))] p-1 text-xs">
          <button
            type="button"
            onClick={() => {
              setMode('totp');
              setCode('');
              setErrorMsg(null);
            }}
            className={`rounded-md py-1.5 font-semibold transition ${
              mode === 'totp'
                ? 'bg-[#123C2F] text-[#B8E3C6]'
                : 'text-[hsl(var(--muted-foreground))] hover:text-[hsl(var(--foreground))]'
            }`}
          >
            Authenticator TOTP
          </button>
          <button
            type="button"
            onClick={() => {
              setMode('backup');
              setCode('');
              setErrorMsg(null);
            }}
            className={`rounded-md py-1.5 font-semibold transition ${
              mode === 'backup'
                ? 'bg-[#123C2F] text-[#B8E3C6]'
                : 'text-[hsl(var(--muted-foreground))] hover:text-[hsl(var(--foreground))]'
            }`}
          >
            Backup Code
          </button>
        </div>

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
              htmlFor="mfa-code"
              className="block text-xs font-semibold uppercase tracking-wider text-[hsl(var(--muted-foreground))]"
            >
              {mode === 'totp' ? '6-Digit TOTP Code' : 'Recovery Backup Code'}
            </label>
            <input
              id="mfa-code"
              type="text"
              required
              autoComplete="one-time-code"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              placeholder={mode === 'totp' ? '123456' : 'xxxx-xxxx'}
              className="mt-1.5 w-full rounded-lg border border-white/15 bg-[hsl(var(--background))] px-3.5 py-2.5 font-mono text-sm tracking-widest text-[hsl(var(--foreground))] focus:border-[hsl(var(--primary))] focus:outline-none"
            />
          </div>

          <label className="flex items-center gap-2 text-xs text-[hsl(var(--muted-foreground))]">
            <input
              type="checkbox"
              checked={trustDevice}
              onChange={(e) => setTrustDevice(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-white/20 bg-transparent accent-[hsl(var(--primary))]"
            />
            Trust this workstation for 30 days
          </label>

          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded-lg bg-[hsl(var(--primary))] px-4 py-2.5 text-sm font-semibold text-[hsl(var(--primary-foreground))] disabled:opacity-50"
          >
            {submitting ? 'Verifying...' : 'Verify & Continue'}
          </button>
        </form>
      </div>
    </AuthLayout>
  );
};

export default TwoFactorPage;
