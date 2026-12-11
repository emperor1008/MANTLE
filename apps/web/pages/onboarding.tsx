import type { NextPage } from 'next';
import { useRouter } from 'next/router';
import React, { useEffect, useState } from 'react';
import { AuthLayout } from '@/components/auth/AuthLayout';
import { mantleApi } from '@/lib/api';
import { authClient } from '@/lib/auth-client';

const OnboardingPage: NextPage = () => {
  const router = useRouter();
  const { data: session, isPending } = authClient.useSession();
  const [orgs, setOrgs] = useState<Array<{ id: string; name: string; slug: string }>>([]);
  const [orgName, setOrgName] = useState('');
  const [orgSlug, setOrgSlug] = useState('');
  const [invitationId, setInvitationId] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!router.isReady) return;
    const rawInv =
      typeof router.query.invitationId === 'string'
        ? router.query.invitationId
        : '';
    if (rawInv) {
      setInvitationId(rawInv);
    }
  }, [router.isReady, router.query.invitationId]);

  useEffect(() => {
    if (isPending) return;
    if (!session?.user) {
      void router.replace('/login');
      return;
    }
    if (!session.user.emailVerified) {
      void router.replace(
        `/verify-email?email=${encodeURIComponent(session.user.email)}`
      );
      return;
    }
    void (async () => {
      const res = await authClient.organization.list();
      if (Array.isArray(res.data)) {
        setOrgs(res.data);
      }
    })();
  }, [isPending, session, router]);

  const activateAndEnterConsole = async (organizationId: string) => {
    await authClient.organization.setActive({ organizationId });
    await router.push('/console');
  };

  const handleCreateOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    const cleanedName = orgName.trim();
    const derivedSlug =
      (orgSlug.trim() ||
        cleanedName
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, '-')
          .replace(/^-+|-+$/g, '')) ||
      `org-${Date.now()}`;

    setSubmitting(true);
    try {
      const created = await authClient.organization.create({
        name: cleanedName,
        slug: derivedSlug,
      });
      if (created.error || !created.data?.id) {
        setErrorMsg(created.error?.message || 'Unable to create organization.');
        return;
      }

      await authClient.organization.setActive({ organizationId: created.data.id });
      if (typeof mantleApi.createCustomerOrg === 'function') {
        await mantleApi
          .createCustomerOrg({
            organization_id: created.data.id,
            name: created.data.name,
            slug: created.data.slug,
          })
          .catch(() => undefined);
      }
      await router.push('/console');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to create organization.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleAcceptInvite = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!invitationId.trim()) return;
    setErrorMsg(null);
    setSubmitting(true);
    try {
      const res = await authClient.organization.acceptInvitation({
        invitationId: invitationId.trim(),
      });
      if (res.error) {
        setErrorMsg(res.error.message || 'Unable to accept invitation.');
        return;
      }
      const orgsRes = await authClient.organization.list();
      const orgList = Array.isArray(orgsRes.data) ? orgsRes.data : [];
      if (orgList.length > 0) {
        await activateAndEnterConsole(orgList[0].id);
      } else {
        await router.push('/console');
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to accept invitation.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthLayout
      title="Organization Onboarding"
      eyebrow="TENANT WORKSPACE"
      heading="Select or create organization"
      subtitle="Every MANTLE investigation, red-team run, finding, and evidence chain is strictly isolated by organization."
    >
      <div className="space-y-6">
        {errorMsg ? (
          <div
            role="alert"
            className="rounded-lg border border-rose-500/40 bg-rose-950/40 px-3.5 py-2.5 text-xs text-rose-200"
          >
            {errorMsg}
          </div>
        ) : null}

        {orgs.length > 0 ? (
          <div className="space-y-2">
            <p className="text-xs font-semibold uppercase tracking-wider text-[hsl(var(--muted-foreground))]">
              Existing Organizations
            </p>
            {orgs.map((org) => (
              <button
                key={org.id}
                type="button"
                onClick={() => void activateAndEnterConsole(org.id)}
                className="flex w-full items-center justify-between rounded-lg border border-white/15 bg-[hsl(var(--background))] px-3.5 py-2.5 text-left text-sm transition hover:border-[hsl(var(--primary))]/70"
              >
                <div>
                  <div className="font-semibold text-[hsl(var(--foreground))]">
                    {org.name}
                  </div>
                  <div className="font-mono text-[11px] text-[hsl(var(--muted-foreground))]">
                    {org.slug}
                  </div>
                </div>
                <span className="font-mono text-xs text-[hsl(var(--primary))]">
                  Open →
                </span>
              </button>
            ))}
          </div>
        ) : null}

        <form onSubmit={handleCreateOrg} className="space-y-3 border-t border-white/10 pt-4">
          <p className="text-xs font-semibold uppercase tracking-wider text-[hsl(var(--primary))]">
            Create New Organization
          </p>
          <div>
            <label
              htmlFor="org-name"
              className="block text-xs font-medium text-[hsl(var(--muted-foreground))]"
            >
              Organization Name
            </label>
            <input
              id="org-name"
              type="text"
              required
              minLength={2}
              value={orgName}
              onChange={(e) => setOrgName(e.target.value)}
              placeholder="Acme AI Security"
              className="mt-1 w-full rounded-lg border border-white/15 bg-[hsl(var(--background))] px-3.5 py-2 text-sm text-[hsl(var(--foreground))] focus:border-[hsl(var(--primary))] focus:outline-none"
            />
          </div>
          <div>
            <label
              htmlFor="org-slug"
              className="block text-xs font-medium text-[hsl(var(--muted-foreground))]"
            >
              URL Slug (optional)
            </label>
            <input
              id="org-slug"
              type="text"
              value={orgSlug}
              onChange={(e) => setOrgSlug(e.target.value)}
              placeholder="acme-ai-security"
              className="mt-1 w-full rounded-lg border border-white/15 bg-[hsl(var(--background))] px-3.5 py-2 font-mono text-xs text-[hsl(var(--foreground))] focus:border-[hsl(var(--primary))] focus:outline-none"
            />
          </div>
          <button
            type="submit"
            disabled={submitting}
            className="mantle-btn-press w-full rounded-lg bg-[hsl(var(--primary))] px-4 py-2 text-sm font-semibold text-[hsl(var(--primary-foreground))] disabled:opacity-50"
          >
            {submitting ? 'Creating...' : 'Create Organization & Continue'}
          </button>
        </form>

        <form onSubmit={handleAcceptInvite} className="space-y-3 border-t border-white/10 pt-4">
          <p className="text-xs font-semibold uppercase tracking-wider text-[hsl(var(--muted-foreground))]">
            Accept Invitation
          </p>
          <div className="flex gap-2">
            <input
              id="invitation-id"
              type="text"
              value={invitationId}
              onChange={(e) => setInvitationId(e.target.value)}
              placeholder="Invitation ID"
              className="flex-1 rounded-lg border border-white/15 bg-[hsl(var(--background))] px-3 py-2 font-mono text-xs text-[hsl(var(--foreground))] focus:border-[hsl(var(--primary))] focus:outline-none"
            />
            <button
              type="submit"
              disabled={submitting || !invitationId.trim()}
              className="rounded-lg border border-white/15 bg-[hsl(var(--nav-button))] px-3 py-2 text-xs font-semibold text-[hsl(var(--foreground))] hover:border-[hsl(var(--primary))]/50 disabled:opacity-50"
            >
              Join
            </button>
          </div>
        </form>
      </div>
    </AuthLayout>
  );
};

export default OnboardingPage;
