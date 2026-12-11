import React, { useState } from 'react';
import { MantleIcon } from '@/components/icons/MantleIcon';
import {
  Button,
  EmptyState,
  LoadingSkeleton,
  PageHeader,
} from '@/components/ui/DesignSystem';
import type {
  ApprovalGrantResponse,
  EnterpriseRole,
  TestExecutionPlan,
  UserRecord,
} from '@/lib/types';

interface ApprovalsInboxViewProps {
  pendingPlans: TestExecutionPlan[];
  loading: boolean;
  currentUser: UserRecord | null;
  authRequired: boolean;
  latestGrant: ApprovalGrantResponse | null;
  actioningPlanId: string | null;
  onRefresh: () => void;
  onApprovePlan: (planId: string, reason: string) => Promise<void>;
  onRejectPlan: (planId: string, reason: string) => Promise<void>;
}

function canApprovePlans(
  user: UserRecord | null,
  authRequired: boolean
): boolean {
  if (!authRequired) {
    return true;
  }
  const role: EnterpriseRole | undefined = user?.role;
  return role === 'OWNER' || role === 'APPROVER';
}

export const ApprovalsInboxView: React.FC<ApprovalsInboxViewProps> = ({
  pendingPlans,
  loading,
  currentUser,
  authRequired,
  latestGrant,
  actioningPlanId,
  onRefresh,
  onApprovePlan,
  onRejectPlan,
}) => {
  const [reasonByPlan, setReasonByPlan] = useState<Record<string, string>>({});
  const canApprove = canApprovePlans(currentUser, authRequired);

  return (
    <div className="space-y-6">
      <PageHeader
        sectionNumber="11"
        scene="approvals"
        eyebrow="Investigation · Separated Governance Inbox"
        iconName="approvals"
        title="Pending Execution Approvals"
        subtitle="Review bounded test execution plans prepared by security analysts before granting single-use cryptographic sign-off."
        actions={
          <Button
            variant="secondary"
            leftIcon="refresh"
            loading={loading}
            onClick={onRefresh}
          >
            {loading ? 'Refreshing...' : 'Refresh Inbox'}
          </Button>
        }
      />

      {!canApprove && (
        <div className="flex items-start gap-3 rounded-2xl border border-[#EED29B] bg-[#FDF4E4] px-4 py-3 text-xs text-[#8B5D14]">
          <MantleIcon name="lock" size={16} className="mt-0.5 shrink-0" />
          <div>
            <p className="font-bold">Read-Only Approval Queue</p>
            <p className="mt-0.5">
              Your current role ({currentUser?.role ?? 'UNAUTHENTICATED'}) can inspect
              pending plans, but only an <span className="font-mono">APPROVER</span> or{' '}
              <span className="font-mono">OWNER</span> may grant or reject execution
              approvals.
            </p>
          </div>
        </div>
      )}

      {latestGrant && (
        <section className="rounded-2xl border border-[#B8E3C6] bg-[#EAF0E8] p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 text-xs font-bold uppercase tracking-wide text-[#16593C]">
              <MantleIcon name="verification" size={15} className="text-jade" />
              <span>Latest Single-Use Approval Granted</span>
            </span>
            <span className="font-mono text-xs text-evergreen">
              Plan {latestGrant.plan_id}
            </span>
          </div>
          <div className="mt-3 grid grid-cols-1 gap-2 font-mono text-xs text-evergreen sm:grid-cols-3">
            <div className="rounded-xl border border-[#B8E3C6] bg-surface px-3 py-2">
              <p className="text-[10px] uppercase text-muted">Approval ID</p>
              <p className="truncate font-semibold">{latestGrant.approval_id}</p>
            </div>
            <div className="rounded-xl border border-[#B8E3C6] bg-surface px-3 py-2">
              <p className="text-[10px] uppercase text-muted">Nonce (Single-Use)</p>
              <p className="truncate font-semibold">{latestGrant.approval_nonce}</p>
            </div>
            <div className="rounded-xl border border-[#B8E3C6] bg-surface px-3 py-2">
              <p className="text-[10px] uppercase text-muted">Approver / Expires</p>
              <p className="truncate font-semibold">
                {latestGrant.approver_username ?? 'operator'} ·{' '}
                {new Date(latestGrant.expires_at).toLocaleTimeString()}
              </p>
            </div>
          </div>
        </section>
      )}

      {loading && pendingPlans.length === 0 ? (
        <LoadingSkeleton variant="panel" rows={2} />
      ) : pendingPlans.length === 0 ? (
        <EmptyState
          iconName="approvals"
          title="No pending execution plans"
          description="Plans prepared in AI Security Researcher appear here when awaiting human approval."
        />
      ) : (
        <div className="space-y-4">
          {pendingPlans.map((plan) => {
            const isCreatorSameAsCurrentUser =
              Boolean(currentUser?.user_id) &&
              Boolean(plan.created_by_user_id) &&
              currentUser?.user_id === plan.created_by_user_id;
            const reasonValue =
              reasonByPlan[plan.plan_id] ??
              'Reviewed bounded scope, target server, and safety limits';
            const busy = actioningPlanId === plan.plan_id;

            return (
              <article
                key={plan.plan_id}
                className="rounded-2xl border border-border bg-surface p-5 shadow-emerald"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-sm font-bold text-evergreen">
                        {plan.plan_id}
                      </span>
                      <span className="rounded-md border border-[#B8E3C6] bg-[#E9F6EF] px-2 py-0.5 font-mono text-[11px] font-semibold text-[#16593C]">
                        {plan.attack_template_id}
                      </span>
                      <span className="rounded-md border border-[#EED29B] bg-[#FDF4E4] px-2 py-0.5 font-mono text-[11px] font-semibold text-[#8B5D14]">
                        {plan.side_effect_profile}
                      </span>
                      <span className="rounded-md border border-border bg-ivory px-2 py-0.5 font-mono text-[11px] font-semibold text-muted">
                        {plan.status}
                      </span>
                    </div>
                    <p className="mt-1.5 text-sm font-medium text-ink">
                      Target:{' '}
                      <span className="font-mono">
                        {plan.target_server_label || plan.target_server_id}
                      </span>{' '}
                      →{' '}
                      <span className="font-mono text-jade">
                        {plan.target_tool_names.join(', ') || 'mcp-tool'}
                      </span>
                    </p>
                    <p className="mt-1 text-xs text-muted">
                      Prepared by{' '}
                      <span className="font-mono font-semibold text-evergreen">
                        {plan.created_by_username ?? 'local-operator'}
                      </span>{' '}
                      · Created {new Date(plan.created_at).toLocaleString()}
                    </p>
                  </div>
                  <div className="text-right font-mono text-[11px] text-muted">
                    <p>Digest</p>
                    <p className="text-evergreen">{plan.plan_digest.slice(0, 16)}...</p>
                  </div>
                </div>

                <div className="mt-4 grid grid-cols-1 gap-3 lg:grid-cols-2">
                  <div className="rounded-xl border border-border bg-ivory/75 p-3">
                    <p className="text-[11px] font-semibold uppercase tracking-wide text-muted">
                      Test Scope &amp; Hypothesis
                    </p>
                    <p className="mt-1.5 text-xs text-ink">{plan.test_scope}</p>
                    <p className="mt-1 text-xs text-muted">{plan.hypothesis_summary}</p>
                  </div>
                  <div className="rounded-xl border border-border bg-ivory/75 p-3">
                    <p className="text-[11px] font-semibold uppercase tracking-wide text-muted">
                      Expected Outcome &amp; Verification
                    </p>
                    <p className="mt-1.5 text-xs text-ink">
                      Expected:{' '}
                      <span className="font-semibold">{plan.expected_behavior}</span>
                    </p>
                    <p className="mt-1 font-mono text-[11px] text-muted">
                      Permissions: {plan.required_permissions.join(', ') || 'none'}
                    </p>
                  </div>
                </div>

                {isCreatorSameAsCurrentUser && (
                  <div className="mt-3 rounded-xl border border-[#EED29B] bg-[#FDF4E4] px-3 py-2 text-xs text-[#8B5D14]">
                    You prepared this plan. In separated enterprise mode, another
                    operator with APPROVER or OWNER permission must approve it.
                  </div>
                )}

                {canApprove && (
                  <div className="mt-4 flex flex-col gap-3 border-t border-border pt-4 sm:flex-row sm:items-center">
                    <input
                      type="text"
                      aria-label={`Decision note for ${plan.plan_id}`}
                      value={reasonValue}
                      onChange={(e) =>
                        setReasonByPlan((prev) => ({
                          ...prev,
                          [plan.plan_id]: e.target.value,
                        }))
                      }
                      disabled={busy}
                      placeholder="Approval or rejection rationale"
                      className="flex-1 rounded-xl border border-border bg-ivory px-3 py-2 text-xs text-ink outline-none focus:border-jade focus:bg-surface"
                    />
                    <div className="flex flex-wrap gap-2">
                      <Button
                        variant="primary"
                        size="sm"
                        leftIcon="check"
                        loading={busy}
                        onClick={() => void onApprovePlan(plan.plan_id, reasonValue)}
                      >
                        {busy ? 'Processing...' : 'Approve Plan'}
                      </Button>
                      <Button
                        variant="danger"
                        size="sm"
                        leftIcon="blocked"
                        disabled={busy}
                        onClick={() => void onRejectPlan(plan.plan_id, reasonValue)}
                      >
                        Reject
                      </Button>
                    </div>
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
};
