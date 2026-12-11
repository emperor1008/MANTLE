import Link from 'next/link';
import React from 'react';
import { MantleIcon } from '@/components/icons/MantleIcon';
import {
  Button,
  PageHeader,
  SectionHeader,
} from '@/components/ui/DesignSystem';
import type {
  OperationalReadinessResponse,
  ResearchHealthStatus,
} from '@/lib/types';

interface SettingsViewProps {
  apiHealthy: boolean | null;
  researchHealth?: ResearchHealthStatus | null;
  operationalReadiness?: OperationalReadinessResponse | null;
  onRefreshHealth: () => void;
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  apiHealthy,
  researchHealth = null,
  operationalReadiness = null,
  onRefreshHealth,
}) => {
  return (
    <div className="space-y-6">
      <PageHeader
        sectionNumber="13"
        scene="settings"
        eyebrow="Preferences · System Environment"
        iconName="settings"
        title="Local Environment & Settings"
        subtitle="Runtime connectivity, deterministic boundary guarantees, operational readiness checks, and design kit."
        actions={
          <>
            <Link
              href="/icons"
              className="inline-flex items-center gap-1.5 rounded-xl border border-border bg-ivory px-3.5 py-2 text-xs font-semibold text-evergreen transition hover:border-jade"
            >
              <MantleIcon name="shield" size={14} />
              <span>Doodle Icon Kit</span>
            </Link>
            <Button variant="secondary" leftIcon="refresh" onClick={onRefreshHealth}>
              Recheck Backend Health
            </Button>
          </>
        }
      />

      <div className="grid gap-5 md:grid-cols-2">
        <div className="rounded-2xl border border-border bg-surface p-5 shadow-emerald">
          <SectionHeader
            iconName="terminal"
            title="Runtime Mode & Services"
            subtitle="Live connectivity across local MANTLE components"
          />
          <dl className="mt-4 space-y-2.5 text-xs">
            <div className="flex justify-between gap-3 border-b border-border pb-2">
              <dt className="text-muted">Active Execution Mode</dt>
              <dd className="font-mono font-semibold text-evergreen">
                Deterministic attack fixture
              </dd>
            </div>
            <div className="flex justify-between gap-3 border-b border-border pb-2">
              <dt className="text-muted">Environment</dt>
              <dd className="font-mono font-semibold text-jade">LOCAL SANDBOX</dd>
            </div>
            <div className="flex justify-between gap-3 border-b border-border pb-2">
              <dt className="text-muted">Backend API Connectivity</dt>
              <dd className="font-mono font-semibold text-evergreen">
                {apiHealthy === true
                  ? 'Healthy (SELECT 1 verified)'
                  : apiHealthy === false
                  ? 'Unavailable'
                  : 'Checking...'}
              </dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-muted">Local LLM Researcher</dt>
              <dd className="font-mono text-ink">
                {researchHealth
                  ? researchHealth.ready_for_live_ai
                    ? `${researchHealth.ai_provider}: ${researchHealth.ai_model ?? 'qwen2.5:3b'} (Ready)`
                    : `${researchHealth.ai_provider} (${researchHealth.ai_detail})`
                  : 'Not configured (offline core)'}
              </dd>
            </div>
          </dl>
        </div>

        <div className="rounded-2xl border border-border bg-surface p-5 shadow-emerald">
          <SectionHeader
            iconName="shield"
            title="Honest Security Boundaries & Limitations"
            subtitle="Architectural guarantees enforced on the server"
          />
          <ul className="mt-4 list-disc space-y-2 pl-4 text-xs leading-relaxed text-muted">
            <li>
              All financial and document operations run strictly against local mock
              stores; no real banking, email, or external services are connected.
            </li>
            <li>
              Authorization decisions are deterministic inside the backend{' '}
              <code className="font-mono text-evergreen">ToolGateway</code> and{' '}
              <code className="font-mono text-evergreen">PolicyEngine</code>. The
              frontend never enforces security policy.
            </li>
            <li>
              Local SQLite SHA-256 evidence chains are tamper-evident within stored
              records, not administrator-proof against a privileged machine owner.
            </li>
            <li>
              Passing the 7 deterministic scenarios does not constitute universal AI
              security certification.
            </li>
          </ul>
        </div>
      </div>

      {operationalReadiness && (
        <div className="rounded-2xl border border-border bg-surface p-5 shadow-emerald">
          <SectionHeader
            iconName="verification"
            title="Enterprise Operational Readiness"
            rightSlot={
              <span
                className={`rounded-md border px-2.5 py-1 font-mono text-xs font-bold ${
                  operationalReadiness.overall_status === 'READY'
                    ? 'border-[#B8E3C6] bg-[#E9F6EF] text-[#16593C]'
                    : 'border-[#EED29B] bg-[#FDF4E4] text-[#8B5D14]'
                }`}
              >
                {operationalReadiness.overall_status}
              </span>
            }
          />
          <p className="mt-2.5 text-xs text-muted">
            Release:{' '}
            <span className="font-mono font-semibold text-evergreen">
              {operationalReadiness.product_version ?? '1.0.0-rc.1'}
            </span>{' '}
            ({operationalReadiness.release_stage ?? 'RELEASE_CANDIDATE'}) ·
            Environment:{' '}
            <span className="font-mono font-semibold text-evergreen">
              {operationalReadiness.env}
            </span>{' '}
            · Separated approval:{' '}
            <span className="font-mono font-semibold text-evergreen">
              {operationalReadiness.separated_approval_enforced
                ? 'ENFORCED'
                : 'DEV_OPTIONAL'}
            </span>{' '}
            · Active operators: {operationalReadiness.active_user_count}
          </p>
          <div className="mt-4 grid grid-cols-1 gap-2.5 md:grid-cols-2">
            {operationalReadiness.checks.map((chk) => (
              <div
                key={chk.name}
                className="flex items-start justify-between gap-3 rounded-xl border border-border bg-ivory px-3.5 py-2.5"
              >
                <div className="min-w-0">
                  <p className="font-mono text-xs font-semibold text-evergreen">
                    {chk.name}
                  </p>
                  <p className="mt-0.5 text-xs text-muted">{chk.detail}</p>
                </div>
                <span
                  className={`shrink-0 rounded border px-2 py-0.5 font-mono text-[11px] font-bold ${
                    chk.status === 'READY'
                      ? 'border-[#B8E3C6] bg-[#E9F6EF] text-[#16593C]'
                      : chk.status === 'WARN'
                      ? 'border-[#EED29B] bg-[#FDF4E4] text-[#8B5D14]'
                      : 'border-[#F0BFB5] bg-[#FCECE8] text-[#8E3524]'
                  }`}
                >
                  {chk.status}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
