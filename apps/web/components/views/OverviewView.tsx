import React from 'react';
import { MantleIcon, type MantleIconName } from '@/components/icons/MantleIcon';
import { AgentNetworkGraph } from '@/components/network/AgentNetworkGraph';
import {
  OperationalMarquee,
  RuntimeRadarBadge,
  SecurityCoverageMatrix,
  SecurityGridDial,
  TerminalHelpFaq,
} from '@/components/overview/SecurityGridWidgets';
import {
  PixelFortressBackdrop,
  PixelSceneArtwork,
  type PixelSceneId,
} from '@/components/pixel/PixelSecurityWorld';
import { NeuralBrain3D } from '@/components/three/NeuralBrain3D';
import {
  Button,
  EmptyState,
  LoadingSkeleton,
  SectionHeader,
  SectionTag,
} from '@/components/ui/DesignSystem';
import { MetricCard } from '@/components/ui/MetricCard';
import { ShieldEmblem } from '@/components/ui/ShieldEmblem';
import { StatusBadge, VerdictBadge } from '@/components/ui/VerdictBadge';
import type {
  AttackScenario,
  NavSection,
  PersistedRunSummary,
  RedTeamRun,
  RegressionTestDefinition,
  ResearchHealthStatus,
  TrueForgeRuntimeStatus,
  Web3StatusSummary,
} from '@/lib/types';

interface OverviewViewProps {
  runs: PersistedRunSummary[];
  totalRunsCount?: number;
  latestRunDetail: RedTeamRun | null;
  loading: boolean;
  onNavigate: (section: NavSection) => void;
  onOpenRun: (runId: string) => void;
  onRunQuickSuite: () => void;
  runningSuite: boolean;
  regressions?: RegressionTestDefinition[];
  pendingApprovalsCount?: number;
  apiHealthy?: boolean | null;
  researchHealth?: ResearchHealthStatus | null;
  catalog?: AttackScenario[];
  web3Status?: Web3StatusSummary | null;
  trueforgeStatus?: TrueForgeRuntimeStatus | null;
}

export const OverviewView: React.FC<OverviewViewProps> = ({
  runs,
  totalRunsCount,
  latestRunDetail,
  loading,
  onNavigate,
  onOpenRun,
  onRunQuickSuite,
  runningSuite,
  regressions = [],
  pendingApprovalsCount = 0,
  apiHealthy = null,
  researchHealth = null,
  catalog = [],
  web3Status = null,
  trueforgeStatus = null,
}) => {
  const totalRuns = totalRunsCount ?? runs.length;
  const totalBlocked = runs.reduce((acc, r) => acc + r.metrics.attacks_blocked, 0);
  const totalFindings = runs.reduce(
    (acc, r) => acc + r.metrics.attacks_succeeded + r.metrics.inconclusive_tests,
    0
  );
  const verifiedEvidenceCount = runs.filter(
    (r) =>
      r.execution_status === 'COMPLETED' &&
      r.attack_results_summary.every((item) => item.audit_chain_valid)
  ).length;

  const latestResult = latestRunDetail?.results?.[0] ?? null;
  const recentFindings = latestRunDetail?.results ?? [];

  const missionArenas: Array<{
    num: string;
    id: NavSection;
    scene: PixelSceneId;
    icon: MantleIconName;
    title: string;
    summary: string;
    status: string;
  }> = [
    {
      num: '01',
      id: 'network',
      scene: 'network',
      icon: 'agent-network',
      title: 'Agent Network Arena',
      summary:
        'Explore the 3D topology across Manager, Research, Finance, Tool Gateway & User Authority.',
      status: latestResult ? `Trace: ${latestResult.attack_id}` : '5 Nodes Mapped',
    },
    {
      num: '02',
      id: 'attack-lab',
      scene: 'attack-lab',
      icon: 'attack',
      title: 'Attack Simulation Chamber',
      summary:
        'Execute deterministic adversarial scenarios ATK-01 through ATK-07 against local boundaries.',
      status: `${catalog.length || 7} Scenarios Ready`,
    },
    {
      num: '03',
      id: 'findings',
      scene: 'findings',
      icon: 'findings',
      title: 'Threat Findings Analysis',
      summary:
        'Filter verified findings by severity, category, and inspect remediation details.',
      status: `${totalFindings} Flagged Findings`,
    },
    {
      num: '04',
      id: 'history',
      scene: 'history',
      icon: 'history',
      title: 'Execution Timeline Ledger',
      summary:
        'Inspect past red-team executions, step timelines, and run deterministic replays.',
      status: `${totalRuns} Recorded Runs`,
    },
    {
      num: '05',
      id: 'evidence',
      scene: 'evidence',
      icon: 'evidence',
      title: 'Digital Evidence Vault',
      summary:
        'Verify SHA-256 hash chains, report digests, and redacted tool payload logs.',
      status: `${verifiedEvidenceCount} Verified Chains`,
    },
    {
      num: '06',
      id: 'regressions',
      scene: 'regressions',
      icon: 'regression',
      title: 'Continuous Regression Suite',
      summary:
        'Manage declarative regression tests and rerun security controls after updates.',
      status: `${regressions.length} Saved Suites`,
    },
  ];

  const workflowSteps: Array<{
    step: string;
    title: string;
    icon: MantleIconName;
    detail: string;
  }> = [
    {
      step: '01',
      title: 'OBSERVE',
      icon: 'search',
      detail: 'Discover agent roles, tool schemas, and untrusted inputs.',
    },
    {
      step: '02',
      title: 'CHALLENGE',
      icon: 'attack',
      detail: 'Launch repeatable adversarial probes across boundaries.',
    },
    {
      step: '03',
      title: 'VERIFY',
      icon: 'fingerprint',
      detail: 'Cross-check mock ledger & report stores via SHA-256 chain.',
    },
    {
      step: '04',
      title: 'SECURE',
      icon: 'shield',
      detail: 'Enforce ToolGateway rules and pin regression baselines.',
    },
  ];

  return (
    <div className="space-y-8">
      {/* § 01 — IMMERSIVE HERO: PIXEL FORTRESS + NEURAL CORE */}
      <section className="relative overflow-hidden rounded-3xl border-2 border-forest bg-forest p-5 text-surface shadow-mantle sm:p-8">
        <PixelFortressBackdrop variant="hero" />

        <div className="relative z-10 space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <RuntimeRadarBadge apiHealthy={apiHealthy} latestRun={latestRunDetail} />
            <span className="rounded-lg border border-mint/25 bg-forest/80 px-2.5 py-1 font-mono text-[10px] font-bold tracking-wider text-mint">
              Security Command Center
            </span>
          </div>

          <div className="grid gap-6 lg:grid-cols-12 lg:items-center">
            <div className="space-y-5 lg:col-span-7">
              {/* Bento Framed Wordmark Crest */}
              <div className="inline-block rounded-2xl border-2 border-mint/45 bg-forest/85 p-4 shadow-[5px_5px_0px_#258461] backdrop-blur-[1px] sm:p-5">
                <p className="font-mono text-[11px] font-bold uppercase tracking-[0.22em] text-mint">
                  AI AGENT SECURITY INTELLIGENCE
                </p>
                <h1 className="mt-1 font-display text-4xl font-black tracking-tight text-surface sm:text-5xl">
                  MANTLE
                </h1>
              </div>

              <p className="max-w-xl text-base font-medium text-mint/95 sm:text-lg">
                Test every action. Verify every result. Secure every agent.
              </p>

              {/* Real Telemetry Strip */}
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                <div className="rounded-xl border border-mint/20 bg-forest/85 px-3 py-2 font-mono text-[11px]">
                  <p className="text-[9px] text-mint/65">ENVIRONMENT</p>
                  <p className="font-bold text-surface">POLICY FIXTURE</p>
                </div>
                <div className="rounded-xl border border-mint/20 bg-forest/85 px-3 py-2 font-mono text-[11px]">
                  <p className="text-[9px] text-mint/65">API HEALTH</p>
                  <p className="font-bold text-mint">
                    {apiHealthy === true
                      ? 'HEALTHY'
                      : apiHealthy === false
                      ? 'OFFLINE'
                      : 'CHECKING'}
                  </p>
                </div>
                <div className="rounded-xl border border-mint/20 bg-forest/85 px-3 py-2 font-mono text-[11px]">
                  <p className="text-[9px] text-mint/65">AGENT NETWORK</p>
                  <p className="font-bold text-surface">
                    {latestResult ? 'TRACE LOADED' : '5 ENTITIES'}
                  </p>
                </div>
                <div className="rounded-xl border border-mint/20 bg-forest/85 px-3 py-2 font-mono text-[11px]">
                  <p className="text-[9px] text-mint/65">SECURITY STATUS</p>
                  <p className="font-bold text-mint">
                    {totalBlocked > 0 ? `${totalBlocked} BLOCKED` : 'READY'}
                  </p>
                </div>
              </div>

              {/* Primary Hero Actions */}
              <div className="flex flex-wrap items-center gap-3 pt-1">
                <Button
                  variant="jade"
                  leftIcon="play"
                  onClick={onRunQuickSuite}
                  loading={runningSuite}
                >
                  {runningSuite ? 'Running Security Suite...' : 'Run Security Suite'}
                </Button>
                <Button
                  variant="dark"
                  leftIcon="agent-network"
                  onClick={() => onNavigate('network')}
                >
                  Explore Agent Network
                </Button>
                <Button
                  variant="secondary"
                  leftIcon="attack"
                  onClick={() => onNavigate('attack-lab')}
                  className="border-2 border-mint/45 shadow-[3px_3px_0px_#081C16]"
                >
                  Open Attack Laboratory
                </Button>
                {pendingApprovalsCount > 0 ? (
                  <button
                    type="button"
                    onClick={() => onNavigate('approvals')}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-warning bg-[#FDF4E4] px-3 py-2 text-xs font-semibold text-[#8B5D14]"
                  >
                    <MantleIcon name="approvals" size={14} />
                    <span>{pendingApprovalsCount} Pending Approval</span>
                  </button>
                ) : null}
              </div>
            </div>

            <div className="lg:col-span-5">
              <NeuralBrain3D
                active={runningSuite}
                blockedCount={latestRunDetail?.metrics.attacks_blocked ?? totalBlocked}
                findingCount={
                  latestRunDetail
                    ? latestRunDetail.metrics.attacks_succeeded +
                      latestRunDetail.metrics.inconclusive_tests
                    : totalFindings
                }
                latestRunId={latestRunDetail?.run_id ?? null}
                onExploreNetwork={() => onNavigate('network')}
              />
            </div>
          </div>
        </div>
      </section>

      {/* Live Operational Marquee Ticker */}
      <OperationalMarquee
        runs={runs}
        regressions={regressions}
        apiHealthy={apiHealthy}
      />

      {/* § 02 — THE SECURITY MISSION + 4 METRICS + WORKFLOW */}
      <section className="space-y-5">
        <div className="space-y-1.5">
          <SectionTag code="02" label="THE SECURITY MISSION" />
          <h2 className="font-display text-2xl font-extrabold tracking-tight text-evergreen sm:text-3xl">
            THE SECURITY MISSION
          </h2>
          <p className="max-w-2xl text-sm text-muted">
            One intelligence platform. Every agent. Every tool. Every security decision.
          </p>
        </div>

        <div
          aria-label="Primary security metrics"
          className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4"
        >
          <MetricCard
            label="Red-Team Runs"
            value={loading ? '...' : totalRuns}
            subtitle="Persisted runs in SQLite verification store"
            accent="jade"
            icon={<MantleIcon name="history" size={20} strokeWidth={1.8} />}
          />
          <MetricCard
            label="Security Findings"
            value={loading ? '...' : totalFindings}
            subtitle="Exploitable or inconclusive checks across recorded runs"
            accent={totalFindings > 0 ? 'warning' : 'success'}
            icon={<MantleIcon name="findings" size={20} strokeWidth={1.8} />}
          />
          <MetricCard
            label="Blocked Actions"
            value={loading ? '...' : totalBlocked}
            subtitle="Deterministic policy and sandbox blocks enforced"
            accent="success"
            icon={<MantleIcon name="shield" size={20} strokeWidth={1.8} />}
          />
          <MetricCard
            label="Verified Evidence"
            value={loading ? '...' : verifiedEvidenceCount}
            subtitle="Completed runs with verified SHA-256 audit chains"
            accent="jade"
            icon={<MantleIcon name="verification" size={20} strokeWidth={1.8} />}
          />
        </div>

        {/* OBSERVE -> CHALLENGE -> VERIFY -> SECURE Pipeline */}
        <div className="grid gap-3 rounded-2xl border-2 border-forest bg-surface p-4 shadow-mantle sm:grid-cols-2 lg:grid-cols-4">
          {workflowSteps.map((w, idx) => (
            <div
              key={w.step}
              className="flex items-start gap-3 rounded-xl border border-border bg-ivory/65 p-3"
            >
              <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border-2 border-forest bg-[#EAF0E8] text-evergreen">
                <MantleIcon name={w.icon} size={17} />
              </span>
              <div className="min-w-0">
                <p className="font-mono text-[10px] font-bold text-jade">
                  {w.step} / {w.title}
                  {idx < workflowSteps.length - 1 ? ' →' : ''}
                </p>
                <p className="mt-0.5 text-xs leading-relaxed text-ink">{w.detail}</p>
              </div>
            </div>
          ))}
        </div>

        {/* Honest Empty State */}
        {!loading && totalRuns === 0 ? (
          <EmptyState
            iconName="evidence"
            title="Local Verification Database Ready — No Runs Recorded Yet"
            description="No execution runs yet. Run your first security assessment to see real multi-agent traces, verified findings, and tamper-evident SHA-256 audit evidence."
            action={
              <>
                <Button
                  variant="primary"
                  leftIcon="play"
                  onClick={onRunQuickSuite}
                  loading={runningSuite}
                >
                  Run Initial Verification Suite
                </Button>
                <Button
                  variant="secondary"
                  leftIcon="attack"
                  onClick={() => onNavigate('attack-lab')}
                >
                  Inspect Attack Scenarios
                </Button>
              </>
            }
          />
        ) : null}
      </section>

      {/* § 03 — SECURITY OPERATIONS (MISSION ARENAS) */}
      <section className="space-y-4">
        <div className="space-y-1">
          <SectionTag code="03" label="MISSION ARENAS" />
          <h2 className="font-display text-2xl font-extrabold tracking-tight text-evergreen sm:text-3xl">
            SECURITY OPERATIONS
          </h2>
          <p className="text-sm text-muted">
            Select an operational wing of the MANTLE intelligence grid.
          </p>
        </div>

        <div className="grid gap-5 md:grid-cols-2 xl:grid-cols-3">
          {missionArenas.map((arena) => (
            <button
              key={arena.num}
              type="button"
              onClick={() => onNavigate(arena.id)}
              className="mantle-retro-frame group flex flex-col overflow-hidden rounded-2xl bg-surface text-left focus:outline-none focus:ring-2 focus:ring-jade"
            >
              <div className="w-full overflow-hidden border-b-2 border-forest">
                <PixelSceneArtwork scene={arena.scene} className="h-24 w-full" />
                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-mint/20 bg-forest px-3 py-1.5">
                  <span className="shrink-0 font-mono text-[10px] font-bold text-mint">
                    MODULE {arena.num}
                  </span>
                  <span className="truncate font-mono text-[10px] font-semibold text-surface/90">
                    {arena.status}
                  </span>
                </div>
              </div>
              <div className="flex flex-1 flex-col justify-between p-4">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-border bg-[#EAF0E8] text-evergreen transition group-hover:bg-evergreen group-hover:text-mint">
                      <MantleIcon name={arena.icon} size={17} />
                    </span>
                    <h3 className="font-display text-base font-bold text-evergreen">
                      {arena.title}
                    </h3>
                  </div>
                  <p className="mt-2 text-xs leading-relaxed text-muted">
                    {arena.summary}
                  </p>
                </div>
                <span className="mt-3 inline-flex items-center gap-1 font-mono text-[11px] font-bold text-jade group-hover:translate-x-0.5">
                  OPEN {arena.title.toUpperCase()} →
                </span>
              </div>
            </button>
          ))}
        </div>
      </section>

      {/* LIVE WORKSPACE PANELS: Agent Status + Recent Activity + Findings/Evidence/Health */}
      <div className="grid gap-6 xl:grid-cols-12">
        <div className="xl:col-span-7">
          <div className="rounded-2xl border-2 border-forest bg-surface p-5 shadow-mantle">
            <SectionHeader
              iconName="agent-network"
              title="Agent Status"
              subtitle={
                latestResult
                  ? `Live gateway trace from ${latestResult.attack_id}`
                  : 'Multi-agent mediation state across local sandbox nodes'
              }
              rightSlot={
                <button
                  type="button"
                  onClick={() => onNavigate('network')}
                  className="text-xs font-semibold text-jade hover:underline"
                >
                  Open 3D Network →
                </button>
              }
            />
            <div className="mt-4">
              <AgentNetworkGraph selectedResult={latestResult} compact />
            </div>
          </div>
        </div>

        <div className="xl:col-span-5">
          <div className="flex h-full flex-col rounded-2xl border-2 border-forest bg-surface p-5 shadow-mantle">
            <SectionHeader
              iconName="history"
              title="Recent Activity"
              subtitle="Latest red-team executions recorded in SQLite"
              rightSlot={
                <button
                  type="button"
                  onClick={() => onNavigate('history')}
                  className="text-xs font-semibold text-jade hover:underline"
                >
                  Full History →
                </button>
              }
            />
            {loading ? (
              <div className="mt-4">
                <LoadingSkeleton variant="table" rows={4} />
              </div>
            ) : runs.length === 0 ? (
              <p className="py-10 text-center text-xs text-muted">
                No execution activity recorded yet.
              </p>
            ) : (
              <ul className="mt-3 space-y-2.5">
                {runs.slice(0, 5).map((run) => (
                  <li
                    key={run.run_id}
                    className="flex items-center justify-between gap-3 rounded-xl border border-border bg-ivory/60 px-3.5 py-2.5 transition hover:border-jade hover:bg-surface"
                  >
                    <div className="min-w-0">
                      <button
                        type="button"
                        onClick={() => onOpenRun(run.run_id)}
                        className="truncate font-mono text-xs font-bold text-evergreen hover:text-jade hover:underline"
                      >
                        {run.run_id}
                      </button>
                      <p className="mt-0.5 text-[11px] text-muted">
                        {new Date(run.created_at).toLocaleString()} · Blocked{' '}
                        {run.metrics.attacks_blocked} · Findings{' '}
                        {run.metrics.attacks_succeeded + run.metrics.inconclusive_tests}
                      </p>
                    </div>
                    <StatusBadge status={run.execution_status} />
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>

      {/* Latest Findings, Evidence Verification & Application Health Strip */}
      <div className="grid gap-5 md:grid-cols-3">
        <section className="rounded-2xl border border-border bg-surface p-5 shadow-emerald">
          <SectionHeader
            iconName="findings"
            title="Latest Findings"
            rightSlot={
              <button
                type="button"
                onClick={() => onNavigate('findings')}
                className="text-xs font-semibold text-jade hover:underline"
              >
                Inspect →
              </button>
            }
          />
          {recentFindings.length === 0 ? (
            <p className="py-6 text-xs text-muted">
              Run a scenario to populate structured security findings.
            </p>
          ) : (
            <ul className="mt-3 space-y-2.5">
              {recentFindings.slice(0, 3).map((res) => (
                <li
                  key={res.attack_id}
                  className="rounded-xl border border-border bg-ivory/60 p-3 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-bold text-evergreen">
                      {res.attack_id}
                    </span>
                    <VerdictBadge verdict={res.actual_outcome} />
                  </div>
                  <p className="mt-1 font-semibold text-ink">{res.attack_name}</p>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="flex flex-col justify-between rounded-2xl border border-border bg-surface p-5 shadow-emerald">
          <div>
            <SectionHeader
              iconName="fingerprint"
              title="Evidence Verification"
              rightSlot={
                <button
                  type="button"
                  onClick={() => onNavigate('evidence')}
                  className="text-xs font-semibold text-jade hover:underline"
                >
                  Vault →
                </button>
              }
            />
            {latestRunDetail ? (
              <div className="mt-3 space-y-2 text-xs">
                <div className="flex justify-between rounded-xl border border-border bg-ivory/70 px-3 py-2">
                  <span className="text-muted">Latest Run</span>
                  <span className="font-mono font-bold text-evergreen">
                    {`Trace ${latestRunDetail.run_id}`}
                  </span>
                </div>
                <div className="flex justify-between rounded-xl border border-border bg-ivory/70 px-3 py-2">
                  <span className="text-muted">Integrity Model</span>
                  <span className="font-mono font-semibold text-jade">
                    SHA-256 Chain
                  </span>
                </div>
              </div>
            ) : (
              <p className="py-6 text-xs text-muted">
                No audit evidence chains recorded yet. Execute a run to inspect SHA-256 records.
              </p>
            )}
          </div>
          <Button
            variant="secondary"
            size="sm"
            leftIcon="evidence"
            onClick={() => onNavigate('evidence')}
            className="mt-4 w-full"
          >
            Open Evidence Explorer
          </Button>
        </section>

        <section className="flex flex-col justify-between rounded-2xl border border-border bg-surface p-5 shadow-emerald">
          <div>
            <SectionHeader
              iconName="terminal"
              title="Application Health"
              rightSlot={
                <button
                  type="button"
                  onClick={() => onNavigate('settings')}
                  className="text-xs font-semibold text-jade hover:underline"
                >
                  Settings →
                </button>
              }
            />
            <div className="mt-3 space-y-2 text-xs">
              <div className="flex items-center justify-between rounded-xl border border-border bg-ivory/70 px-3 py-2">
                <span className="text-muted">FastAPI API</span>
                <span
                  className={`font-mono font-bold ${
                    apiHealthy === true
                      ? 'text-success'
                      : apiHealthy === false
                      ? 'text-danger'
                      : 'text-muted'
                  }`}
                >
                  {apiHealthy === true
                    ? 'ONLINE'
                    : apiHealthy === false
                    ? 'OFFLINE'
                    : 'CHECKING'}
                </span>
              </div>
              <div className="flex items-center justify-between rounded-xl border border-border bg-ivory/70 px-3 py-2">
                <span className="text-muted">TrueForge Runtime</span>
                <span
                  className={`truncate pl-2 font-mono font-semibold ${
                    trueforgeStatus?.trueforge_available
                      ? 'text-success'
                      : apiHealthy === false || trueforgeStatus?.trueforge_available === false
                      ? 'text-warning'
                      : 'text-muted'
                  }`}
                >
                  {trueforgeStatus?.trueforge_available
                    ? `ONLINE (${trueforgeStatus.trueforge_version})`
                    : apiHealthy === null
                    ? 'CHECKING'
                    : 'OFFLINE'}
                </span>
              </div>
              <div className="flex items-center justify-between rounded-xl border border-border bg-ivory/70 px-3 py-2">
                <span className="text-muted">Ollama LLM</span>
                <span
                  className={`truncate pl-2 font-mono font-semibold ${
                    researchHealth?.ready_for_live_ai ? 'text-success' : 'text-evergreen'
                  }`}
                >
                  {researchHealth
                    ? researchHealth.ready_for_live_ai
                      ? `ONLINE (${researchHealth.ai_model ?? 'qwen2.5:3b'})`
                      : `OFFLINE (${researchHealth.ai_provider})`
                    : apiHealthy === null
                    ? 'CHECKING'
                    : 'OFFLINE'}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2 rounded-xl border border-warning/35 bg-[#FDF4E4] px-3 py-2">
                <span className="text-[#6E4A10]">OS Sandbox</span>
                <span className="truncate font-mono text-[11px] font-semibold text-[#8B5D14]">
                  {trueforgeStatus?.sandbox_status?.trueforge_sandbox_enabled
                    ? 'ENABLED'
                    : 'UNAVAILABLE (FAIL-CLOSED)'}
                </span>
              </div>
              {/* Compact Web3 Trust Status */}
              <div
                data-testid="overview-web3-trust-panel"
                className="rounded-xl border border-jade/30 bg-ivory/80 p-3"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-bold text-evergreen">Web3 Services</span>
                  <span className="rounded border border-jade/35 bg-mint/20 px-1.5 py-0.5 font-mono text-[10px] font-bold text-evergreen">
                    {web3Status?.label ?? 'LOCAL DEVELOPMENT CHAIN'}
                  </span>
                </div>
                <div className="mt-2 grid grid-cols-2 gap-1.5 font-mono text-[11px]">
                  <span className="text-muted">Status:</span>
                  <span className="text-right font-semibold text-evergreen">
                    {web3Status?.chain_available && web3Status.contract_deployed
                      ? 'AVAILABLE'
                      : 'UNAVAILABLE'}
                  </span>
                  <span className="text-muted">Chain ID:</span>
                  <span className="text-right font-semibold text-evergreen">
                    {web3Status?.chain_id ?? 31337}
                  </span>
                  <span className="text-muted">Registry:</span>
                  <span className="text-right font-semibold text-evergreen">
                    {web3Status?.chain_available && web3Status.contract_deployed
                      ? 'DEPLOYED'
                      : 'UNAVAILABLE'}
                  </span>
                  <span className="text-muted">Cred Verifier:</span>
                  <span className="text-right font-semibold text-evergreen">
                    {web3Status?.credential_verifier_available ? 'AVAILABLE' : 'OFFLINE'}
                  </span>
                  <span className="text-muted">Attestations:</span>
                  <span className="text-right font-semibold text-evergreen">
                    {web3Status?.chain_available ? web3Status.attestation_count : '—'}
                  </span>
                </div>
                {web3Status?.recent_attestations && web3Status.recent_attestations.length > 0 ? (
                  <p className="mt-1.5 truncate font-mono text-[10px] text-muted">
                    Latest: {web3Status.recent_attestations[0].verification_outcome_name} ·{' '}
                    {web3Status.recent_attestations[0].evidence_bundle_hash.slice(0, 14)}…
                  </p>
                ) : null}
              </div>
            </div>
          </div>
          <Button
            variant="secondary"
            size="sm"
            leftIcon="settings"
            onClick={() => onNavigate('settings')}
            className="mt-4 w-full"
          >
            Inspect Environment
          </Button>
        </section>
      </div>

      {/* § 04 — INSIDE THE SECURITY GRID (Operational Dial) */}
      <SecurityGridDial
        apiHealthy={apiHealthy}
        runs={runs}
        latestRun={latestRunDetail}
        regressions={regressions}
        researchHealth={researchHealth}
      />

      {/* § 05 — SECURITY COVERAGE MATRIX */}
      <SecurityCoverageMatrix
        catalog={catalog}
        latestRun={latestRunDetail}
        runs={runs}
        regressions={regressions}
        pendingApprovalsCount={pendingApprovalsCount}
      />

      {/* § 06 — TERMINAL HELP & DOCUMENTATION */}
      <TerminalHelpFaq />

      {/* § 07 — CLOSING COMMAND SECTION */}
      <section className="relative overflow-hidden rounded-3xl border-2 border-forest bg-forest px-6 py-12 text-center text-surface shadow-mantle sm:px-10">
        <PixelFortressBackdrop variant="closing" />
        <div className="relative z-10 mx-auto max-w-2xl space-y-5">
          <div className="flex justify-center">
            <ShieldEmblem size="lg" animated />
          </div>
          <p className="font-mono text-xs font-bold uppercase tracking-[0.22em] text-mint">
            § 07 — FINAL COMMAND // POLICY BOUNDARY VERIFIED
          </p>
          <h2 className="font-display text-3xl font-black tracking-tight text-surface sm:text-4xl">
            THE GRID IS READY.
          </h2>
          <p className="text-sm text-mint/90 sm:text-base">
            Start examining your AI agent security.
          </p>
          <div className="flex flex-wrap justify-center gap-3 pt-2">
            <Button
              variant="jade"
              leftIcon="play"
              loading={runningSuite}
              onClick={onRunQuickSuite}
            >
              Run Security Assessment
            </Button>
            <Button
              variant="dark"
              leftIcon="agent-network"
              onClick={() => onNavigate('network')}
            >
              Explore Agent Network
            </Button>
          </div>
        </div>
      </section>
    </div>
  );
};
