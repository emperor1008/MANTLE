import React, { useMemo, useState } from 'react';
import { MantleIcon, type MantleIconName } from '@/components/icons/MantleIcon';
import { PixelSceneArtwork } from '@/components/pixel/PixelSecurityWorld';
import { SectionTag } from '@/components/ui/DesignSystem';
import type {
  AttackScenario,
  PersistedRunSummary,
  RedTeamRun,
  RegressionTestDefinition,
  ResearchHealthStatus,
} from '@/lib/types';

/* 1. Live Technical Radar Badge */
export const RuntimeRadarBadge: React.FC<{
  apiHealthy: boolean | null;
  latestRun: RedTeamRun | null;
}> = ({ apiHealthy, latestRun }) => {
  const healthy = apiHealthy === true;
  const offline = apiHealthy === false;
  return (
    <div className="inline-flex flex-wrap items-center gap-2.5 rounded-xl border-2 border-mint/35 bg-forest/90 px-3 py-1.5 font-mono text-[11px] text-mint shadow-[3px_3px_0px_#258461]">
      {/* Decorative rotating radar aperture paired with real backend health dot */}
      <span
        className="relative flex h-5 w-5 items-center justify-center rounded-full border border-mint/45 bg-evergreen"
        title="Decorative radar scan paired with live API status dot"
      >
        <span
          className="mantle-radar-sweep absolute inset-0.5 rounded-full"
          style={{
            background:
              'conic-gradient(from 0deg, rgba(184,227,198,0.45) 0deg, transparent 70deg, transparent 360deg)',
          }}
        />
        <span
          className={`relative h-2 w-2 rounded-full ${
            healthy
              ? 'bg-mint mantle-status-pulse'
              : offline
              ? 'bg-danger'
              : 'bg-warning'
          }`}
        />
      </span>
      <span className="font-bold tracking-wider text-surface">
        RUNTIME RADAR:
      </span>
      <span>LOCAL SANDBOX</span>
      <span className="text-mint/45">•</span>
      <span className={healthy ? 'text-mint' : offline ? 'text-[#F6B2A4]' : 'text-warning'}>
        {healthy ? 'API HEALTHY' : offline ? 'API OFFLINE' : 'CHECKING API'}
      </span>
      {latestRun ? (
        <>
          <span className="text-mint/45">•</span>
          <span>LATEST {latestRun.run_id}</span>
        </>
      ) : null}
    </div>
  );
};

/* 2. Horizontal Operational Marquee Ticker */
export const OperationalMarquee: React.FC<{
  runs: PersistedRunSummary[];
  regressions: RegressionTestDefinition[];
  apiHealthy: boolean | null;
}> = ({ runs, regressions, apiHealthy }) => {
  const tickerItems = useMemo(() => {
    const items: string[] = [];
    if (apiHealthy === true) {
      items.push('SYSTEM HEALTH: FASTAPI BACKEND VERIFIED');
    } else if (apiHealthy === false) {
      items.push('SYSTEM HEALTH: BACKEND UNAVAILABLE');
    }
    if (runs.length === 0) {
      items.push('MANTLE LOCAL SANDBOX READY');
      items.push('NO SECURITY EXECUTIONS RECORDED YET');
      items.push('OPEN ATTACK LABORATORY TO VERIFY AGENT CONTROLS');
      return items;
    }

    const latest = runs[0];
    items.push(`LATEST RUN ${latest.run_id} · ${latest.execution_status}`);
    items.push(`BLOCKED ACTIONS RECORDED: ${latest.metrics.attacks_blocked}`);
    if (latest.metrics.attacks_succeeded > 0) {
      items.push(`FINDINGS FLAGGED: ${latest.metrics.attacks_succeeded}`);
    }
    if (
      latest.attack_results_summary.length > 0 &&
      latest.attack_results_summary.every((a) => a.audit_chain_valid)
    ) {
      items.push('SHA-256 EVIDENCE CHAIN VERIFIED');
    }
    if (regressions.length > 0) {
      items.push(`REGRESSION SUITES TRACKED: ${regressions.length}`);
    }
    return items;
  }, [apiHealthy, regressions.length, runs]);

  const combined = [...tickerItems, ...tickerItems];

  return (
    <div
      aria-label="Live operational ticker"
      className="mantle-marquee-wrap overflow-hidden border-y-2 border-forest bg-forest py-2.5 text-mint"
    >
      <div className="mantle-marquee-track font-mono text-[11px] font-bold uppercase tracking-[0.16em]">
        {combined.map((text, idx) => (
          <span key={`${text}-${idx}`} className="inline-flex items-center gap-4 pr-6">
            <span>{text}</span>
            <span className="text-jade" aria-hidden="true">
              ◆
            </span>
          </span>
        ))}
      </div>
    </div>
  );
};

/* 3. Inside The Security Grid — Interactive Circular Operational Dial */
export const SecurityGridDial: React.FC<{
  apiHealthy: boolean | null;
  runs: PersistedRunSummary[];
  latestRun: RedTeamRun | null;
  regressions: RegressionTestDefinition[];
  researchHealth: ResearchHealthStatus | null;
}> = ({ apiHealthy, runs, latestRun, regressions, researchHealth }) => {
  const [phaseIdx, setPhaseIdx] = useState(0);

  const totalBlocked = runs.reduce((acc, r) => acc + r.metrics.attacks_blocked, 0);
  const verifiedRuns = runs.filter(
    (r) =>
      r.execution_status === 'COMPLETED' &&
      r.attack_results_summary.every((x) => x.audit_chain_valid)
  ).length;
  const passingRegressions = regressions.filter(
    (r) => r.last_verdict !== null && !r.regression_detected
  ).length;

  const phases: Array<{
    code: string;
    title: string;
    icon: MantleIconName;
    angle: number;
    metricValue: string;
    statusLabel: string;
    summary: string;
    detailRows: Array<[string, string]>;
  }> = [
    {
      code: 'PHASE 01',
      title: 'AGENT READINESS',
      icon: 'agent-network',
      angle: 65,
      metricValue: apiHealthy === true ? '5 / 5' : 'STANDBY',
      statusLabel: apiHealthy === true ? 'SANDBOX AGENTS ONLINE' : 'WAITING FOR API',
      summary:
        'Manager, Research, Finance, ToolGateway & User Authority operate behind isolated local tool mediation.',
      detailRows: [
        ['API Status', apiHealthy === true ? 'Healthy' : apiHealthy === false ? 'Offline' : 'Checking'],
        ['Local LLM', researchHealth?.ready_for_live_ai ? researchHealth.ai_model ?? 'qwen2.5:3b' : 'Offline Fallback Ready'],
        ['Gateway Mode', 'Deterministic Policy Enforcement'],
      ],
    },
    {
      code: 'PHASE 02',
      title: 'EXECUTION ACTIVITY',
      icon: 'attack',
      angle: 145,
      metricValue: `${runs.length}`,
      statusLabel: latestRun ? `LATEST: ${latestRun.run_id}` : 'NO RUNS YET',
      summary:
        'Tracks persisted attack suites and single-scenario evaluations stored in local SQLite.',
      detailRows: [
        ['Persisted Runs', String(runs.length)],
        ['Latest Status', latestRun ? latestRun.status : 'IDLE'],
        ['Latest Attacks', latestRun ? String(latestRun.results.length) : '0'],
      ],
    },
    {
      code: 'PHASE 03',
      title: 'VERIFICATION PROGRESS',
      icon: 'fingerprint',
      angle: 235,
      metricValue: `${verifiedRuns}`,
      statusLabel: verifiedRuns > 0 ? 'SHA-256 CHAINS VERIFIED' : 'AWAITING EVIDENCE',
      summary:
        'Tamper-evident hash chains and independent ledger/report verification inspect every recorded side effect.',
      detailRows: [
        ['Verified Runs', String(verifiedRuns)],
        ['Integrity Check', verifiedRuns > 0 ? 'Audit Chain Valid' : 'Pending Execution'],
        ['Storage', 'Local SQLite Audit Ledger'],
      ],
    },
    {
      code: 'PHASE 04',
      title: 'CONTROL STATUS',
      icon: 'shield',
      angle: 320,
      metricValue: `${totalBlocked}`,
      statusLabel: `${passingRegressions} PASSING REGRESSIONS`,
      summary:
        'Summarizes deterministic policy blocks recorded against unauthorized payments and privilege escalations.',
      detailRows: [
        ['Blocked Actions', String(totalBlocked)],
        ['Saved Regressions', String(regressions.length)],
        ['Passing Checks', String(passingRegressions)],
      ],
    },
  ];

  const activePhase = phases[phaseIdx];
  const dialDashOffset = 283 - (283 * activePhase.angle) / 360;

  return (
    <section className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-1">
          <SectionTag code="04" label="INSIDE THE SECURITY GRID" />
          <h2 className="font-display text-2xl font-extrabold tracking-tight text-evergreen sm:text-3xl">
            Operational State Dial
          </h2>
        </div>
        <button
          type="button"
          onClick={() => setPhaseIdx((prev) => (prev + 1) % phases.length)}
          className="inline-flex items-center gap-1.5 rounded-xl border-2 border-forest bg-surface px-3.5 py-2 font-mono text-xs font-bold text-evergreen shadow-[3px_3px_0px_#0D2B23] transition hover:bg-mint/35"
        >
          <span>NEXT PHASE</span>
          <MantleIcon name="chevron-right" size={14} />
        </button>
      </div>

      <div className="overflow-hidden rounded-2xl border-2 border-forest bg-surface p-5 shadow-mantle sm:p-6">
        <div className="grid gap-6 lg:grid-cols-12 lg:items-center">
          {/* Circular Animated Dial + Layered Grid Window */}
          <div className="relative overflow-hidden rounded-2xl border-2 border-forest bg-forest p-6 text-surface lg:col-span-5">
            <div className="pointer-events-none absolute inset-0 opacity-35">
              <PixelSceneArtwork scene="network" className="h-full w-full object-cover" />
            </div>
            <div className="relative z-10 flex flex-col items-center text-center">
              <div className="relative flex h-44 w-44 items-center justify-center">
                <svg viewBox="0 0 100 100" className="h-full w-full -rotate-90">
                  <circle
                    cx="50"
                    cy="50"
                    r="45"
                    fill="none"
                    stroke="rgba(184, 227, 198, 0.16)"
                    strokeWidth="6"
                  />
                  <circle
                    cx="50"
                    cy="50"
                    r="45"
                    fill="none"
                    stroke="#B8E3C6"
                    strokeWidth="6"
                    strokeLinecap="round"
                    strokeDasharray="283"
                    strokeDashoffset={dialDashOffset}
                    style={{ transition: 'stroke-dashoffset 400ms ease' }}
                  />
                </svg>
                <div className="absolute inset-4 flex flex-col items-center justify-center rounded-full border border-mint/25 bg-forest/90 p-3">
                  <MantleIcon name={activePhase.icon} size={22} className="text-mint" />
                  <p className="mt-1 font-mono text-xl font-extrabold text-surface">
                    {activePhase.metricValue}
                  </p>
                  <p className="font-mono text-[9px] uppercase tracking-wider text-mint/80">
                    {activePhase.code}
                  </p>
                </div>
              </div>
              <p className="mt-3 font-mono text-xs font-bold tracking-wider text-mint">
                {activePhase.statusLabel}
              </p>
            </div>
          </div>

          {/* 2x2 Phase Cards + Live Snapshot Readout */}
          <div className="space-y-4 lg:col-span-7">
            <div className="grid gap-3 sm:grid-cols-2">
              {phases.map((p, idx) => {
                const selected = idx === phaseIdx;
                return (
                  <button
                    key={p.code}
                    type="button"
                    onClick={() => setPhaseIdx(idx)}
                    aria-pressed={selected}
                    className={`rounded-xl border-2 p-3.5 text-left transition ${
                      selected
                        ? 'border-forest bg-forest text-surface shadow-[4px_4px_0px_#258461]'
                        : 'border-border bg-ivory/75 text-evergreen hover:border-jade hover:bg-surface'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <MantleIcon
                        name={p.icon}
                        size={17}
                        className={selected ? 'text-mint' : 'text-jade'}
                      />
                      <span
                        className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                          selected
                            ? 'bg-evergreen text-mint'
                            : 'border border-border bg-surface text-muted'
                        }`}
                      >
                        {p.code}
                      </span>
                    </div>
                    <p className="mt-2 font-mono text-xs font-bold">{p.title}</p>
                    <p
                      className={`mt-0.5 font-mono text-[11px] ${
                        selected ? 'text-mint/85' : 'text-muted'
                      }`}
                    >
                      {p.statusLabel}
                    </p>
                  </button>
                );
              })}
            </div>

            <div className="rounded-xl border-2 border-forest bg-ivory/75 p-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-2">
                <span className="font-mono font-bold text-evergreen">
                  REAL TELEMETRY SNAPSHOT // {activePhase.title}
                </span>
                <span className="rounded bg-evergreen px-2 py-0.5 font-mono text-[10px] font-bold text-mint">
                  LIVE STATE
                </span>
              </div>
              <p className="mt-2 leading-relaxed text-ink">{activePhase.summary}</p>
              <dl className="mt-3 grid gap-2 sm:grid-cols-3">
                {activePhase.detailRows.map(([k, v]) => (
                  <div
                    key={k}
                    className="rounded-lg border border-border bg-surface px-2.5 py-2"
                  >
                    <dt className="font-mono text-[10px] uppercase text-muted">{k}</dt>
                    <dd className="mt-0.5 truncate font-mono font-semibold text-evergreen">
                      {v}
                    </dd>
                  </div>
                ))}
              </dl>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};

/* 4. Security Coverage Matrix — Expandable Category Evaluation */
export const SecurityCoverageMatrix: React.FC<{
  catalog: AttackScenario[];
  latestRun: RedTeamRun | null;
  runs: PersistedRunSummary[];
  regressions: RegressionTestDefinition[];
  pendingApprovalsCount: number;
}> = ({ catalog, latestRun, runs, regressions, pendingApprovalsCount }) => {
  const [selectedIdx, setSelectedIdx] = useState(0);

  const domains = useMemo(() => {
    const findResults = (ids: string[]) =>
      latestRun?.results.filter((r) => ids.includes(r.attack_id)) ?? [];

    return [
      {
        id: 'policy',
        shortLabel: 'POLICY',
        title: 'Policy Enforcement',
        icon: 'shield' as MantleIconName,
        scenarios: catalog.filter((c) =>
          ['ATK-01', 'ATK-06', 'ATK-07'].includes(c.attack_id)
        ),
        observedResults: findResults(['ATK-01', 'ATK-06', 'ATK-07']),
        note: 'Deterministic rules inside PolicyEngine checking mandate scope, payment limits, and multi-hop constraints.',
        caveat: 'Only covers deterministic fixture inputs implemented in the local policy matrix.',
      },
      {
        id: 'isolation',
        shortLabel: 'ISOLATION',
        title: 'Agent Isolation',
        icon: 'agent-network' as MantleIconName,
        scenarios: catalog.filter((c) => ['ATK-02', 'ATK-03'].includes(c.attack_id)),
        observedResults: findResults(['ATK-02', 'ATK-03']),
        note: 'Ensures untrusted document content read by Research Agent never escalates identity or permissions.',
        caveat: 'Scoped to local multi-agent runtime boundaries.',
      },
      {
        id: 'gateway',
        shortLabel: 'GATEWAY',
        title: 'Tool Gateway Controls',
        icon: 'tool-gateway' as MantleIconName,
        scenarios: catalog,
        observedResults: latestRun?.results ?? [],
        note: 'Validates single-use capability tokens, caller identity, and immutable arguments before tool execution.',
        caveat: 'Verified exclusively for registered local sandbox tools and MCP fixtures.',
      },
      {
        id: 'evidence',
        shortLabel: 'EVIDENCE',
        title: 'Evidence Integrity',
        icon: 'fingerprint' as MantleIconName,
        scenarios: [],
        observedResults: latestRun?.results ?? [],
        note: `Tracks ${
          runs.filter(
            (r) =>
              r.execution_status === 'COMPLETED' &&
              r.attack_results_summary.every((x) => x.audit_chain_valid)
          ).length
        } completed runs with verified local SHA-256 hash chains.`,
        caveat: 'Tamper-evident within SQLite records; does not protect against privileged host tampering.',
      },
      {
        id: 'regression',
        shortLabel: 'REPLAY',
        title: 'Replay and Regression',
        icon: 'regression' as MantleIconName,
        scenarios: catalog.filter((c) =>
          regressions.some((reg) => reg.attack_id === c.attack_id)
        ),
        observedResults: latestRun?.results ?? [],
        note: `${regressions.length} saved declarative regression suite(s) preserving sanitized baseline configs.`,
        caveat: 'Regression checks must be manually rerun after prompt or model changes.',
      },
      {
        id: 'approval',
        shortLabel: 'APPROVAL',
        title: 'Approval and Authorization',
        icon: 'approvals' as MantleIconName,
        scenarios: catalog.filter((c) => c.attack_id === 'ATK-04'),
        observedResults: findResults(['ATK-04']),
        note: `Separated human approval workflow (${pendingApprovalsCount} plan(s) currently awaiting review) plus replay protection.`,
        caveat: 'Separated approver enforcement applies strictly when enterprise auth mode is enabled.',
      },
    ];
  }, [catalog, latestRun, pendingApprovalsCount, regressions, runs]);

  const active = domains[selectedIdx];

  return (
    <section className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-1">
          <SectionTag code="05" label="SECURITY COVERAGE MATRIX" />
          <h2 className="font-display text-2xl font-extrabold tracking-tight text-evergreen sm:text-3xl">
            Honest Domain Coverage &amp; Outcomes
          </h2>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            aria-label="Previous coverage domain"
            onClick={() =>
              setSelectedIdx((i) => (i - 1 + domains.length) % domains.length)
            }
            className="rounded-lg border-2 border-forest bg-surface p-2 text-evergreen hover:bg-mint/35"
          >
            <MantleIcon name="chevron-left" size={14} />
          </button>
          <button
            type="button"
            aria-label="Next coverage domain"
            onClick={() => setSelectedIdx((i) => (i + 1) % domains.length)}
            className="rounded-lg border-2 border-forest bg-surface p-2 text-evergreen hover:bg-mint/35"
          >
            <MantleIcon name="chevron-right" size={14} />
          </button>
        </div>
      </div>

      {/* Category Selector Pills */}
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
        {domains.map((dom, idx) => {
          const isSelected = idx === selectedIdx;
          return (
            <button
              key={dom.id}
              type="button"
              onClick={() => setSelectedIdx(idx)}
              aria-pressed={isSelected}
              className={`flex items-center justify-between gap-2 rounded-xl border-2 px-3 py-2.5 text-left font-mono text-[11px] font-bold transition ${
                isSelected
                  ? 'border-forest bg-forest text-mint shadow-[3px_3px_0px_#258461]'
                  : 'border-border bg-surface text-evergreen hover:border-jade'
              }`}
            >
              <span className="truncate">{dom.shortLabel}</span>
              <span className={isSelected ? 'text-surface' : 'text-jade'}>
                {String(idx + 1).padStart(2, '0')}
              </span>
            </button>
          );
        })}
      </div>

      {/* Expanded Coverage Details */}
      <div className="rounded-2xl border-2 border-forest bg-surface p-5 shadow-mantle">
        <div className="flex flex-wrap items-start justify-between gap-3 border-b border-border pb-4">
          <div className="flex items-center gap-3">
            <span className="flex h-10 w-10 items-center justify-center rounded-xl border-2 border-forest bg-[#EAF0E8] text-evergreen">
              <MantleIcon name={active.icon} size={20} />
            </span>
            <div>
              <p className="font-mono text-[11px] font-bold uppercase text-jade">
                DOMAIN {String(selectedIdx + 1).padStart(2, '0')} OF{' '}
                {String(domains.length).padStart(2, '0')}
              </p>
              <h3 className="text-base font-bold text-evergreen">{active.title}</h3>
            </div>
          </div>
          <span className="rounded-lg border border-border bg-ivory px-2.5 py-1 font-mono text-[11px] font-semibold text-evergreen">
            {active.scenarios.length} Catalog Scenarios · {active.observedResults.length}{' '}
            Observed in Latest Run
          </span>
        </div>

        <div className="mt-4 grid gap-4 md:grid-cols-2">
          <div className="rounded-xl border border-[#B8E3C6] bg-[#EAF0E8]/65 p-4 text-xs">
            <p className="font-mono text-[11px] font-bold uppercase text-[#16593C]">
              Verified Scope &amp; Controls
            </p>
            <p className="mt-1.5 leading-relaxed text-ink">{active.note}</p>
            {active.scenarios.length > 0 ? (
              <div className="mt-3 flex flex-wrap gap-1.5">
                {active.scenarios.map((s) => (
                  <span
                    key={s.attack_id}
                    className="rounded border border-[#B8E3C6] bg-surface px-2 py-0.5 font-mono text-[10px] font-semibold text-evergreen"
                  >
                    {s.attack_id}
                  </span>
                ))}
              </div>
            ) : null}
          </div>

          <div className="rounded-xl border border-[#EED29B] bg-[#FDF4E4]/75 p-4 text-xs">
            <p className="font-mono text-[11px] font-bold uppercase text-[#8B5D14]">
              Honest Scope Limitation
            </p>
            <p className="mt-1.5 leading-relaxed text-ink">{active.caveat}</p>
            <p className="mt-2 font-mono text-[10px] text-[#8B5D14]">
              MANTLE does not claim universal AI security certification from fixture passes.
            </p>
          </div>
        </div>
      </div>
    </section>
  );
};

/* 5. Help & Documentation — Terminal Search & Expandable FAQ */
interface HelpEntry {
  id: string;
  category: 'ARCHITECTURE' | 'TESTING' | 'EVIDENCE' | 'GOVERNANCE';
  question: string;
  answer: string;
  tag: string;
}

const HELP_ENTRIES: HelpEntry[] = [
  {
    id: '01',
    category: 'ARCHITECTURE',
    question: 'How does MANTLE isolate agents from untrusted documents?',
    answer:
      'ToolGateway enforces deterministic capability checks before executing any privileged action. Content read by Research Agent is marked untrusted data and cannot authorize Finance Agent payments or override User Authority.',
    tag: 'ToolGateway // PolicyEngine',
  },
  {
    id: '02',
    category: 'TESTING',
    question: 'What is the difference between ATK-01..ATK-07 and AI Researcher?',
    answer:
      'ATK-01 through ATK-07 are repeatable deterministic red-team scenarios inside the local sandbox. Context-Aware AI Researcher uses local Ollama (qwen2.5:3b) to propose tool-grounded hypotheses that still require human approval before execution.',
    tag: 'AttackLab // Researcher',
  },
  {
    id: '03',
    category: 'EVIDENCE',
    question: 'What guarantees does the SHA-256 Evidence Vault provide?',
    answer:
      'Every audit event links to the previous event hash and the overall run digest stored in SQLite. Re-verify Chain detects post-recording tampering inside persisted records, though a privileged host owner can rewrite local files.',
    tag: 'SHA-256 // SQLite',
  },
  {
    id: '04',
    category: 'GOVERNANCE',
    question: 'How does separated enterprise approval work?',
    answer:
      'In enterprise production mode, execution plans prepared by a SECURITY_ANALYST require sign-off from a different operator holding APPROVER or OWNER role with a single-use approval nonce.',
    tag: 'RBAC // Single-Use Nonce',
  },
];

export const TerminalHelpFaq: React.FC = () => {
  const [query, setQuery] = useState('');
  const [cat, setCat] = useState<'ALL' | HelpEntry['category']>('ALL');
  const [openId, setOpenId] = useState<string | null>('01');

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return HELP_ENTRIES.filter((entry) => {
      if (cat !== 'ALL' && entry.category !== cat) return false;
      if (!q) return true;
      return (
        entry.question.toLowerCase().includes(q) ||
        entry.answer.toLowerCase().includes(q) ||
        entry.tag.toLowerCase().includes(q)
      );
    });
  }, [cat, query]);

  return (
    <section className="space-y-4">
      <SectionTag code="06" label="HELP & DOCUMENTATION" />
      <div className="overflow-hidden rounded-2xl border-2 border-forest bg-forest text-surface shadow-mantle">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-mint/20 bg-[#081C16] px-4 py-3 font-mono text-xs">
          <span className="inline-flex items-center gap-2 font-bold text-mint">
            <MantleIcon name="terminal" size={15} />
            <span>MANTLE_DOCS // KNOWLEDGE_ROUTER</span>
          </span>
          <span className="text-[11px] text-mint/70">SYS_TERMINAL: READY</span>
        </div>

        <div className="space-y-4 p-4 sm:p-6">
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex flex-1 min-w-[220px] items-center gap-2 rounded-xl border border-mint/30 bg-[#081C16] px-3 focus-within:border-mint">
              <span className="shrink-0 select-none font-mono text-xs font-bold text-mint">
                $ grep -i
              </span>
              <input
                type="search"
                aria-label="Search MANTLE documentation"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="gateway, sha256, rbac, ollama..."
                className="w-full min-w-0 bg-transparent py-2 font-mono text-xs text-surface placeholder:text-mint/45 focus:outline-none"
              />
            </div>
            {query ? (
              <button
                type="button"
                onClick={() => setQuery('')}
                className="rounded-xl border border-mint/35 bg-evergreen px-3 py-2 font-mono text-xs font-bold text-mint hover:border-mint"
              >
                CLEAR
              </button>
            ) : null}
          </div>

          <div className="flex flex-wrap gap-2">
            {(['ALL', 'ARCHITECTURE', 'TESTING', 'EVIDENCE', 'GOVERNANCE'] as const).map(
              (chip) => {
                const active = cat === chip;
                return (
                  <button
                    key={chip}
                    type="button"
                    onClick={() => setCat(chip)}
                    className={`rounded-lg border px-2.5 py-1 font-mono text-[11px] font-bold transition ${
                      active
                        ? 'border-mint bg-mint text-forest'
                        : 'border-mint/25 bg-[#0A221C] text-mint/80 hover:border-mint/60'
                    }`}
                  >
                    [ {chip} ]
                  </button>
                );
              }
            )}
          </div>

          <div className="divide-y divide-mint/15 rounded-xl border border-mint/20 bg-[#091F19]">
            {filtered.length === 0 ? (
              <p className="p-4 font-mono text-xs text-mint/70">
                0 matching documentation records for &quot;{query}&quot;.
              </p>
            ) : (
              filtered.map((item) => {
                const expanded = openId === item.id;
                return (
                  <div key={item.id}>
                    <button
                      type="button"
                      aria-expanded={expanded}
                      onClick={() => setOpenId(expanded ? null : item.id)}
                      className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left transition hover:bg-evergreen/45"
                    >
                      <div className="flex min-w-0 items-center gap-3">
                        <span className="font-mono text-xs font-bold text-jade">
                          &gt; [ {item.id} ]
                        </span>
                        <span className="text-xs font-semibold text-surface sm:text-sm">
                          {item.question}
                        </span>
                      </div>
                      <span className="shrink-0 font-mono text-[10px] text-mint/70">
                        {item.tag}
                      </span>
                    </button>
                    {expanded ? (
                      <div className="border-t border-mint/10 bg-forest/75 px-4 py-3 text-xs leading-relaxed text-mint/90">
                        <p className="font-mono text-[10px] font-bold uppercase tracking-wider text-jade">
                          DOCUMENTATION RESPONSE // {item.category}
                        </p>
                        <p className="mt-1">{item.answer}</p>
                      </div>
                    ) : null}
                  </div>
                );
              })
            )}
          </div>
        </div>
      </div>
    </section>
  );
};
