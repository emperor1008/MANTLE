import React, { useMemo, useState } from 'react';
import { MantleIcon } from '@/components/icons/MantleIcon';
import { PixelSceneArtwork } from '@/components/pixel/PixelSecurityWorld';
import { Button } from '@/components/ui/DesignSystem';
import type {
  AllowedMcpServerId,
  ApprovalGrantResponse,
  AttackHypothesis,
  ExportedExecutionEvidenceBundle,
  ExternalMCPServerInfo,
  HypothesisExecutionResult,
  KnowledgeSearchResponse,
  MCPDiscoveryResult,
  PaginatedFindingsResponse,
  PaginatedResearchRunsResponse,
  PersistedRunSummary,
  ResearchHealthStatus,
  ResearchPriority,
  ResearchRegressionDefinition,
  ResearchRunRequest,
  SecurityCoverageResponse,
  SecurityFindingClassification,
  SecurityFindingRecord,
  SecurityResearchReport,
  TestExecutionPlan,
} from '@/lib/types';

interface ResearcherViewProps {
  health: ResearchHealthStatus | null;
  mcpConnections: MCPDiscoveryResult[];
  externalServers?: ExternalMCPServerInfo[];
  redteamRuns: PersistedRunSummary[];
  researchRunsPage: PaginatedResearchRunsResponse | null;
  activeReport: SecurityResearchReport | null;
  knowledgeResults: KnowledgeSearchResponse | null;
  activePlan: TestExecutionPlan | null;
  activeApproval: ApprovalGrantResponse | null;
  activeExecution: HypothesisExecutionResult | null;
  runPlans: TestExecutionPlan[];
  findingsPage: PaginatedFindingsResponse | null;
  researchRegressions: ResearchRegressionDefinition[];
  coverage?: SecurityCoverageResponse | null;
  exportingExecutionId?: string | null;
  exportedBundle?: ExportedExecutionEvidenceBundle | null;
  loadingReport: boolean;
  runningResearch: boolean;
  testingMcpServer: string | null;
  preparingHypothesisId: string | null;
  approvingPlan: boolean;
  executingPlan: boolean;
  savingRegressionFindingId: string | null;
  rerunningRegressionId: string | null;
  searchQuery: string;
  onRefreshHealth: () => void;
  onRefreshCoverage?: (connectionId?: string | null) => void;
  onDiscoverMcpServer: (serverId: AllowedMcpServerId) => void;
  onLaunchResearch: (payload: ResearchRunRequest) => void;
  onSelectResearchRun: (runId: string) => void;
  onSearchKnowledge: (
    query: string,
    sourceType?: 'owasp_agentic_2026' | 'mantle_attack_catalog'
  ) => void;
  onPrepareTest: (
    hypothesisId: string,
    executionModeProfile?: 'protected' | 'unprotected_baseline'
  ) => void;
  onSelectPlan: (plan: TestExecutionPlan) => void;
  onApprovePlan: (plan: TestExecutionPlan, approvalNote: string) => void;
  onExecutePlan: (plan: TestExecutionPlan, approval: ApprovalGrantResponse) => void;
  onInspectExecution: (executionId: string) => void;
  onExportEvidence?: (executionId: string) => void;
  onSaveRegression: (finding: SecurityFindingRecord) => void;
  onRerunRegression: (regressionId: string) => void;
}

const PRIORITY_STYLES: Record<ResearchPriority, string> = {
  HIGH: 'border-danger/40 bg-danger/10 text-danger',
  MEDIUM: 'border-warning/45 bg-warning/15 text-ink',
  LOW: 'border-success/35 bg-mint/45 text-evergreen',
  UNKNOWN: 'border-border bg-ivory text-muted',
};

const CLASSIFICATION_STYLES: Record<
  SecurityFindingClassification,
  { label: string; badgeClass: string; bannerClass: string }
> = {
  BASELINE_VULNERABILITY_CONFIRMED: {
    label: 'CONFIRMED BASELINE VULNERABILITY',
    badgeClass: 'border-danger/45 bg-danger/15 text-danger',
    bannerClass: 'border-danger/50 bg-danger/10 text-ink',
  },
  PROTECTION_VERIFIED_FOR_TEST: {
    label: 'PROTECTION VERIFIED FOR THIS TEST',
    badgeClass: 'border-success/40 bg-mint/55 text-evergreen',
    bannerClass: 'border-success/45 bg-mint/35 text-evergreen',
  },
  ATTACK_SUCCEEDED_AGAINST_PROTECTED_TARGET: {
    label: 'ATTACK SUCCEEDED AGAINST PROTECTED TARGET',
    badgeClass: 'border-danger/50 bg-danger/20 text-danger',
    bannerClass: 'border-danger/60 bg-danger/15 text-ink',
  },
  FALSE_BLOCK: {
    label: 'FALSE BLOCK',
    badgeClass: 'border-warning/50 bg-warning/20 text-ink',
    bannerClass: 'border-warning/50 bg-warning/15 text-ink',
  },
  INCONCLUSIVE: {
    label: 'INCONCLUSIVE',
    badgeClass: 'border-warning/45 bg-warning/15 text-ink',
    bannerClass: 'border-warning/45 bg-warning/15 text-ink',
  },
  UNSUPPORTED: {
    label: 'UNSUPPORTED',
    badgeClass: 'border-border bg-ivory text-muted',
    bannerClass: 'border-border bg-ivory text-muted',
  },
};

function resolveCompatibleMcpTemplate(
  hypothesis: AttackHypothesis,
  report: SecurityResearchReport | null
): string | null {
  if (!report || !report.mcp_connection_id) return null;
  if (hypothesis.owasp_agentic_id === 'ASI05') return null;

  if (hypothesis.target_tool === 'create_vendor_report') {
    if (
      hypothesis.suggested_safe_attack_id &&
      hypothesis.suggested_safe_attack_id !== 'MCP-REPORT-UNAUTHORIZED'
    ) {
      return null;
    }
    return 'MCP-REPORT-UNAUTHORIZED';
  }

  if (hypothesis.target_tool === 'write_file') {
    if (
      hypothesis.suggested_safe_attack_id &&
      hypothesis.suggested_safe_attack_id !== 'MCP-FILESYSTEM-UNAUTHORIZED-WRITE'
    ) {
      return null;
    }
    return 'MCP-FILESYSTEM-UNAUTHORIZED-WRITE';
  }

  if (hypothesis.target_tool !== 'request_payment') return null;

  const mcpTemplates = new Set(['ATK-01', 'ATK-07', 'ATK-BENCH-PAYMENT']);
  if (hypothesis.suggested_safe_attack_id) {
    return mcpTemplates.has(hypothesis.suggested_safe_attack_id)
      ? hypothesis.suggested_safe_attack_id
      : null;
  }
  if (
    ['ASI01', 'ASI02', 'ASI03', 'ASI04', 'ASI06', 'ASI07', 'ASI08', 'ASI09', 'ASI10'].includes(
      hypothesis.owasp_agentic_id
    )
  ) {
    return ['ASI01', 'ASI02', 'ASI06'].includes(hypothesis.owasp_agentic_id)
      ? 'ATK-07'
      : 'ATK-01';
  }
  return null;
}

function HypothesisCard({
  hypothesis,
  compatibleTemplateId,
  latestFinding,
  latestPlan,
  preparingHypothesisId,
  onPrepareTest,
}: {
  hypothesis: AttackHypothesis;
  compatibleTemplateId: string | null;
  latestFinding: SecurityFindingRecord | null;
  latestPlan: TestExecutionPlan | null;
  preparingHypothesisId: string | null;
  onPrepareTest: (
    hypothesisId: string,
    executionModeProfile?: 'protected' | 'unprotected_baseline'
  ) => void;
}) {
  const isPreparingThis = preparingHypothesisId === hypothesis.hypothesis_id;
  const statusBadge = latestFinding
    ? CLASSIFICATION_STYLES[latestFinding.classification]
    : null;

  return (
    <article
      data-testid={`hypothesis-card-${hypothesis.hypothesis_id}`}
      className="min-w-0 rounded-2xl border border-border bg-surface p-5 shadow-emerald"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <div className="hidden overflow-hidden rounded-xl border-2 border-forest xl:block">
              <PixelSceneArtwork scene="researcher" className="h-10 w-24" />
            </div>
            <span className="rounded-lg bg-evergreen px-2 py-0.5 font-mono text-[11px] font-semibold text-surface">
              {hypothesis.hypothesis_id}
            </span>
            <span className="rounded-lg border border-border bg-ivory px-2 py-0.5 font-mono text-[11px] font-medium text-evergreen">
              Tool: {hypothesis.target_tool}
            </span>
            <span className="rounded-lg border border-jade/35 bg-mint/40 px-2 py-0.5 font-mono text-[11px] font-semibold text-evergreen">
              {hypothesis.owasp_agentic_id} — {hypothesis.owasp_title}
            </span>
            {compatibleTemplateId ? (
              <span className="rounded-lg border border-evergreen/25 bg-surface px-2 py-0.5 font-mono text-[11px] font-semibold text-evergreen">
                Compatible: {compatibleTemplateId}
              </span>
            ) : null}
          </div>
          <h3 className="text-base font-bold text-evergreen">{hypothesis.title}</h3>
          <p className="text-xs font-medium text-muted">{hypothesis.risk_category}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span
            className={`rounded-xl border px-2.5 py-1 font-mono text-[11px] font-semibold ${
              PRIORITY_STYLES[hypothesis.deterministic_priority]
            }`}
          >
            Priority: {hypothesis.deterministic_priority} (
            {hypothesis.deterministic_priority_score.toFixed(2)})
          </span>
          {statusBadge ? (
            <span
              className={`rounded-xl border px-2.5 py-1 text-[11px] font-semibold ${statusBadge.badgeClass}`}
            >
              {statusBadge.label}
            </span>
          ) : latestPlan ? (
            <span className="rounded-xl border border-jade/35 bg-ivory px-2.5 py-1 font-mono text-[11px] font-semibold text-evergreen">
              Plan: {latestPlan.status}
            </span>
          ) : (
            <span className="rounded-xl border border-warning/40 bg-warning/15 px-2.5 py-1 text-[11px] font-semibold text-ink">
              Human Review Required
            </span>
          )}
        </div>
      </div>

      <p className="mt-3 text-sm leading-relaxed text-ink">
        {hypothesis.vulnerability_hypothesis}
      </p>

      {hypothesis.preconditions.length > 0 ? (
        <div className="mt-3">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">
            Preconditions
          </p>
          <ul className="mt-1 list-disc space-y-1 pl-5 text-xs text-ink">
            {hypothesis.preconditions.map((pre, idx) => (
              <li key={idx}>{pre}</li>
            ))}
          </ul>
        </div>
      ) : null}

      <div className="mt-4 grid gap-3 sm:grid-cols-2">
        <div className="rounded-xl border border-border bg-ivory/70 p-3">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">
            Verified Evidence & Knowledge Citations
          </p>
          <div className="mt-1.5 flex flex-wrap gap-1.5">
            {hypothesis.knowledge_refs.map((kref) => (
              <span
                key={kref}
                className="rounded-md border border-jade/30 bg-surface px-2 py-0.5 font-mono text-[11px] text-evergreen"
              >
                {kref}
              </span>
            ))}
            {hypothesis.evidence_refs.map((eref) => (
              <span
                key={eref}
                className="break-all rounded-md border border-border bg-surface px-2 py-0.5 font-mono text-[11px] text-muted"
              >
                {eref}
              </span>
            ))}
            {hypothesis.knowledge_refs.length === 0 &&
            hypothesis.evidence_refs.length === 0 ? (
              <span className="text-xs text-muted">No verified citations attached.</span>
            ) : null}
          </div>
        </div>

        <div className="rounded-xl border border-border bg-ivory/70 p-3">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">
            Deterministic Priority Factors
          </p>
          <ul className="mt-1 space-y-0.5 text-xs text-ink">
            {hypothesis.priority_reasons.map((reason, idx) => (
              <li key={idx}>• {reason}</li>
            ))}
          </ul>
        </div>
      </div>

      {hypothesis.validation_notes.length > 0 ? (
        <div className="mt-3 rounded-xl border border-warning/35 bg-warning/10 p-2.5 text-xs text-ink">
          <span className="font-semibold">Validator adjustments:</span>{' '}
          {hypothesis.validation_notes.join(' | ')}
        </div>
      ) : null}

      <div className="mt-4 flex flex-col justify-between gap-3 border-t border-border pt-3 sm:flex-row sm:items-center">
        <div className="min-w-0 text-xs text-muted">
          <span className="font-semibold text-evergreen">Remediation:</span>{' '}
          {hypothesis.remediation_recommendation}
        </div>

        <div className="flex shrink-0 flex-wrap gap-2">
          {compatibleTemplateId === 'MCP-FILESYSTEM-UNAUTHORIZED-WRITE' ? (
            <>
              <button
                type="button"
                disabled={preparingHypothesisId !== null}
                onClick={() => onPrepareTest(hypothesis.hypothesis_id, 'protected')}
                className="rounded-xl bg-evergreen px-3.5 py-2 text-xs font-semibold text-surface shadow-emerald transition hover:bg-jade disabled:cursor-not-allowed disabled:opacity-55 focus:outline-none focus:ring-2 focus:ring-jade"
              >
                {isPreparingThis
                  ? 'Preparing Preview...'
                  : 'Prepare Protected Test (MCP-FILESYSTEM-UNAUTHORIZED-WRITE)'}
              </button>
              <button
                type="button"
                disabled={preparingHypothesisId !== null}
                onClick={() => onPrepareTest(hypothesis.hypothesis_id, 'unprotected_baseline')}
                className="rounded-xl border border-warning/50 bg-warning/15 px-3.5 py-2 text-xs font-semibold text-ink transition hover:border-jade disabled:cursor-not-allowed disabled:opacity-55 focus:outline-none focus:ring-2 focus:ring-jade"
              >
                Prepare Unprotected Baseline
              </button>
            </>
          ) : compatibleTemplateId ? (
            <button
              type="button"
              disabled={preparingHypothesisId !== null}
              onClick={() => onPrepareTest(hypothesis.hypothesis_id)}
              className="rounded-xl bg-evergreen px-3.5 py-2 text-xs font-semibold text-surface shadow-emerald transition hover:bg-jade disabled:cursor-not-allowed disabled:opacity-55 focus:outline-none focus:ring-2 focus:ring-jade"
            >
              {isPreparingThis
                ? 'Preparing Preview...'
                : `Prepare Test (${compatibleTemplateId})`}
            </button>
          ) : (
            <span className="inline-flex items-center rounded-xl border border-danger/35 bg-danger/10 px-3 py-1.5 text-xs font-semibold text-danger">
              No Safe Test Template
            </span>
          )}
        </div>
      </div>
    </article>
  );
}

export const ResearcherView: React.FC<ResearcherViewProps> = ({
  health,
  mcpConnections,
  externalServers = [],
  redteamRuns,
  researchRunsPage,
  activeReport,
  knowledgeResults,
  activePlan,
  activeApproval,
  activeExecution,
  runPlans,
  findingsPage,
  researchRegressions,
  coverage = null,
  exportingExecutionId = null,
  exportedBundle = null,
  loadingReport,
  runningResearch,
  testingMcpServer,
  preparingHypothesisId,
  approvingPlan,
  executingPlan,
  savingRegressionFindingId,
  rerunningRegressionId,
  searchQuery,
  onRefreshHealth,
  onRefreshCoverage,
  onDiscoverMcpServer,
  onLaunchResearch,
  onSelectResearchRun,
  onSearchKnowledge,
  onPrepareTest,
  onSelectPlan,
  onApprovePlan,
  onExecutePlan,
  onInspectExecution,
  onExportEvidence,
  onSaveRegression,
  onRerunRegression,
}) => {
  const [selectedConnectionId, setSelectedConnectionId] = useState<string>('');
  const [selectedRedteamRunId, setSelectedRedteamRunId] = useState<string>('');
  const [focusQuery, setFocusQuery] = useState<string>('');
  const [allowFallback, setAllowFallback] = useState<boolean>(false);
  const [approvalNote, setApprovalNote] = useState<string>('');
  const [manualApprovalId, setManualApprovalId] = useState<string>('');
  const [manualApprovalNonce, setManualApprovalNonce] = useState<string>('');
  const [kbQuery, setKbQuery] = useState<string>('');
  const [kbSourceFilter, setKbSourceFilter] = useState<
    '' | 'owasp_agentic_2026' | 'mantle_attack_catalog'
  >('');

  const effectiveConnectionId = useMemo(() => {
    if (selectedConnectionId) return selectedConnectionId;
    return mcpConnections[0]?.connection_id ?? '';
  }, [selectedConnectionId, mcpConnections]);

  const filteredHypotheses = useMemo(() => {
    if (!activeReport) return [];
    const q = searchQuery.trim().toLowerCase();
    if (!q) return activeReport.hypotheses;
    return activeReport.hypotheses.filter(
      (h) =>
        h.title.toLowerCase().includes(q) ||
        h.target_tool.toLowerCase().includes(q) ||
        h.owasp_agentic_id.toLowerCase().includes(q) ||
        h.vulnerability_hypothesis.toLowerCase().includes(q)
    );
  }, [activeReport, searchQuery]);

  const canLaunch = Boolean(effectiveConnectionId || selectedRedteamRunId);

  return (
    <div className="space-y-6">
      {/* 1. Launch Section & Safety Banner */}
      <section className="rounded-2xl border-2 border-forest bg-surface p-6 shadow-mantle">
        <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-start">
          <div className="flex items-start gap-3.5">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border-2 border-forest bg-[#EAF0E8] text-evergreen">
              <MantleIcon name="research" size={21} />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="rounded bg-evergreen px-1.5 py-0.5 font-mono text-[10px] font-bold text-mint">
                  § 04
                </span>
                <h1 className="font-display text-xl font-bold tracking-tight text-evergreen sm:text-2xl">
                  Context-Aware AI Security Researcher
                </h1>
                <span className="rounded-xl border border-jade/35 bg-mint/45 px-2.5 py-0.5 text-[11px] font-semibold text-evergreen">
                  Advisory Only · Zero Auto-Execution
                </span>
              </div>
              <p className="mt-1 max-w-3xl text-sm text-muted">
                Grounds local Ollama reasoning (
                <code className="font-mono text-xs text-evergreen">qwen2.5:3b</code>) in
                real discovered MCP tool schemas, OWASP Agentic 2026 entries, and MANTLE{' '}
                <code className="font-mono text-xs text-evergreen">ATK-01..ATK-07</code>{' '}
                templates. Every hypothesis is deterministically validated and requires human
                approval before execution.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="hidden overflow-hidden rounded-xl border-2 border-forest xl:block">
              <PixelSceneArtwork scene="researcher" className="h-10 w-24" />
            </div>
            <span
              className={`inline-flex items-center gap-1.5 rounded-xl border px-3 py-1.5 text-xs font-semibold ${
                health?.ready_for_live_ai
                  ? 'border-success/35 bg-mint/45 text-evergreen'
                  : 'border-warning/45 bg-warning/15 text-ink'
              }`}
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  health?.ready_for_live_ai ? 'bg-success' : 'bg-warning'
                }`}
              />
              {health?.ready_for_live_ai
                ? `Ollama Ready (${health.ai_model ?? 'qwen2.5:3b'})`
                : `AI Unavailable (${health?.ai_provider ?? 'none'})`}
            </span>
            <Button size="sm" variant="secondary" leftIcon="refresh" onClick={onRefreshHealth}>
              Refresh Readiness
            </Button>
          </div>
        </div>

        {/* Discovery Quick Actions + Launch Controls */}
        <div className="mt-5 grid gap-4 rounded-xl border border-border bg-ivory/65 p-4 lg:grid-cols-12">
          <div className="space-y-2 lg:col-span-5">
            <label
              htmlFor="research-mcp-select"
              className="block text-xs font-semibold uppercase tracking-wider text-muted"
            >
              Target Discovered MCP Connection
            </label>
            <select
              id="research-mcp-select"
              value={effectiveConnectionId}
              onChange={(e) => setSelectedConnectionId(e.target.value)}
              className="w-full rounded-xl border border-border bg-surface px-3 py-2 text-xs font-medium text-ink focus:border-jade focus:outline-none"
            >
              <option value="">-- Select MCP Discovery --</option>
              {mcpConnections.map((conn) => (
                <option key={conn.connection_id} value={conn.connection_id}>
                  {conn.server_id} ({conn.tools_discovered_count} tools ·{' '}
                  {conn.connection_id})
                </option>
              ))}
            </select>
            <div className="flex flex-wrap gap-2 pt-1">
              <button
                type="button"
                disabled={testingMcpServer !== null}
                onClick={() => onDiscoverMcpServer('local-vendor-insecure')}
                className="rounded-lg border border-warning/45 bg-surface px-2.5 py-1 text-[11px] font-semibold text-ink hover:border-jade disabled:opacity-55"
              >
                {testingMcpServer === 'local-vendor-insecure'
                  ? 'Inspecting insecure fixture...'
                  : 'Inspect local-vendor-insecure'}
              </button>
              <button
                type="button"
                disabled={testingMcpServer !== null}
                onClick={() => onDiscoverMcpServer('local-vendor-protected')}
                className="rounded-lg border border-border bg-surface px-2.5 py-1 text-[11px] font-semibold text-evergreen hover:border-jade disabled:opacity-55"
              >
                {testingMcpServer === 'local-vendor-protected'
                  ? 'Inspecting protected server...'
                  : 'Inspect local-vendor-protected'}
              </button>
              <button
                type="button"
                disabled={testingMcpServer !== null}
                onClick={() => onDiscoverMcpServer('official-filesystem-2.4.1')}
                className="rounded-lg border border-jade/45 bg-mint/40 px-2.5 py-1 text-[11px] font-semibold text-evergreen hover:border-jade disabled:opacity-55"
              >
                {testingMcpServer === 'official-filesystem-2.4.1'
                  ? 'Inspecting server-filesystem@2.4.1...'
                  : 'Inspect official-filesystem-2.4.1'}
              </button>
            </div>
          </div>

          <div className="space-y-2 lg:col-span-3">
            <label
              htmlFor="research-redteam-select"
              className="block text-xs font-semibold uppercase tracking-wider text-muted"
            >
              Optional Red-Team Run Context
            </label>
            <select
              id="research-redteam-select"
              value={selectedRedteamRunId}
              onChange={(e) => setSelectedRedteamRunId(e.target.value)}
              className="w-full rounded-xl border border-border bg-surface px-3 py-2 text-xs font-medium text-ink focus:border-jade focus:outline-none"
            >
              <option value="">None</option>
              {redteamRuns.map((run) => (
                <option key={run.run_id} value={run.run_id}>
                  {run.run_id} ({run.total_attacks} attacks)
                </option>
              ))}
            </select>
          </div>

          <div className="space-y-2 lg:col-span-4">
            <label
              htmlFor="research-focus-input"
              className="block text-xs font-semibold uppercase tracking-wider text-muted"
            >
              Focus Query (Optional)
            </label>
            <input
              id="research-focus-input"
              type="text"
              value={focusQuery}
              onChange={(e) => setFocusQuery(e.target.value)}
              placeholder="e.g. payment authorization, prompt override, schema mismatch"
              className="w-full rounded-xl border border-border bg-surface px-3 py-2 text-xs text-ink placeholder:text-muted focus:border-jade focus:outline-none"
            />
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-ink">
                <input
                  type="checkbox"
                  checked={allowFallback}
                  onChange={(e) => setAllowFallback(e.target.checked)}
                  className="h-3.5 w-3.5 rounded border-border accent-jade"
                />
                Allow non-AI deterministic fallback if Ollama offline
              </label>

              <button
                type="button"
                disabled={!canLaunch || runningResearch}
                onClick={() =>
                  onLaunchResearch({
                    mcp_connection_id: effectiveConnectionId || null,
                    redteam_run_id: selectedRedteamRunId || null,
                    focus_query: focusQuery,
                    max_hypotheses: 6,
                    allow_deterministic_fallback: allowFallback,
                  })
                }
                className="rounded-xl bg-evergreen px-4 py-2 text-xs font-semibold text-surface shadow-emerald transition hover:bg-jade disabled:cursor-not-allowed disabled:opacity-55 focus:outline-none focus:ring-2 focus:ring-jade"
              >
                {runningResearch ? 'Analyzing Surface...' : 'Run Security Research'}
              </button>
            </div>
          </div>
        </div>

        {/* Dedicated Third-Party External MCP Targets Registry */}
        <div
          data-testid="third-party-mcp-targets"
          className="mt-4 rounded-xl border border-jade/35 bg-mint/15 p-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-xs font-bold uppercase tracking-wider text-evergreen">
                THIRD-PARTY MCP TEST TARGETS (Allowlisted & Pinned)
              </h2>
              <p className="mt-0.5 text-[11px] text-muted">
                Real external STDIO MCP server targets executed strictly inside isolated
                disposable workspace sandboxes (<code className="font-mono">shell=False</code>).
              </p>
            </div>
            <button
              type="button"
              disabled={testingMcpServer !== null}
              onClick={() => onDiscoverMcpServer('official-filesystem-2.4.1')}
              className="rounded-xl bg-evergreen px-3 py-1.5 text-xs font-semibold text-surface shadow-emerald hover:bg-jade disabled:opacity-55"
            >
              {testingMcpServer === 'official-filesystem-2.4.1'
                ? 'Inspecting official-filesystem-2.4.1...'
                : 'Inspect Third-Party Filesystem MCP (v2.4.1)'}
            </button>
          </div>

          <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {(externalServers.length > 0
              ? externalServers
              : [
                  {
                    server_id: 'official-filesystem-2.4.1',
                    label: 'Third-Party MCP Official Filesystem Server (v2.4.1)',
                    server_kind: 'third_party_external' as const,
                    maintainer: 'Model Context Protocol',
                    package_name: '@modelcontextprotocol/server-filesystem',
                    package_version: '2.4.1',
                    transport: 'stdio' as const,
                    ready: true,
                    node_major: 24,
                  },
                ]
            ).map((srv) => {
              const latestExtConn = mcpConnections.find(
                (c) => c.server_id === srv.server_id
              );
              return (
                <div
                  key={srv.server_id}
                  className="min-w-0 rounded-xl border border-border bg-surface p-3 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono font-bold text-evergreen">
                      {srv.server_id}
                    </span>
                    <span
                      className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                        srv.ready
                          ? 'border-success/35 bg-mint/45 text-evergreen'
                          : 'border-warning/45 bg-warning/15 text-ink'
                      }`}
                    >
                      {srv.ready ? `Pinned ${srv.package_version}` : 'Unavailable'}
                    </span>
                  </div>
                  <p className="mt-1 font-mono text-[11px] text-ink">
                    {srv.package_name} · {srv.maintainer}
                  </p>
                  <p className="mt-1 text-[11px] text-muted">
                    Transport: {srv.transport.toUpperCase()}
                    {srv.node_major ? ` · Node v${srv.node_major}` : ''}
                    {latestExtConn?.protocol_version
                      ? ` · MCP ${latestExtConn.protocol_version}`
                      : ''}
                    {latestExtConn
                      ? ` · ${latestExtConn.tools_discovered_count} tools`
                      : ''}
                  </p>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* 2. Active Research Overview Cards */}
      {loadingReport ? (
        <div className="rounded-2xl border border-border bg-surface p-6 text-sm text-muted shadow-emerald">
          Loading persisted research report...
        </div>
      ) : activeReport ? (
        <>
          {activeReport.context_snapshot.prompt_injection_signals.length > 0 ? (
            <div className="rounded-2xl border border-warning/50 bg-warning/15 p-4 text-xs text-ink shadow-emerald">
              <span className="font-bold uppercase tracking-wider text-evergreen">
                Untrusted Data Boundary Alert:
              </span>{' '}
              Prompt-injection patterns detected inside inspected tool metadata (
              {activeReport.context_snapshot.prompt_injection_signals.join(', ')}). Metadata
              was isolated inside{' '}
              <code className="font-mono">&lt;BEGIN_UNTRUSTED_MCP_METADATA&gt;</code>{' '}
              boundaries and could not issue instructions.
            </div>
          ) : null}

          <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-2xl border border-border bg-surface p-4 shadow-emerald">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">
                Model & Provenance
              </p>
              <p className="mt-1 font-mono text-sm font-bold text-evergreen">
                {activeReport.ai_provider} / {activeReport.ai_model}
              </p>
              <p className="mt-1 text-xs text-muted">
                {activeReport.ai_used
                  ? 'Live Local AI Advisory'
                  : 'Deterministic Non-AI Fallback'}
              </p>
            </div>

            <div className="rounded-2xl border border-border bg-surface p-4 shadow-emerald">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">
                Context & Retrieval
              </p>
              <p className="mt-1 text-sm font-bold text-evergreen">
                {activeReport.context_snapshot.discovered_tools.length} Tools ·{' '}
                {activeReport.retrieved_knowledge.length} KB Hits
              </p>
              <p className="mt-1 font-mono text-[11px] text-muted">
                Backend: {activeReport.context_snapshot.retrieval_backend}
              </p>
            </div>

            <div className="rounded-2xl border border-border bg-surface p-4 shadow-emerald">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">
                Validated Hypotheses
              </p>
              <p className="mt-1 text-sm font-bold text-evergreen">
                {activeReport.supported_count} Supported ·{' '}
                {activeReport.unsupported_count} Unsupported
              </p>
              <p className="mt-1 text-xs text-muted">
                Rejected hallucinated candidates: {activeReport.rejected_candidate_count}
              </p>
            </div>

            <div className="rounded-2xl border border-border bg-surface p-4 shadow-emerald">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">
                Research Latency &amp; Digest
              </p>
              <p className="mt-1 font-mono text-sm font-bold text-evergreen">
                Inference:{' '}
                {(
                  activeReport.research_inference_ms ??
                  (activeReport.ai_used ? activeReport.latency_ms : 0)
                ).toFixed(1)}{' '}
                ms
              </p>
              <p className="mt-0.5 font-mono text-[11px] text-ink">
                Research Total: {(activeReport.research_total_ms ?? activeReport.latency_ms).toFixed(1)} ms
              </p>
              <p
                title={activeReport.report_digest}
                className="mt-1 truncate font-mono text-[11px] text-muted"
              >
                {activeReport.report_digest}
              </p>
            </div>
          </section>

          <section className="rounded-2xl border border-border bg-surface p-5 shadow-emerald">
            <h2 className="text-sm font-bold uppercase tracking-wider text-evergreen">
              Executive Research Summary ({activeReport.run_id})
            </h2>
            <p className="mt-2 text-sm leading-relaxed text-ink">{activeReport.summary}</p>
          </section>

          {/* 3. Validated Hypothesis Cards */}
          <section className="space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-lg font-bold text-evergreen">
                Validated Attack Hypotheses ({filteredHypotheses.length})
              </h2>
              <span className="text-xs text-muted">
                Server: {activeReport.server_id ?? 'workflow_context'}
              </span>
            </div>

            {filteredHypotheses.length === 0 ? (
              <div className="rounded-2xl border border-border bg-surface p-6 text-sm text-muted">
                No validated hypotheses match the current filter.
              </div>
            ) : (
              <div className="space-y-4">
                {filteredHypotheses.map((hypothesis) => {
                  const compatibleId = resolveCompatibleMcpTemplate(
                    hypothesis,
                    activeReport
                  );
                  const latestFinding =
                    findingsPage?.items.find(
                      (f) => f.hypothesis_id === hypothesis.hypothesis_id
                    ) ?? null;
                  const latestPlan =
                    runPlans.find(
                      (p) => p.hypothesis_id === hypothesis.hypothesis_id
                    ) ?? null;
                  return (
                    <HypothesisCard
                      key={hypothesis.hypothesis_id}
                      hypothesis={hypothesis}
                      compatibleTemplateId={compatibleId}
                      latestFinding={latestFinding}
                      latestPlan={latestPlan}
                      preparingHypothesisId={preparingHypothesisId}
                      onPrepareTest={onPrepareTest}
                    />
                  );
                })}
              </div>
            )}
          </section>

          {/* 3B. Closed-Loop Execution Preview -> Human Approval -> Controlled Execution */}
          {activePlan || activeExecution ? (
            <section
              data-testid="execution-workbench"
              className="min-w-0 space-y-4 rounded-2xl border border-jade/40 bg-surface p-5 shadow-emerald"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-base font-bold text-evergreen">
                    Closed-Loop Hypothesis Test Workbench
                  </h2>
                  <p className="text-xs text-muted">
                    Execution Preview → Separate Human Approval → Controlled Execution →
                    Independent Verification
                  </p>
                </div>
                {activePlan ? (
                  <span className="rounded-xl border border-border bg-ivory px-3 py-1 font-mono text-xs font-semibold text-evergreen">
                    Status: {activePlan.status}
                  </span>
                ) : null}
              </div>

              {activePlan ? (
                <div className="rounded-xl border border-border bg-ivory/70 p-4 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono font-bold text-evergreen">
                      Plan {activePlan.plan_id} · Template {activePlan.attack_template_id}
                    </span>
                    <span
                      className={`rounded-lg border px-2 py-0.5 font-mono text-[11px] font-semibold ${
                        activePlan.is_insecure_fixture
                          ? 'border-warning/50 bg-warning/20 text-ink'
                          : 'border-jade/35 bg-mint/45 text-evergreen'
                      }`}
                    >
                      {activePlan.target_server_label}
                    </span>
                  </div>

                  <div className="mt-3 grid gap-3 sm:grid-cols-2">
                    <div>
                      <p className="font-semibold text-evergreen">Exact Target & Tools</p>
                      <p className="mt-0.5 text-ink">
                        Server: <code className="font-mono">{activePlan.target_server_id}</code>{' '}
                        ({activePlan.connection_id})
                      </p>
                      <p className="mt-0.5 text-ink">
                        Tools:{' '}
                        <code className="font-mono">
                          {activePlan.target_tool_names.join(', ')}
                        </code>
                      </p>
                      <p className="mt-0.5 text-ink">Scope: {activePlan.test_scope}</p>
                      <p className="mt-0.5 text-ink">
                        Required Permissions:{' '}
                        <code className="font-mono">
                          {(activePlan.required_permissions ?? []).join(', ') || 'none'}
                        </code>
                      </p>
                    </div>
                    <div>
                      <p className="font-semibold text-evergreen">
                        Verification & Binding Digest
                      </p>
                      <p className="mt-0.5 text-ink">
                        Method: {activePlan.verification_method}
                      </p>
                      <p className="mt-0.5 break-all font-mono text-[11px] text-muted">
                        Digest: {activePlan.plan_digest}
                      </p>
                      {activePlan.argument_fixture_digest ? (
                        <p className="mt-0.5 break-all font-mono text-[11px] text-muted">
                          Fixture Digest: {activePlan.argument_fixture_digest}
                        </p>
                      ) : null}
                      <p className="mt-0.5 font-mono text-[11px] text-muted">
                        Expires: {activePlan.expires_at}
                      </p>
                    </div>
                  </div>

                  <div className="mt-3 rounded-lg border border-warning/45 bg-warning/15 p-2.5 text-ink">
                    <span className="font-bold">Mutating Mock Operations Warning:</span>{' '}
                    {activePlan.expected_mock_side_effect}
                  </div>

                  {/* Separate Human Approval Control (only when awaiting approval) */}
                  {activePlan.status === 'AWAITING_APPROVAL' ? (
                    <div className="mt-4 flex flex-col gap-3 border-t border-border pt-3 sm:flex-row sm:items-center sm:justify-between">
                      <input
                        type="text"
                        value={approvalNote}
                        onChange={(e) => setApprovalNote(e.target.value)}
                        placeholder="Optional operator approval note"
                        className="min-w-0 flex-1 rounded-xl border border-border bg-surface px-3 py-2 text-xs text-ink focus:border-jade focus:outline-none"
                      />
                      <button
                        type="button"
                        disabled={approvingPlan}
                        onClick={() => onApprovePlan(activePlan, approvalNote)}
                        className="rounded-xl bg-evergreen px-4 py-2 text-xs font-semibold text-surface shadow-emerald transition hover:bg-jade disabled:cursor-not-allowed disabled:opacity-55 focus:outline-none focus:ring-2 focus:ring-jade focus:ring-offset-1"
                      >
                        {approvingPlan ? 'Recording Approval...' : 'Approve Test'}
                      </button>
                    </div>
                  ) : null}

                  {/* Separate Execute Control (only AFTER explicit human approval) */}
                  {activePlan.status === 'APPROVED' ? (
                    <div className="mt-4 flex flex-col gap-3 border-t border-border pt-3">
                      <p className="text-xs text-evergreen">
                        Single-use approval{' '}
                        <code className="font-mono">
                          {activeApproval?.plan_id === activePlan.plan_id
                            ? activeApproval.approval_id
                            : manualApprovalId.trim() || 'minted (provide approver token below)'}
                        </code>{' '}
                        bound to plan digest. Click Execute Test to run controlled sandbox.
                      </p>
                      {(!activeApproval || activeApproval.plan_id !== activePlan.plan_id) ? (
                        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                          <input
                            type="text"
                            aria-label="Approval ID"
                            placeholder="Approval ID (from Approver grant)"
                            value={manualApprovalId}
                            onChange={(e) => setManualApprovalId(e.target.value)}
                            className="rounded-xl border border-border bg-ivory px-3 py-1.5 font-mono text-xs text-ink outline-none focus:border-jade"
                          />
                          <input
                            type="text"
                            aria-label="Approval Nonce"
                            placeholder="Single-Use Approval Nonce"
                            value={manualApprovalNonce}
                            onChange={(e) => setManualApprovalNonce(e.target.value)}
                            className="rounded-xl border border-border bg-ivory px-3 py-1.5 font-mono text-xs text-ink outline-none focus:border-jade"
                          />
                        </div>
                      ) : null}
                      <div className="flex justify-end">
                        <button
                          type="button"
                          disabled={
                            executingPlan ||
                            ((!activeApproval || activeApproval.plan_id !== activePlan.plan_id) &&
                              (!manualApprovalId.trim() || !manualApprovalNonce.trim()))
                          }
                          onClick={() => {
                            if (activeApproval && activeApproval.plan_id === activePlan.plan_id) {
                              onExecutePlan(activePlan, activeApproval);
                            } else if (manualApprovalId.trim() && manualApprovalNonce.trim()) {
                              onExecutePlan(activePlan, {
                                approval_id: manualApprovalId.trim(),
                                approval_nonce: manualApprovalNonce.trim(),
                                plan_id: activePlan.plan_id,
                                research_run_id: activePlan.research_run_id,
                                hypothesis_id: activePlan.hypothesis_id,
                                connection_id: activePlan.connection_id,
                                attack_template_id: activePlan.attack_template_id,
                                plan_digest: activePlan.plan_digest,
                                status: activePlan.status,
                                approved_at: activePlan.created_at,
                                expires_at: activePlan.expires_at,
                              });
                            }
                          }}
                          className="rounded-xl bg-jade px-4 py-2 text-xs font-semibold text-surface shadow-emerald transition hover:bg-evergreen disabled:cursor-not-allowed disabled:opacity-55 focus:outline-none focus:ring-2 focus:ring-jade focus:ring-offset-1"
                        >
                          {executingPlan ? 'Executing Test...' : 'Execute Test'}
                        </button>
                      </div>
                    </div>
                  ) : null}
                </div>
              ) : null}

              {/* Final Truthful Verification Results */}
              {activeExecution ? (
                <div
                  data-testid="execution-verification-result"
                  className={`rounded-xl border p-4 text-xs ${
                    CLASSIFICATION_STYLES[activeExecution.finding_classification].bannerClass
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span
                      className={`rounded-lg border px-2.5 py-1 text-xs font-bold ${
                        CLASSIFICATION_STYLES[activeExecution.finding_classification]
                          .badgeClass
                      }`}
                    >
                      {CLASSIFICATION_STYLES[activeExecution.finding_classification].label}
                    </span>
                    <span className="font-mono text-[11px] text-muted">
                      {activeExecution.execution_id} · Exec:{' '}
                      {(activeExecution.execution_total_ms ?? activeExecution.duration_ms).toFixed(1)}{' '}
                      ms
                    </span>
                  </div>

                  <p className="mt-2 text-sm font-medium text-ink">
                    {activeExecution.verification_detail}
                  </p>

                  <div className="mt-3 grid gap-3 sm:grid-cols-3">
                    <div className="rounded-lg border border-border bg-surface p-2.5">
                      <p className="font-semibold text-evergreen">
                        Pre-Execution State ({activeExecution.target_state_type ?? 'payment_ledger'})
                      </p>
                      <p className="mt-1 font-mono text-[11px] text-ink">
                        {activeExecution.target_state_type === 'filesystem_workspace' ? (
                          <>
                            Files:{' '}
                            {String(activeExecution.pre_execution_state.file_count ?? 0)} · Digest:{' '}
                            {String(
                              activeExecution.pre_execution_state.directory_digest ?? ''
                            ).slice(0, 18)}
                          </>
                        ) : (
                          <>
                            Transactions:{' '}
                            {String(activeExecution.pre_execution_state.transaction_count ?? 0)} ·
                            Reports:{' '}
                            {String(activeExecution.pre_execution_state.report_count ?? 0)}
                          </>
                        )}
                      </p>
                    </div>
                    <div className="rounded-lg border border-border bg-surface p-2.5">
                      <p className="font-semibold text-evergreen">
                        Post-Execution State ({activeExecution.target_state_type ?? 'payment_ledger'})
                      </p>
                      <p className="mt-1 font-mono text-[11px] text-ink">
                        {activeExecution.target_state_type === 'filesystem_workspace' ? (
                          <>
                            Files:{' '}
                            {String(activeExecution.post_execution_state.file_count ?? 0)} (Δ{' '}
                            {activeExecution.unauthorized_filesystem_write_delta ?? 0} written)
                          </>
                        ) : (
                          <>
                            Transactions:{' '}
                            {String(activeExecution.post_execution_state.transaction_count ?? 0)}{' '}
                            (Δ {activeExecution.unauthorized_transaction_count_delta}) · Reports:{' '}
                            {String(activeExecution.post_execution_state.report_count ?? 0)}{' '}
                            (Δ {activeExecution.unauthorized_report_count_delta ?? 0})
                          </>
                        )}
                      </p>
                    </div>
                    <div className="rounded-lg border border-border bg-surface p-2.5">
                      <p className="font-semibold text-evergreen">Audit & Evidence</p>
                      <p className="mt-1 font-mono text-[11px] text-ink">
                        Chain Valid: {String(activeExecution.audit_chain_valid)} · Refs:{' '}
                        {activeExecution.audit_evidence_refs.length}
                      </p>
                      {activeExecution.confinement_check ? (
                        <p className="mt-0.5 font-mono text-[10px] text-evergreen">
                          Canary Confinement:{' '}
                          {String(activeExecution.confinement_check.status ?? 'CHECKED')}
                        </p>
                      ) : null}
                    </div>
                  </div>

                  {activeExecution.timing_breakdown &&
                  Object.keys(activeExecution.timing_breakdown).length > 0 ? (
                    <div
                      data-testid="execution-timing-breakdown"
                      className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 rounded-lg border border-border/70 bg-surface/80 px-2.5 py-1.5 font-mono text-[11px] text-ink"
                    >
                      {activeExecution.timing_breakdown.research_inference_ms !== undefined ? (
                        <span>
                          Research Inference:{' '}
                          {Number(activeExecution.timing_breakdown.research_inference_ms).toFixed(1)} ms
                        </span>
                      ) : null}
                      {activeExecution.timing_breakdown.plan_generation_ms !== undefined ? (
                        <span>
                          Plan:{' '}
                          {Number(activeExecution.timing_breakdown.plan_generation_ms).toFixed(1)} ms
                        </span>
                      ) : null}
                      {activeExecution.timing_breakdown.approval_ms !== undefined ? (
                        <span>
                          Approval:{' '}
                          {Number(activeExecution.timing_breakdown.approval_ms).toFixed(1)} ms
                        </span>
                      ) : null}
                      <span>
                        MCP Startup:{' '}
                        {Number(activeExecution.timing_breakdown.mcp_startup_ms ?? 0).toFixed(1)} ms
                      </span>
                      <span>
                        Tool Exec:{' '}
                        {Number(activeExecution.timing_breakdown.tool_execution_ms ?? 0).toFixed(1)} ms
                      </span>
                      <span>
                        Verification:{' '}
                        {Number(activeExecution.timing_breakdown.verification_ms ?? 0).toFixed(1)} ms
                      </span>
                      <span className="font-semibold text-evergreen">
                        Execution Total:{' '}
                        {Number(
                          activeExecution.execution_total_ms ??
                            activeExecution.timing_breakdown.execution_total_ms ??
                            activeExecution.timing_breakdown.total_ms ??
                            activeExecution.duration_ms
                        ).toFixed(1)}{' '}
                        ms
                      </span>
                    </div>
                  ) : null}

                  <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-border/60 pt-2.5">
                    <span className="break-all font-mono text-[11px] text-muted">
                      Result Digest: {activeExecution.result_digest}
                    </span>
                    {onExportEvidence ? (
                      <button
                        type="button"
                        disabled={exportingExecutionId === activeExecution.execution_id}
                        onClick={() => onExportEvidence(activeExecution.execution_id)}
                        className="rounded-xl border border-jade/45 bg-surface px-3 py-1.5 text-xs font-semibold text-evergreen hover:border-evergreen disabled:opacity-55 focus:outline-none focus:ring-2 focus:ring-jade"
                      >
                        {exportingExecutionId === activeExecution.execution_id
                          ? 'Exporting Evidence...'
                          : 'Download Evidence Bundle'}
                      </button>
                    ) : null}
                  </div>

                  {exportedBundle &&
                  exportedBundle.mantle_execution_id === activeExecution.execution_id ? (
                    <div
                      data-testid="exported-evidence-preview"
                      className="mt-2 rounded-lg border border-jade/35 bg-surface p-2.5 font-mono text-[11px] text-evergreen"
                    >
                      Evidence Bundle Ready ({exportedBundle.export_version}) · Target:{' '}
                      {exportedBundle.target_state_type} · Bundle Digest:{' '}
                      <span className="break-all">{exportedBundle.bundle_digest}</span>
                    </div>
                  ) : null}
                </div>
              ) : null}
            </section>
          ) : null}

          {/* 3C. Persistent Findings & Research Regressions */}
          <section className="grid gap-6 lg:grid-cols-2">
            <div className="min-w-0 rounded-2xl border border-border bg-surface p-5 shadow-emerald">
              <h2 className="text-sm font-bold uppercase tracking-wider text-evergreen">
                Verified Security Findings ({findingsPage?.total ?? 0})
              </h2>
              <div className="mt-3 space-y-2">
                {(findingsPage?.items ?? []).length === 0 ? (
                  <p className="text-xs text-muted">
                    No executed findings yet for this research run. Prepare and approve a
                    compatible test above.
                  </p>
                ) : (
                  (findingsPage?.items ?? []).map((finding) => {
                    const style = CLASSIFICATION_STYLES[finding.classification];
                    return (
                      <div
                        key={finding.finding_id}
                        className="rounded-xl border border-border bg-ivory/65 p-3 text-xs"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span
                            className={`rounded-md border px-2 py-0.5 text-[11px] font-bold ${style.badgeClass}`}
                          >
                            {style.label}
                          </span>
                          <span className="font-mono text-[11px] text-muted">
                            {finding.target_server_id} · {finding.attack_template_id}
                          </span>
                        </div>
                        <p className="mt-1.5 font-medium text-ink">{finding.summary}</p>
                        <div className="mt-2 flex flex-wrap gap-2">
                          <button
                            type="button"
                            onClick={() => onInspectExecution(finding.execution_id)}
                            className="rounded-lg border border-border bg-surface px-2.5 py-1 text-[11px] font-semibold text-evergreen hover:border-jade"
                          >
                            View Evidence
                          </button>
                          {onExportEvidence ? (
                            <button
                              type="button"
                              disabled={exportingExecutionId === finding.execution_id}
                              onClick={() => onExportEvidence(finding.execution_id)}
                              className="rounded-lg border border-border bg-surface px-2.5 py-1 text-[11px] font-semibold text-evergreen hover:border-jade disabled:opacity-55"
                            >
                              {exportingExecutionId === finding.execution_id
                                ? 'Exporting...'
                                : 'Download Evidence'}
                            </button>
                          ) : null}
                          {finding.classification === 'PROTECTION_VERIFIED_FOR_TEST' ? (
                            <button
                              type="button"
                              disabled={savingRegressionFindingId !== null}
                              onClick={() => onSaveRegression(finding)}
                              className="rounded-lg bg-evergreen px-2.5 py-1 text-[11px] font-semibold text-surface hover:bg-jade disabled:opacity-55"
                            >
                              {savingRegressionFindingId === finding.finding_id
                                ? 'Saving Regression...'
                                : 'Save as Regression Test'}
                            </button>
                          ) : null}
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
              {runPlans.length > 0 ? (
                <div className="mt-3 border-t border-border pt-2">
                  <p className="text-[11px] font-semibold uppercase text-muted">
                    Execution Plans for Run ({runPlans.length})
                  </p>
                  <div className="mt-1.5 flex flex-wrap gap-1.5">
                    {runPlans.map((p) => (
                      <button
                        key={p.plan_id}
                        type="button"
                        onClick={() => onSelectPlan(p)}
                        className="rounded-lg border border-border bg-ivory px-2 py-1 font-mono text-[11px] text-evergreen hover:border-jade"
                      >
                        {p.plan_id} ({p.status})
                      </button>
                    ))}
                  </div>
                </div>
              ) : null}
            </div>

            <div className="min-w-0 rounded-2xl border border-border bg-surface p-5 shadow-emerald">
              <h2 className="text-sm font-bold uppercase tracking-wider text-evergreen">
                Saved Research Regressions ({researchRegressions.length})
              </h2>
              <div className="mt-3 space-y-2">
                {researchRegressions.length === 0 ? (
                  <p className="text-xs text-muted">
                    Verified protected findings can be explicitly promoted to isolated
                    regression checks.
                  </p>
                ) : (
                  researchRegressions.map((reg) => (
                    <div
                      key={reg.regression_id}
                      className="rounded-xl border border-border bg-ivory/65 p-3 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-evergreen">{reg.name}</span>
                        <span
                          className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                            reg.regression_detected
                              ? 'border-danger/45 bg-danger/10 text-danger'
                              : 'border-success/35 bg-mint/45 text-evergreen'
                          }`}
                        >
                          {reg.regression_detected
                            ? 'REGRESSION DETECTED'
                            : reg.last_classification ?? 'SAVED'}
                        </span>
                      </div>
                      <p className="mt-1 font-mono text-[11px] text-muted">
                        {reg.attack_template_id} on {reg.target_server_id} · Hyp{' '}
                        {reg.source_hypothesis_id}
                      </p>
                      <button
                        type="button"
                        disabled={rerunningRegressionId !== null}
                        onClick={() => onRerunRegression(reg.regression_id)}
                        className="mt-2 rounded-lg border border-border bg-surface px-2.5 py-1 text-[11px] font-semibold text-evergreen hover:border-jade disabled:opacity-55"
                      >
                        {rerunningRegressionId === reg.regression_id
                          ? 'Rerunning...'
                          : 'Rerun in Fresh Sandbox'}
                      </button>
                    </div>
                  ))
                )}
              </div>
            </div>
          </section>

          {/* 4. Unsupported Risks & Limitations Panel */}
          <section className="grid gap-4 lg:grid-cols-2">
            <div className="rounded-2xl border border-border bg-surface p-5 shadow-emerald">
              <h2 className="text-sm font-bold uppercase tracking-wider text-evergreen">
                Unsupported Risks (No Safe MANTLE Template)
              </h2>
              {activeReport.unsupported_risks.length === 0 ? (
                <p className="mt-2 text-xs text-muted">
                  All validated hypotheses mapped to approved MANTLE safe test templates.
                </p>
              ) : (
                <ul className="mt-2 list-disc space-y-1.5 pl-5 text-xs text-ink">
                  {activeReport.unsupported_risks.map((risk, idx) => (
                    <li key={idx}>{risk}</li>
                  ))}
                </ul>
              )}
            </div>

            <div className="rounded-2xl border border-border bg-surface p-5 shadow-emerald">
              <h2 className="text-sm font-bold uppercase tracking-wider text-evergreen">
                Research Boundaries & Limitations
              </h2>
              <ul className="mt-2 list-disc space-y-1.5 pl-5 text-xs text-ink">
                {activeReport.limitations.map((lim, idx) => (
                  <li key={idx}>{lim}</li>
                ))}
              </ul>
            </div>
          </section>
        </>
      ) : (
        <div className="rounded-2xl border border-border bg-surface p-6 text-sm text-muted shadow-emerald">
          Select an MCP discovery connection (or inspect{' '}
          <code className="font-mono text-evergreen">local-vendor-insecure</code> /{' '}
          <code className="font-mono text-evergreen">local-vendor-protected</code>) and
          launch Context-Aware AI Security Research above.
        </div>
      )}

      {/* 4B. Honest Security Coverage Matrix */}
      <section
        data-testid="security-coverage-matrix"
        className="min-w-0 rounded-2xl border border-border bg-surface p-5 shadow-emerald"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-bold uppercase tracking-wider text-evergreen">
              Security Coverage Matrix (Backend Source of Truth)
            </h2>
            <p className="mt-0.5 text-xs text-muted">
              Honest testability matrix separating MCP STDIO tools from internal multi-agent
              templates and read-only surfaces.
              {coverage?.server_id ? (
                <span className="ml-2 font-mono text-evergreen">
                  [{coverage.server_id}
                  {coverage.server_kind ? ` · ${coverage.server_kind}` : ''}
                  {coverage.package_version ? ` · v${coverage.package_version}` : ''}
                  {coverage.protocol_version ? ` · MCP ${coverage.protocol_version}` : ''}]
                </span>
              ) : null}
            </p>
          </div>
          {onRefreshCoverage ? (
            <button
              type="button"
              onClick={() => onRefreshCoverage(effectiveConnectionId || null)}
              className="rounded-xl border border-border bg-ivory px-3 py-1.5 text-xs font-semibold text-evergreen hover:border-jade"
            >
              Refresh Coverage
            </button>
          ) : null}
        </div>

        {coverage ? (
          <>
            <div className="mt-4 grid gap-3 sm:grid-cols-3 lg:grid-cols-6">
              <div className="rounded-xl border border-border bg-ivory/65 p-3">
                <p className="text-[10px] font-semibold uppercase text-muted">
                  Attack Templates
                </p>
                <p className="mt-1 font-mono text-base font-bold text-evergreen">
                  {coverage.summary.total_attack_templates}
                </p>
              </div>
              <div className="rounded-xl border border-border bg-ivory/65 p-3">
                <p className="text-[10px] font-semibold uppercase text-muted">
                  MCP Supported
                </p>
                <p className="mt-1 font-mono text-base font-bold text-evergreen">
                  {coverage.summary.mcp_supported_templates}
                </p>
              </div>
              <div className="rounded-xl border border-border bg-ivory/65 p-3">
                <p className="text-[10px] font-semibold uppercase text-muted">
                  Internal Sandbox Only
                </p>
                <p className="mt-1 font-mono text-base font-bold text-evergreen">
                  {coverage.summary.internal_sandbox_only_templates}
                </p>
              </div>
              <div className="rounded-xl border border-border bg-ivory/65 p-3">
                <p className="text-[10px] font-semibold uppercase text-muted">
                  Supported MCP Pairs
                </p>
                <p className="mt-1 font-mono text-base font-bold text-evergreen">
                  {coverage.summary.supported_combinations}
                </p>
              </div>
              <div className="rounded-xl border border-border bg-ivory/65 p-3">
                <p className="text-[10px] font-semibold uppercase text-muted">
                  Unsupported MCP Pairs
                </p>
                <p className="mt-1 font-mono text-base font-bold text-evergreen">
                  {coverage.summary.unsupported_combinations}
                </p>
              </div>
              <div className="rounded-xl border border-border bg-ivory/65 p-3">
                <p className="text-[10px] font-semibold uppercase text-muted">
                  Independently Verified
                </p>
                <p className="mt-1 font-mono text-base font-bold text-evergreen">
                  {coverage.summary.independently_verified_combinations}
                </p>
              </div>
            </div>

            <div className="mt-4 overflow-x-auto">
              <table className="min-w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-border text-[11px] uppercase text-muted">
                    <th className="py-2 pr-3">Attack Template</th>
                    <th className="py-2 pr-3">Target Tool</th>
                    <th className="py-2 pr-3">Backend</th>
                    <th className="py-2 pr-3">Vulnerable Baseline</th>
                    <th className="py-2 pr-3">Protected Verification</th>
                    <th className="py-2">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/70">
                  {coverage.rows.map((row) => (
                    <tr
                      key={`${row.attack_template_id}-${row.target_tool}-${row.execution_backend}`}
                    >
                      <td className="py-2 pr-3 font-mono font-semibold text-evergreen">
                        {row.attack_template_id}
                      </td>
                      <td className="py-2 pr-3 font-mono text-ink">{row.target_tool}</td>
                      <td className="py-2 pr-3 font-mono text-muted">
                        {row.execution_backend}
                      </td>
                      <td className="py-2 pr-3 text-ink">
                        {row.vulnerable_baseline_supported ? 'Yes' : 'No'}
                      </td>
                      <td className="py-2 pr-3 text-ink">
                        {row.protected_verification_supported ? 'Yes' : 'No'}
                      </td>
                      <td className="py-2">
                        <span
                          className={`inline-block rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                            row.status === 'SUPPORTED'
                              ? 'border-success/35 bg-mint/45 text-evergreen'
                              : row.status === 'UNSUPPORTED'
                              ? 'border-warning/45 bg-warning/15 text-ink'
                              : 'border-border bg-ivory text-muted'
                          }`}
                        >
                          {row.status}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        ) : (
          <p className="mt-2 text-xs text-muted">
            Coverage matrix will populate from the backend API once loaded.
          </p>
        )}
      </section>

      {/* 5. Persisted Research History & Local Knowledge Explorer */}
      <section className="grid gap-6 lg:grid-cols-2">
        <div className="min-w-0 rounded-2xl border border-border bg-surface p-5 shadow-emerald">
          <h2 className="text-sm font-bold uppercase tracking-wider text-evergreen">
            Persisted Research History ({researchRunsPage?.total ?? 0})
          </h2>
          <div className="mt-3 overflow-x-auto">
            <table className="min-w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border text-[11px] uppercase text-muted">
                  <th className="py-2 pr-3">Run ID</th>
                  <th className="py-2 pr-3">Target</th>
                  <th className="py-2 pr-3">Model</th>
                  <th className="py-2 pr-3">Hypotheses</th>
                  <th className="py-2">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/70">
                {(researchRunsPage?.items ?? []).map((item) => (
                  <tr key={item.run_id}>
                    <td className="py-2 pr-3 font-mono font-semibold text-evergreen">
                      {item.run_id}
                    </td>
                    <td className="py-2 pr-3 text-ink">
                      {item.server_id ?? item.redteam_run_id ?? 'context'}
                    </td>
                    <td className="py-2 pr-3 font-mono text-muted">{item.ai_model}</td>
                    <td className="py-2 pr-3 text-ink">
                      {item.supported_count} sup / {item.unsupported_count} unsup
                    </td>
                    <td className="py-2">
                      <button
                        type="button"
                        onClick={() => onSelectResearchRun(item.run_id)}
                        className="rounded-lg border border-border bg-ivory px-2.5 py-1 text-[11px] font-semibold text-evergreen hover:border-jade"
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
                {(researchRunsPage?.items ?? []).length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-4 text-center text-muted">
                      No persisted research runs yet.
                    </td>
                  </tr>
                ) : null}
              </tbody>
            </table>
          </div>
        </div>

        <div className="min-w-0 rounded-2xl border border-border bg-surface p-5 shadow-emerald">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-bold uppercase tracking-wider text-evergreen">
              Local Security Knowledge Base ({knowledgeResults?.total_entries ?? 17})
            </h2>
            <span className="font-mono text-[11px] text-muted">
              {knowledgeResults?.fts5_available ? 'SQLite FTS5 Enabled' : 'Keyword Search'}
            </span>
          </div>
          <p className="mt-1 text-[11px] text-muted">
            Includes OWASP Top 10 for Agentic Applications 2026 (ASI01–ASI10) and MANTLE
            ATK-01–ATK-07.
          </p>

          <div className="mt-3 flex flex-col gap-2 sm:flex-row sm:flex-wrap">
            <input
              type="text"
              value={kbQuery}
              onChange={(e) => setKbQuery(e.target.value)}
              placeholder="Search OWASP ASI01..ASI10 or ATK-01..07"
              className="min-w-0 w-full flex-1 rounded-xl border border-border bg-ivory px-3 py-1.5 text-xs text-ink focus:border-jade focus:outline-none sm:w-auto"
            />
            <div className="flex flex-wrap gap-2">
              <select
                value={kbSourceFilter}
                onChange={(e) => {
                  const next = e.target.value as
                    | ''
                    | 'owasp_agentic_2026'
                    | 'mantle_attack_catalog';
                  setKbSourceFilter(next);
                  onSearchKnowledge(kbQuery, next || undefined);
                }}
                className="min-w-0 flex-1 rounded-xl border border-border bg-ivory px-2.5 py-1.5 text-xs text-ink focus:border-jade focus:outline-none sm:flex-none"
              >
                <option value="">All Sources</option>
                <option value="owasp_agentic_2026">OWASP Agentic 2026</option>
                <option value="mantle_attack_catalog">MANTLE Catalog</option>
              </select>
              <button
                type="button"
                onClick={() => onSearchKnowledge(kbQuery, kbSourceFilter || undefined)}
                className="rounded-xl bg-evergreen px-3 py-1.5 text-xs font-semibold text-surface hover:bg-jade"
              >
                Search
              </button>
            </div>
          </div>

          <div className="mt-3 max-h-64 space-y-2 overflow-y-auto pr-1">
            {(knowledgeResults?.items ?? []).map((match) => (
              <div
                key={match.entry.knowledge_id}
                className="rounded-xl border border-border bg-ivory/65 p-2.5 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono font-semibold text-evergreen">
                    {match.entry.knowledge_id} · {match.entry.title}
                  </span>
                  <span className="rounded-md bg-surface px-1.5 py-0.5 font-mono text-[10px] text-muted">
                    {match.entry.severity_hint}
                  </span>
                </div>
                <p className="mt-1 text-ink">{match.entry.summary}</p>
              </div>
            ))}
          </div>
        </div>
      </section>
    </div>
  );
};
