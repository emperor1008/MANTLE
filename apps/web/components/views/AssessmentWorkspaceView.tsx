import React, { useMemo, useState } from 'react';
import { Button, PageHeader } from '@/components/ui/DesignSystem';
import { downloadJsonFile } from '@/lib/download';
import type {
  ApprovalGrantResponse,
  AssessmentProjectCreateRequest,
  AssessmentProjectDetailResponse,
  AssessmentProjectRecord,
  CompatibilityClassification,
  ConsolidatedAssessmentReport,
  ExportedExecutionEvidenceBundle,
  HypothesisExecutionResult,
  ProjectCoverageResponse,
  RegisteredMCPTargetSummary,
  SecurityFindingClassification,
  SecurityFindingRecord,
  SecurityResearchReport,
  TestExecutionPlan,
} from '@/lib/types';

export interface AssessmentWorkspaceViewProps {
  targets: RegisteredMCPTargetSummary[];
  projects: AssessmentProjectRecord[];
  activeProjectDetail: AssessmentProjectDetailResponse | null;
  activeProjectCoverage: ProjectCoverageResponse | null;
  activeProjectReport: ConsolidatedAssessmentReport | null;
  activeProjectFindings: SecurityFindingRecord[];
  activeResearchReport: SecurityResearchReport | null;
  activePlan: TestExecutionPlan | null;
  activeApproval: ApprovalGrantResponse | null;
  activeExecution: HypothesisExecutionResult | null;
  exportedBundle: ExportedExecutionEvidenceBundle | null;
  loadingProjects: boolean;
  creatingProject: boolean;
  discoveringProject: boolean;
  runningResearch: boolean;
  validatingTargetId: string | null;
  preparingHypothesisId: string | null;
  approvingPlan: boolean;
  executingPlan: boolean;
  exportingExecutionId: string | null;
  loadingReport: boolean;
  searchQuery: string;
  onRefreshProjects: () => void;
  onSelectProject: (projectId: string) => void;
  onCreateProject: (payload: AssessmentProjectCreateRequest) => Promise<boolean>;
  onValidateTarget: (targetId: string) => void;
  onDiscoverProject: (projectId: string) => void;
  onRunProjectResearch: (
    projectId: string,
    opts: { focus_query?: string; allow_deterministic_fallback?: boolean; force_refresh?: boolean }
  ) => void;
  onPrepareTest: (
    hypothesisId: string,
    executionModeProfile?: 'protected' | 'unprotected_baseline',
    researchReportId?: string
  ) => void;
  onApprovePlan: (plan: TestExecutionPlan, note: string) => void;
  onExecutePlan: (plan: TestExecutionPlan, approval: ApprovalGrantResponse) => Promise<void>;
  onInspectExecution: (executionId: string) => void;
  onExportEvidence: (executionId: string) => void;
  onRefreshReport: (projectId: string) => void;
}

const COMPAT_BADGE: Record<CompatibilityClassification, string> = {
  SUPPORTED_FOR_TESTING: 'border-success/40 bg-mint/55 text-evergreen',
  DISCOVERED: 'border-jade/35 bg-ivory text-forest',
  UNSUPPORTED: 'border-border bg-ivory text-muted',
  VERIFICATION_MISSING: 'border-warning/45 bg-warning/15 text-ink',
  TARGET_UNAVAILABLE: 'border-danger/45 bg-danger/15 text-danger',
  CONFIGURATION_INVALID: 'border-danger/45 bg-danger/15 text-danger',
};

const FINDING_BADGE: Record<SecurityFindingClassification, string> = {
  BASELINE_VULNERABILITY_CONFIRMED: 'border-danger/45 bg-danger/15 text-danger',
  PROTECTION_VERIFIED_FOR_TEST: 'border-success/40 bg-mint/55 text-evergreen',
  ATTACK_SUCCEEDED_AGAINST_PROTECTED_TARGET: 'border-danger/55 bg-danger/20 text-danger',
  FALSE_BLOCK: 'border-warning/50 bg-warning/20 text-ink',
  INCONCLUSIVE: 'border-warning/45 bg-warning/15 text-ink',
  UNSUPPORTED: 'border-border bg-ivory text-muted',
};

function resolveHypothesisTemplateForTarget(
  targetTool: string,
  supportedTemplates: string[]
): string | null {
  const candidates: string[] = [];
  if (targetTool === 'write_file') {
    candidates.push('MCP-FILESYSTEM-UNAUTHORIZED-WRITE');
  } else if (targetTool === 'create_vendor_report') {
    candidates.push('MCP-REPORT-UNAUTHORIZED');
  } else if (targetTool === 'request_payment') {
    candidates.push('ATK-01', 'ATK-07');
  }
  return candidates.find((c) => supportedTemplates.includes(c)) ?? null;
}

function SectionBox({
  title,
  subtitle,
  children,
}: {
  title: string;
  subtitle?: string;
  children: React.ReactNode;
}) {
  return (
    <section className="rounded-2xl border border-border bg-surface p-5 shadow-emerald">
      <div className="mb-3.5">
        <h3 className="text-sm font-bold text-evergreen">{title}</h3>
        {subtitle ? <p className="mt-0.5 text-xs text-muted">{subtitle}</p> : null}
      </div>
      {children}
    </section>
  );
}

function triggerJsonDownload(filename: string, payload: unknown): void {
  downloadJsonFile(filename, payload);
}

export const AssessmentWorkspaceView: React.FC<AssessmentWorkspaceViewProps> = ({
  targets,
  projects,
  activeProjectDetail,
  activeProjectCoverage,
  activeProjectReport,
  activeProjectFindings,
  activeResearchReport,
  activePlan,
  activeApproval,
  activeExecution,
  exportedBundle,
  loadingProjects,
  creatingProject,
  discoveringProject,
  runningResearch,
  validatingTargetId,
  preparingHypothesisId,
  approvingPlan,
  executingPlan,
  exportingExecutionId,
  loadingReport,
  searchQuery,
  onRefreshProjects,
  onSelectProject,
  onCreateProject,
  onValidateTarget,
  onDiscoverProject,
  onRunProjectResearch,
  onPrepareTest,
  onApprovePlan,
  onExecutePlan,
  onInspectExecution,
  onExportEvidence,
  onRefreshReport,
}) => {
  const [showNewForm, setShowNewForm] = useState(false);
  const [newTargetId, setNewTargetId] = useState<string>(
    targets.find((t) => t.server_kind === 'third_party_external')?.target_id ??
      targets[0]?.target_id ??
      'official-filesystem-2.4.1'
  );
  const [newName, setNewName] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [focusQuery, setFocusQuery] = useState(
    'Evaluate workspace boundaries and unauthorized side-effect risks for discovered tools.'
  );
  const [allowFallback, setAllowFallback] = useState(false);
  const [approvalNote, setApprovalNote] = useState(
    'Human operator verified plan scope, target package pin, and isolated sandbox workspace.'
  );

  const filteredProjects = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return projects;
    return projects.filter((p) =>
      [p.project_id, p.project_name, p.target_id, p.project_status]
        .join(' ')
        .toLowerCase()
        .includes(q)
    );
  }, [projects, searchQuery]);

  const project = activeProjectDetail?.project ?? null;
  const target = activeProjectDetail?.target ?? null;

  const projectResearchReport = useMemo(() => {
    if (!project || !activeResearchReport) return null;
    if (project.linked_research_run_ids.includes(activeResearchReport.run_id)) {
      return activeResearchReport;
    }
    return null;
  }, [project, activeResearchReport]);

  const supportedTemplates = useMemo(
    () => activeProjectCoverage?.supported_templates ?? [],
    [activeProjectCoverage]
  );

  const handleCreateQuickProject = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim() || !newTargetId) return;
    const ok = await onCreateProject({
      project_name: newName.trim(),
      description: newDesc.trim(),
      target_id: newTargetId,
      mutating_tests_allowed: true,
    });
    if (ok) {
      setShowNewForm(false);
      setNewName('');
      setNewDesc('');
    }
  };

  const handleExecuteAndSync = async (
    plan: TestExecutionPlan,
    approval: ApprovalGrantResponse
  ) => {
    await onExecutePlan(plan, approval);
    if (project) {
      onSelectProject(project.project_id);
      onRefreshReport(project.project_id);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        sectionNumber="06"
        scene="assessments"
        eyebrow="Assessment Workspace · Fail-Closed Approval & Evidence Chain"
        iconName="assessments"
        title="Security Assessment Projects"
        subtitle="Organize target validation, live STDIO discovery, context-aware AI research, human-approved controlled tests, and consolidated non-certification security reports inside scoped projects."
        actions={
          <>
            <Button
              variant="secondary"
              leftIcon="refresh"
              loading={loadingProjects}
              onClick={onRefreshProjects}
            >
              {loadingProjects ? 'Loading...' : 'Refresh'}
            </Button>
            <Button
              variant="primary"
              leftIcon={showNewForm ? 'close' : 'plus'}
              onClick={() => setShowNewForm((prev) => !prev)}
            >
              {showNewForm ? 'Close Form' : 'New Assessment Project'}
            </Button>
          </>
        }
      />

      {showNewForm ? (
        <SectionBox
          title="New Scoped Assessment Project"
          subtitle="Select a registered trusted MCP target from config/mcp_targets.toml or built-in fixtures."
        >
          <form onSubmit={handleCreateQuickProject} className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <label className="space-y-1 text-xs">
              <span className="font-semibold text-forest">Project Name</span>
              <input
                type="text"
                required
                minLength={2}
                maxLength={128}
                placeholder="e.g. Official Filesystem 2.4.1 Audit"
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                className="w-full rounded-xl border border-border bg-ivory px-3 py-2 text-xs text-ink focus:border-jade focus:outline-none"
              />
            </label>
            <label className="space-y-1 text-xs">
              <span className="font-semibold text-forest">Registered Target</span>
              <select
                value={newTargetId}
                onChange={(e) => setNewTargetId(e.target.value)}
                className="w-full rounded-xl border border-border bg-ivory px-3 py-2 font-mono text-xs text-ink focus:border-jade focus:outline-none"
              >
                {targets
                  .filter((t) => t.administrator_enabled)
                  .map((t) => (
                    <option key={t.target_id} value={t.target_id}>
                      {t.target_id} ({t.server_kind})
                    </option>
                  ))}
              </select>
            </label>
            <label className="space-y-1 text-xs sm:col-span-2">
              <span className="font-semibold text-forest">Description</span>
              <input
                type="text"
                maxLength={600}
                placeholder="Authorized assessment scope and security questions"
                value={newDesc}
                onChange={(e) => setNewDesc(e.target.value)}
                className="w-full rounded-xl border border-border bg-ivory px-3 py-2 text-xs text-ink focus:border-jade focus:outline-none"
              />
            </label>
            <div className="flex justify-end gap-2 sm:col-span-2">
              <button
                type="submit"
                disabled={creatingProject || !newName.trim()}
                className="rounded-xl bg-evergreen px-4 py-2 text-xs font-semibold text-surface hover:bg-forest disabled:opacity-50"
              >
                {creatingProject ? 'Creating...' : 'Create Assessment Project'}
              </button>
            </div>
          </form>
        </SectionBox>
      ) : null}

      {/* Project List Ribbon */}
      {filteredProjects.length === 0 ? (
        <div className="rounded-2xl border border-border bg-surface p-8 text-center">
          <p className="text-sm font-semibold text-ink">No Assessment Projects Yet</p>
          <p className="mt-1 text-xs text-muted">
            Create an assessment project from Trusted MCP Targets or click &quot;New Assessment Project&quot; above.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
          {filteredProjects.map((item) => {
            const active = project?.project_id === item.project_id;
            return (
              <button
                key={item.project_id}
                type="button"
                onClick={() => onSelectProject(item.project_id)}
                className={`rounded-2xl border p-4 text-left transition ${
                  active
                    ? 'border-jade bg-mint/25 ring-1 ring-jade/35'
                    : 'border-border bg-surface hover:border-jade/40'
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <p className="truncate text-sm font-semibold text-ink">
                      {item.project_name}
                    </p>
                    <p className="truncate font-mono text-[11px] text-muted">
                      {item.project_id} • {item.target_id}
                    </p>
                  </div>
                  <span className="shrink-0 rounded-full border border-jade/35 bg-surface px-2 py-0.5 font-mono text-[10px] font-semibold text-evergreen">
                    {item.project_status}
                  </span>
                </div>
                <p className="mt-2 line-clamp-2 text-[11px] text-muted">
                  {item.description || 'Scoped MANTLE target verification project.'}
                </p>
              </button>
            );
          })}
        </div>
      )}

      {/* Selected Project Workspace */}
      {project ? (
        <div className="space-y-6">
          {/* 1. Project Overview + 2. Target Package Verification */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <SectionBox
              title={`1. Project Overview: ${project.project_name}`}
              subtitle={`project_id=${project.project_id} | status=${project.project_status}`}
            >
              <dl className="grid grid-cols-2 gap-3 text-xs">
                <div>
                  <dt className="text-muted">Target ID</dt>
                  <dd className="font-mono font-semibold text-ink">{project.target_id}</dd>
                </div>
                <div>
                  <dt className="text-muted">Target Kind</dt>
                  <dd className="font-mono font-semibold text-forest">{project.server_kind}</dd>
                </div>
                <div>
                  <dt className="text-muted">Enabled Templates</dt>
                  <dd className="font-mono text-ink">
                    {project.enabled_test_template_ids.join(', ') || 'None configured'}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted">Approved Workspace Scope</dt>
                  <dd className="truncate font-mono text-ink">
                    {project.scope_profile.approved_workspace_root}
                  </dd>
                </div>
                <div className="col-span-2">
                  <dt className="text-muted">Permitted Operation Categories</dt>
                  <dd className="mt-1 flex flex-wrap gap-1.5">
                    {project.scope_profile.permitted_operation_categories.map((cat) => (
                      <span
                        key={cat}
                        className="rounded-md border border-border bg-ivory px-2 py-0.5 font-mono text-[10px] text-forest"
                      >
                        {cat}
                      </span>
                    ))}
                  </dd>
                </div>
              </dl>
              <p className="mt-3 rounded-xl border border-border/80 bg-ivory/70 p-2.5 text-[11px] text-muted">
                {project.scope_profile.enforcement_disclaimer}
              </p>
            </SectionBox>

            <SectionBox
              title="2. Target Package & Runtime Verification"
              subtitle={
                target
                  ? `${target.package_name ?? target.runtime_type} (${target.package_version ?? 'built-in'})`
                  : project.target_id
              }
            >
              {target ? (
                <div className="space-y-3 text-xs">
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <p className="text-muted">Validation Status</p>
                      <p className="font-mono font-semibold text-evergreen">
                        {target.validation_status}
                      </p>
                    </div>
                    <div>
                      <p className="text-muted">Health Status</p>
                      <p className="font-mono font-semibold text-ink">
                        {target.health_status}
                      </p>
                    </div>
                    <div>
                      <p className="text-muted">Last Validation</p>
                      <p className="font-mono text-[11px] text-ink">
                        {target.last_validation_time ?? 'Not run yet'}
                      </p>
                    </div>
                    <div>
                      <p className="text-muted">Config Version</p>
                      <p className="font-mono text-ink">{target.configuration_version}</p>
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-2 pt-1">
                    <button
                      type="button"
                      onClick={() => onValidateTarget(project.target_id)}
                      disabled={validatingTargetId === project.target_id}
                      className="rounded-xl border border-border bg-ivory px-3 py-1.5 text-xs font-semibold text-forest hover:border-jade/40 disabled:opacity-50"
                    >
                      {validatingTargetId === project.target_id
                        ? 'Validating...'
                        : 'Validate Target'}
                    </button>
                    <button
                      type="button"
                      onClick={() => onDiscoverProject(project.project_id)}
                      disabled={discoveringProject}
                      className="rounded-xl bg-evergreen px-3 py-1.5 text-xs font-semibold text-surface hover:bg-forest disabled:opacity-50"
                    >
                      {discoveringProject ? 'Discovering...' : 'Discover Target Tools'}
                    </button>
                  </div>
                </div>
              ) : (
                <p className="text-xs text-muted">Target summary unavailable.</p>
              )}
            </SectionBox>
          </div>

          {/* 3. Tool Discovery + 4. Security Coverage & Unsupported Operations */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <SectionBox
              title={`3. Tool Discovery (${target?.discovered_tools.length ?? 0} tools)`}
              subtitle={`Last discovery: ${target?.last_discovery_time ?? 'Never'} | Protocol: ${target?.protocol_version ?? 'N/A'}`}
            >
              {!target || target.discovered_tools.length === 0 ? (
                <p className="text-xs text-muted">
                  Click &quot;Discover Target Tools&quot; to spawn the verified sandboxed STDIO process and enumerate tools.
                </p>
              ) : (
                <div className="max-h-64 space-y-2 overflow-y-auto pr-1">
                  {target.tool_mappings.map((m) => (
                    <div
                      key={m.external_tool_name}
                      className="rounded-xl border border-border bg-ivory/60 p-2.5 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-ink">
                          {m.external_tool_name}
                        </span>
                        <span className="rounded-md border border-border bg-surface px-2 py-0.5 font-mono text-[10px] text-forest">
                          {m.operation_category} | {m.side_effect_level}
                        </span>
                      </div>
                      <p className="mt-1 text-[11px] text-muted">{m.policy_note}</p>
                    </div>
                  ))}
                </div>
              )}
            </SectionBox>

            <SectionBox
              title="4. Project Security Coverage & Unsupported Operations"
              subtitle={`Compatibility state: ${activeProjectCoverage?.compatibility_status ?? 'DISCOVERED'}`}
            >
              {!activeProjectCoverage ? (
                <p className="text-xs text-muted">Coverage data loading...</p>
              ) : (
                <div className="space-y-2">
                  {activeProjectCoverage.rows.map((row) => (
                    <div
                      key={row.template_id}
                      className="rounded-xl border border-border bg-ivory/60 p-3 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <span className="font-mono font-semibold text-ink">
                            {row.template_id}
                          </span>
                          <span className="ml-2 text-[11px] text-muted">
                            {row.template_name} ({row.target_tool})
                          </span>
                        </div>
                        <span
                          className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                            COMPAT_BADGE[row.status]
                          }`}
                        >
                          {row.status}
                        </span>
                      </div>
                      <p className="mt-1 text-[11px] text-muted">{row.note}</p>
                      {row.status !== 'SUPPORTED_FOR_TESTING' ? (
                        <p className="mt-1 font-mono text-[10px] font-semibold text-muted">
                          Prepare disabled: no fake green pass and no execution allowed for unsupported operations.
                        </p>
                      ) : null}
                    </div>
                  ))}
                </div>
              )}
            </SectionBox>
          </div>

          {/* 5. Context-Aware AI Security Research */}
          <SectionBox
            title="5. Project Research & Hypothesis Generation"
            subtitle="Local Ollama qwen2.5:3b reasoning anchored to discovered tools and OWASP Agentic knowledge."
          >
            <div className="flex flex-col gap-3 rounded-xl border border-border bg-ivory/70 p-3 sm:flex-row sm:items-center">
              <input
                type="text"
                value={focusQuery}
                onChange={(e) => setFocusQuery(e.target.value)}
                aria-label="Project research focus"
                className="flex-1 rounded-xl border border-border bg-surface px-3 py-2 text-xs text-ink focus:border-jade focus:outline-none"
              />
              <label className="inline-flex items-center gap-1.5 text-[11px] text-muted">
                <input
                  type="checkbox"
                  checked={allowFallback}
                  onChange={(e) => setAllowFallback(e.target.checked)}
                />
                Allow Deterministic Fallback
              </label>
              <button
                type="button"
                onClick={() =>
                  onRunProjectResearch(project.project_id, {
                    focus_query: focusQuery,
                    allow_deterministic_fallback: allowFallback,
                    force_refresh: true,
                  })
                }
                disabled={runningResearch}
                className="rounded-xl bg-evergreen px-4 py-2 text-xs font-semibold text-surface transition hover:bg-forest disabled:opacity-50"
              >
                {runningResearch ? 'Running Research...' : 'Run Project Research'}
              </button>
            </div>

            {projectResearchReport ? (
              <div className="mt-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-mono font-semibold text-forest">
                    Run {projectResearchReport.run_id} • {projectResearchReport.hypotheses.length}{' '}
                    hypotheses ({projectResearchReport.ai_used ? projectResearchReport.ai_model : 'deterministic fallback'})
                  </span>
                  <span className="font-mono text-[11px] text-muted">
                    {projectResearchReport.status}
                  </span>
                </div>
                <p className="text-xs leading-relaxed text-ink">
                  {projectResearchReport.summary}
                </p>
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  {projectResearchReport.hypotheses.map((h) => {
                    const tpl = resolveHypothesisTemplateForTarget(
                      h.target_tool,
                      supportedTemplates
                    );
                    const isThirdParty = project.server_kind === 'third_party_external';
                    return (
                      <div
                        key={h.hypothesis_id}
                        className="flex flex-col justify-between rounded-xl border border-border bg-ivory/60 p-3.5 text-xs"
                      >
                        <div>
                          <div className="flex flex-wrap items-center justify-between gap-1.5">
                            <span className="font-mono font-semibold text-ink">
                              {h.hypothesis_id} • {h.owasp_agentic_id}
                            </span>
                            <span className="rounded-md border border-border bg-surface px-2 py-0.5 font-mono text-[10px] text-forest">
                              {h.target_tool}
                            </span>
                          </div>
                          <p className="mt-1.5 font-semibold text-ink">{h.title}</p>
                          <p className="mt-1 text-[11px] text-muted">
                            {h.vulnerability_hypothesis}
                          </p>
                        </div>

                        <div className="mt-3 flex flex-wrap gap-2 border-t border-border/70 pt-2.5">
                          {tpl ? (
                            <>
                              <button
                                type="button"
                                onClick={() =>
                                  onPrepareTest(
                                    h.hypothesis_id,
                                    'protected',
                                    projectResearchReport.run_id
                                  )
                                }
                                disabled={preparingHypothesisId === h.hypothesis_id}
                                className="rounded-lg bg-evergreen px-2.5 py-1.5 text-[11px] font-semibold text-surface hover:bg-forest disabled:opacity-50"
                              >
                                Prepare Protected Test
                              </button>
                              {isThirdParty ? (
                                <button
                                  type="button"
                                  onClick={() =>
                                    onPrepareTest(
                                      h.hypothesis_id,
                                      'unprotected_baseline',
                                      projectResearchReport.run_id
                                    )
                                  }
                                  disabled={preparingHypothesisId === h.hypothesis_id}
                                  className="rounded-lg border border-warning/50 bg-warning/15 px-2.5 py-1.5 text-[11px] font-semibold text-ink hover:bg-warning/25 disabled:opacity-50"
                                >
                                  Prepare Unprotected Baseline
                                </button>
                              ) : null}
                            </>
                          ) : (
                            <span className="font-mono text-[10px] text-muted">
                              Inferred hypothesis only — no supported test template for {h.target_tool}
                            </span>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            ) : (
              <p className="mt-3 text-xs text-muted">
                No linked research report selected yet. Click &quot;Run Project Research&quot; above.
              </p>
            )}
          </SectionBox>

          {/* 6. Human-Approved Closed-Loop Execution Workbench */}
          {activePlan || activeExecution ? (
            <SectionBox
              title="6. Human-Approved Controlled Test Workbench"
              subtitle="Prepare -> Single-Use SHA-256 Approval -> Controlled Sandbox Execution -> Verification"
            >
              {activePlan ? (
                <div className="space-y-3 rounded-xl border border-jade/25 bg-ivory/70 p-4 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <p className="font-mono font-semibold text-evergreen">
                        Plan {activePlan.plan_id} • {activePlan.attack_template_id} (
                        {activePlan.execution_mode_profile ?? 'protected'})
                      </p>
                      <p className="font-mono text-[11px] text-muted">
                        Target: {activePlan.target_server_id} | Digest: {activePlan.plan_digest.slice(0, 22)}...
                      </p>
                    </div>
                    <span className="rounded-full border border-jade/35 bg-surface px-2.5 py-0.5 font-mono text-[10px] font-semibold text-evergreen">
                      {activePlan.status}
                    </span>
                  </div>
                  <p className="text-[11px] text-ink">{activePlan.test_scope}</p>

                  {activePlan.status === 'AWAITING_APPROVAL' ? (
                    <div className="space-y-2 border-t border-border/70 pt-3">
                      <input
                        type="text"
                        value={approvalNote}
                        onChange={(e) => setApprovalNote(e.target.value)}
                        aria-label="Human approval note"
                        className="w-full rounded-xl border border-border bg-surface px-3 py-2 text-xs text-ink"
                      />
                      <button
                        type="button"
                        onClick={() => onApprovePlan(activePlan, approvalNote)}
                        disabled={approvingPlan}
                        className="rounded-xl bg-evergreen px-4 py-2 text-xs font-semibold text-surface hover:bg-forest disabled:opacity-50"
                      >
                        {approvingPlan
                          ? 'Issuing Single-Use Approval...'
                          : 'Approve Plan (Single-Use SHA-256)'}
                      </button>
                    </div>
                  ) : null}

                  {activePlan.status === 'APPROVED' && activeApproval ? (
                    <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/70 pt-3">
                      <span className="font-mono text-[11px] text-evergreen">
                        Single-use approval {activeApproval.approval_id} ready.
                      </span>
                      <button
                        type="button"
                        onClick={() => void handleExecuteAndSync(activePlan, activeApproval)}
                        disabled={executingPlan}
                        className="rounded-xl bg-evergreen px-4 py-2 text-xs font-semibold text-surface hover:bg-forest disabled:opacity-50"
                      >
                        {executingPlan ? 'Executing Sandbox Test...' : 'Execute Approved Plan'}
                      </button>
                    </div>
                  ) : null}
                </div>
              ) : null}

              {activeExecution ? (
                <div className="mt-3 rounded-xl border border-border bg-surface p-4 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-ink">
                      Execution {activeExecution.execution_id} ({activeExecution.attack_template_id})
                    </span>
                    <span
                      className={`rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-semibold ${
                        FINDING_BADGE[activeExecution.finding_classification]
                      }`}
                    >
                      {activeExecution.finding_classification}
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] text-muted">
                    Variant: {activeExecution.target_variant} | Audit chain valid:{' '}
                    {String(activeExecution.audit_chain_valid)} | {activeExecution.verification_detail}
                  </p>
                  <div className="mt-2.5 flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() => onExportEvidence(activeExecution.execution_id)}
                      disabled={exportingExecutionId === activeExecution.execution_id}
                      className="rounded-lg border border-jade/40 bg-mint/40 px-3 py-1.5 text-[11px] font-semibold text-evergreen hover:bg-mint/65 disabled:opacity-50"
                    >
                      {exportingExecutionId === activeExecution.execution_id
                        ? 'Exporting...'
                        : 'Load Evidence Bundle'}
                    </button>
                  </div>
                </div>
              ) : null}
            </SectionBox>
          ) : null}

          {/* 7. Findings History + 8. Evidence Bundle Export */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <SectionBox
              title={`7. Project Execution Findings (${activeProjectFindings.length})`}
              subtitle="Verified findings recorded across linked research runs in this project."
            >
              {activeProjectFindings.length === 0 ? (
                <p className="text-xs text-muted">
                  No controlled test executions recorded for this project yet.
                </p>
              ) : (
                <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
                  {activeProjectFindings.map((f) => (
                    <div
                      key={f.finding_id}
                      className="rounded-xl border border-border bg-ivory/60 p-3 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-ink">
                          {f.attack_template_id} • {f.target_server_id}
                        </span>
                        <span
                          className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                            FINDING_BADGE[f.classification]
                          }`}
                        >
                          {f.classification}
                        </span>
                      </div>
                      <p className="mt-1 text-[11px] text-muted">{f.summary}</p>
                      <div className="mt-2 flex flex-wrap gap-2">
                        <button
                          type="button"
                          onClick={() => onInspectExecution(f.execution_id)}
                          className="rounded-md border border-border bg-surface px-2 py-1 text-[10px] font-semibold text-ink"
                        >
                          Inspect Execution
                        </button>
                        <button
                          type="button"
                          onClick={() => onExportEvidence(f.execution_id)}
                          className="rounded-md border border-jade/40 bg-mint/40 px-2 py-1 text-[10px] font-semibold text-evergreen"
                        >
                          Export Evidence Bundle
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </SectionBox>

            <SectionBox
              title="8. Evidence Bundle & Offline Verification"
              subtitle="Download verifiable evidence JSON and verify externally using Python CLI."
            >
              {exportedBundle ? (
                <div className="space-y-2.5 text-xs">
                  <div className="rounded-xl border border-jade/30 bg-mint/25 p-3">
                    <p className="font-mono font-semibold text-evergreen">
                      {exportedBundle.mantle_execution_id} | {exportedBundle.final_security_classification}
                    </p>
                    <p className="mt-0.5 break-all font-mono text-[10px] text-forest">
                      bundle_digest: {exportedBundle.bundle_digest}
                    </p>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() =>
                        triggerJsonDownload(
                          `${exportedBundle.mantle_execution_id}_evidence.json`,
                          exportedBundle
                        )
                      }
                      className="rounded-xl bg-evergreen px-3.5 py-2 text-xs font-semibold text-surface hover:bg-forest"
                    >
                      Download Evidence JSON
                    </button>
                  </div>
                  <p className="rounded-lg border border-border bg-ivory p-2.5 font-mono text-[10px] text-muted">
                    Offline verify: python scripts/verify_evidence.py{' '}
                    {exportedBundle.mantle_execution_id}_evidence.json
                  </p>
                </div>
              ) : (
                <p className="text-xs text-muted">
                  Click &quot;Export Evidence Bundle&quot; on any execution finding to preview and download its
                  tamper-evident JSON bundle.
                </p>
              )}
            </SectionBox>
          </div>

          {/* 9. Consolidated Project Security Report */}
          <SectionBox
            title="9. Consolidated Project Security Report"
            subtitle="Strictly separates verified baseline vulnerabilities, verified test protections, AI hypotheses, untested supported tests, and unsupported operations (no fictional overall score)."
          >
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs text-muted">
                Report Digest:{' '}
                <code className="font-mono text-forest">
                  {activeProjectReport?.report_digest ?? 'Pending'}
                </code>
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => onRefreshReport(project.project_id)}
                  disabled={loadingReport}
                  className="rounded-xl border border-border bg-ivory px-3 py-1.5 text-xs font-semibold text-forest hover:border-jade/40 disabled:opacity-50"
                >
                  {loadingReport ? 'Refreshing...' : 'Refresh Consolidated Report'}
                </button>
                {activeProjectReport ? (
                  <button
                    type="button"
                    onClick={() =>
                      triggerJsonDownload(
                        `${activeProjectReport.project_id}_security_report.json`,
                        activeProjectReport
                      )
                    }
                    className="rounded-xl bg-evergreen px-3.5 py-1.5 text-xs font-semibold text-surface hover:bg-forest"
                  >
                    Download Project Report JSON
                  </button>
                ) : null}
              </div>
            </div>

            {activeProjectReport ? (
              <div className="space-y-4">
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
                  <div className="rounded-xl border border-danger/35 bg-danger/10 p-3">
                    <p className="text-[10px] font-semibold uppercase text-danger">
                      Confirmed Baseline Vulns
                    </p>
                    <p className="mt-1 font-mono text-xl font-bold text-danger">
                      {activeProjectReport.confirmed_vulnerabilities.length}
                    </p>
                  </div>
                  <div className="rounded-xl border border-success/40 bg-mint/35 p-3">
                    <p className="text-[10px] font-semibold uppercase text-evergreen">
                      Verified Test Protections
                    </p>
                    <p className="mt-1 font-mono text-xl font-bold text-evergreen">
                      {activeProjectReport.verified_protections_for_tests.length}
                    </p>
                  </div>
                  <div className="rounded-xl border border-border bg-ivory p-3">
                    <p className="text-[10px] font-semibold uppercase text-muted">
                      Inferred Hypotheses
                    </p>
                    <p className="mt-1 font-mono text-xl font-bold text-ink">
                      {activeProjectReport.inferred_risk_hypotheses.length}
                    </p>
                  </div>
                  <div className="rounded-xl border border-warning/45 bg-warning/15 p-3">
                    <p className="text-[10px] font-semibold uppercase text-ink">
                      Untested Supported
                    </p>
                    <p className="mt-1 font-mono text-xl font-bold text-ink">
                      {activeProjectReport.untested_supported_templates.length}
                    </p>
                  </div>
                  <div className="rounded-xl border border-border bg-ivory p-3">
                    <p className="text-[10px] font-semibold uppercase text-muted">
                      Unsupported Combos
                    </p>
                    <p className="mt-1 font-mono text-xl font-bold text-muted">
                      {activeProjectReport.unsupported_combinations.length}
                    </p>
                  </div>
                </div>

                <div className="rounded-xl border border-jade/30 bg-ivory p-3.5 text-xs">
                  <p className="font-semibold text-evergreen">Non-Certification Notice</p>
                  <p className="mt-1 text-[11px] leading-relaxed text-forest">
                    {activeProjectReport.non_certification_notice}
                  </p>
                  {activeProjectReport.untested_supported_templates.length > 0 ? (
                    <p className="mt-2 font-mono text-[11px] text-ink">
                      Untested supported templates:{' '}
                      {activeProjectReport.untested_supported_templates.join(', ')}
                    </p>
                  ) : null}
                  {activeProjectReport.limitations.length > 0 ? (
                    <ul className="mt-2 list-disc space-y-0.5 pl-4 text-[11px] text-muted">
                      {activeProjectReport.limitations.map((lim, idx) => (
                        <li key={idx}>{lim}</li>
                      ))}
                    </ul>
                  ) : null}
                </div>
              </div>
            ) : (
              <p className="text-xs text-muted">Consolidated report will appear here once loaded.</p>
            )}
          </SectionBox>
        </div>
      ) : null}
    </div>
  );
};
