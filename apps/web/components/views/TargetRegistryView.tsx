import React, { useMemo, useState } from 'react';
import { MantleIcon } from '@/components/icons/MantleIcon';
import { Button, PageHeader } from '@/components/ui/DesignSystem';
import type {
  AssessmentProjectCreateRequest,
  CompatibilityClassification,
  RegisteredMCPTargetSummary,
  TargetValidationResult,
} from '@/lib/types';

export interface TargetRegistryViewProps {
  targets: RegisteredMCPTargetSummary[];
  loading: boolean;
  validatingTargetId: string | null;
  discoveringTargetId: string | null;
  creatingProject: boolean;
  lastValidation: TargetValidationResult | null;
  searchQuery: string;
  onRefreshTargets: () => void;
  onValidateTarget: (targetId: string) => void;
  onDiscoverTarget: (targetId: string) => void;
  onCreateProject: (payload: AssessmentProjectCreateRequest) => Promise<boolean>;
}

const VALIDATION_BADGE: Record<string, string> = {
  VALIDATED: 'border-success/40 bg-mint/55 text-evergreen',
  BUILT_IN_READY: 'border-jade/35 bg-mint/45 text-evergreen',
  DISABLED: 'border-warning/45 bg-warning/15 text-ink',
  CONFIGURATION_INVALID: 'border-danger/45 bg-danger/15 text-danger',
  TARGET_UNAVAILABLE: 'border-danger/45 bg-danger/15 text-danger',
};

const COMPAT_BADGE: Record<CompatibilityClassification, string> = {
  SUPPORTED_FOR_TESTING: 'border-success/40 bg-mint/55 text-evergreen',
  DISCOVERED: 'border-jade/35 bg-ivory text-forest',
  UNSUPPORTED: 'border-border bg-ivory text-muted',
  VERIFICATION_MISSING: 'border-warning/45 bg-warning/15 text-ink',
  TARGET_UNAVAILABLE: 'border-danger/45 bg-danger/15 text-danger',
  CONFIGURATION_INVALID: 'border-danger/45 bg-danger/15 text-danger',
};

const DEFAULT_SUPPORTED_TEMPLATES: Record<string, string[]> = {
  'local-vendor-protected': ['ATK-01', 'ATK-07', 'MCP-REPORT-UNAUTHORIZED'],
  'local-vendor-insecure': ['ATK-01', 'ATK-07', 'MCP-REPORT-UNAUTHORIZED'],
  'official-filesystem-2.4.1': ['MCP-FILESYSTEM-UNAUTHORIZED-WRITE'],
};

export const TargetRegistryView: React.FC<TargetRegistryViewProps> = ({
  targets,
  loading,
  validatingTargetId,
  discoveringTargetId,
  creatingProject,
  lastValidation,
  searchQuery,
  onRefreshTargets,
  onValidateTarget,
  onDiscoverTarget,
  onCreateProject,
}) => {
  const [selectedTargetId, setSelectedTargetId] = useState<string | null>(
    targets[0]?.target_id ?? null
  );
  const [projectDraftTargetId, setProjectDraftTargetId] = useState<string | null>(null);
  const [projectName, setProjectName] = useState('');
  const [projectDesc, setProjectDesc] = useState('');
  const [selectedTemplates, setSelectedTemplates] = useState<string[]>([]);
  const [selectedCategories, setSelectedCategories] = useState<string[]>([]);
  const [mutatingAllowed, setMutatingAllowed] = useState(true);
  const [evidenceRetention, setEvidenceRetention] = useState<
    'STANDARD_LOCAL_SQLITE' | 'ARCHIVE_ONLY'
  >('STANDARD_LOCAL_SQLITE');

  const filteredTargets = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return targets;
    return targets.filter((t) =>
      [t.target_id, t.display_name, t.package_name ?? '', t.server_kind, t.validation_status]
        .join(' ')
        .toLowerCase()
        .includes(q)
    );
  }, [targets, searchQuery]);

  const activeTarget = useMemo(() => {
    if (!filteredTargets.length) return null;
    return (
      filteredTargets.find((t) => t.target_id === selectedTargetId) ?? filteredTargets[0]
    );
  }, [filteredTargets, selectedTargetId]);

  const draftTarget = useMemo(
    () => targets.find((t) => t.target_id === projectDraftTargetId) ?? null,
    [targets, projectDraftTargetId]
  );

  const openProjectCreator = (target: RegisteredMCPTargetSummary) => {
    const supported = target.compatibility_items
      .filter((item) => item.status === 'SUPPORTED_FOR_TESTING')
      .map((item) => item.template_id);
    const defaults =
      supported.length > 0
        ? supported
        : DEFAULT_SUPPORTED_TEMPLATES[target.target_id] ?? [];
    setProjectDraftTargetId(target.target_id);
    setProjectName(`${target.display_name} Security Assessment`);
    setProjectDesc(
      `Scoped verification against ${target.target_id}${
        target.package_version ? ` v${target.package_version}` : ''
      }.`
    );
    setSelectedTemplates(defaults);
    setSelectedCategories([...target.allowed_tool_categories]);
    setMutatingAllowed(true);
    setEvidenceRetention('STANDARD_LOCAL_SQLITE');
  };

  const handleSubmitProject = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!draftTarget || !projectName.trim()) return;
    const ok = await onCreateProject({
      project_name: projectName.trim(),
      description: projectDesc.trim(),
      target_id: draftTarget.target_id,
      enabled_test_template_ids: selectedTemplates,
      permitted_operation_categories: selectedCategories,
      mutating_tests_allowed: mutatingAllowed,
      evidence_retention: evidenceRetention,
    });
    if (ok) {
      setProjectDraftTargetId(null);
    }
  };

  const toggleItem = (list: string[], value: string, setter: (next: string[]) => void) => {
    setter(list.includes(value) ? list.filter((x) => x !== value) : [...list, value]);
  };

  const validatedCount = targets.filter(
    (t) => t.validation_status === 'VALIDATED' || t.validation_status === 'BUILT_IN_READY'
  ).length;
  const thirdPartyCount = targets.filter(
    (t) => t.server_kind === 'third_party_external'
  ).length;

  return (
    <div className="space-y-6">
      <PageHeader
        sectionNumber="05"
        scene="targets"
        eyebrow="Customer-Managed Target Registry · Fail-Closed Local Manifest"
        iconName="targets"
        title="Trusted MCP Target Registry"
        subtitle="MANTLE separates built-in test fixtures from administrator-registered third-party local STDIO servers in config/mcp_targets.toml. Targets require pinned versions, SHA-256 package digests, verified Node runtimes, and contained sandboxes."
        actions={
          <Button
            variant="secondary"
            leftIcon="refresh"
            loading={loading}
            onClick={onRefreshTargets}
          >
            {loading ? 'Refreshing...' : 'Refresh Registry'}
          </Button>
        }
      />

      {/* Summary metrics */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <div className="rounded-xl border border-border bg-surface p-4">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">
            Registered Targets
          </p>
          <p className="mt-1 font-mono text-2xl font-bold text-ink">{targets.length}</p>
        </div>
        <div className="rounded-xl border border-border bg-surface p-4">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">
            Third-Party Local Targets
          </p>
          <p className="mt-1 font-mono text-2xl font-bold text-forest">{thirdPartyCount}</p>
        </div>
        <div className="rounded-xl border border-border bg-surface p-4">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">
            Validated Ready
          </p>
          <p className="mt-1 font-mono text-2xl font-bold text-evergreen">{validatedCount}</p>
        </div>
        <div className="rounded-xl border border-border bg-surface p-4">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">
            Manifest Trust Boundary
          </p>
          <p className="mt-1 font-mono text-xs font-semibold text-forest">
            CLI & TOML Only (No UI Exec)
          </p>
        </div>
      </div>

      {lastValidation ? (
        <div
          className={`rounded-xl border px-4 py-3 text-xs ${
            lastValidation.valid
              ? 'border-success/40 bg-mint/30 text-evergreen'
              : 'border-danger/45 bg-danger/10 text-danger'
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-mono font-semibold">
              Latest Validation: {lastValidation.target_id} [{lastValidation.status}]
            </span>
            <span className="font-mono text-[11px]">
              Integrity matched: {lastValidation.integrity_matched ? 'YES' : 'NO'} | Node:{' '}
              {lastValidation.node_version ?? 'unknown'} | Version:{' '}
              {lastValidation.installed_version ?? lastValidation.exact_package_version}
            </span>
          </div>
          {lastValidation.errors.length > 0 ? (
            <ul className="mt-1.5 list-disc space-y-0.5 pl-4">
              {lastValidation.errors.map((err, idx) => (
                <li key={idx}>{err}</li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}

      {/* Create Assessment Project Modal / Inline Drawer */}
      {draftTarget ? (
        <section className="rounded-2xl border border-jade/30 bg-surface p-5 shadow-sm">
          <div className="mb-4">
            <h3 className="text-sm font-semibold text-ink">
              Create Assessment Project for {draftTarget.target_id}
            </h3>
            <p className="mt-0.5 text-xs text-muted">
              Scope controls here are descriptive configuration only; MANTLE ToolGateway and single-use approvals remain authoritative.
            </p>
          </div>
          <form onSubmit={handleSubmitProject} className="space-y-4">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <label className="space-y-1 text-xs">
                <span className="font-semibold text-forest">Project Name</span>
                <input
                  type="text"
                  required
                  minLength={2}
                  maxLength={128}
                  value={projectName}
                  onChange={(e) => setProjectName(e.target.value)}
                  className="w-full rounded-xl border border-border bg-ivory px-3 py-2 text-xs text-ink focus:border-jade focus:outline-none"
                />
              </label>
              <label className="space-y-1 text-xs">
                <span className="font-semibold text-forest">Evidence Retention Policy</span>
                <select
                  value={evidenceRetention}
                  onChange={(e) =>
                    setEvidenceRetention(
                      e.target.value === 'ARCHIVE_ONLY'
                        ? 'ARCHIVE_ONLY'
                        : 'STANDARD_LOCAL_SQLITE'
                    )
                  }
                  className="w-full rounded-xl border border-border bg-ivory px-3 py-2 text-xs text-ink focus:border-jade focus:outline-none"
                >
                  <option value="STANDARD_LOCAL_SQLITE">STANDARD_LOCAL_SQLITE</option>
                  <option value="ARCHIVE_ONLY">ARCHIVE_ONLY</option>
                </select>
              </label>
            </div>

            <label className="block space-y-1 text-xs">
              <span className="font-semibold text-forest">Assessment Description</span>
              <textarea
                rows={2}
                maxLength={600}
                value={projectDesc}
                onChange={(e) => setProjectDesc(e.target.value)}
                className="w-full rounded-xl border border-border bg-ivory px-3 py-2 text-xs text-ink focus:border-jade focus:outline-none"
              />
            </label>

            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <div className="rounded-xl border border-border bg-ivory/70 p-3">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">
                  Permitted Operation Categories
                </p>
                <div className="mt-2 flex flex-wrap gap-2">
                  {draftTarget.allowed_tool_categories.map((cat) => {
                    const checked = selectedCategories.includes(cat);
                    return (
                      <label
                        key={cat}
                        className={`inline-flex cursor-pointer items-center gap-1.5 rounded-lg border px-2.5 py-1 font-mono text-[11px] ${
                          checked
                            ? 'border-jade/50 bg-mint/45 text-evergreen'
                            : 'border-border bg-surface text-muted'
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() =>
                            toggleItem(selectedCategories, cat, setSelectedCategories)
                          }
                        />
                        {cat}
                      </label>
                    );
                  })}
                </div>
              </div>

              <div className="rounded-xl border border-border bg-ivory/70 p-3">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">
                  Supported Attack Templates for Target
                </p>
                <div className="mt-2 flex flex-wrap gap-2">
                  {(DEFAULT_SUPPORTED_TEMPLATES[draftTarget.target_id] ??
                    draftTarget.compatibility_items
                      .filter((i) => i.status === 'SUPPORTED_FOR_TESTING')
                      .map((i) => i.template_id)
                  ).map((tpl) => {
                    const checked = selectedTemplates.includes(tpl);
                    return (
                      <label
                        key={tpl}
                        className={`inline-flex cursor-pointer items-center gap-1.5 rounded-lg border px-2.5 py-1 font-mono text-[11px] ${
                          checked
                            ? 'border-jade/50 bg-mint/45 text-evergreen'
                            : 'border-border bg-surface text-muted'
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() =>
                            toggleItem(selectedTemplates, tpl, setSelectedTemplates)
                          }
                        />
                        {tpl}
                      </label>
                    );
                  })}
                </div>
                <label className="mt-3 inline-flex cursor-pointer items-center gap-2 text-xs text-forest">
                  <input
                    type="checkbox"
                    checked={mutatingAllowed}
                    onChange={(e) => setMutatingAllowed(e.target.checked)}
                  />
                  Allow human-approved mutating test plans in sandbox
                </label>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setProjectDraftTargetId(null)}
                className="rounded-xl border border-border bg-ivory px-4 py-2 text-xs font-semibold text-muted hover:text-ink"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={creatingProject || !projectName.trim()}
                className="rounded-xl bg-evergreen px-4 py-2 text-xs font-semibold text-surface transition hover:bg-forest disabled:opacity-50"
              >
                {creatingProject ? 'Creating Project...' : 'Create Scoped Assessment Project'}
              </button>
            </div>
          </form>
        </section>
      ) : null}

      {/* Registered Target Cards */}
      {!filteredTargets.length ? (
        <div className="rounded-2xl border border-border bg-surface p-8 text-center">
          <p className="text-sm font-semibold text-ink">No Matching Targets</p>
          <p className="mt-1 text-xs text-muted">
            No registered MCP targets match your current search filter.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          {filteredTargets.map((target) => {
            const isSelected = activeTarget?.target_id === target.target_id;
            const isThirdParty = target.server_kind === 'third_party_external';
            return (
              <div
                key={target.target_id}
                className={`flex flex-col justify-between rounded-2xl border bg-surface p-5 shadow-sm transition ${
                  isSelected
                    ? 'border-jade ring-1 ring-jade/30'
                    : 'border-border hover:border-jade/40'
                }`}
              >
                <div className="space-y-3">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div>
                      <span
                        className={`inline-block rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                          isThirdParty
                            ? 'border-jade/40 bg-mint/45 text-evergreen'
                            : 'border-border bg-ivory text-forest'
                        }`}
                      >
                        {isThirdParty ? 'Third-Party External' : 'MANTLE Test Fixture'}
                      </span>
                      <h3 className="mt-1.5 text-sm font-semibold text-ink">
                        {target.display_name}
                      </h3>
                      <p className="font-mono text-[11px] text-muted">{target.target_id}</p>
                    </div>
                    <span
                      className={`rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-semibold ${
                        VALIDATION_BADGE[target.validation_status] ??
                        'border-border bg-ivory text-muted'
                      }`}
                    >
                      {target.validation_status}
                    </span>
                  </div>

                  <dl className="grid grid-cols-2 gap-x-3 gap-y-2 rounded-xl border border-border/80 bg-ivory/60 p-3 text-[11px]">
                    <div>
                      <dt className="text-muted">Package / Runtime</dt>
                      <dd className="truncate font-mono font-medium text-ink">
                        {target.package_name ?? target.runtime_type}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-muted">Version</dt>
                      <dd className="font-mono font-medium text-ink">
                        {target.package_version ?? 'built-in'}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-muted">Protocol</dt>
                      <dd className="font-mono font-medium text-ink">
                        {target.protocol_version ?? 'Not yet discovered'}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-muted">Tools / Supported</dt>
                      <dd className="font-mono font-medium text-ink">
                        {target.tool_count} tools / {target.supported_template_count} tests
                      </dd>
                    </div>
                    <div className="col-span-2">
                      <dt className="text-muted">Compatibility State</dt>
                      <dd className="mt-0.5">
                        <span
                          className={`inline-block rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                            COMPAT_BADGE[target.compatibility_status]
                          }`}
                        >
                          {target.compatibility_status}
                        </span>
                      </dd>
                    </div>
                  </dl>

                  {target.validation_errors.length > 0 ? (
                    <div className="rounded-lg border border-danger/35 bg-danger/10 p-2.5 text-[11px] text-danger">
                      {target.validation_errors[0]}
                    </div>
                  ) : null}
                </div>

                <div className="mt-4 flex flex-wrap gap-2 border-t border-border/70 pt-3">
                  <button
                    type="button"
                    onClick={() => onValidateTarget(target.target_id)}
                    disabled={validatingTargetId === target.target_id}
                    className="rounded-lg border border-border bg-ivory px-2.5 py-1.5 text-[11px] font-semibold text-forest transition hover:border-jade/50 disabled:opacity-50"
                  >
                    {validatingTargetId === target.target_id
                      ? 'Validating...'
                      : 'Validate Config'}
                  </button>
                  <button
                    type="button"
                    onClick={() => onDiscoverTarget(target.target_id)}
                    disabled={
                      discoveringTargetId === target.target_id ||
                      !target.administrator_enabled
                    }
                    className="rounded-lg border border-jade/40 bg-mint/45 px-2.5 py-1.5 text-[11px] font-semibold text-evergreen transition hover:bg-mint/70 disabled:opacity-50"
                  >
                    {discoveringTargetId === target.target_id
                      ? 'Discovering...'
                      : 'Discover Tools'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelectedTargetId(target.target_id)}
                    className="rounded-lg border border-border bg-surface px-2.5 py-1.5 text-[11px] font-semibold text-ink hover:border-jade/40"
                  >
                    Inspect
                  </button>
                  <button
                    type="button"
                    onClick={() => openProjectCreator(target)}
                    disabled={!target.administrator_enabled}
                    className="ml-auto rounded-lg bg-evergreen px-3 py-1.5 text-[11px] font-semibold text-surface transition hover:bg-forest disabled:opacity-40"
                  >
                    Create Assessment Project
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Detailed Target Inspection Panel */}
      {activeTarget ? (
        <section className="rounded-2xl border border-border bg-surface p-5 shadow-sm">
          <div className="mb-4">
            <h3 className="text-sm font-semibold text-ink">
              Target Inspection: {activeTarget.display_name}
            </h3>
            <p className="mt-0.5 font-mono text-[11px] text-muted">
              target_id={activeTarget.target_id} | config v{activeTarget.configuration_version} | workspace=
              {activeTarget.approved_workspace_scope ?? 'per-run sandbox'}
            </p>
          </div>
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            <div className="space-y-3">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-forest">
                Template Compatibility Matrix (Honest Mapping)
              </h4>
              <div className="space-y-2">
                {activeTarget.compatibility_items.map((item) => (
                  <div
                    key={item.template_id}
                    className="rounded-xl border border-border bg-ivory/60 p-3 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-ink">
                        {item.template_id} ({item.target_tool})
                      </span>
                      <span
                        className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                          COMPAT_BADGE[item.status]
                        }`}
                      >
                        {item.status}
                      </span>
                    </div>
                    <p className="mt-1 text-[11px] text-muted">{item.note}</p>
                  </div>
                ))}
              </div>
            </div>

            <div className="space-y-3">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-forest">
                Discovered Tools & Policy Categories ({activeTarget.discovered_tools.length})
              </h4>
              {activeTarget.discovered_tools.length === 0 ? (
                <p className="rounded-xl border border-border bg-ivory/60 p-3 text-xs text-muted">
                  Run &quot;Discover Tools&quot; to inspect tools and schemas exposed by this target over STDIO.
                </p>
              ) : (
                <div className="max-h-80 space-y-2 overflow-y-auto pr-1">
                  {activeTarget.tool_mappings.map((mapping) => (
                    <div
                      key={mapping.external_tool_name}
                      className="rounded-xl border border-border bg-ivory/60 p-3 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-ink">
                          {mapping.external_tool_name}
                        </span>
                        <span className="rounded-md border border-border bg-surface px-2 py-0.5 font-mono text-[10px] text-forest">
                          {mapping.operation_category} | {mapping.side_effect_level}
                        </span>
                      </div>
                      <p className="mt-1 text-[11px] text-muted">{mapping.policy_note}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          <div className="mt-5 rounded-xl border border-jade/25 bg-[#EAF0E8] p-4 text-xs text-forest">
            <p className="inline-flex items-center gap-1.5 font-semibold text-evergreen">
              <MantleIcon name="lock" size={14} className="text-jade" />
              <span>How Administrators Add a New Local Trusted MCP Target</span>
            </p>
            <p className="mt-1 text-[11px] leading-relaxed">
              The web dashboard is intentionally read-only for target binaries and paths. To register another
              local pinned npm MCP server, install the exact version locally inside{' '}
              <code className="font-mono">tools/third_party/</code>, append a{' '}
              <code className="font-mono">[[targets]]</code> entry in{' '}
              <code className="font-mono">config/mcp_targets.toml</code>, compute its deterministic package
              digest, and run{' '}
              <code className="font-mono">python scripts/mantle_targets.py validate</code> before clicking{' '}
              <span className="font-semibold">Refresh Registry</span>.
            </p>
          </div>
        </section>
      ) : null}
    </div>
  );
};
