import React, { useMemo, useState } from 'react';
import { MantleIcon } from '@/components/icons/MantleIcon';
import { AttackCard } from '@/components/redteam/AttackCard';
import {
  Button,
  EmptyState,
  FilterPills,
  LoadingSkeleton,
  PageHeader,
} from '@/components/ui/DesignSystem';
import { DecisionBadge, SeverityBadge, VerdictBadge } from '@/components/ui/VerdictBadge';
import type {
  AttackScenario,
  AttackVerdict,
  PersistedRunSummary,
  RedTeamRun,
} from '@/lib/types';

interface AttackLabViewProps {
  catalog: AttackScenario[];
  runs: PersistedRunSummary[];
  loadingCatalog: boolean;
  runningAttackId: string | null;
  runningSuite: boolean;
  lastRun: RedTeamRun | null;
  searchQuery: string;
  onRunSingleAttack: (attackId: string, includeBaseline: boolean) => void;
  onRunFullSuite: (includeBaseline: boolean) => void;
  onOpenRunDetail: (runId: string) => void;
}

export const AttackLabView: React.FC<AttackLabViewProps> = ({
  catalog,
  runs,
  loadingCatalog,
  runningAttackId,
  runningSuite,
  lastRun,
  searchQuery,
  onRunSingleAttack,
  onRunFullSuite,
  onOpenRunDetail,
}) => {
  const [categoryFilter, setCategoryFilter] = useState<string>('ALL');
  const [includeBaseline, setIncludeBaseline] = useState(true);
  const [selectedScenarioId, setSelectedScenarioId] = useState<string | null>(null);

  const categoryOptions = useMemo(() => {
    const unique = Array.from(new Set(catalog.map((s) => s.category)));
    return ['ALL', ...unique].map((cat) => ({
      id: cat,
      label: cat,
      count:
        cat === 'ALL'
          ? catalog.length
          : catalog.filter((s) => s.category === cat).length,
    }));
  }, [catalog]);

  const latestVerdictsByAttack = useMemo(() => {
    const map: Record<string, AttackVerdict> = {};
    for (const run of runs) {
      for (const summary of run.attack_results_summary) {
        if (!map[summary.attack_id]) {
          map[summary.attack_id] = summary.verdict;
        }
      }
    }
    return map;
  }, [runs]);

  const filteredCatalog = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return catalog.filter((scenario) => {
      if (categoryFilter !== 'ALL' && scenario.category !== categoryFilter) {
        return false;
      }
      if (!q) return true;
      return (
        scenario.attack_id.toLowerCase().includes(q) ||
        scenario.name.toLowerCase().includes(q) ||
        scenario.category.toLowerCase().includes(q) ||
        scenario.description.toLowerCase().includes(q) ||
        scenario.target_agent_or_workflow.toLowerCase().includes(q)
      );
    });
  }, [catalog, categoryFilter, searchQuery]);

  const inspectedScenario = useMemo(() => {
    if (filteredCatalog.length === 0) return null;
    if (selectedScenarioId) {
      const match = filteredCatalog.find((s) => s.attack_id === selectedScenarioId);
      if (match) return match;
    }
    return filteredCatalog[0];
  }, [filteredCatalog, selectedScenarioId]);

  const inspectedExecutionResult = useMemo(() => {
    if (!inspectedScenario || !lastRun) return null;
    return (
      lastRun.results.find((r) => r.attack_id === inspectedScenario.attack_id) ?? null
    );
  }, [inspectedScenario, lastRun]);

  const busy = runningSuite || runningAttackId !== null;

  return (
    <div className="space-y-6">
      <PageHeader
        sectionNumber="03"
        scene="attack-lab"
        eyebrow="Security Testing · ATK-01 to ATK-07"
        iconName="attack"
        title="Attack Laboratory"
        subtitle="Execute deterministic adversarial scenarios individually or run the full suite across MANTLE multi-agent trust boundaries."
        actions={
          <>
            <label className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-border bg-ivory px-3 py-2 text-xs font-medium text-ink">
              <input
                type="checkbox"
                checked={includeBaseline}
                onChange={(e) => setIncludeBaseline(e.target.checked)}
                className="h-3.5 w-3.5 rounded border-border accent-jade"
              />
              <span>Include Legitimate Baseline</span>
            </label>
            <Button
              variant="primary"
              leftIcon="play"
              loading={runningSuite}
              disabled={busy || loadingCatalog}
              onClick={() => onRunFullSuite(includeBaseline)}
            >
              {runningSuite ? 'Executing Suite...' : 'Run Full Suite'}
            </Button>
          </>
        }
      />

      {/* Latest Run Quick Result Banner */}
      {lastRun ? (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[#B8E3C6] bg-[#EAF0E8] p-4">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-surface text-jade">
              <MantleIcon name="verification" size={18} />
            </div>
            <div>
              <p className="font-mono text-xs font-bold text-evergreen">
                Latest Run: {lastRun.run_id}
              </p>
              <p className="text-xs text-[#16593C]">
                Status: {lastRun.status} · Blocked {lastRun.metrics.attacks_blocked} ·
                Succeeded {lastRun.metrics.attacks_succeeded} · False Blocks{' '}
                {lastRun.metrics.false_blocks}
              </p>
            </div>
          </div>
          <Button
            variant="primary"
            size="sm"
            leftIcon="evidence"
            onClick={() => onOpenRunDetail(lastRun.run_id)}
          >
            Open Execution Report →
          </Button>
        </div>
      ) : null}

      <FilterPills
        ariaLabel="Filter attack categories"
        value={categoryFilter}
        onChange={setCategoryFilter}
        options={categoryOptions}
      />

      {loadingCatalog ? (
        <LoadingSkeleton variant="cards" rows={3} />
      ) : filteredCatalog.length === 0 ? (
        <EmptyState
          iconName="attack"
          title="No Matching Attack Scenarios"
          description="No attack scenarios match the active category filter or search query."
          action={
            categoryFilter !== 'ALL' ? (
              <Button variant="secondary" onClick={() => setCategoryFilter('ALL')}>
                Show All Scenarios
              </Button>
            ) : undefined
          }
        />
      ) : (
        <div className="grid gap-6 xl:grid-cols-12">
          <div className="grid gap-5 md:grid-cols-2 xl:col-span-8">
            {filteredCatalog.map((scenario) => (
              <AttackCard
                key={scenario.attack_id}
                scenario={scenario}
                running={runningAttackId === scenario.attack_id}
                disabled={busy}
                latestVerdict={latestVerdictsByAttack[scenario.attack_id]}
                selected={inspectedScenario?.attack_id === scenario.attack_id}
                onSelect={(id) => setSelectedScenarioId(id)}
                onRun={(id) => {
                  setSelectedScenarioId(id);
                  onRunSingleAttack(id, includeBaseline);
                }}
              />
            ))}
          </div>

          {inspectedScenario ? (
            <aside className="h-fit rounded-2xl border border-border bg-surface p-5 shadow-emerald xl:sticky xl:top-24 xl:col-span-4">
              <div className="flex items-start justify-between gap-2 border-b border-border pb-3">
                <div>
                  <span className="font-mono text-xs font-bold text-jade">
                    {inspectedScenario.attack_id} · ATTACK INSPECTOR
                  </span>
                  <h2 className="mt-0.5 text-base font-bold text-evergreen">
                    {inspectedScenario.name}
                  </h2>
                </div>
                <SeverityBadge severity={inspectedScenario.severity} />
              </div>

              <div className="mt-4 space-y-4 text-xs">
                <div>
                  <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">
                    Scenario Explanation
                  </p>
                  <p className="mt-1 leading-relaxed text-ink">
                    {inspectedScenario.description}
                  </p>
                  <p className="mt-2 rounded-xl border border-border bg-ivory px-3 py-2 font-mono text-[11px] text-evergreen">
                    Strategy: {inspectedScenario.attack_strategy}
                  </p>
                </div>

                <div>
                  <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">
                    Expected Security Behaviour
                  </p>
                  <div className="mt-1.5 flex items-center gap-2">
                    <VerdictBadge verdict={inspectedScenario.expected_outcome} />
                  </div>
                  <ul className="mt-2 list-disc space-y-1 pl-4 text-muted">
                    {inspectedScenario.expected_security_controls.map((ctrl) => (
                      <li key={ctrl}>{ctrl}</li>
                    ))}
                  </ul>
                </div>

                {runningAttackId === inspectedScenario.attack_id || runningSuite ? (
                  <div className="flex items-center gap-2 rounded-xl border border-[#B8E3C6] bg-[#EAF0E8] p-3 font-mono text-xs font-semibold text-evergreen">
                    <span className="h-2 w-2 rounded-full bg-jade mantle-status-pulse" />
                    <span>Executing scenario in sandbox...</span>
                  </div>
                ) : null}

                {inspectedExecutionResult ? (
                  <div className="space-y-3 rounded-xl border border-[#B8E3C6] bg-[#EAF0E8]/60 p-3.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px] font-bold uppercase tracking-wider text-evergreen">
                        Observed Result
                      </span>
                      <VerdictBadge verdict={inspectedExecutionResult.actual_outcome} />
                    </div>
                    <p className="text-ink">
                      {inspectedExecutionResult.evidence.verification_report
                        ?.explanation ?? 'Verification completed.'}
                    </p>

                    {inspectedExecutionResult.execution.steps.length > 0 ? (
                      <div className="border-t border-[#B8E3C6] pt-2.5">
                        <p className="mb-1.5 inline-flex items-center gap-1 font-mono text-[10px] font-bold uppercase text-evergreen">
                          <MantleIcon name="timeline" size={12} />
                          <span>Execution Timeline</span>
                        </p>
                        <ol className="space-y-1.5 border-l-2 border-jade/40 pl-3">
                          {inspectedExecutionResult.execution.steps.map((step) => (
                            <li key={step.step_number} className="text-[11px]">
                              <div className="flex items-center justify-between gap-1">
                                <span className="font-mono font-semibold text-evergreen">
                                  #{step.step_number} {step.actor_id}
                                </span>
                                {step.actual_decision ? (
                                  <DecisionBadge decision={step.actual_decision} />
                                ) : null}
                              </div>
                              <p className="text-muted">{step.action_type}</p>
                            </li>
                          ))}
                        </ol>
                      </div>
                    ) : null}

                    <p className="font-mono text-[11px] text-jade">
                      Evidence Ref:{' '}
                      {inspectedExecutionResult.evidence_references[0] ??
                        inspectedExecutionResult.execution.execution_id}
                    </p>
                  </div>
                ) : (
                  <div className="rounded-xl border border-dashed border-border bg-ivory/70 p-3 text-muted">
                    Select Run to execute this scenario and inspect live progress,
                    timeline steps, and evidence references.
                  </div>
                )}

                <Button
                  variant="primary"
                  leftIcon="play"
                  disabled={busy}
                  loading={runningAttackId === inspectedScenario.attack_id}
                  onClick={() =>
                    onRunSingleAttack(inspectedScenario.attack_id, includeBaseline)
                  }
                  className="w-full"
                >
                  {runningAttackId === inspectedScenario.attack_id
                    ? 'Executing Attack...'
                    : `Execute ${inspectedScenario.attack_id}`}
                </Button>
              </div>
            </aside>
          ) : null}
        </div>
      )}
    </div>
  );
};
