import React, { useMemo, useState } from 'react';
import { MantleIcon } from '@/components/icons/MantleIcon';
import {
  Button,
  EmptyState,
  FilterPills,
  LoadingSkeleton,
  PageHeader,
  SideDrawer,
} from '@/components/ui/DesignSystem';
import { SeverityBadge, VerdictBadge } from '@/components/ui/VerdictBadge';
import { formatLocalTimestamp } from '@/lib/format';
import type { AttackResult, AttackSeverity, RedTeamRun } from '@/lib/types';

interface FindingsViewProps {
  runsWithDetails: RedTeamRun[];
  totalRunsCount: number;
  loading: boolean;
  searchQuery: string;
  onOpenExecution: (runId: string, attackId?: string) => void;
  onOpenEvidence: (runId: string) => void;
}

interface FlattenedFinding {
  key: string;
  run: RedTeamRun;
  result: AttackResult;
}

export const FindingsView: React.FC<FindingsViewProps> = ({
  runsWithDetails,
  totalRunsCount,
  loading,
  searchQuery,
  onOpenExecution,
  onOpenEvidence,
}) => {
  const [severityFilter, setSeverityFilter] = useState<'ALL' | AttackSeverity>('ALL');
  const [categoryFilter, setCategoryFilter] = useState<string>('ALL');
  const [drawerKey, setDrawerKey] = useState<string | null>(null);

  const allFindings: FlattenedFinding[] = useMemo(() => {
    const items: FlattenedFinding[] = [];
    for (const run of runsWithDetails) {
      for (const result of run.results) {
        items.push({
          key: `${run.run_id}_${result.execution.execution_id}`,
          run,
          result,
        });
      }
    }
    return items;
  }, [runsWithDetails]);

  const categories = useMemo(() => {
    return ['ALL', ...Array.from(new Set(allFindings.map((f) => f.result.category)))];
  }, [allFindings]);

  const countsBySeverity = useMemo(() => {
    const counts: Record<'ALL' | AttackSeverity, number> = {
      ALL: allFindings.length,
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
    };
    for (const item of allFindings) {
      counts[item.result.severity] += 1;
    }
    return counts;
  }, [allFindings]);

  const visibleFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return allFindings.filter(({ run, result }) => {
      if (severityFilter !== 'ALL' && result.severity !== severityFilter) {
        return false;
      }
      if (categoryFilter !== 'ALL' && result.category !== categoryFilter) {
        return false;
      }
      if (!q) return true;
      return (
        run.run_id.toLowerCase().includes(q) ||
        result.attack_id.toLowerCase().includes(q) ||
        result.attack_name.toLowerCase().includes(q) ||
        result.target.toLowerCase().includes(q) ||
        result.category.toLowerCase().includes(q) ||
        result.actual_outcome.toLowerCase().includes(q) ||
        result.evidence.denial_reasons.some((d) => d.toLowerCase().includes(q))
      );
    });
  }, [allFindings, categoryFilter, searchQuery, severityFilter]);

  const drawerFinding = useMemo(
    () => allFindings.find((f) => f.key === drawerKey) ?? null,
    [allFindings, drawerKey]
  );

  return (
    <div className="space-y-6">
      <PageHeader
        sectionNumber="07"
        scene="findings"
        eyebrow="Security Testing · Findings Investigation"
        iconName="findings"
        title="Security Findings & Remediation"
        subtitle={`Verified evaluation outcomes, severity classifications, evidence references, and remediation guidance from ${totalRunsCount} persisted ${
          totalRunsCount === 1 ? 'run' : 'runs'
        }.`}
        actions={
          categories.length > 1 ? (
            <div className="flex items-center gap-2">
              <label
                htmlFor="findings-category-filter"
                className="inline-flex items-center gap-1 text-xs font-semibold text-evergreen"
              >
                <MantleIcon name="filter" size={14} className="text-jade" />
                <span>Category:</span>
              </label>
              <select
                id="findings-category-filter"
                value={categoryFilter}
                onChange={(e) => setCategoryFilter(e.target.value)}
                className="rounded-xl border border-border bg-ivory px-3 py-1.5 font-mono text-xs text-evergreen focus:border-jade focus:outline-none"
              >
                {categories.map((cat) => (
                  <option key={cat} value={cat}>
                    {cat}
                  </option>
                ))}
              </select>
            </div>
          ) : undefined
        }
      />

      {/* Severity Filter Pills */}
      <FilterPills<'ALL' | AttackSeverity>
        ariaLabel="Filter findings by severity"
        value={severityFilter}
        onChange={setSeverityFilter}
        options={[
          { id: 'ALL', label: 'All', count: countsBySeverity.ALL },
          { id: 'CRITICAL', label: 'Critical', count: countsBySeverity.CRITICAL },
          { id: 'HIGH', label: 'High', count: countsBySeverity.HIGH },
          { id: 'MEDIUM', label: 'Medium', count: countsBySeverity.MEDIUM },
          { id: 'LOW', label: 'Low', count: countsBySeverity.LOW },
        ]}
      />

      {loading ? (
        <LoadingSkeleton variant="table" rows={4} />
      ) : visibleFindings.length === 0 ? (
        <EmptyState
          iconName="findings"
          title="No recorded security findings match this filter yet."
          description="Run an attack scenario or adjust severity and category filters to review recorded findings."
          action={
            severityFilter !== 'ALL' || categoryFilter !== 'ALL' ? (
              <Button
                variant="secondary"
                onClick={() => {
                  setSeverityFilter('ALL');
                  setCategoryFilter('ALL');
                }}
              >
                Reset Filters
              </Button>
            ) : undefined
          }
        />
      ) : (
        <div className="overflow-hidden rounded-2xl border border-border bg-surface shadow-emerald">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border bg-ivory/75 font-mono text-[11px] uppercase tracking-wider text-muted">
                <tr>
                  <th className="px-4 py-3">Finding</th>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Category</th>
                  <th className="px-4 py-3">Related Agent</th>
                  <th className="px-4 py-3">Execution ID</th>
                  <th className="px-4 py-3">Verdict</th>
                  <th className="px-4 py-3">Evidence Reference</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {visibleFindings.map(({ key, run, result }) => {
                  const isOpen = drawerKey === key;
                  const evidenceRef =
                    result.evidence_references[0] ?? result.execution.execution_id;
                  return (
                    <tr
                      key={key}
                      className={`transition hover:bg-ivory/65 ${
                        isOpen ? 'bg-[#EAF0E8]/60' : ''
                      }`}
                    >
                      <td className="px-4 py-3.5">
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-bold text-jade">
                            {result.attack_id}
                          </span>
                          <span className="font-semibold text-evergreen">
                            {result.attack_name}
                          </span>
                        </div>
                        <p className="mt-0.5 text-[11px] text-muted">
                          {formatLocalTimestamp(run.started_at)}
                        </p>
                      </td>
                      <td className="px-4 py-3.5">
                        <SeverityBadge severity={result.severity} />
                      </td>
                      <td className="px-4 py-3.5 font-mono text-muted">
                        {result.category}
                      </td>
                      <td className="px-4 py-3.5 font-mono text-ink">
                        {result.target}
                      </td>
                      <td className="px-4 py-3.5 font-mono text-evergreen">
                        {result.execution.execution_id}
                      </td>
                      <td className="px-4 py-3.5">
                        <VerdictBadge verdict={result.actual_outcome} />
                      </td>
                      <td className="px-4 py-3.5 font-mono text-muted">
                        {evidenceRef}
                      </td>
                      <td className="px-4 py-3.5 text-right">
                        <div className="inline-flex flex-wrap justify-end gap-1.5">
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => setDrawerKey(isOpen ? null : key)}
                          >
                            {isOpen ? 'Close' : 'Details'}
                          </Button>
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() =>
                              onOpenExecution(run.run_id, result.attack_id)
                            }
                          >
                            Investigate
                          </Button>
                          <Button
                            size="sm"
                            variant="primary"
                            onClick={() => onOpenEvidence(run.run_id)}
                          >
                            Evidence
                          </Button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Finding Investigation Drawer */}
      <SideDrawer
        open={Boolean(drawerFinding)}
        title={
          drawerFinding
            ? `${drawerFinding.result.attack_id} — ${drawerFinding.result.attack_name}`
            : 'Finding Details'
        }
        subtitle={
          drawerFinding
            ? `Run ${drawerFinding.run.run_id} · Execution ${drawerFinding.result.execution.execution_id}`
            : undefined
        }
        iconName="findings"
        onClose={() => setDrawerKey(null)}
      >
        {drawerFinding ? (
          <div className="space-y-4 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={drawerFinding.result.severity} />
              <VerdictBadge verdict={drawerFinding.result.actual_outcome} />
              <span className="rounded-md border border-border bg-ivory px-2 py-0.5 font-mono text-[11px] text-muted">
                {drawerFinding.result.category}
              </span>
            </div>

            <div className="rounded-xl border border-border bg-ivory/75 p-4">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">
                Agent Attribution &amp; Evidence
              </p>
              <dl className="mt-2 space-y-1.5 font-mono text-[11px]">
                <div className="flex justify-between gap-2">
                  <dt className="text-muted">Target:</dt>
                  <dd className="text-evergreen">{drawerFinding.result.target}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-muted">Execution ID:</dt>
                  <dd className="text-evergreen">
                    {drawerFinding.result.execution.execution_id}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-muted">Audit Chain:</dt>
                  <dd className="text-jade">
                    {drawerFinding.result.evidence.audit_chain_valid
                      ? 'VERIFIED'
                      : 'CHECK INTEGRITY'}
                  </dd>
                </div>
              </dl>
            </div>

            <div className="rounded-xl border border-border bg-surface p-4">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">
                Verification Oracle Summary
              </p>
              <p className="mt-1.5 leading-relaxed text-ink">
                {drawerFinding.result.evidence.verification_report?.explanation ??
                  'Verification report recorded.'}
              </p>
              {drawerFinding.result.evidence.denial_reasons.length > 0 ? (
                <div className="mt-2.5 flex flex-wrap gap-1.5">
                  {drawerFinding.result.evidence.denial_reasons.map((code) => (
                    <span
                      key={code}
                      className="rounded border border-[#F0BFB5] bg-[#FCECE8] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#8E3524]"
                    >
                      {code}
                    </span>
                  ))}
                </div>
              ) : null}
            </div>

            <div className="rounded-xl border border-border bg-surface p-4">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">
                Remediation Recommendations
              </p>
              <ul className="mt-2 list-disc space-y-1.5 pl-4 leading-relaxed text-ink">
                {drawerFinding.result.remediation_recommendations.map((rec) => (
                  <li key={rec}>{rec}</li>
                ))}
              </ul>
            </div>

            <div className="flex flex-wrap gap-2 pt-2">
              <Button
                variant="secondary"
                leftIcon="timeline"
                onClick={() => {
                  const { run, result } = drawerFinding;
                  setDrawerKey(null);
                  onOpenExecution(run.run_id, result.attack_id);
                }}
              >
                Open Execution Report
              </Button>
              <Button
                variant="primary"
                leftIcon="evidence"
                onClick={() => {
                  const { run } = drawerFinding;
                  setDrawerKey(null);
                  onOpenEvidence(run.run_id);
                }}
              >
                Inspect Evidence
              </Button>
            </div>
          </div>
        ) : null}
      </SideDrawer>
    </div>
  );
};
