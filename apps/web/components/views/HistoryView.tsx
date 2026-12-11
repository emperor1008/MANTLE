import React, { useMemo, useState } from 'react';
import { MantleIcon } from '@/components/icons/MantleIcon';
import {
  Button,
  EmptyState,
  FilterPills,
  LoadingSkeleton,
  PageHeader,
} from '@/components/ui/DesignSystem';
import { StatusBadge } from '@/components/ui/VerdictBadge';
import { formatLocalTimestamp, truncateDigest } from '@/lib/format';
import type { PaginatedRunsResponse } from '@/lib/types';

interface HistoryViewProps {
  runsPage: PaginatedRunsResponse | null;
  loading: boolean;
  searchQuery: string;
  onPageChange: (offset: number) => void;
  onOpenRun: (runId: string) => void;
  onOpenEvidence: (runId: string) => void;
  onReplayRun: (runId: string) => void;
}

type StatusTab = 'ALL' | 'COMPLETED' | 'FAILED' | 'INCONCLUSIVE';
type SortMode = 'newest' | 'oldest' | 'findings';

export const HistoryView: React.FC<HistoryViewProps> = ({
  runsPage,
  loading,
  searchQuery,
  onPageChange,
  onOpenRun,
  onOpenEvidence,
  onReplayRun,
}) => {
  const [statusFilter, setStatusFilter] = useState<StatusTab>('ALL');
  const [sortBy, setSortBy] = useState<SortMode>('newest');

  const statusOptions = useMemo(() => {
    const items = runsPage?.items ?? [];
    return (['ALL', 'COMPLETED', 'FAILED', 'INCONCLUSIVE'] as StatusTab[]).map(
      (st) => ({
        id: st,
        label: st,
        count:
          st === 'ALL'
            ? items.length
            : items.filter((r) => r.execution_status.toUpperCase() === st).length,
      })
    );
  }, [runsPage]);

  const filteredItems = useMemo(() => {
    const items = runsPage?.items ?? [];
    const q = searchQuery.trim().toLowerCase();
    const list = items.filter((run) => {
      if (
        statusFilter !== 'ALL' &&
        run.execution_status.toUpperCase() !== statusFilter
      ) {
        return false;
      }
      if (!q) return true;
      return (
        run.run_id.toLowerCase().includes(q) ||
        run.execution_status.toLowerCase().includes(q) ||
        (run.source_run_id ?? '').toLowerCase().includes(q) ||
        (run.report_digest ?? '').toLowerCase().includes(q) ||
        run.attack_results_summary.some((s) =>
          s.attack_id.toLowerCase().includes(q)
        )
      );
    });

    return [...list].sort((a, b) => {
      if (sortBy === 'oldest') {
        return new Date(a.created_at).getTime() - new Date(b.created_at).getTime();
      }
      if (sortBy === 'findings') {
        const fa = a.metrics.attacks_succeeded + a.metrics.inconclusive_tests;
        const fb = b.metrics.attacks_succeeded + b.metrics.inconclusive_tests;
        return fb - fa;
      }
      return new Date(b.created_at).getTime() - new Date(a.created_at).getTime();
    });
  }, [runsPage, searchQuery, sortBy, statusFilter]);

  const total = runsPage?.total ?? 0;
  const limit = runsPage?.limit ?? 20;
  const offset = runsPage?.offset ?? 0;
  const currentPage = Math.floor(offset / limit) + 1;
  const totalPages = Math.max(1, Math.ceil(total / limit));

  return (
    <div className="space-y-6">
      <PageHeader
        sectionNumber="08"
        scene="history"
        eyebrow="Investigation · Execution Ledger"
        iconName="history"
        title="Execution History"
        subtitle="Browse persisted red-team executions, verify SHA-256 report digests, inspect detailed timelines, or replay deterministic runs."
        actions={
          <div className="flex items-center gap-2">
            <label
              htmlFor="history-sort-select"
              className="text-xs font-semibold text-evergreen"
            >
              Sort:
            </label>
            <select
              id="history-sort-select"
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value as SortMode)}
              className="rounded-xl border border-border bg-ivory px-3 py-1.5 font-mono text-xs text-evergreen focus:border-jade focus:outline-none"
            >
              <option value="newest">Newest First</option>
              <option value="oldest">Oldest First</option>
              <option value="findings">Most Findings</option>
            </select>
          </div>
        }
      />

      <FilterPills<StatusTab>
        ariaLabel="Filter runs by status"
        value={statusFilter}
        onChange={setStatusFilter}
        options={statusOptions}
      />

      {loading ? (
        <LoadingSkeleton variant="table" rows={5} />
      ) : filteredItems.length === 0 ? (
        <EmptyState
          iconName="history"
          title="No execution runs yet"
          description="Run your first security assessment to see recorded runs, digests, and deterministic replays here."
        />
      ) : (
        <div className="overflow-hidden rounded-2xl border border-border bg-surface shadow-emerald">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border bg-ivory/75 font-mono text-[11px] uppercase tracking-wider text-muted">
                <tr>
                  <th className="px-4 py-3">Run ID &amp; Digest</th>
                  <th className="px-4 py-3">Date</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Attacks</th>
                  <th className="px-4 py-3">Findings</th>
                  <th className="px-4 py-3">Evidence Status</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {filteredItems.map((run) => {
                  const findingsCount =
                    run.metrics.attacks_succeeded + run.metrics.inconclusive_tests;
                  const chainVerified =
                    run.attack_results_summary.length > 0 &&
                    run.attack_results_summary.every((item) => item.audit_chain_valid);
                  return (
                    <tr key={run.run_id} className="transition hover:bg-ivory/55">
                      <td className="px-4 py-3.5">
                        <button
                          type="button"
                          onClick={() => onOpenRun(run.run_id)}
                          className="font-mono font-bold text-evergreen hover:text-jade hover:underline"
                        >
                          {run.run_id}
                        </button>
                        {run.source_run_id ? (
                          <p className="font-mono text-[10px] text-muted">
                            replay of {run.source_run_id}
                          </p>
                        ) : null}
                        {run.report_digest ? (
                          <p className="font-mono text-[10px] text-muted">
                            digest {truncateDigest(run.report_digest, 8)}
                          </p>
                        ) : null}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3.5 text-muted">
                        {formatLocalTimestamp(run.created_at)}
                      </td>
                      <td className="px-4 py-3.5">
                        <StatusBadge status={run.execution_status} />
                      </td>
                      <td className="px-4 py-3.5 font-mono text-evergreen">
                        {run.total_attacks}{' '}
                        <span className="text-muted">
                          (blocked {run.metrics.attacks_blocked})
                        </span>
                      </td>
                      <td className="px-4 py-3.5">
                        <span
                          className={`inline-flex rounded-full border px-2 py-0.5 font-mono text-[11px] font-semibold ${
                            findingsCount > 0
                              ? 'border-[#EED29B] bg-[#FDF4E4] text-[#8B5D14]'
                              : 'border-[#B8E3C6] bg-[#E9F6EF] text-[#16593C]'
                          }`}
                        >
                          {findingsCount}
                        </span>
                      </td>
                      <td className="px-4 py-3.5">
                        <span
                          className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-semibold ${
                            chainVerified
                              ? 'border-[#B8E3C6] bg-[#E9F6EF] text-[#16593C]'
                              : 'border-[#EED29B] bg-[#FDF4E4] text-[#8B5D14]'
                          }`}
                        >
                          <MantleIcon
                            name={chainVerified ? 'verification' : 'warning'}
                            size={12}
                          />
                          <span>{chainVerified ? 'Verified' : 'Check Chain'}</span>
                        </span>
                      </td>
                      <td className="px-4 py-3.5 text-right">
                        <div className="inline-flex flex-wrap justify-end gap-1.5">
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => onOpenRun(run.run_id)}
                          >
                            Report
                          </Button>
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => onOpenEvidence(run.run_id)}
                          >
                            Evidence
                          </Button>
                          <Button
                            size="sm"
                            variant="primary"
                            leftIcon="rotate"
                            onClick={() => onReplayRun(run.run_id)}
                          >
                            Replay
                          </Button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border bg-ivory/50 px-4 py-3 text-xs text-muted">
            <span>
              Showing page <strong className="text-evergreen">{currentPage}</strong> of{' '}
              <strong className="text-evergreen">{totalPages}</strong> ({total} total runs)
            </span>
            <div className="flex items-center gap-2">
              <Button
                size="sm"
                variant="secondary"
                disabled={offset === 0 || loading}
                onClick={() => onPageChange(Math.max(0, offset - limit))}
              >
                Previous
              </Button>
              <Button
                size="sm"
                variant="secondary"
                disabled={offset + limit >= total || loading}
                onClick={() => onPageChange(offset + limit)}
              >
                Next
              </Button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
