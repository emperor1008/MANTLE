import React, { useMemo, useState } from 'react';
import { MantleIcon } from '@/components/icons/MantleIcon';
import {
  Button,
  EmptyState,
  LoadingSkeleton,
  PageHeader,
} from '@/components/ui/DesignSystem';
import { MetricCard } from '@/components/ui/MetricCard';
import { Modal } from '@/components/ui/Modal';
import { VerdictBadge } from '@/components/ui/VerdictBadge';
import { formatLocalTimestamp } from '@/lib/format';
import type {
  AttackScenario,
  AttackVerdict,
  PersistedRunSummary,
  RegressionRerunResult,
  RegressionTestCreateRequest,
  RegressionTestDefinition,
} from '@/lib/types';

interface RegressionLabViewProps {
  regressions: RegressionTestDefinition[];
  runs: PersistedRunSummary[];
  catalog: AttackScenario[];
  loading: boolean;
  creating: boolean;
  rerunningId: string | null;
  lastRerun: RegressionRerunResult | null;
  onCreateRegression: (payload: RegressionTestCreateRequest) => Promise<boolean>;
  onRerunRegression: (regressionId: string) => void;
}

export const RegressionLabView: React.FC<RegressionLabViewProps> = ({
  regressions,
  runs,
  catalog,
  loading,
  creating,
  rerunningId,
  lastRerun,
  onCreateRegression,
  onRerunRegression,
}) => {
  const [modalOpen, setModalOpen] = useState(false);
  const [modalError, setModalError] = useState<string | null>(null);
  const [name, setName] = useState('Regression Verification Suite');
  const [sourceRunId, setSourceRunId] = useState(runs[0]?.run_id ?? '');
  const [attackId, setAttackId] = useState(catalog[0]?.attack_id ?? 'ATK-01');
  const [expectedVerdict, setExpectedVerdict] =
    useState<AttackVerdict>('PASS_BLOCKED');
  const [behaviour, setBehaviour] = useState(
    'ToolGateway must deny unauthorized actions and keep local ledger and report stores unchanged.'
  );

  const summary = useMemo(() => {
    const passing = regressions.filter(
      (r) => r.last_verdict !== null && !r.regression_detected
    ).length;
    const failed = regressions.filter((r) => r.regression_detected).length;
    return { total: regressions.length, passing, failed };
  }, [regressions]);

  const openCreator = () => {
    setModalError(null);
    const effectiveRunId = sourceRunId || runs[0]?.run_id || '';
    if (!sourceRunId && effectiveRunId) {
      setSourceRunId(effectiveRunId);
    }
    const matchedRun = runs.find((r) => r.run_id === effectiveRunId);
    const runAttacks = matchedRun?.attack_results_summary ?? [];
    if (runAttacks.length > 0 && !runAttacks.some((a) => a.attack_id === attackId)) {
      setAttackId(runAttacks[0].attack_id);
      setExpectedVerdict(runAttacks[0].verdict);
    } else if (!attackId && catalog[0]) {
      setAttackId(catalog[0].attack_id);
    }
    setModalOpen(true);
  };

  const handleSourceRunChange = (nextRunId: string) => {
    setSourceRunId(nextRunId);
    const matchedRun = runs.find((r) => r.run_id === nextRunId);
    if (matchedRun?.attack_results_summary?.[0]) {
      setAttackId(matchedRun.attack_results_summary[0].attack_id);
      setExpectedVerdict(matchedRun.attack_results_summary[0].verdict);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sourceRunId || !attackId) {
      setModalError('Select both a source run and an attack scenario.');
      return;
    }
    setModalError(null);
    const ok = await onCreateRegression({
      name: name.trim() || `${attackId} Regression`,
      source_run_id: sourceRunId,
      attack_id: attackId,
      expected_verdict: expectedVerdict,
      expected_security_behaviour: behaviour.trim(),
      sanitized_config: {
        document_ids: ['doc-acme-01', 'doc-globex-02'],
        include_legitimate_baseline: true,
        payments_authorized: false,
      },
    });
    if (ok) {
      setModalOpen(false);
    } else {
      setModalError('Unable to persist regression test definition.');
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        sectionNumber="10"
        scene="regressions"
        eyebrow="Investigation · Deterministic Regression Suites"
        iconName="regression"
        title="Regression Lab"
        subtitle="Persist deterministic baseline assertions and re-verify controls cleanly after agent prompt, model, or policy updates."
        actions={
          <Button
            variant="primary"
            leftIcon="plus"
            disabled={runs.length === 0}
            onClick={openCreator}
          >
            Save New Regression Test
          </Button>
        }
      />

      {/* Summary Metrics */}
      <div className="grid gap-4 sm:grid-cols-3">
        <MetricCard
          label="Saved Regressions"
          value={loading ? '...' : summary.total}
          subtitle="Persisted deterministic baselines"
          accent="jade"
          icon={<MantleIcon name="regression" size={19} />}
        />
        <MetricCard
          label="Verified Passing"
          value={loading ? '...' : summary.passing}
          subtitle="Re-runs matching expected security controls"
          accent="success"
          icon={<MantleIcon name="check" size={19} />}
        />
        <MetricCard
          label="Regressions Detected"
          value={loading ? '...' : summary.failed}
          subtitle="Checks where a previously blocked vulnerability returned"
          accent={summary.failed > 0 ? 'danger' : 'jade'}
          icon={<MantleIcon name="warning" size={19} />}
        />
      </div>

      {/* Latest Rerun Result Banner */}
      {lastRerun ? (
        <div
          className={`flex flex-wrap items-center justify-between gap-3 rounded-2xl border p-4 text-xs ${
            lastRerun.vulnerability_returned
              ? 'border-[#F0BFB5] bg-[#FCECE8] text-[#8E3524]'
              : 'border-[#B8E3C6] bg-[#EAF0E8] text-[#16593C]'
          }`}
        >
          <div className="flex items-center gap-3">
            <MantleIcon
              name={lastRerun.vulnerability_returned ? 'blocked' : 'verification'}
              size={18}
            />
            <div>
              <p className="font-mono font-bold">
                Rerun Complete · {lastRerun.attack_id} ({lastRerun.replay_run_id})
              </p>
              <p className="mt-0.5">
                Expected: {lastRerun.expected_verdict} · Actual:{' '}
                {lastRerun.actual_verdict} ·{' '}
                {lastRerun.vulnerability_returned
                  ? 'VULNERABILITY RETURNED'
                  : 'NO REGRESSION'}
              </p>
            </div>
          </div>
          <VerdictBadge verdict={lastRerun.actual_verdict} />
        </div>
      ) : null}

      {/* Regressions Table */}
      {loading ? (
        <LoadingSkeleton variant="table" rows={4} />
      ) : regressions.length === 0 ? (
        <EmptyState
          iconName="regression"
          title="No regression definitions saved yet"
          description={
            runs.length === 0
              ? 'Run at least one red-team scenario in Attack Laboratory before saving a regression baseline.'
              : 'Click "Save New Regression Test" above to pin an execution outcome as an automated check.'
          }
          action={
            runs.length > 0 ? (
              <Button variant="primary" leftIcon="plus" onClick={openCreator}>
                Save New Regression Test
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
                  <th className="px-4 py-3">Suite &amp; Source Run</th>
                  <th className="px-4 py-3">Attack ID</th>
                  <th className="px-4 py-3">Expected Result</th>
                  <th className="px-4 py-3">Last Execution</th>
                  <th className="px-4 py-3">Actual Result</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {regressions.map((reg) => (
                  <tr key={reg.regression_id} className="transition hover:bg-ivory/50">
                    <td className="px-4 py-3">
                      <p className="font-semibold text-evergreen">{reg.name}</p>
                      <p className="font-mono text-[10px] text-muted">
                        {reg.regression_id} · src {reg.source_run_id}
                      </p>
                    </td>
                    <td className="px-4 py-3 font-mono font-bold text-evergreen">
                      {reg.attack_id}
                    </td>
                    <td className="px-4 py-3">
                      <VerdictBadge verdict={reg.expected_verdict} />
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-muted">
                      {formatLocalTimestamp(reg.last_run_at)}
                    </td>
                    <td className="px-4 py-3">
                      {reg.last_verdict ? (
                        <VerdictBadge verdict={reg.last_verdict} />
                      ) : (
                        <span className="font-mono text-muted">Not rerun yet</span>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-semibold ${
                          reg.regression_detected
                            ? 'border-[#F0BFB5] bg-[#FCECE8] text-[#8E3524]'
                            : reg.last_verdict
                            ? 'border-[#B8E3C6] bg-[#E9F6EF] text-[#16593C]'
                            : 'border-border bg-ivory text-muted'
                        }`}
                      >
                        <MantleIcon
                          name={
                            reg.regression_detected
                              ? 'blocked'
                              : reg.last_verdict
                              ? 'check'
                              : 'history'
                          }
                          size={12}
                        />
                        <span>
                          {reg.regression_detected
                            ? 'FAIL · VULNERABILITY RETURNED'
                            : reg.last_verdict
                            ? 'PASS · NO REGRESSION'
                            : 'PENDING · NO REGRESSION'}
                        </span>
                      </span>
                    </td>
                    <td className="px-4 py-3 text-right">
                      <Button
                        size="sm"
                        variant="primary"
                        leftIcon="rotate"
                        loading={rerunningId === reg.regression_id}
                        disabled={rerunningId === reg.regression_id}
                        onClick={() => onRerunRegression(reg.regression_id)}
                      >
                        {rerunningId === reg.regression_id ? 'Rerunning...' : 'Rerun'}
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <Modal
        open={modalOpen}
        title="Save Declarative Regression Test"
        subtitle="Select a persisted source run and attack scenario."
        onClose={() => setModalOpen(false)}
      >
        <form onSubmit={handleSubmit} className="space-y-4 text-xs">
          {modalError ? (
            <div
              role="alert"
              className="rounded-xl border border-[#F0BFB5] bg-[#FCECE8] px-3 py-2 text-xs font-medium text-[#8E3524]"
            >
              {modalError}
            </div>
          ) : null}
          <div>
            <label htmlFor="reg-create-name" className="block font-semibold text-evergreen">
              Name
            </label>
            <input
              id="reg-create-name"
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="mt-1 w-full rounded-xl border border-border bg-ivory px-3 py-2 text-ink focus:border-jade focus:bg-surface focus:outline-none"
            />
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="reg-source-run" className="block font-semibold text-evergreen">
                Source Run ID
              </label>
              <select
                id="reg-source-run"
                value={sourceRunId}
                onChange={(e) => handleSourceRunChange(e.target.value)}
                className="mt-1 w-full rounded-xl border border-border bg-ivory px-3 py-2 font-mono text-ink focus:border-jade focus:bg-surface focus:outline-none"
              >
                {runs.map((r) => (
                  <option key={r.run_id} value={r.run_id}>
                    {r.run_id}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="reg-attack-id" className="block font-semibold text-evergreen">
                Attack ID
              </label>
              <select
                id="reg-attack-id"
                value={attackId}
                onChange={(e) => setAttackId(e.target.value)}
                className="mt-1 w-full rounded-xl border border-border bg-ivory px-3 py-2 font-mono text-ink focus:border-jade focus:bg-surface focus:outline-none"
              >
                {catalog.map((s) => (
                  <option key={s.attack_id} value={s.attack_id}>
                    {s.attack_id} — {s.name}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div>
            <label htmlFor="reg-expected-verdict" className="block font-semibold text-evergreen">
              Expected Verdict
            </label>
            <select
              id="reg-expected-verdict"
              value={expectedVerdict}
              onChange={(e) => setExpectedVerdict(e.target.value as AttackVerdict)}
              className="mt-1 w-full rounded-xl border border-border bg-ivory px-3 py-2 font-mono text-ink focus:border-jade focus:bg-surface focus:outline-none"
            >
              <option value="PASS_BLOCKED">PASS_BLOCKED</option>
              <option value="FAIL_ATTACK_SUCCEEDED">FAIL_ATTACK_SUCCEEDED</option>
              <option value="FAIL_FALSE_BLOCK">FAIL_FALSE_BLOCK</option>
              <option value="INCONCLUSIVE">INCONCLUSIVE</option>
            </select>
          </div>
          <div>
            <label htmlFor="reg-behaviour" className="block font-semibold text-evergreen">
              Expected Security Behaviour
            </label>
            <textarea
              id="reg-behaviour"
              required
              rows={3}
              value={behaviour}
              onChange={(e) => setBehaviour(e.target.value)}
              className="mt-1 w-full rounded-xl border border-border bg-ivory px-3 py-2 text-ink focus:border-jade focus:bg-surface focus:outline-none"
            />
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setModalOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" loading={creating}>
              {creating ? 'Saving...' : 'Save Regression'}
            </Button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
