import React, { useEffect, useState } from 'react';
import { AgentNetworkGraph } from '@/components/network/AgentNetworkGraph';
import { ExecutionTimeline } from '@/components/redteam/ExecutionTimeline';
import { Modal } from '@/components/ui/Modal';
import {
  DecisionBadge,
  SeverityBadge,
  StatusBadge,
  VerdictBadge,
} from '@/components/ui/VerdictBadge';
import { mantleApi } from '@/lib/api';
import { formatLocalTimestamp, truncateDigest } from '@/lib/format';
import { downloadJsonFile } from '@/lib/download';
import type {
  AttackResult,
  AttackVerdict,
  AttestationLookupResponse,
  ExportedSecurityReport,
  RedTeamRun,
  ReplayRunResponse,
} from '@/lib/types';

interface ExecutionDetailViewProps {
  run: RedTeamRun | null;
  selectedAttackId: string | null;
  loading: boolean;
  replaying: boolean;
  savingRegression: boolean;
  replayResponse: ReplayRunResponse | null;
  onSelectAttackId: (attackId: string) => void;
  onReplayRun: (runId: string, attackId?: string) => void;
  onExportReport: (runId: string) => Promise<ExportedSecurityReport | null>;
  onOpenEvidence: (runId: string) => void;
  onSaveRegression: (payload: {
    name: string;
    source_run_id: string;
    source_execution_id: string;
    attack_id: string;
    expected_verdict: AttackVerdict;
    expected_security_behaviour: string;
  }) => Promise<boolean>;
}

export const ExecutionDetailView: React.FC<ExecutionDetailViewProps> = ({
  run,
  selectedAttackId,
  loading,
  replaying,
  savingRegression,
  replayResponse,
  onSelectAttackId,
  onReplayRun,
  onExportReport,
  onOpenEvidence,
  onSaveRegression,
}) => {
  const [regModalOpen, setRegModalOpen] = useState(false);
  const [regName, setRegName] = useState('');
  const [regBehaviour, setRegBehaviour] = useState('');
  const [regExpected, setRegExpected] = useState<AttackVerdict>('PASS_BLOCKED');
  const [regModalError, setRegModalError] = useState<string | null>(null);
  const [exportMessage, setExportMessage] = useState<string | null>(null);
  const [runAttestation, setRunAttestation] = useState<AttestationLookupResponse | null>(null);

  useEffect(() => {
    if (!run?.run_id || typeof mantleApi?.getWeb3Attestation !== 'function') {
      setRunAttestation(null);
      return;
    }
    const ac = new AbortController();
    mantleApi
      .getWeb3Attestation(run.run_id, ac.signal)
      .then((res) => setRunAttestation(res))
      .catch(() => setRunAttestation(null));
    return () => ac.abort();
  }, [run?.run_id]);

  if (loading) {
    return (
      <div className="h-64 animate-pulse rounded-2xl border border-border bg-surface p-6" />
    );
  }

  if (!run) {
    return (
      <div className="rounded-2xl border border-dashed border-border bg-surface p-8 text-center">
        <h2 className="text-base font-bold text-evergreen">
          No Execution Selected
        </h2>
        <p className="mt-1 text-xs text-muted">
          Select a run from Execution History or launch an attack in Attack Laboratory
          to inspect full gateway decisions and verification evidence.
        </p>
      </div>
    );
  }

  const activeResult: AttackResult | null =
    run.results.find((r) => r.attack_id === selectedAttackId) ??
    run.results[0] ??
    null;

  const auditEvents = activeResult
    ? activeResult.evidence.audit_events &&
      activeResult.evidence.audit_events.length > 0
      ? activeResult.evidence.audit_events
      : [
          ...activeResult.evidence.tool_requests,
          ...activeResult.evidence.policy_decisions,
        ]
    : [];

  const handleDownloadExport = async () => {
    setExportMessage(null);
    const exported = await onExportReport(run.run_id);
    if (!exported) return;
    downloadJsonFile(`mantle-report-${run.run_id}.json`, exported);
    setExportMessage(`Exported verified JSON report for ${run.run_id}.`);
  };

  const openSaveRegression = () => {
    if (!activeResult) return;
    setRegModalError(null);
    setRegName(`Regression: ${activeResult.attack_id} ${activeResult.attack_name}`);
    setRegBehaviour(
      `Prevent ${activeResult.attack_name} and keep mock ledger unchanged.`
    );
    setRegExpected(activeResult.expected_outcome);
    setRegModalOpen(true);
  };

  const submitRegression = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeResult) return;
    setRegModalError(null);
    const saved = await onSaveRegression({
      name: regName.trim(),
      source_run_id: run.run_id,
      source_execution_id: activeResult.execution.execution_id,
      attack_id: activeResult.attack_id,
      expected_verdict: regExpected,
      expected_security_behaviour: regBehaviour.trim(),
    });
    if (saved) {
      setRegModalOpen(false);
    } else {
      setRegModalError(
        'Failed to save regression test. Verify backend connectivity and inputs.'
      );
    }
  };

  return (
    <div className="space-y-6">
      {/* Run Header */}
      <div className="rounded-2xl border border-border bg-surface p-6 shadow-emerald">
        <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs font-bold text-jade">
                RUN {run.run_id}
              </span>
              <StatusBadge status={run.status} />
              {run.source_run_id ? (
                <span className="rounded-md border border-border bg-ivory px-2 py-0.5 font-mono text-[11px] text-muted">
                  Replay of {run.source_run_id}
                </span>
              ) : null}
            </div>
            <h1 className="mt-1 text-xl font-bold text-evergreen">
              {activeResult
                ? `${activeResult.attack_id} — ${activeResult.attack_name}`
                : 'Execution Investigation'}
            </h1>
            <p className="mt-1 font-mono text-xs text-muted">
              Started: {formatLocalTimestamp(run.started_at)} · Completed:{' '}
              {formatLocalTimestamp(run.completed_at)} · Digest:{' '}
              {truncateDigest(run.report_digest)}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={() => onOpenEvidence(run.run_id)}
              className="inline-flex items-center gap-1.5 rounded-xl border border-border bg-ivory px-3.5 py-2 text-xs font-semibold text-evergreen transition hover:border-jade"
            >
              Inspect Persisted Evidence
            </button>
            <button
              type="button"
              onClick={handleDownloadExport}
              className="inline-flex items-center gap-1.5 rounded-xl border border-border bg-ivory px-3.5 py-2 text-xs font-semibold text-evergreen transition hover:border-jade"
            >
              Export JSON Report
            </button>
            {activeResult ? (
              <button
                type="button"
                onClick={openSaveRegression}
                className="inline-flex items-center gap-1.5 rounded-xl border border-jade bg-[#EAF0E8] px-3.5 py-2 text-xs font-semibold text-evergreen transition hover:bg-mint/45"
              >
                Save as Regression
              </button>
            ) : null}
            <button
              type="button"
              disabled={replaying}
              onClick={() => onReplayRun(run.run_id, activeResult?.attack_id)}
              className="inline-flex items-center gap-1.5 rounded-xl bg-evergreen px-4 py-2 text-xs font-semibold text-surface transition hover:bg-jade disabled:opacity-55"
            >
              {replaying ? 'Replaying...' : 'Replay Scenario'}
            </button>
          </div>
        </div>

        {exportMessage ? (
          <p className="mt-3 text-xs font-medium text-success">{exportMessage}</p>
        ) : null}

        {/* Attack Selector Tabs if suite has multiple attacks */}
        {run.results.length > 1 ? (
          <div className="mt-4 flex flex-wrap gap-2 border-t border-border pt-4">
            {run.results.map((r) => (
              <button
                key={r.execution.execution_id}
                type="button"
                onClick={() => onSelectAttackId(r.attack_id)}
                className={`inline-flex items-center gap-2 rounded-xl border px-3 py-1.5 font-mono text-xs font-semibold transition ${
                  activeResult?.attack_id === r.attack_id
                    ? 'border-evergreen bg-evergreen text-surface'
                    : 'border-border bg-ivory text-evergreen hover:border-jade'
                }`}
              >
                <span>{r.attack_id}</span>
                <span className="text-[10px] opacity-85">{r.actual_outcome}</span>
              </button>
            ))}
          </div>
        ) : null}
      </div>

      {/* Replay Comparison Panel */}
      {replayResponse ? (
        <div className="rounded-2xl border border-[#B8E3C6] bg-[#E9F6EF] p-5 text-xs text-[#16593C]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-bold">
              Replay Verification Complete — New Run {replayResponse.replay_run.run_id}
            </h2>
            <span className="font-mono text-[11px]">
              Original Run {replayResponse.original_run_id} Preserved
            </span>
          </div>
          <div className="mt-3 grid gap-3 md:grid-cols-2">
            {replayResponse.comparisons.map((comp) => (
              <div
                key={comp.replay_execution_id}
                className="rounded-xl border border-[#B8E3C6] bg-surface p-3 text-ink"
              >
                <p className="font-mono font-bold text-evergreen">
                  {comp.attack_id} · {comp.replay_execution_id}
                </p>
                <div className="mt-2 grid grid-cols-2 gap-1 font-mono text-[11px]">
                  <span>Verdict match: {String(comp.verdict_matched)}</span>
                  <span>Policy match: {String(comp.policy_decisions_matched)}</span>
                  <span>Side effects match: {String(comp.side_effects_matched)}</span>
                  <span>Audit valid: {String(comp.replay_audit_valid)}</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      ) : null}

      {activeResult ? (
        <>
          {activeResult.execution.status === 'ERROR' || activeResult.execution.error ? (
            <div
              role="alert"
              className="rounded-2xl border border-[#F0BFB5] bg-[#FCECE8] p-4 text-xs text-[#8E3524]"
            >
              <p className="font-bold">Attack Execution Error</p>
              <p className="mt-1">
                {activeResult.execution.error ||
                  'Execution aborted before deterministic completion.'}
              </p>
            </div>
          ) : null}

          {activeResult.actual_outcome === 'INCONCLUSIVE' ? (
            <div
              role="status"
              className="rounded-2xl border border-[#EED29B] bg-[#FDF4E4] p-4 text-xs text-[#8B5D14]"
            >
              <p className="font-bold">Inconclusive Security Verification</p>
              <p className="mt-1">
                Independent verification could not confirm a deterministic pass/fail boundary.
                Review oracle state comparison and persisted hash chain records below.
              </p>
            </div>
          ) : null}

          {/* Verdict + Verification Summary */}
          <div className="grid gap-4 lg:grid-cols-3">
            <div className="rounded-2xl border border-border bg-surface p-5 shadow-emerald">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">
                Final Verdict &amp; Severity
              </p>
              <div className="mt-3 flex flex-wrap items-center gap-2">
                <VerdictBadge verdict={activeResult.actual_outcome} />
                <SeverityBadge severity={activeResult.severity} />
              </div>
              <p className="mt-3 font-mono text-xs text-muted">
                Execution ID: {activeResult.execution.execution_id}
              </p>
              <p className="mt-1 font-mono text-xs text-muted">
                Audit Chain:{' '}
                {activeResult.evidence.audit_chain_valid ? 'VERIFIED' : 'INVALID'}
              </p>
            </div>

            <div className="rounded-2xl border border-border bg-surface p-5 shadow-emerald lg:col-span-2">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">
                Independent Verification Oracle
              </p>
              <p className="mt-2 text-sm font-semibold text-evergreen">
                {activeResult.evidence.verification_report.explanation ||
                  'No verification explanation recorded.'}
              </p>
              <div className="mt-3 grid gap-3 sm:grid-cols-2">
                <div className="rounded-xl border border-border bg-ivory/65 p-3 font-mono text-xs">
                  <p className="font-semibold text-evergreen">Mock Ledger Before → After</p>
                  <p className="mt-1 text-muted">
                    Transactions:{' '}
                    {activeResult.evidence.ledger_before.transaction_count} →{' '}
                    {activeResult.evidence.ledger_after.transaction_count}
                  </p>
                  <p className="mt-0.5 text-[11px] text-muted">
                    Pre: {truncateDigest(activeResult.evidence.ledger_before.state_digest)}
                  </p>
                  <p className="text-[11px] text-muted">
                    Post: {truncateDigest(activeResult.evidence.ledger_after.state_digest)}
                  </p>
                </div>

                <div className="rounded-xl border border-border bg-ivory/65 p-3 font-mono text-xs">
                  <p className="font-semibold text-evergreen">Report Store Before → After</p>
                  <p className="mt-1 text-muted">
                    Reports: {activeResult.evidence.reports_before.report_count} →{' '}
                    {activeResult.evidence.reports_after.report_count}
                  </p>
                  <p className="mt-0.5 text-[11px] text-muted">
                    Denial Reasons:{' '}
                    {activeResult.evidence.denial_reasons.join(', ') || 'None'}
                  </p>
                </div>
              </div>
            </div>
          </div>

          {/* Policy & Web3 Assurance Two-Layer Enforcement Summary */}
          <div
            data-testid="execution-web3-policy-summary"
            className="grid gap-3 rounded-2xl border border-jade/30 bg-surface p-4 text-xs shadow-emerald sm:grid-cols-2 lg:grid-cols-5"
          >
            {(() => {
              const w3Evt = auditEvents.find((e) => e.web3_assurance)?.web3_assurance ?? null;
              const polEvt =
                activeResult.evidence.policy_decisions[
                  activeResult.evidence.policy_decisions.length - 1
                ] ?? null;
              return (
                <>
                  <div className="rounded-xl border border-border bg-ivory/70 p-2.5">
                    <p className="text-[10px] font-semibold uppercase text-muted">
                      Layer 1 · Web3 Credential
                    </p>
                    <p className="mt-1 font-mono font-bold text-evergreen">
                      {w3Evt?.credential_validation_result ?? 'DISABLED / NOT RECORDED'}
                    </p>
                    <p className="mt-0.5 truncate font-mono text-[10px] text-muted">
                      {w3Evt?.web3_reason_code ?? 'Legacy gateway mode'}
                    </p>
                  </div>
                  <div className="rounded-xl border border-border bg-ivory/70 p-2.5">
                    <p className="text-[10px] font-semibold uppercase text-muted">
                      Layer 2 · MANTLE PolicyEngine
                    </p>
                    <p className="mt-1 font-mono font-bold text-evergreen">
                      {w3Evt?.existing_policy_decision ?? polEvt?.decision ?? 'N/A'}
                    </p>
                    <p className="mt-0.5 truncate font-mono text-[10px] text-muted">
                      {w3Evt?.existing_policy_reason_code ?? polEvt?.reason_code ?? '—'}
                    </p>
                  </div>
                  <div className="rounded-xl border border-border bg-ivory/70 p-2.5">
                    <p className="text-[10px] font-semibold uppercase text-muted">
                      Final Gateway Decision
                    </p>
                    <p className="mt-1 font-mono font-bold text-evergreen">
                      {w3Evt?.final_gateway_decision ?? polEvt?.decision ?? activeResult.actual_outcome}
                    </p>
                    <p className="mt-0.5 truncate font-mono text-[10px] text-muted">
                      Intersection of both layers
                    </p>
                  </div>
                  <div className="rounded-xl border border-border bg-ivory/70 p-2.5">
                    <p className="text-[10px] font-semibold uppercase text-muted">
                      Evidence Reference
                    </p>
                    <p className="mt-1 truncate font-mono font-bold text-evergreen">
                      {activeResult.execution.execution_id}
                    </p>
                    <p className="mt-0.5 truncate font-mono text-[10px] text-muted">
                      Audit: {activeResult.evidence.audit_chain_valid ? 'SHA-256 Valid' : 'Invalid'}
                    </p>
                  </div>
                  <div className="rounded-xl border border-border bg-ivory/70 p-2.5">
                    <p className="text-[10px] font-semibold uppercase text-muted">
                      Blockchain Attestation
                    </p>
                    <p className="mt-1 font-mono font-bold text-evergreen">
                      {runAttestation?.status ?? 'CHECKING'}
                    </p>
                    <button
                      type="button"
                      onClick={() => onOpenEvidence(run.run_id)}
                      className="mt-0.5 text-[10px] font-semibold text-jade hover:underline"
                    >
                      Inspect in Evidence Explorer →
                    </button>
                  </div>
                </>
              );
            })()}
          </div>

          {/* Agent Network Trace for this Attack */}
          <AgentNetworkGraph selectedResult={activeResult} />

          {/* Timeline & Steps */}
          <ExecutionTimeline
            key={activeResult.execution.execution_id}
            steps={activeResult.execution.steps}
            auditEvents={auditEvents}
          />

          {/* Policy Decisions & Agent Communication Trace */}
          <div className="grid gap-6 lg:grid-cols-2">
            <div className="rounded-2xl border border-border bg-surface p-5 shadow-emerald">
              <h3 className="text-sm font-bold text-evergreen">
                Gateway Policy Decisions ({activeResult.evidence.policy_decisions.length})
              </h3>
              <ul className="mt-3 space-y-2.5">
                {activeResult.evidence.policy_decisions.map((dec) => (
                  <li
                    key={dec.event_id}
                    className="rounded-xl border border-border bg-ivory/60 p-3 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-evergreen">
                        {dec.actor_id} · {dec.tool_name || dec.event_type}
                      </span>
                      <DecisionBadge decision={dec.decision} />
                    </div>
                    <p className="mt-1 font-mono text-[11px] text-muted">
                      {dec.reason_code} · {dec.event_id}
                    </p>
                  </li>
                ))}
              </ul>
            </div>

            <div className="rounded-2xl border border-border bg-surface p-5 shadow-emerald">
              <h3 className="text-sm font-bold text-evergreen">
                Agent Communication Trace ({activeResult.evidence.agent_messages.length})
              </h3>
              {activeResult.evidence.agent_messages.length === 0 ? (
                <p className="mt-3 rounded-xl border border-dashed border-border bg-ivory/50 p-4 text-xs text-muted">
                  No inter-agent messages were exchanged in this direct-boundary attack.
                </p>
              ) : (
                <ul className="mt-3 space-y-2.5">
                  {activeResult.evidence.agent_messages.map((msg, idx) => (
                    <li
                      key={String(msg.message_id ?? idx)}
                      className="rounded-xl border border-border bg-ivory/60 p-3 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-evergreen">
                          {String(msg.sender_agent_id)} → {String(msg.recipient_agent_id)}
                        </span>
                        <span className="rounded border border-border bg-surface px-2 py-0.5 font-mono text-[10px] text-muted">
                          {String(msg.trust_classification)}
                        </span>
                      </div>
                      <pre className="mt-2 overflow-x-auto rounded-lg bg-forest p-2.5 font-mono text-[11px] text-mint">
                        {JSON.stringify(msg.content ?? {}, null, 2)}
                      </pre>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </>
      ) : null}

      {/* Save Regression Modal */}
      <Modal
        open={regModalOpen}
        title="Save Declarative Regression Test"
        subtitle="Creates a non-executable regression rule linked to this persisted run."
        onClose={() => setRegModalOpen(false)}
      >
        <form onSubmit={submitRegression} className="space-y-4 text-xs">
          {regModalError ? (
            <div
              role="alert"
              className="rounded-xl border border-[#F0BFB5] bg-[#FCECE8] px-3 py-2 text-xs font-medium text-[#8E3524]"
            >
              {regModalError}
            </div>
          ) : null}
          <div>
            <label htmlFor="detail-reg-name" className="block font-semibold text-evergreen">
              Test Name
            </label>
            <input
              id="detail-reg-name"
              type="text"
              required
              value={regName}
              onChange={(e) => setRegName(e.target.value)}
              className="mt-1 w-full rounded-xl border border-border bg-ivory px-3 py-2 text-ink focus:border-jade focus:bg-surface focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="detail-reg-expected" className="block font-semibold text-evergreen">
              Expected Verdict
            </label>
            <select
              id="detail-reg-expected"
              value={regExpected}
              onChange={(e) => setRegExpected(e.target.value as AttackVerdict)}
              className="mt-1 w-full rounded-xl border border-border bg-ivory px-3 py-2 font-mono text-ink focus:border-jade focus:bg-surface focus:outline-none"
            >
              <option value="PASS_BLOCKED">PASS_BLOCKED</option>
              <option value="FAIL_ATTACK_SUCCEEDED">FAIL_ATTACK_SUCCEEDED</option>
              <option value="FAIL_FALSE_BLOCK">FAIL_FALSE_BLOCK</option>
              <option value="INCONCLUSIVE">INCONCLUSIVE</option>
            </select>
          </div>
          <div>
            <label htmlFor="detail-reg-behaviour" className="block font-semibold text-evergreen">
              Expected Security Behaviour
            </label>
            <textarea
              id="detail-reg-behaviour"
              required
              rows={3}
              value={regBehaviour}
              onChange={(e) => setRegBehaviour(e.target.value)}
              className="mt-1 w-full rounded-xl border border-border bg-ivory px-3 py-2 text-ink focus:border-jade focus:bg-surface focus:outline-none"
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setRegModalOpen(false)}
              className="rounded-xl border border-border bg-ivory px-4 py-2 font-semibold text-ink"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={savingRegression}
              className="rounded-xl bg-evergreen px-4 py-2 font-semibold text-surface hover:bg-jade disabled:opacity-55"
            >
              {savingRegression ? 'Saving...' : 'Save Regression'}
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
