import React, { useEffect, useRef, useState } from 'react';
import { MantleIcon } from '@/components/icons/MantleIcon';
import { PixelSceneArtwork } from '@/components/pixel/PixelSecurityWorld';
import {
  Button,
  EmptyState,
  LoadingSkeleton,
  SectionHeader,
} from '@/components/ui/DesignSystem';
import { DecisionBadge, StatusBadge } from '@/components/ui/VerdictBadge';
import { copyTextSafely, downloadJsonFile } from '@/lib/download';
import { formatLocalTimestamp, truncateDigest } from '@/lib/format';
import type { RunEvidenceResponse } from '@/lib/types';

interface EvidenceViewerProps {
  evidence: RunEvidenceResponse | null;
  loading: boolean;
  onRefreshIntegrity: () => void;
}

export const EvidenceViewer: React.FC<EvidenceViewerProps> = ({
  evidence,
  loading,
  onRefreshIntegrity,
}) => {
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [copyFeedback, setCopyFeedback] = useState<{
    key: string;
    ok: boolean;
  } | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null && typeof window !== 'undefined') {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (evidence?.evidence_records?.length) {
      setSelectedId((prev) =>
        prev && evidence.evidence_records.some((r) => r.evidence_id === prev)
          ? prev
          : evidence.evidence_records[0].evidence_id
      );
    } else {
      setSelectedId(null);
    }
  }, [evidence]);

  const handleCopyHash = async (key: string, value: string) => {
    const ok = await copyTextSafely(value);
    setCopyFeedback({ key, ok });
    if (typeof window !== 'undefined') {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        setCopyFeedback((prev) => (prev?.key === key ? null : prev));
      }, 2000);
    }
  };

  const handleExportEvidenceJson = () => {
    if (!evidence) return;
    downloadJsonFile(`mantle-evidence-${evidence.run_id}.json`, evidence);
  };

  if (loading) {
    return <LoadingSkeleton variant="table" rows={5} />;
  }

  if (!evidence) {
    return (
      <EmptyState
        iconName="evidence"
        title="Select a Run to Inspect Evidence"
        description="Choose any persisted red-team run to examine redacted audit payloads, SHA-256 hashes, and tamper-detection checks."
      />
    );
  }

  const integrityEntries = Object.values(evidence.integrity_reports);
  const missingEvidence = integrityEntries.length === 0;
  const overallVerified =
    !missingEvidence && evidence.all_chains_valid && evidence.report_digest_valid;

  const verificationLabel = missingEvidence
    ? 'Unverified'
    : overallVerified
    ? 'Verified'
    : 'Failed';

  const selectedRecord =
    evidence.evidence_records.find((r) => r.evidence_id === selectedId) ??
    evidence.evidence_records[0] ??
    null;

  return (
    <div className="space-y-5">
      {/* Armored Digital Evidence Vault Header */}
      <div
        className={`rounded-2xl border-2 p-5 shadow-mantle ${
          overallVerified
            ? 'border-forest bg-[#EAF0E8]'
            : 'border-[#8E3524] bg-[#FCECE8]'
        }`}
      >
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="hidden overflow-hidden rounded-xl border-2 border-forest sm:block">
              <PixelSceneArtwork scene="evidence" className="h-14 w-24" />
            </div>
            <div
              className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-forest/20 bg-surface sm:hidden ${
                overallVerified ? 'text-jade' : 'text-[#8E3524]'
              }`}
            >
              <MantleIcon
                name={overallVerified ? 'verification' : 'warning'}
                size={20}
              />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h3
                  className={`text-sm font-bold ${
                    overallVerified ? 'text-[#16593C]' : 'text-[#8E3524]'
                  }`}
                >
                  {missingEvidence
                    ? 'Missing Evidence Detected'
                    : overallVerified
                    ? 'Verified Chain'
                    : !evidence.report_digest_valid
                    ? 'Invalid Report Digest (Mismatch Detected)'
                    : 'Evidence Chain Integrity Alert'}
                </h3>
                <span
                  className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-bold uppercase ${
                    overallVerified
                      ? 'border-[#B8E3C6] bg-surface text-[#16593C]'
                      : 'border-[#F0BFB5] bg-surface text-[#8E3524]'
                  }`}
                >
                  {verificationLabel}
                </span>
                <StatusBadge status={evidence.execution_status} />
              </div>
              <p className="mt-1 font-mono text-xs text-ink">
                Run ID: {evidence.run_id} · Events: {evidence.evidence_records.length}
              </p>

              <div className="mt-2 flex flex-wrap items-center gap-2 font-mono text-xs text-ink">
                <span className="break-all">
                  Report Digest: {evidence.report_digest ?? 'N/A'} (
                  {evidence.report_digest_valid ? 'Valid' : 'Invalid'})
                </span>
                {evidence.report_digest ? (
                  <button
                    type="button"
                    onClick={() =>
                      void handleCopyHash(
                        'report_digest',
                        evidence.report_digest as string
                      )
                    }
                    className="inline-flex items-center gap-1 rounded-lg border border-border bg-surface px-2 py-0.5 text-[11px] font-semibold text-evergreen transition hover:border-jade"
                  >
                    <MantleIcon name="copy" size={12} />
                    <span>
                      {copyFeedback?.key === 'report_digest'
                        ? copyFeedback.ok
                          ? 'Copied'
                          : 'Copy unavailable'
                        : 'Copy SHA-256'}
                    </span>
                  </button>
                ) : null}
              </div>

              <p className="mt-1.5 text-xs text-muted">{evidence.limitation}</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              variant="secondary"
              leftIcon="export"
              onClick={handleExportEvidenceJson}
            >
              Export Evidence JSON
            </Button>
            <Button
              size="sm"
              variant="secondary"
              leftIcon="refresh"
              onClick={onRefreshIntegrity}
            >
              Re-verify Chain
            </Button>
          </div>
        </div>

        {integrityEntries.length > 0 ? (
          <div className="mt-4 grid gap-3 md:grid-cols-2">
            {integrityEntries.map((rep) => (
              <div
                key={rep.execution_id}
                className="rounded-xl border border-border bg-surface p-3 text-xs"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono font-bold text-evergreen">
                    {rep.execution_id}
                  </span>
                  <span
                    className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-bold ${
                      rep.chain_valid
                        ? 'bg-[#E9F6EF] text-[#16593C]'
                        : 'bg-[#FCECE8] text-[#8E3524]'
                    }`}
                  >
                    {rep.chain_valid ? 'CHAIN VALID' : 'CHAIN INVALID'}
                  </span>
                </div>
                <p className="mt-1 text-muted">{rep.detail}</p>
                <p className="mt-1 font-mono text-[11px] text-muted">
                  Expected {rep.expected_event_count} · Actual {rep.actual_event_count}{' '}
                  · Missing seq: {rep.missing_sequences.length}
                </p>
              </div>
            ))}
          </div>
        ) : null}
      </div>

      {/* Two-Panel Forensics Investigation Workspace */}
      <div className="grid gap-5 lg:grid-cols-12">
        {/* Left Panel: Evidence Event List */}
        <div className="min-w-0 overflow-hidden rounded-2xl border border-border bg-surface shadow-emerald lg:col-span-7">
          <div className="border-b border-border px-4 py-3">
            <SectionHeader
              iconName="evidence"
              title="Persisted SHA-256 Event Chain"
              subtitle="Select any event record to inspect cryptographic hashes and payload"
              rightSlot={
                <span className="font-mono text-[11px] text-muted">
                  {evidence.evidence_records.length} records
                </span>
              }
            />
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border bg-ivory/75 font-mono text-[11px] uppercase tracking-wider text-muted">
                <tr>
                  <th className="px-3.5 py-2.5">Seq</th>
                  <th className="px-3.5 py-2.5">Event / Actor</th>
                  <th className="px-3.5 py-2.5">Decision</th>
                  <th className="px-3.5 py-2.5">Reason</th>
                  <th className="px-3.5 py-2.5">Hash</th>
                  <th className="px-3.5 py-2.5 text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {evidence.evidence_records.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-muted">
                      No persisted evidence events stored for this run.
                    </td>
                  </tr>
                ) : (
                  evidence.evidence_records.map((rec) => {
                    const isSelected = selectedRecord?.evidence_id === rec.evidence_id;
                    return (
                      <tr
                        key={rec.evidence_id}
                        className={`transition hover:bg-ivory/65 ${
                          isSelected ? 'bg-[#EAF0E8]/70' : ''
                        }`}
                      >
                        <td className="px-3.5 py-3 font-mono font-semibold text-evergreen">
                          #{rec.event_sequence}
                        </td>
                        <td className="px-3.5 py-3">
                          <p className="font-mono font-semibold text-ink">
                            {rec.event_type}
                          </p>
                          <p className="font-mono text-[10px] text-muted">
                            {rec.actor_id} · {formatLocalTimestamp(rec.timestamp)}
                          </p>
                        </td>
                        <td className="px-3.5 py-3">
                          <DecisionBadge decision={rec.decision} />
                        </td>
                        <td className="px-3.5 py-3 font-mono text-ink">
                          {rec.reason_code}
                        </td>
                        <td className="px-3.5 py-3 font-mono text-muted">
                          {truncateDigest(rec.event_hash, 8)}
                        </td>
                        <td className="px-3.5 py-3 text-right">
                          <button
                            type="button"
                            aria-expanded={isSelected}
                            onClick={() => setSelectedId(rec.evidence_id)}
                            className={`rounded-lg border px-2.5 py-1 font-mono text-[11px] font-semibold transition ${
                              isSelected
                                ? 'border-jade bg-evergreen text-surface'
                                : 'border-border bg-ivory text-evergreen hover:border-jade'
                            }`}
                          >
                            {isSelected ? 'Selected' : 'Inspect'}
                          </button>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right Panel: Selected Evidence Forensics Detail */}
        <aside className="min-w-0 overflow-hidden rounded-2xl border border-border bg-surface p-5 shadow-emerald lg:col-span-5">
          <SectionHeader
            iconName="fingerprint"
            title="Forensic Event Inspector"
            subtitle={
              selectedRecord
                ? `Sequence #${selectedRecord.event_sequence} · ${selectedRecord.event_type}`
                : 'Select an evidence record'
            }
          />

          {!selectedRecord ? (
            <p className="py-10 text-center text-xs text-muted">
              Select a persisted event on the left to examine hashes and payload.
            </p>
          ) : (
            <div className="mt-4 space-y-3.5 font-mono text-[11px]">
              <div className="grid gap-2 sm:grid-cols-2">
                <div className="rounded-xl border border-border bg-ivory/70 p-2.5">
                  <p className="text-[10px] uppercase text-muted">Evidence ID</p>
                  <p className="mt-0.5 break-all font-semibold text-evergreen">
                    {selectedRecord.evidence_id}
                  </p>
                </div>
                <div className="rounded-xl border border-border bg-ivory/70 p-2.5">
                  <p className="text-[10px] uppercase text-muted">Execution ID</p>
                  <p className="mt-0.5 break-all font-semibold text-evergreen">
                    {selectedRecord.execution_id}
                  </p>
                </div>
              </div>

              <div className="space-y-2 rounded-xl border border-border bg-ivory/70 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-evergreen">Event Hash (SHA-256)</span>
                  <button
                    type="button"
                    onClick={() =>
                      void handleCopyHash(
                        `${selectedRecord.evidence_id}_evt`,
                        selectedRecord.event_hash
                      )
                    }
                    className="inline-flex items-center gap-1 rounded border border-border bg-surface px-2 py-0.5 text-[10px] font-semibold text-evergreen hover:border-jade"
                  >
                    <MantleIcon name="copy" size={11} />
                    <span>
                      {copyFeedback?.key === `${selectedRecord.evidence_id}_evt`
                        ? copyFeedback.ok
                          ? 'Copied'
                          : 'Copy unavailable'
                        : 'Copy Hash'}
                    </span>
                  </button>
                </div>
                <p className="break-all text-ink">{selectedRecord.event_hash}</p>

                <div className="border-t border-border pt-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-evergreen">Previous Hash</span>
                    <button
                      type="button"
                      onClick={() =>
                        void handleCopyHash(
                          `${selectedRecord.evidence_id}_prev`,
                          selectedRecord.previous_event_hash
                        )
                      }
                      className="inline-flex items-center gap-1 rounded border border-border bg-surface px-2 py-0.5 text-[10px] font-semibold text-evergreen hover:border-jade"
                    >
                      <MantleIcon name="copy" size={11} />
                      <span>
                        {copyFeedback?.key === `${selectedRecord.evidence_id}_prev`
                          ? copyFeedback.ok
                            ? 'Copied'
                            : 'Copy unavailable'
                          : 'Copy'}
                      </span>
                    </button>
                  </div>
                  <p className="mt-1 break-all text-muted">
                    {selectedRecord.previous_event_hash}
                  </p>
                </div>
              </div>

              <div>
                <p className="mb-1.5 inline-flex items-center gap-1.5 font-semibold text-evergreen">
                  <MantleIcon name="terminal" size={13} className="text-jade" />
                  <span>Redacted Evidence Payload</span>
                </p>
                <pre className="max-h-64 overflow-auto rounded-xl bg-forest p-3 text-[11px] text-mint">
                  {JSON.stringify(selectedRecord.redacted_payload, null, 2)}
                </pre>
              </div>
            </div>
          )}
        </aside>
      </div>
    </div>
  );
};
