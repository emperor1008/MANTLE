import React, { useCallback, useEffect, useState } from 'react';
import { MantleIcon } from '@/components/icons/MantleIcon';
import { Button } from '@/components/ui/DesignSystem';
import { mantleApi } from '@/lib/api';
import { copyTextSafely } from '@/lib/download';
import { formatLocalTimestamp, truncateDigest } from '@/lib/format';
import type {
  AttestationAnchorResult,
  AttestationLookupResponse,
  AttestationVerificationResponse,
  RunEvidenceResponse,
  Web3StatusSummary,
} from '@/lib/types';

interface Web3EvidenceAttestationPanelProps {
  evidence: RunEvidenceResponse | null;
  web3Status: Web3StatusSummary | null;
  canAnchor: boolean;
  onRefreshWeb3Status?: () => void;
}

function getFriendlyStatusCopy(
  lookup: AttestationLookupResponse | null,
  verification: AttestationVerificationResponse | null
): {
  badgeLabel: string;
  toneClass: string;
  description: string;
} {
  if (verification) {
    if (verification.status === 'VERIFIED') {
      return {
        badgeLabel: 'VERIFIED',
        toneClass: 'border-[#B8E3C6] bg-[#E9F6EF] text-[#16593C]',
        description: 'Evidence matches the recorded commitment.',
      };
    }
    if (verification.status === 'MISMATCH') {
      return {
        badgeLabel: 'MISMATCH',
        toneClass: 'border-[#F0BFB5] bg-[#FCECE8] text-[#8E3524]',
        description: 'The file has changed since its original attestation.',
      };
    }
    if (verification.status === 'NOT_ANCHORED') {
      return {
        badgeLabel: 'NOT_ANCHORED',
        toneClass: 'border-[#EED29B] bg-[#FDF4E4] text-[#8B5D14]',
        description: 'No blockchain commitment exists for this execution.',
      };
    }
    if (verification.status === 'CHAIN_UNAVAILABLE') {
      return {
        badgeLabel: 'CHAIN_UNAVAILABLE',
        toneClass: 'border-border bg-ivory text-muted',
        description: 'Local blockchain is unavailable.',
      };
    }
    return {
      badgeLabel: 'INVALID_ATTESTATION',
      toneClass: 'border-[#F0BFB5] bg-[#FCECE8] text-[#8E3524]',
      description: verification.message || 'Evidence bundle failed validation.',
    };
  }

  if (!lookup || lookup.status === 'CHAIN_UNAVAILABLE') {
    return {
      badgeLabel: 'CHAIN_UNAVAILABLE',
      toneClass: 'border-border bg-ivory text-muted',
      description: 'Local blockchain is unavailable.',
    };
  }
  if (lookup.status === 'ANCHORED') {
    return {
      badgeLabel: 'ANCHORED',
      toneClass: 'border-[#B8E3C6] bg-[#E9F6EF] text-[#16593C]',
      description: 'Evidence digest recorded on the local blockchain.',
    };
  }
  return {
    badgeLabel: 'NOT_ANCHORED',
    toneClass: 'border-[#EED29B] bg-[#FDF4E4] text-[#8B5D14]',
    description: 'No blockchain commitment exists for this execution.',
  };
}

export const Web3EvidenceAttestationPanel: React.FC<Web3EvidenceAttestationPanelProps> = ({
  evidence,
  web3Status,
  canAnchor,
  onRefreshWeb3Status,
}) => {
  const [targetType, setTargetType] = useState<'redteam_run' | 'research_execution'>('redteam_run');
  const [customExecutionId, setCustomExecutionId] = useState('');
  const [credentialIdInput, setCredentialIdInput] = useState('');
  const [bundleJsonInput, setBundleJsonInput] = useState('');

  const [lookup, setLookup] = useState<AttestationLookupResponse | null>(null);
  const [verification, setVerification] = useState<AttestationVerificationResponse | null>(null);
  const [lastAnchor, setLastAnchor] = useState<AttestationAnchorResult | null>(null);

  const [loadingLookup, setLoadingLookup] = useState(false);
  const [anchoring, setAnchoring] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copyFeedback, setCopyFeedback] = useState<string | null>(null);

  const activeExecutionId =
    targetType === 'redteam_run' ? (evidence?.run_id ?? '') : customExecutionId.trim();

  // Extract bound credential & policy metadata directly from persisted AuditTrail web3 telemetry if present.
  const embeddedWeb3 = (() => {
    for (const rec of evidence?.evidence_records ?? []) {
      const w3 = rec.redacted_payload?.web3_assurance as Record<string, unknown> | undefined;
      if (w3 && typeof w3.credential_id === 'string') {
        return w3;
      }
    }
    return null;
  })();

  const refreshLookup = useCallback(async (execId: string) => {
    if (!execId) {
      setLookup(null);
      return;
    }
    setLoadingLookup(true);
    setErrorMsg(null);
    try {
      const res = await mantleApi.getWeb3Attestation(execId);
      setLookup(res);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to query blockchain attestation.');
    } finally {
      setLoadingLookup(false);
    }
  }, []);

  useEffect(() => {
    setVerification(null);
    setLastAnchor(null);
    if (targetType === 'redteam_run' && evidence?.run_id) {
      void refreshLookup(evidence.run_id);
    }
  }, [evidence?.run_id, targetType, refreshLookup]);

  const handleCopy = async (label: string, value: string) => {
    const ok = await copyTextSafely(value);
    setCopyFeedback(ok ? `${label} copied` : 'Clipboard unavailable');
    window.setTimeout(() => setCopyFeedback(null), 2000);
  };

  const handleAnchorEvidence = async () => {
    if (!activeExecutionId) {
      setErrorMsg('Provide an execution ID or select a completed run first.');
      return;
    }
    setAnchoring(true);
    setErrorMsg(null);
    try {
      const effectiveCredId =
        (embeddedWeb3?.credential_id ? String(embeddedWeb3.credential_id) : '') ||
        credentialIdInput.trim() ||
        null;
      const anchorRes = await mantleApi.anchorWeb3Attestation({
        execution_id: activeExecutionId,
        target_type: targetType,
        credential_id: effectiveCredId,
      });
      setLastAnchor(anchorRes);
      await refreshLookup(activeExecutionId);
      if (onRefreshWeb3Status) onRefreshWeb3Status();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to anchor evidence on-chain.');
    } finally {
      setAnchoring(false);
    }
  };

  const handleReverify = async () => {
    setVerifying(true);
    setErrorMsg(null);
    try {
      let bundlePayload: Record<string, unknown> | null = null;
      if (bundleJsonInput.trim()) {
        const parsed = JSON.parse(bundleJsonInput);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error('Pasted evidence bundle must be a JSON object.');
        }
        bundlePayload = parsed as Record<string, unknown>;
      } else if (targetType === 'redteam_run' && evidence?.run_id) {
        const report = await mantleApi.exportRunReport(evidence.run_id);
        bundlePayload = report as unknown as Record<string, unknown>;
      } else if (targetType === 'research_execution' && customExecutionId.trim()) {
        const exported = await mantleApi.exportExecutionEvidence(customExecutionId.trim());
        bundlePayload = exported as unknown as Record<string, unknown>;
      }
      if (!bundlePayload) {
        throw new Error('Select a run or paste/upload an exported JSON evidence bundle to verify.');
      }

      const verifyRes = await mantleApi.verifyWeb3Bundle({
        bundle: bundlePayload,
        expected_credential_id: credentialIdInput.trim() || null,
      });
      setVerification(verifyRes);
      if (verifyRes.execution_id) {
        await refreshLookup(verifyRes.execution_id);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Independent evidence verification failed.');
    } finally {
      setVerifying(false);
    }
  };

  const handleUploadBundleFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      setBundleJsonInput(text);
      const parsed = JSON.parse(text) as Record<string, unknown>;
      if (typeof parsed.mantle_execution_id === 'string') {
        setTargetType('research_execution');
        setCustomExecutionId(parsed.mantle_execution_id);
      }
    } catch {
      setErrorMsg('Uploaded file is not valid JSON.');
    }
  };

  const att = lookup?.attestation ?? lastAnchor?.attestation ?? verification?.attestation ?? null;
  const statusCopy = getFriendlyStatusCopy(lookup, verification);
  const displayedSha256 =
    lastAnchor?.evidence_digest_sha256 ||
    verification?.computed_evidence_digest ||
    (targetType === 'redteam_run' ? evidence?.report_digest : null) ||
    (att?.evidence_bundle_hash ? `sha256:${att.evidence_bundle_hash.replace(/^0x/, '')}` : null);

  return (
    <section
      data-testid="web3-evidence-attestation-section"
      className="rounded-2xl border-2 border-forest/25 bg-surface p-5 shadow-emerald"
    >
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-border pb-4">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <MantleIcon name="shield" size={18} className="text-jade" />
            <h2 className="text-sm font-black uppercase tracking-wider text-evergreen">
              WEB3 EVIDENCE ATTESTATION
            </h2>
            <span className="rounded-full border border-jade/40 bg-mint/25 px-2.5 py-0.5 font-mono text-[10px] font-bold text-evergreen">
              {web3Status?.label ?? 'LOCAL DEVELOPMENT CHAIN'}
            </span>
          </div>
          <p className="mt-1 text-xs text-muted">{statusCopy.description}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span
            data-testid="web3-attestation-status-badge"
            className={`rounded-lg border px-2.5 py-1 font-mono text-[11px] font-bold ${statusCopy.toneClass}`}
          >
            {statusCopy.badgeLabel}
          </span>
          {copyFeedback ? (
            <span className="rounded border border-border bg-ivory px-2 py-0.5 font-mono text-[11px] text-evergreen">
              {copyFeedback}
            </span>
          ) : null}
        </div>
      </div>

      {/* Mode Switch & Inputs */}
      <div className="mt-4 grid gap-3 md:grid-cols-3">
        <div>
          <label className="block text-[11px] font-semibold uppercase tracking-wider text-muted">
            Evidence Source
          </label>
          <select
            aria-label="Evidence Source"
            value={targetType}
            onChange={(e) => {
              const next = e.target.value as 'redteam_run' | 'research_execution';
              setTargetType(next);
              setVerification(null);
            }}
            className="mt-1 w-full rounded-xl border border-border bg-ivory px-3 py-2 font-mono text-xs text-evergreen focus:border-jade focus:outline-none"
          >
            <option value="redteam_run">Selected Red-Team Run</option>
            <option value="research_execution">Research Execution Bundle</option>
          </select>
        </div>

        {targetType === 'research_execution' ? (
          <div>
            <label className="block text-[11px] font-semibold uppercase tracking-wider text-muted">
              Execution ID
            </label>
            <input
              type="text"
              value={customExecutionId}
              onChange={(e) => setCustomExecutionId(e.target.value)}
              placeholder="exec_res_..."
              className="mt-1 w-full rounded-xl border border-border bg-ivory px-3 py-2 font-mono text-xs text-evergreen focus:border-jade focus:outline-none"
            />
          </div>
        ) : (
          <div>
            <label className="block text-[11px] font-semibold uppercase tracking-wider text-muted">
              Execution / Run ID
            </label>
            <div className="mt-1 rounded-xl border border-border bg-ivory/70 px-3 py-2 font-mono text-xs font-semibold text-evergreen">
              {evidence?.run_id || 'No run selected'}
            </div>
          </div>
        )}

        <div>
          <label className="block text-[11px] font-semibold uppercase tracking-wider text-muted">
            Bound Credential ID (Optional Override)
          </label>
          <input
            type="text"
            value={
              embeddedWeb3?.credential_id
                ? String(embeddedWeb3.credential_id)
                : credentialIdInput
            }
            disabled={Boolean(embeddedWeb3?.credential_id)}
            onChange={(e) => setCredentialIdInput(e.target.value)}
            placeholder="cred_demo_researcher_01"
            className="mt-1 w-full rounded-xl border border-border bg-ivory px-3 py-2 font-mono text-xs text-evergreen focus:border-jade focus:outline-none disabled:opacity-75"
          />
        </div>
      </div>

      {errorMsg ? (
        <div
          role="alert"
          className="mt-3 rounded-xl border border-[#F0BFB5] bg-[#FCECE8] px-3 py-2 text-xs font-medium text-[#8E3524]"
        >
          {errorMsg}
        </div>
      ) : null}

      {/* Core Attestation Telemetry Grid */}
      <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-border bg-ivory/70 p-3 text-xs">
          <p className="text-[10px] font-semibold uppercase text-muted">Chain &amp; Contract</p>
          <p className="mt-1 font-mono font-bold text-evergreen">
            Chain ID: {att?.chain_id ?? web3Status?.chain_id ?? 31337}
          </p>
          <p className="mt-0.5 truncate font-mono text-[11px] text-muted" title={att?.registry_address ?? web3Status?.registry_address ?? ''}>
            {att?.registry_address || web3Status?.registry_address || 'Not deployed'}
          </p>
        </div>

        <div className="rounded-xl border border-border bg-ivory/70 p-3 text-xs">
          <p className="text-[10px] font-semibold uppercase text-muted">Verification Outcome</p>
          <p className="mt-1 font-mono font-bold text-evergreen">
            {att?.exists ? att.verification_outcome_name : 'Not recorded'}
          </p>
          <p className="mt-0.5 font-mono text-[11px] text-muted">
            {att?.exists && att.attested_at
              ? formatLocalTimestamp(new Date(att.attested_at * 1000).toISOString())
              : 'No timestamp'}
          </p>
        </div>

        <div className="rounded-xl border border-border bg-ivory/70 p-3 text-xs">
          <p className="text-[10px] font-semibold uppercase text-muted">Transaction &amp; Block</p>
          <p className="mt-1 font-mono font-bold text-evergreen">
            {att?.block_number != null ? `Block #${att.block_number}` : att?.exists ? 'Confirmed on chain' : '—'}
          </p>
          <p className="mt-0.5 truncate font-mono text-[11px] text-muted" title={att?.tx_hash ?? ''}>
            {att?.tx_hash ? truncateDigest(att.tx_hash) : 'No tx hash'}
          </p>
        </div>

        <div className="rounded-xl border border-border bg-ivory/70 p-3 text-xs">
          <p className="text-[10px] font-semibold uppercase text-muted">Evidence SHA-256</p>
          <p className="mt-1 truncate font-mono font-bold text-evergreen" title={displayedSha256 ?? ''}>
            {displayedSha256 ? truncateDigest(displayedSha256) : 'Unavailable'}
          </p>
          <p className="mt-0.5 truncate font-mono text-[11px] text-muted" title={att?.attestor ?? ''}>
            Attestor: {att?.exists ? truncateDigest(att.attestor) : '—'}
          </p>
        </div>
      </div>

      {/* Action Buttons */}
      <div className="mt-4 flex flex-wrap items-center gap-2">
        <Button
          variant="primary"
          size="sm"
          leftIcon="lock"
          loading={anchoring}
          disabled={!canAnchor || !activeExecutionId || loadingLookup}
          onClick={() => void handleAnchorEvidence()}
          title={
            canAnchor
              ? 'Verify evidence independently and record canonical digest on local EVM'
              : 'Only OWNER or SECURITY_ANALYST roles can anchor evidence'
          }
        >
          {anchoring ? 'Awaiting Receipt...' : 'Anchor Evidence'}
        </Button>

        <Button
          variant="secondary"
          size="sm"
          leftIcon="refresh"
          loading={loadingLookup}
          disabled={!activeExecutionId}
          onClick={() => void refreshLookup(activeExecutionId)}
        >
          View Attestation
        </Button>

        <Button
          variant="secondary"
          size="sm"
          leftIcon="fingerprint"
          loading={verifying}
          onClick={() => void handleReverify()}
        >
          Reverify Evidence
        </Button>

        {displayedSha256 ? (
          <Button
            variant="secondary"
            size="sm"
            leftIcon="copy"
            onClick={() => void handleCopy('Evidence SHA-256', displayedSha256)}
          >
            Copy Evidence Hash
          </Button>
        ) : null}

        {att?.tx_hash ? (
          <Button
            variant="secondary"
            size="sm"
            leftIcon="copy"
            onClick={() => void handleCopy('Transaction Hash', att.tx_hash || '')}
          >
            Copy Transaction Hash
          </Button>
        ) : null}
      </div>

      {verification && verification.errors.length > 0 ? (
        <div className="mt-3 rounded-xl border border-[#F0BFB5] bg-[#FCECE8] p-3 text-xs text-[#8E3524]">
          <p className="font-bold">Verification Discrepancies</p>
          <ul className="mt-1 list-disc space-y-0.5 pl-4 font-mono text-[11px]">
            {verification.errors.map((err, i) => (
              <li key={i}>{err}</li>
            ))}
          </ul>
        </div>
      ) : null}

      {/* Expandable Technical Forensic Details & Tamper-Check Upload */}
      <details className="mt-4 rounded-xl border border-border bg-ivory/60 p-3 text-xs">
        <summary className="cursor-pointer font-semibold text-evergreen">
          Technical Hash Commitments &amp; Independent Bundle Verification
        </summary>
        <div className="mt-3 space-y-3">
          <div className="grid gap-2 font-mono text-[11px] sm:grid-cols-2">
            <div>
              <span className="text-muted">Execution ID Hash: </span>
              <span className="break-all text-ink">{att?.execution_id_hash || lookup?.execution_id_hash || '—'}</span>
            </div>
            <div>
              <span className="text-muted">Credential ID Hash: </span>
              <span className="break-all text-ink">{att?.credential_id_hash || '—'}</span>
            </div>
            <div>
              <span className="text-muted">Policy Version Hash: </span>
              <span className="break-all text-ink">{att?.policy_version_hash || '—'}</span>
            </div>
            <div>
              <span className="text-muted">On-Chain Bundle Hash: </span>
              <span className="break-all text-ink">{att?.evidence_bundle_hash || '—'}</span>
            </div>
            <div>
              <span className="text-muted">Attestor Account: </span>
              <span className="break-all text-ink">{att?.attestor || '—'}</span>
            </div>
            <div>
              <span className="text-muted">Tx Hash: </span>
              <span className="break-all text-ink">{att?.tx_hash || '—'}</span>
            </div>
          </div>

          <div className="border-t border-border pt-3">
            <label className="block text-[11px] font-semibold uppercase text-muted">
              Inspect / Reverify Exported JSON Bundle (Upload or Paste to Test Integrity)
            </label>
            <input
              type="file"
              accept="application/json,.json"
              onChange={(e) => void handleUploadBundleFile(e)}
              className="mt-1 block text-xs text-muted file:mr-2 file:rounded-lg file:border file:border-border file:bg-surface file:px-2.5 file:py-1 file:text-xs file:font-semibold file:text-evergreen"
            />
            <textarea
              rows={3}
              value={bundleJsonInput}
              onChange={(e) => setBundleJsonInput(e.target.value)}
              placeholder="Optional: paste exported JSON evidence bundle here to check against on-chain commitment..."
              className="mt-2 w-full rounded-xl border border-border bg-surface p-2 font-mono text-[11px] text-ink focus:border-jade focus:outline-none"
            />
          </div>

          <p className="text-[11px] text-muted">
            {lookup?.limitation_note ||
              verification?.limitation_note ||
              web3Status?.limitation_note ||
              'A matching digest establishes consistency with the local development blockchain commitment only; it does not prove off-chain truthfulness.'}
          </p>
        </div>
      </details>
    </section>
  );
};
