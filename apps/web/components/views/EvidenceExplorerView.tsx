import React from 'react';
import { MantleIcon } from '@/components/icons/MantleIcon';
import { PageHeader } from '@/components/ui/DesignSystem';
import { EvidenceViewer } from '@/components/redteam/EvidenceViewer';
import { Web3EvidenceAttestationPanel } from '@/components/web3/Web3EvidenceAttestationPanel';
import type {
  PersistedRunSummary,
  RunEvidenceResponse,
  Web3StatusSummary,
} from '@/lib/types';

interface EvidenceExplorerViewProps {
  runs: PersistedRunSummary[];
  selectedRunId: string | null;
  evidence: RunEvidenceResponse | null;
  loading: boolean;
  onSelectRunId: (runId: string) => void;
  onRefresh: () => void;
  web3Status?: Web3StatusSummary | null;
  canAnchor?: boolean;
  onRefreshWeb3Status?: () => void;
}

export const EvidenceExplorerView: React.FC<EvidenceExplorerViewProps> = ({
  runs,
  selectedRunId,
  evidence,
  loading,
  onSelectRunId,
  onRefresh,
  web3Status = null,
  canAnchor = true,
  onRefreshWeb3Status,
}) => {
  return (
    <div className="space-y-6">
      <PageHeader
        sectionNumber="09"
        scene="evidence"
        eyebrow="Investigation · Digital Evidence Vault"
        iconName="evidence"
        title="Evidence Explorer"
        subtitle="Cryptographic SHA-256 hash-chain verification, tamper detection, and two-panel payload forensics."
        actions={
          <div className="flex flex-wrap items-center gap-2.5">
            <label
              htmlFor="evidence-run-select"
              className="inline-flex items-center gap-1.5 text-xs font-semibold text-evergreen"
            >
              <MantleIcon name="database" size={14} className="text-jade" />
              <span>Inspect Run:</span>
            </label>
            <select
              id="evidence-run-select"
              value={selectedRunId ?? ''}
              onChange={(e) => {
                if (e.target.value) onSelectRunId(e.target.value);
              }}
              disabled={runs.length === 0}
              className="rounded-xl border border-border bg-ivory px-3 py-2 font-mono text-xs text-evergreen focus:border-jade focus:outline-none"
            >
              {runs.length === 0 ? (
                <option value="">No persisted runs</option>
              ) : (
                runs.map((run) => (
                  <option key={run.run_id} value={run.run_id}>
                    {run.run_id} ({run.execution_status})
                  </option>
                ))
              )}
            </select>
          </div>
        }
      />

      <EvidenceViewer
        evidence={evidence}
        loading={loading}
        onRefreshIntegrity={onRefresh}
      />

      <Web3EvidenceAttestationPanel
        evidence={evidence}
        web3Status={web3Status}
        canAnchor={canAnchor}
        onRefreshWeb3Status={onRefreshWeb3Status}
      />
    </div>
  );
};
