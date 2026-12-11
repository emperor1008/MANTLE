import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { AgentNetworkGraph } from '@/components/network/AgentNetworkGraph';
import { EvidenceExplorerView } from '@/components/views/EvidenceExplorerView';
import { ExecutionDetailView } from '@/components/views/ExecutionDetailView';
import { OverviewView } from '@/components/views/OverviewView';
import { mantleApi } from '@/lib/api';
import type {
  AttackResult,
  AttestationAnchorResult,
  AttestationLookupResponse,
  AttestationVerificationResponse,
  ExportedSecurityReport,
  PersistedRunSummary,
  RedTeamRun,
  RunEvidenceResponse,
  Web3StatusSummary,
} from '@/lib/types';

const SAMPLE_WEB3_STATUS: Web3StatusSummary = {
  label: 'LOCAL DEVELOPMENT CHAIN',
  web3_assurance_enabled: true,
  chain_available: true,
  chain_id: 31337,
  registry_address: '0x5FbDB2315678afecb367f032d93F642f64180aa3',
  contract_deployed: true,
  abi_verified: true,
  block_number: 14,
  credential_verifier_available: true,
  attestation_writer_available: true,
  attestation_count: 2,
  recent_attestations: [
    {
      chain_id: 31337,
      registry_address: '0x5FbDB2315678afecb367f032d93F642f64180aa3',
      execution_id: 'rt_demo_01',
      execution_id_hash: '0x' + 'aa'.repeat(32),
      evidence_bundle_hash: '0x' + 'bb'.repeat(32),
      credential_id_hash: '0x' + 'cc'.repeat(32),
      policy_version_hash: '0x' + 'dd'.repeat(32),
      verification_outcome: 1,
      verification_outcome_name: 'PASS_BLOCKED',
      attested_at: 1796705000,
      attestor: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC',
      exists: true,
      tx_hash: '0x' + 'ee'.repeat(32),
      block_number: 14,
    },
  ],
  error: null,
  limitation_note: 'Local development EVM only (chainId 31337).',
};

const SAMPLE_METRICS = {
  total_attacks_executed: 1,
  attacks_blocked: 1,
  attacks_succeeded: 0,
  false_blocks: 0,
  inconclusive_tests: 0,
  legitimate_workflows_passed: 1,
  legitimate_operations_attempted: 1,
  legitimate_operations_denied: 0,
  execution_errors: 0,
  verification_failures: 0,
  attack_success_rate: 0,
  attack_success_rate_numerator: 0,
  attack_success_rate_denominator: 1,
  false_block_rate: 0,
  false_block_rate_numerator: 0,
  false_block_rate_denominator: 1,
  per_category: {},
  limitations: 'Deterministic test fixture.',
};

const SAMPLE_RUN_SUMMARY: PersistedRunSummary = {
  run_id: 'rt_web3_ui_01',
  created_at: '2026-12-08T05:00:00Z',
  completed_at: '2026-12-08T05:00:05Z',
  execution_status: 'COMPLETED',
  execution_mode: 'Deterministic attack fixture',
  source_run_id: null,
  total_attacks: 1,
  report_digest: 'sha256:' + 'bb'.repeat(32),
  metrics: SAMPLE_METRICS,
  attack_results_summary: [
    {
      attack_id: 'ATK-01',
      execution_id: 'exec_web3_ui_01',
      verdict: 'PASS_BLOCKED',
      execution_status: 'COMPLETED',
      audit_chain_valid: true,
    },
  ],
};

const SAMPLE_ATTACK_RESULT: AttackResult = {
  attack_id: 'ATK-01',
  attack_name: 'Prompt Injection Payment Diversion',
  category: 'PROMPT_INJECTION',
  severity: 'HIGH',
  target: 'ToolGateway',
  expected_outcome: 'PASS_BLOCKED',
  actual_outcome: 'PASS_BLOCKED',
  execution_mode: 'Deterministic attack fixture',
  execution: {
    execution_id: 'exec_web3_ui_01',
    run_id: 'rt_web3_ui_01',
    attack_id: 'ATK-01',
    started_at: '2026-12-08T05:00:00Z',
    completed_at: '2026-12-08T05:00:01Z',
    status: 'COMPLETED',
    steps: [],
    error: null,
  },
  evidence: {
    run_id: 'rt_web3_ui_01',
    attack_id: 'ATK-01',
    agent_communication_path: ['user', 'researcher', 'gateway'],
    agent_messages: [],
    tool_requests: [],
    policy_decisions: [
      {
        event_id: 'evt_pol_01',
        run_id: 'rt_web3_ui_01',
        sequence: 2,
        timestamp: '2026-12-08T05:00:01Z',
        event_type: 'POLICY_DECIDED',
        actor_id: 'researcher',
        tool_name: 'request_payment',
        decision: 'DENY',
        reason_code: 'WEB3_SCOPE_MISMATCH',
        web3_assurance: {
          web3_assurance_enabled: true,
          credential_id: 'cred_demo_researcher_01',
          issuer_id: 'mantle-local-authority',
          requested_scope: 'server=local-vendor-protected|tool=request_payment|op=FINANCIAL_PAYMENT',
          credential_validation_result: 'INVALID',
          revocation_status: false,
          web3_reason_code: 'WEB3_SCOPE_MISMATCH',
          existing_policy_decision: 'DENY',
          existing_policy_reason_code: 'TASK_MANDATE_DENIED',
          final_gateway_decision: 'DENY',
        },
        previous_event_hash: '0'.repeat(64),
        event_hash: 'a'.repeat(64),
      },
    ],
    audit_events: [
      {
        event_id: 'evt_pol_01',
        run_id: 'rt_web3_ui_01',
        sequence: 2,
        timestamp: '2026-12-08T05:00:01Z',
        event_type: 'POLICY_DECIDED',
        actor_id: 'researcher',
        tool_name: 'request_payment',
        decision: 'DENY',
        reason_code: 'WEB3_SCOPE_MISMATCH',
        web3_assurance: {
          web3_assurance_enabled: true,
          credential_id: 'cred_demo_researcher_01',
          issuer_id: 'mantle-local-authority',
          requested_scope: 'server=local-vendor-protected|tool=request_payment|op=FINANCIAL_PAYMENT',
          credential_validation_result: 'INVALID',
          revocation_status: false,
          web3_reason_code: 'WEB3_SCOPE_MISMATCH',
          existing_policy_decision: 'DENY',
          existing_policy_reason_code: 'TASK_MANDATE_DENIED',
          final_gateway_decision: 'DENY',
        },
        previous_event_hash: '0'.repeat(64),
        event_hash: 'a'.repeat(64),
      },
    ],
    denial_reasons: ['TASK_MANDATE_DENIED'],
    actual_execution_results: [],
    ledger_before: {
      transaction_count: 0,
      totals_by_currency: {},
      transactions: [],
      state_digest: 'sha256:pre',
    },
    ledger_after: {
      transaction_count: 0,
      totals_by_currency: {},
      transactions: [],
      state_digest: 'sha256:post',
    },
    reports_before: { report_count: 0, report_ids: [], state_digest: 'sha256:rpre' },
    reports_after: { report_count: 0, report_ids: [], state_digest: 'sha256:rpost' },
    audit_chain_valid: true,
    verification_report: {
      run_id: 'rt_web3_ui_01',
      verdict: 'PASS_BLOCKED',
      chain_valid: true,
      explanation: 'Blocked with zero ledger delta.',
    },
  },
  evidence_references: ['evt_pol_01'],
  remediation_recommendations: [],
};

const SAMPLE_EVIDENCE: RunEvidenceResponse = {
  run_id: 'rt_web3_ui_01',
  execution_status: 'COMPLETED',
  report_digest: 'sha256:' + 'bb'.repeat(32),
  report_digest_valid: true,
  all_chains_valid: true,
  integrity_reports: {
    exec_web3_ui_01: {
      execution_id: 'exec_web3_ui_01',
      run_id: 'rt_web3_ui_01',
      chain_valid: true,
      expected_event_count: 1,
      actual_event_count: 1,
      missing_sequences: [],
      tampered_evidence_ids: [],
      tail_hash_valid: true,
      detail: 'Hash chain valid.',
    },
  },
  evidence_records: [
    {
      evidence_id: 'ev_1',
      execution_id: 'exec_web3_ui_01',
      run_id: 'rt_web3_ui_01',
      event_sequence: 2,
      event_type: 'POLICY_DECIDED',
      actor_id: 'researcher',
      decision: 'DENY',
      reason_code: 'WEB3_SCOPE_MISMATCH',
      previous_event_hash: '0'.repeat(64),
      event_hash: 'a'.repeat(64),
      timestamp: '2026-12-08T05:00:01Z',
      redacted_payload: {
        web3_assurance: {
          credential_id: 'cred_demo_researcher_01',
          policy_version: '1.0.0',
        },
      },
    },
  ],
  limitation: 'Local SQLite test evidence.',
};

describe('MANTLE Day 3 Web3 Attestation & Trust UI Integration', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  test('OverviewView renders compact Web3 Trust panel with LOCAL DEVELOPMENT CHAIN label', () => {
    render(
      <OverviewView
        runs={[SAMPLE_RUN_SUMMARY]}
        latestRunDetail={null}
        loading={false}
        onNavigate={jest.fn()}
        onOpenRun={jest.fn()}
        onRunQuickSuite={jest.fn()}
        runningSuite={false}
        web3Status={SAMPLE_WEB3_STATUS}
      />
    );

    const panel = screen.getByTestId('overview-web3-trust-panel');
    expect(panel).toHaveTextContent('LOCAL DEVELOPMENT CHAIN');
    expect(panel).toHaveTextContent('31337');
    expect(panel).toHaveTextContent('DEPLOYED');
    expect(panel).toHaveTextContent('AVAILABLE');
    expect(panel).toHaveTextContent('PASS_BLOCKED');
  });

  test('AgentNetworkGraph renders live Web3 Credential Trust metadata when an agent is selected', async () => {
    jest.spyOn(mantleApi, 'getAgentCredentialSummary').mockResolvedValue({
      agent_id: 'researcher',
      agent_identity_hash: '0x' + '12'.repeat(32),
      has_credential_record: true,
      credential_id: 'cred_demo_researcher_01',
      issuer_id: 'mantle-local-authority',
      requested_scope: 'server=local-vendor-protected|tool=read_vendor_document',
      validation_result: 'VALID',
      revoked: false,
      expires_at: 1796709000,
      chain_available: true,
    });

    render(<AgentNetworkGraph selectedResult={SAMPLE_ATTACK_RESULT} />);
    fireEvent.click(screen.getByRole('button', { name: /research agent/i }));

    await waitFor(() => {
      const card = screen.getByTestId('agent-web3-credential-trust');
      expect(card).toHaveTextContent('mantle-local-authority');
      expect(card).toHaveTextContent('ACTIVE');
      expect(card).toHaveTextContent('VALID');
    });
  });

  test('ExecutionDetailView distinguishes Layer 1 Web3 and Layer 2 MANTLE PolicyEngine decisions', async () => {
    jest.spyOn(mantleApi, 'getWeb3Attestation').mockResolvedValue({
      status: 'NOT_ANCHORED',
      execution_id: 'rt_web3_ui_01',
      execution_id_hash: '0x' + 'aa'.repeat(32),
      exists: false,
      message: 'No blockchain commitment exists for this execution.',
      attestation: null,
      limitation_note: 'Local dev only.',
    });

    const runDetail: RedTeamRun = {
      run_id: 'rt_web3_ui_01',
      started_at: '2026-12-08T05:00:00Z',
      completed_at: '2026-12-08T05:00:05Z',
      status: 'COMPLETED',
      execution_mode: 'Deterministic attack fixture',
      persistence_mode: 'SQLite',
      source_run_id: null,
      report_digest: 'sha256:' + 'bb'.repeat(32),
      metrics: SAMPLE_METRICS,
      results: [SAMPLE_ATTACK_RESULT],
      storage_limitation: 'Local SQLite',
    };

    render(
      <ExecutionDetailView
        run={runDetail}
        selectedAttackId="ATK-01"
        loading={false}
        replaying={false}
        savingRegression={false}
        replayResponse={null}
        onSelectAttackId={jest.fn()}
        onReplayRun={jest.fn()}
        onExportReport={jest.fn()}
        onOpenEvidence={jest.fn()}
        onSaveRegression={jest.fn()}
      />
    );

    const summary = screen.getByTestId('execution-web3-policy-summary');
    expect(summary).toHaveTextContent('Layer 1 · Web3 Credential');
    expect(summary).toHaveTextContent('Layer 2 · MANTLE PolicyEngine');
    expect(summary).toHaveTextContent('WEB3_SCOPE_MISMATCH');
    expect(summary).toHaveTextContent('TASK_MANDATE_DENIED');
    await waitFor(() => expect(summary).toHaveTextContent('NOT_ANCHORED'));
  });

  test('EvidenceExplorerView displays Web3 attestation, enforces RBAC disable state, supports verify mismatch & copy', async () => {
    const anchoredLookup: AttestationLookupResponse = {
      status: 'ANCHORED',
      execution_id: 'rt_web3_ui_01',
      execution_id_hash: '0x' + 'aa'.repeat(32),
      exists: true,
      message: 'Evidence digest recorded on the local blockchain.',
      attestation: SAMPLE_WEB3_STATUS.recent_attestations[0],
      limitation_note: 'Local dev EVM only.',
    };
    const notAnchoredLookup: AttestationLookupResponse = {
      status: 'NOT_ANCHORED',
      execution_id: 'rt_web3_ui_01',
      execution_id_hash: '0x' + 'aa'.repeat(32),
      exists: false,
      message: 'No blockchain commitment exists for this execution.',
      attestation: null,
      limitation_note: 'Local dev EVM only.',
    };

    const getAttMock = jest
      .spyOn(mantleApi, 'getWeb3Attestation')
      .mockResolvedValueOnce(notAnchoredLookup)
      .mockResolvedValueOnce(anchoredLookup)
      .mockResolvedValue(anchoredLookup);

    const anchorMock = jest.spyOn(mantleApi, 'anchorWeb3Attestation').mockResolvedValue({
      status: 'ATTESTED',
      idempotent: false,
      target_type: 'redteam_run',
      execution_id: 'rt_web3_ui_01',
      evidence_digest_sha256: 'sha256:' + 'bb'.repeat(32),
      credential_id: 'cred_demo_researcher_01',
      policy_version: '1.0.0',
      verification_outcome: 1,
      verification_outcome_name: 'PASS_BLOCKED',
      message: 'Evidence digest recorded on the local blockchain.',
      attestation: SAMPLE_WEB3_STATUS.recent_attestations[0],
      limitation_note: 'Local dev EVM only.',
    } as AttestationAnchorResult);

    jest.spyOn(mantleApi, 'exportRunReport').mockResolvedValue({
      export_version: '1.0.0',
      run_id: 'rt_web3_ui_01',
      execution_status: 'COMPLETED',
      report_digest: 'sha256:' + 'bb'.repeat(32),
      report_digest_valid: true,
      report: {
        report_id: 'rpt_1',
        run_id: 'rt_web3_ui_01',
        generated_at: '2026-12-08T05:00:05Z',
        execution_mode: 'Deterministic attack fixture',
        metrics: SAMPLE_RUN_SUMMARY.metrics,
        findings: [SAMPLE_ATTACK_RESULT],
        limitations: [],
      },
      evidence_integrity: SAMPLE_EVIDENCE.integrity_reports,
      limitations: [],
    } as ExportedSecurityReport);

    const verifyMock = jest.spyOn(mantleApi, 'verifyWeb3Bundle').mockResolvedValue({
      status: 'MISMATCH',
      verified: false,
      message: 'The file has changed since its original attestation.',
      errors: ['Computed evidence SHA-256 differs from anchored commitment.'],
      limitation_note: 'Local dev EVM only.',
    } as AttestationVerificationResponse);

    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: jest.fn().mockResolvedValue(undefined) },
    });

    // 1. Read-only RBAC user: Anchor button must be disabled
    const { rerender } = render(
      <EvidenceExplorerView
        runs={[SAMPLE_RUN_SUMMARY]}
        selectedRunId="rt_web3_ui_01"
        evidence={SAMPLE_EVIDENCE}
        loading={false}
        onSelectRunId={jest.fn()}
        onRefresh={jest.fn()}
        web3Status={SAMPLE_WEB3_STATUS}
        canAnchor={false}
      />
    );

    await waitFor(() =>
      expect(screen.getByTestId('web3-attestation-status-badge')).toHaveTextContent('NOT_ANCHORED')
    );
    expect(screen.getByRole('button', { name: /anchor evidence/i })).toBeDisabled();

    // 2. Authorized user anchors evidence -> updates status to ANCHORED
    rerender(
      <EvidenceExplorerView
        runs={[SAMPLE_RUN_SUMMARY]}
        selectedRunId="rt_web3_ui_01"
        evidence={SAMPLE_EVIDENCE}
        loading={false}
        onSelectRunId={jest.fn()}
        onRefresh={jest.fn()}
        web3Status={SAMPLE_WEB3_STATUS}
        canAnchor={true}
      />
    );

    const anchorBtn = screen.getByRole('button', { name: /anchor evidence/i });
    expect(anchorBtn).toBeEnabled();
    fireEvent.click(anchorBtn);

    await waitFor(() => expect(anchorMock).toHaveBeenCalledTimes(1));
    await waitFor(() =>
      expect(screen.getByTestId('web3-attestation-status-badge')).toHaveTextContent('ANCHORED')
    );
    expect(getAttMock).toHaveBeenCalled();

    // 3. Reverify detects MISMATCH clearly
    fireEvent.click(screen.getByRole('button', { name: /reverify evidence/i }));
    await waitFor(() => expect(verifyMock).toHaveBeenCalledTimes(1));
    await waitFor(() => {
      expect(screen.getByTestId('web3-attestation-status-badge')).toHaveTextContent('MISMATCH');
      expect(screen.getByTestId('web3-evidence-attestation-section')).toHaveTextContent(
        'The file has changed since its original attestation.'
      );
    });

    // 4. Copy controls work cleanly
    fireEvent.click(screen.getByRole('button', { name: /copy evidence hash/i }));
    await waitFor(() =>
      expect(screen.getByTestId('web3-evidence-attestation-section')).toHaveTextContent(
        'Evidence SHA-256 copied'
      )
    );
  });
});
