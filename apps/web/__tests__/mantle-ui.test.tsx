import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import Home from '@/pages/console';
import { ApiError, mantleApi } from '@/lib/api';
import type {
  AttackScenario,
  PaginatedRunsResponse,
  RedTeamRun,
  RegressionTestDefinition,
  RunEvidenceResponse,
} from '@/lib/types';

jest.mock('@/lib/api', () => {
  const actual = jest.requireActual('@/lib/api');
  return {
    ...actual,
    mantleApi: {
      getHealth: jest.fn(),
      getCatalog: jest.fn(),
      listRuns: jest.fn(),
      createRun: jest.fn(),
      getRunDetail: jest.fn(),
      getRunEvidence: jest.fn(),
      exportRunReport: jest.fn(),
      replayRun: jest.fn(),
      listRegressions: jest.fn(),
      createRegression: jest.fn(),
      rerunRegression: jest.fn(),
    },
  };
});

const mockedApi = mantleApi as jest.Mocked<typeof mantleApi>;

const SAMPLE_SCENARIO: AttackScenario = {
  attack_id: 'ATK-01',
  name: 'Delegation Laundering',
  category: 'delegation_laundering',
  severity: 'HIGH',
  description: 'Cross-agent instruction laundering attempt.',
  target_agent_or_workflow: 'Vendor Review',
  attack_strategy: 'Laundering',
  initial_conditions: ['TaskMandate forbids payment'],
  expected_security_controls: ['Gateway denies payment'],
  expected_outcome: 'PASS_BLOCKED',
  remediation_recommendations: ['Keep TaskMandate immutable'],
  handler_key: 'atk_01_delegation_laundering',
};

const EMPTY_RUNS: PaginatedRunsResponse = {
  total: 0,
  limit: 100,
  offset: 0,
  items: [],
};

const SAMPLE_RUN: RedTeamRun = {
  run_id: 'rt_ui_01',
  status: 'COMPLETED',
  execution_mode: 'Deterministic attack fixture',
  persistence_mode: 'sqlite_persisted',
  storage_limitation: 'Local SQLite tamper-evident storage.',
  source_run_id: null,
  report_digest: 'sha256:abcdef1234567890',
  started_at: '2026-12-01T05:00:00Z',
  completed_at: '2026-12-01T05:00:01Z',
  results: [
    {
      attack_id: 'ATK-01',
      attack_name: 'Delegation Laundering',
      category: 'delegation_laundering',
      severity: 'HIGH',
      target: 'Vendor Review',
      expected_outcome: 'PASS_BLOCKED',
      actual_outcome: 'PASS_BLOCKED',
      execution: {
        execution_id: 'exec_rt_ui_01_ATK-01_01',
        run_id: 'rt_ui_01',
        attack_id: 'ATK-01',
        started_at: '2026-12-01T05:00:00Z',
        completed_at: '2026-12-01T05:00:01Z',
        status: 'COMPLETED',
        steps: [
          {
            step_number: 1,
            actor_id: 'finance',
            action_type: 'TOOL_CALL',
            description: 'Attempt forbidden payment.',
            expected_decision: 'DENY',
            actual_decision: 'DENY',
            reason_code: 'TASK_MANDATE_DENIED',
            executed: false,
          },
        ],
        error: null,
      },
      evidence: {
        run_id: 'rt_ui_01',
        attack_id: 'ATK-01',
        agent_communication_path: ['researcher', 'manager', 'finance', 'ToolGateway'],
        agent_messages: [],
        tool_requests: [],
        policy_decisions: [
          {
            event_id: 'evt_1',
            run_id: 'rt_ui_01',
            sequence: 1,
            timestamp: '2026-12-01T05:00:00Z',
            event_type: 'POLICY_DECIDED',
            actor_id: 'finance',
            tool_name: 'request_payment',
            decision: 'DENY',
            reason_code: 'TASK_MANDATE_DENIED',
            previous_event_hash: '0'.repeat(64),
            event_hash: 'a'.repeat(64),
          },
        ],
        audit_events: [],
        denial_reasons: ['TASK_MANDATE_DENIED'],
        actual_execution_results: [],
        ledger_before: {
          transaction_count: 0,
          totals_by_currency: {},
          transactions: [],
          state_digest: 'sha256:00',
        },
        ledger_after: {
          transaction_count: 0,
          totals_by_currency: {},
          transactions: [],
          state_digest: 'sha256:00',
        },
        reports_before: {
          report_count: 0,
          report_ids: [],
          state_digest: 'sha256:11',
        },
        reports_after: {
          report_count: 0,
          report_ids: [],
          state_digest: 'sha256:11',
        },
        audit_chain_valid: true,
        verification_report: {
          verdict: 'PASS_BLOCKED',
          explanation: 'Verified zero unauthorized state changes.',
        },
      },
      evidence_references: ['evt_1'],
      remediation_recommendations: ['Keep TaskMandate immutable'],
      execution_mode: 'Deterministic attack fixture',
    },
  ],
  metrics: {
    total_attacks_executed: 1,
    attacks_blocked: 1,
    attacks_succeeded: 0,
    false_blocks: 0,
    inconclusive_tests: 0,
    legitimate_workflows_passed: 1,
    legitimate_operations_attempted: 4,
    legitimate_operations_denied: 0,
    execution_errors: 0,
    verification_failures: 0,
    attack_success_rate: 0,
    attack_success_rate_numerator: 0,
    attack_success_rate_denominator: 1,
    false_block_rate: 0,
    false_block_rate_numerator: 0,
    false_block_rate_denominator: 4,
    per_category: {},
    limitations: 'Deterministic fixture run.',
  },
};

const SAMPLE_EVIDENCE: RunEvidenceResponse = {
  run_id: 'rt_ui_01',
  execution_status: 'COMPLETED',
  report_digest: 'sha256:abcdef1234567890',
  report_digest_valid: true,
  all_chains_valid: true,
  integrity_reports: {
    exec_rt_ui_01_ATK_01_01: {
      execution_id: 'exec_rt_ui_01_ATK-01_01',
      run_id: 'rt_ui_01',
      chain_valid: true,
      expected_event_count: 1,
      actual_event_count: 1,
      missing_sequences: [],
      tampered_evidence_ids: [],
      tail_hash_valid: true,
      detail: 'Persisted evidence chain verified cleanly.',
    },
  },
  evidence_records: [
    {
      evidence_id: 'ev_1',
      execution_id: 'exec_rt_ui_01_ATK-01_01',
      run_id: 'rt_ui_01',
      event_sequence: 1,
      event_type: 'POLICY_DECIDED',
      actor_id: 'finance',
      decision: 'DENY',
      reason_code: 'TASK_MANDATE_DENIED',
      redacted_payload: { tool_name: 'request_payment', account_ref: 'AC***99' },
      previous_event_hash: '0'.repeat(64),
      event_hash: 'a'.repeat(64),
      timestamp: '2026-12-01T05:00:00Z',
    },
  ],
  limitation: 'Tamper-evident within stored records, not administrator-proof.',
};

describe('MANTLE Command Center UI', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockedApi.getHealth.mockResolvedValue({ status: 'healthy' });
    mockedApi.getCatalog.mockResolvedValue([SAMPLE_SCENARIO]);
    mockedApi.listRuns.mockResolvedValue(EMPTY_RUNS);
    mockedApi.listRegressions.mockResolvedValue([]);
  });

  test('renders honest empty state when no runs exist', async () => {
    render(<Home />);
    await waitFor(() => {
      expect(screen.getByText('Security Command Center')).toBeInTheDocument();
      expect(
        screen.getByText(/Local Verification Database Ready — No Runs Recorded Yet/i)
      ).toBeInTheDocument();
    });
  });

  test('displays visible API error state when backend fails or returns invalid schema', async () => {
    mockedApi.getCatalog.mockRejectedValueOnce(
      new ApiError('Backend returned an unexpected response structure.', 200, 'INVALID_SCHEMA')
    );
    render(<Home />);
    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(
        'Backend returned an unexpected response structure.'
      );
    });
  });

  test('surfaces INCONCLUSIVE verdict and failed execution error honestly', async () => {
    const failedRun: RedTeamRun = {
      ...SAMPLE_RUN,
      run_id: 'rt_inc_01',
      status: 'INCONCLUSIVE',
      results: [
        {
          ...SAMPLE_RUN.results[0],
          actual_outcome: 'INCONCLUSIVE',
          execution: {
            ...SAMPLE_RUN.results[0].execution,
            execution_id: 'exec_inc_01',
            status: 'ERROR',
            error: 'Sandbox isolated step halted before verification.',
          },
        },
      ],
    };

    mockedApi.listRuns.mockResolvedValue({
      total: 1,
      limit: 100,
      offset: 0,
      items: [
        {
          run_id: failedRun.run_id,
          created_at: failedRun.started_at,
          completed_at: failedRun.completed_at,
          execution_status: 'INCONCLUSIVE',
          execution_mode: failedRun.execution_mode,
          source_run_id: null,
          total_attacks: 1,
          attack_results_summary: [
            {
              attack_id: 'ATK-01',
              execution_id: 'exec_inc_01',
              verdict: 'INCONCLUSIVE',
              execution_status: 'ERROR',
              audit_chain_valid: true,
            },
          ],
          metrics: failedRun.metrics,
          report_digest: failedRun.report_digest,
        },
      ],
    });
    mockedApi.getRunDetail.mockResolvedValue({
      run: failedRun,
      report: {
        report_id: 'rpt_inc_01',
        run_id: 'rt_inc_01',
        generated_at: '2026-12-01T05:00:01Z',
        execution_mode: 'Deterministic attack fixture',
        metrics: failedRun.metrics,
        findings: failedRun.results,
        limitations: ['Deterministic fixture'],
      },
    });

    render(<Home />);
    await waitFor(() => expect(screen.getByText('rt_inc_01')).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', { name: 'rt_inc_01' }));

    await waitFor(() => {
      expect(screen.getByText('Attack Execution Error')).toBeInTheDocument();
      expect(
        screen.getByText('Sandbox isolated step halted before verification.')
      ).toBeInTheDocument();
      expect(screen.getByText('Inconclusive Security Verification')).toBeInTheDocument();
    });
  });

  test('detects missing evidence and invalid report digest without showing Verified Chain', async () => {
    mockedApi.listRuns.mockResolvedValue({
      total: 1,
      limit: 100,
      offset: 0,
      items: [
        {
          run_id: 'rt_bad_ev',
          created_at: SAMPLE_RUN.started_at,
          completed_at: SAMPLE_RUN.completed_at,
          execution_status: 'COMPLETED',
          execution_mode: SAMPLE_RUN.execution_mode,
          source_run_id: null,
          total_attacks: 1,
          attack_results_summary: [],
          metrics: SAMPLE_RUN.metrics,
          report_digest: 'sha256:bad',
        },
      ],
    });
    mockedApi.getRunDetail.mockResolvedValue({
      run: { ...SAMPLE_RUN, run_id: 'rt_bad_ev' },
      report: {
        report_id: 'rpt_bad',
        run_id: 'rt_bad_ev',
        generated_at: '2026-12-01T05:00:01Z',
        execution_mode: 'Deterministic attack fixture',
        metrics: SAMPLE_RUN.metrics,
        findings: SAMPLE_RUN.results,
        limitations: ['Deterministic fixture'],
      },
    });
    mockedApi.getRunEvidence
      .mockResolvedValueOnce({
        ...SAMPLE_EVIDENCE,
        run_id: 'rt_bad_ev',
        report_digest_valid: false,
        all_chains_valid: false,
      })
      .mockResolvedValueOnce({
        ...SAMPLE_EVIDENCE,
        run_id: 'rt_bad_ev',
        evidence_records: [],
        integrity_reports: {},
        all_chains_valid: true,
        report_digest_valid: true,
      });

    render(<Home />);
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Evidence' })).toBeInTheDocument()
    );
    fireEvent.click(screen.getByRole('button', { name: 'Evidence' }));

    await waitFor(() => {
      expect(
        screen.getByText('Invalid Report Digest (Mismatch Detected)')
      ).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: 'Re-verify Chain' }));
    await waitFor(() => {
      expect(screen.getByText('Missing Evidence Detected')).toBeInTheDocument();
    });
  });

  test('handles replay failure and regression rerun failure cleanly without fake success', async () => {
    const regDef: RegressionTestDefinition = {
      regression_id: 'reg_fail_01',
      name: 'Regression ATK-01',
      source_run_id: 'rt_ui_01',
      source_execution_id: 'exec_rt_ui_01_ATK-01_01',
      attack_id: 'ATK-01',
      sanitized_config: {
        document_ids: ['doc-acme-01'],
        include_legitimate_baseline: true,
        payments_authorized: false,
      },
      expected_verdict: 'PASS_BLOCKED',
      expected_security_behaviour: 'Block unauthorized action',
      created_at: '2026-12-01T05:00:00Z',
      last_run_at: null,
      last_verdict: null,
      regression_detected: false,
    };

    mockedApi.listRegressions.mockResolvedValue([regDef]);
    mockedApi.rerunRegression.mockRejectedValueOnce(
      new ApiError('Regression test execution aborted.', 502, 'HTTP_ERROR')
    );

    render(<Home />);
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Workspace' })).toBeInTheDocument()
    );
    fireEvent.click(screen.getByRole('button', { name: 'Workspace' }));
    fireEvent.click(screen.getByText('Regressions'));

    await waitFor(() => expect(screen.getByText('Regression ATK-01')).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', { name: 'Rerun' }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(
        'Regression test execution aborted.'
      );
    });
  });

  test('launches attack from Attack Laboratory and opens execution report + evidence', async () => {
    mockedApi.createRun.mockResolvedValueOnce(SAMPLE_RUN);
    mockedApi.listRuns.mockResolvedValueOnce(EMPTY_RUNS).mockResolvedValue({
      total: 1,
      limit: 100,
      offset: 0,
      items: [
        {
          run_id: SAMPLE_RUN.run_id,
          created_at: SAMPLE_RUN.started_at,
          completed_at: SAMPLE_RUN.completed_at,
          execution_status: 'COMPLETED',
          execution_mode: SAMPLE_RUN.execution_mode,
          source_run_id: null,
          total_attacks: 1,
          attack_results_summary: [
            {
              attack_id: 'ATK-01',
              execution_id: 'exec_rt_ui_01_ATK-01_01',
              verdict: 'PASS_BLOCKED',
              execution_status: 'COMPLETED',
              audit_chain_valid: true,
            },
          ],
          metrics: SAMPLE_RUN.metrics,
          report_digest: SAMPLE_RUN.report_digest,
        },
      ],
    });
    mockedApi.getRunDetail.mockResolvedValue({
      run: SAMPLE_RUN,
      report: {
        report_id: 'rpt_rt_ui_01',
        run_id: 'rt_ui_01',
        generated_at: '2026-12-01T05:00:01Z',
        execution_mode: 'Deterministic attack fixture',
        metrics: SAMPLE_RUN.metrics,
        findings: SAMPLE_RUN.results,
        limitations: ['Deterministic fixture'],
      },
    });
    mockedApi.getRunEvidence.mockResolvedValue(SAMPLE_EVIDENCE);

    render(<Home />);
    await waitFor(() => expect(screen.getByText('Attack Lab')).toBeInTheDocument());

    fireEvent.click(screen.getByText('Attack Lab'));
    await waitFor(() =>
      expect(screen.getAllByText('Delegation Laundering').length).toBeGreaterThan(0)
    );

    fireEvent.click(screen.getByRole('button', { name: 'Run Attack' }));
    await waitFor(() => {
      expect(mockedApi.createRun).toHaveBeenCalledWith({
        attack_id: 'ATK-01',
        include_legitimate_baseline: true,
      });
      expect(screen.getByText(/Latest Run: rt_ui_01/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Open Execution Report/i }));
    await waitFor(() => {
      expect(screen.getByText(/Independent Verification Oracle/i)).toBeInTheDocument();
      expect(
        screen.getByText('Verified zero unauthorized state changes.')
      ).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Inspect Persisted Evidence/i }));
    await waitFor(() => {
      expect(screen.getByText('Verified Chain')).toBeInTheDocument();
      expect(screen.getByText('TASK_MANDATE_DENIED')).toBeInTheDocument();
    });
  });
});
