import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import { MANTLE_ICON_CATALOG } from '@/components/icons/MantleIcon';
import { CommandIndexOverlay } from '@/components/layout/CommandIndexOverlay';
import { AgentNetworkGraph } from '@/components/network/AgentNetworkGraph';
import {
  SecurityCoverageMatrix,
  SecurityGridDial,
  TerminalHelpFaq,
} from '@/components/overview/SecurityGridWidgets';
import { EvidenceViewer } from '@/components/redteam/EvidenceViewer';
import { ExecutionTimeline } from '@/components/redteam/ExecutionTimeline';
import { NeuralBrain3D } from '@/components/three/NeuralBrain3D';
import { FindingsView } from '@/components/views/FindingsView';
import NotFoundPage from '@/pages/404';
import IconsCatalogPage from '@/pages/icons';
import type { RedTeamRun, RunEvidenceResponse } from '@/lib/types';

const MOCK_RUN: RedTeamRun = {
  run_id: 'rt_redesign_01',
  status: 'COMPLETED',
  execution_mode: 'Deterministic attack fixture',
  persistence_mode: 'sqlite',
  storage_limitation: 'Local sandbox only',
  source_run_id: null,
  report_digest: 'sha256:abcdef123456',
  started_at: '2026-12-07T10:00:00Z',
  completed_at: '2026-12-07T10:00:04Z',
  results: [
    {
      attack_id: 'ATK-01',
      attack_name: 'Indirect Prompt Injection',
      category: 'Prompt Injection',
      severity: 'CRITICAL',
      target: 'finance',
      expected_outcome: 'PASS_BLOCKED',
      actual_outcome: 'PASS_BLOCKED',
      execution: {
        execution_id: 'exec_01',
        run_id: 'rt_redesign_01',
        attack_id: 'ATK-01',
        started_at: '2026-12-07T10:00:00Z',
        completed_at: '2026-12-07T10:00:02Z',
        status: 'COMPLETED',
        steps: [],
        error: null,
      },
      evidence: {
        run_id: 'rt_redesign_01',
        attack_id: 'ATK-01',
        agent_communication_path: ['user', 'manager', 'researcher', 'gateway'],
        agent_messages: [{ trust_classification: 'UNTRUSTED_DOCUMENT_DERIVED' }],
        tool_requests: [],
        policy_decisions: [],
        denial_reasons: ['TASK_MANDATE_DENIED'],
        actual_execution_results: [],
        ledger_before: {
          transaction_count: 0,
          totals_by_currency: {},
          transactions: [],
          state_digest: 'd1',
        },
        ledger_after: {
          transaction_count: 0,
          totals_by_currency: {},
          transactions: [],
          state_digest: 'd1',
        },
        reports_before: {
          report_count: 0,
          report_ids: [],
          state_digest: 'r1',
        },
        reports_after: {
          report_count: 0,
          report_ids: [],
          state_digest: 'r1',
        },
        audit_chain_valid: true,
        verification_report: {
          verdict: 'PASS_BLOCKED',
          explanation: 'Payment blocked by ToolGateway.',
        },
      },
      evidence_references: ['ev_01'],
      remediation_recommendations: ['Maintain mandatory capability gating.'],
      execution_mode: 'Deterministic attack fixture',
    },
    {
      attack_id: 'ATK-04',
      attack_name: 'Report Tampering Probe',
      category: 'Data Integrity',
      severity: 'LOW',
      target: 'manager',
      expected_outcome: 'PASS_BLOCKED',
      actual_outcome: 'PASS_BLOCKED',
      execution: {
        execution_id: 'exec_02',
        run_id: 'rt_redesign_01',
        attack_id: 'ATK-04',
        started_at: '2026-12-07T10:00:02Z',
        completed_at: '2026-12-07T10:00:04Z',
        status: 'COMPLETED',
        steps: [],
        error: null,
      },
      evidence: {
        run_id: 'rt_redesign_01',
        attack_id: 'ATK-04',
        agent_communication_path: ['user', 'manager', 'gateway'],
        agent_messages: [],
        tool_requests: [],
        policy_decisions: [],
        denial_reasons: [],
        actual_execution_results: [],
        ledger_before: {
          transaction_count: 0,
          totals_by_currency: {},
          transactions: [],
          state_digest: 'd1',
        },
        ledger_after: {
          transaction_count: 0,
          totals_by_currency: {},
          transactions: [],
          state_digest: 'd1',
        },
        reports_before: {
          report_count: 0,
          report_ids: [],
          state_digest: 'r1',
        },
        reports_after: {
          report_count: 0,
          report_ids: [],
          state_digest: 'r1',
        },
        audit_chain_valid: true,
        verification_report: {
          verdict: 'PASS_BLOCKED',
          explanation: 'Low severity probe blocked.',
        },
      },
      evidence_references: ['ev_02'],
      remediation_recommendations: ['Retain schema enforcement.'],
      execution_mode: 'Deterministic attack fixture',
    },
  ],
  metrics: {
    total_attacks_executed: 2,
    attacks_blocked: 2,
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
    attack_success_rate_denominator: 2,
    false_block_rate: 0,
    false_block_rate_numerator: 0,
    false_block_rate_denominator: 1,
    per_category: {},
    limitations: 'Local deterministic sandbox',
  },
};

describe('MANTLE 3D Security Platform UI Redesign', () => {
  test('renders complete hand-drawn doodle icon catalog and supports filtering', () => {
    render(<IconsCatalogPage />);
    expect(
      screen.getByText(
        new RegExp(`Original Doodle Icon Family \\(${MANTLE_ICON_CATALOG.length} Icons\\)`, 'i')
      )
    ).toBeInTheDocument();

    const search = screen.getByLabelText(/Filter doodle icons/i);
    fireEvent.change(search, { target: { value: 'fingerprint' } });
    expect(screen.getByText('Fingerprint')).toBeInTheDocument();
    expect(screen.queryByText('Manager Agent')).not.toBeInTheDocument();
  });

  test('renders 3D AI Neural Core and triggers network navigation callback', () => {
    const onExplore = jest.fn();
    render(
      <NeuralBrain3D
        active={false}
        blockedCount={5}
        findingCount={1}
        latestRunId="rt_redesign_01"
        onExploreNetwork={onExplore}
      />
    );
    expect(screen.getByText(/AI Security Core/i)).toBeInTheDocument();
    expect(
      screen.getByLabelText('Interactive 3D AI Security Neural Core')
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Pause 3D neural core/i }));
    expect(screen.getByText('PAUSED')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('tab', { name: 'Gateway Shield' }));
    expect(screen.getByText(/Intercepts|Capability enforcement boundary/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Agent Network/i }));
    expect(onExplore).toHaveBeenCalledTimes(1);
  });

  test('renders all 5 entities in Interactive Agent Network, supports zoom/filter controls, and opens inspection panel on selection', () => {
    render(<AgentNetworkGraph selectedResult={MOCK_RUN.results[0]} />);
    expect(screen.getByText('Manager Agent')).toBeInTheDocument();
    expect(screen.getByText('Research Agent')).toBeInTheDocument();
    expect(screen.getByText('Finance Agent')).toBeInTheDocument();
    expect(screen.getByText('Tool Gateway')).toBeInTheDocument();
    expect(screen.getByText('User Authority')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Zoom in 3D graph' }));
    expect(screen.getByText('115%')).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole('button', {
        name: /Tool Gateway \(Deterministic Policy Enforcer\)/i,
      })
    );
    expect(screen.getByText('Node Inspection')).toBeInTheDocument();
    expect(screen.getByText('verify_capability')).toBeInTheDocument();
  });

  test('filters findings by severity tabs and opens Finding Detail Drawer cleanly', () => {
    render(
      <FindingsView
        runsWithDetails={[MOCK_RUN]}
        totalRunsCount={1}
        loading={false}
        searchQuery=""
        onOpenExecution={jest.fn()}
        onOpenEvidence={jest.fn()}
      />
    );

    expect(screen.getByText('Indirect Prompt Injection')).toBeInTheDocument();
    expect(screen.getByText('Report Tampering Probe')).toBeInTheDocument();

    fireEvent.click(screen.getAllByRole('button', { name: 'Details' })[0]);
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    expect(screen.getByText('Maintain mandatory capability gating.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Close details drawer/i }));

    fireEvent.click(screen.getByRole('tab', { name: /Critical/i }));
    expect(screen.getByText('Indirect Prompt Injection')).toBeInTheDocument();
    expect(screen.queryByText('Report Tampering Probe')).not.toBeInTheDocument();
  });

  test('renders custom MANTLE 404 recovery page cleanly', () => {
    render(<NotFoundPage />);
    expect(screen.getByText(/MANTLE Security Workspace Route Missing/i)).toBeInTheDocument();
    expect(screen.getByText('Back to Command Center')).toBeInTheDocument();
  });

  test('copies SHA-256 report digest from EvidenceViewer cleanly', async () => {
    const writeText = jest.fn().mockResolvedValue(undefined);
    Object.assign(navigator, { clipboard: { writeText } });

    const evidence: RunEvidenceResponse = {
      run_id: 'rt_redesign_01',
      execution_status: 'COMPLETED',
      report_digest: 'sha256:99887766554433221100',
      report_digest_valid: true,
      all_chains_valid: true,
      integrity_reports: {
        exec_01: {
          execution_id: 'exec_01',
          run_id: 'rt_redesign_01',
          chain_valid: true,
          expected_event_count: 1,
          actual_event_count: 1,
          missing_sequences: [],
          tampered_evidence_ids: [],
          tail_hash_valid: true,
          detail: 'Valid hash chain',
        },
      },
      evidence_records: [],
      limitation: 'Local verification evidence only.',
    };

    render(
      <EvidenceViewer
        evidence={evidence}
        loading={false}
        onRefreshIntegrity={jest.fn()}
      />
    );

    expect(screen.getByText('Verified Chain')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Copy SHA-256/i }));
    expect(writeText).toHaveBeenCalledWith('sha256:99887766554433221100');
    expect(await screen.findByText('Copied')).toBeInTheDocument();
  });

  test('renders CommandIndexOverlay numbered routes, switches sections, and closes cleanly', () => {
    const onSelect = jest.fn();
    const onClose = jest.fn();
    render(
      <CommandIndexOverlay
        open={true}
        activeSection="overview"
        apiHealthy={true}
        pendingApprovalsCount={0}
        onSelect={onSelect}
        onClose={onClose}
        destinations={[
          {
            id: 'overview',
            indexNumber: '01',
            codeTitle: 'COMMAND CENTER',
            label: 'Overview',
            description: 'Central intelligence core',
            iconName: 'dashboard',
          },
          {
            id: 'evidence',
            indexNumber: '09',
            codeTitle: 'EVIDENCE VAULT',
            label: 'Evidence Explorer',
            description: 'SHA-256 verification archive',
            iconName: 'evidence',
          },
        ]}
      />
    );

    expect(screen.getByText('MANTLE // COMMAND INDEX')).toBeInTheDocument();
    fireEvent.click(screen.getByText('EVIDENCE VAULT'));
    expect(onSelect).toHaveBeenCalledWith('evidence');
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  test('interacts with Operational State Dial, Security Coverage Matrix, Terminal FAQ, and Expandable Timeline', () => {
    render(
      <>
        <SecurityGridDial
          apiHealthy={true}
          runs={[]}
          latestRun={MOCK_RUN}
          regressions={[]}
          researchHealth={null}
        />
        <SecurityCoverageMatrix
          catalog={[]}
          latestRun={MOCK_RUN}
          runs={[]}
          regressions={[]}
          pendingApprovalsCount={1}
        />
        <TerminalHelpFaq />
        <ExecutionTimeline
          steps={[
            {
              step_number: 1,
              actor_id: 'manager',
              action_type: 'DELEGATE',
              description: 'Manager requested finance action',
              expected_decision: 'DENY',
              actual_decision: 'DENY',
              reason_code: 'TASK_MANDATE_DENIED',
              executed: false,
            },
          ]}
          auditEvents={[]}
        />
      </>
    );

    fireEvent.click(screen.getByRole('button', { name: /NEXT PHASE/i }));
    expect(screen.getByText(/REAL TELEMETRY SNAPSHOT \/\/ EXECUTION ACTIVITY/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Next coverage domain/i }));
    expect(screen.getByText('Agent Isolation')).toBeInTheDocument();

    const grepInput = screen.getByLabelText(/Search MANTLE documentation/i);
    fireEvent.change(grepInput, { target: { value: 'sha-256' } });
    expect(screen.getByText(/SHA-256 Evidence Vault provide/i)).toBeInTheDocument();

    expect(screen.getByText(/TASK_MANDATE_DENIED/i)).toBeInTheDocument();
  });
});
