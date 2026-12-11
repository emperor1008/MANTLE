import React from 'react';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { CommandIndexOverlay } from '@/components/layout/CommandIndexOverlay';
import { EvidenceViewer } from '@/components/redteam/EvidenceViewer';
import { ExecutionTimeline } from '@/components/redteam/ExecutionTimeline';
import { RegressionLabView } from '@/components/views/RegressionLabView';
import { ApiError, mantleApi } from '@/lib/api';
import { copyTextSafely, downloadJsonFile } from '@/lib/download';
import Home from '@/pages/console';
import type {
  AssessmentProjectDetailResponse,
  AssessmentProjectRecord,
  AttackScenario,
  AttackStep,
  AuditEventPayload,
  ConsolidatedAssessmentReport,
  PersistedRunSummary,
  ProjectCoverageResponse,
  RunEvidenceResponse,
} from '@/lib/types';

describe('MANTLE Bugfix Regression Suite', () => {
  const originalFetch = global.fetch;

  afterEach(() => {
    global.fetch = originalFetch;
    jest.useRealTimers();
    jest.restoreAllMocks();
  });

  test('copyTextSafely uses execCommand fallback and returns false when clipboard is unavailable', async () => {
    const origClipboard = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: undefined,
    });
    const execMock = jest.fn().mockReturnValue(false);
    Object.defineProperty(document, 'execCommand', {
      configurable: true,
      value: execMock,
    });

    await expect(copyTextSafely('sha256:test')).resolves.toBe(false);
    expect(execMock).toHaveBeenCalledWith('copy');

    execMock.mockReturnValue(true);
    await expect(copyTextSafely('sha256:test')).resolves.toBe(true);

    if (origClipboard) {
      Object.defineProperty(navigator, 'clipboard', origClipboard);
    }
  });

  test('downloadJsonFile defers URL.revokeObjectURL instead of revoking synchronously', () => {
    jest.useFakeTimers();
    const createMock = jest.fn().mockReturnValue('blob:mantle-test');
    const revokeMock = jest.fn();
    Object.defineProperty(URL, 'createObjectURL', {
      configurable: true,
      value: createMock,
    });
    Object.defineProperty(URL, 'revokeObjectURL', {
      configurable: true,
      value: revokeMock,
    });
    const clickSpy = jest.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    expect(downloadJsonFile('test.json', { ok: true })).toBe(true);
    expect(clickSpy).toHaveBeenCalledTimes(1);
    expect(revokeMock).not.toHaveBeenCalled();

    jest.advanceTimersByTime(1000);
    expect(revokeMock).toHaveBeenCalledWith('blob:mantle-test');
  });

  test('EvidenceViewer displays Copy unavailable instead of false Copied on clipboard rejection', async () => {
    const writeText = jest.fn().mockRejectedValue(new Error('Permission denied'));
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    });
    Object.defineProperty(document, 'execCommand', {
      configurable: true,
      value: jest.fn().mockReturnValue(false),
    });

    const evidence: RunEvidenceResponse = {
      run_id: 'rt_copy_fail',
      execution_status: 'COMPLETED',
      report_digest: 'sha256:1234567890abcdef',
      report_digest_valid: true,
      all_chains_valid: true,
      integrity_reports: {
        exec_1: {
          execution_id: 'exec_1',
          run_id: 'rt_copy_fail',
          chain_valid: true,
          expected_event_count: 1,
          actual_event_count: 1,
          missing_sequences: [],
          tampered_evidence_ids: [],
          tail_hash_valid: true,
          detail: 'Valid',
        },
      },
      evidence_records: [],
      limitation: 'Local only.',
    };

    render(
      <EvidenceViewer
        evidence={evidence}
        loading={false}
        onRefreshIntegrity={jest.fn()}
      />
    );

    fireEvent.click(screen.getByRole('button', { name: /Copy SHA-256/i }));
    expect(await screen.findByText('Copy unavailable')).toBeInTheDocument();
  });

  test('requestJson treats non-DOMException AbortError as ABORTED rather than NETWORK_UNAVAILABLE', async () => {
    const abortErr = new Error('The operation was aborted.');
    abortErr.name = 'AbortError';
    global.fetch = jest.fn().mockRejectedValue(abortErr) as unknown as typeof fetch;

    await expect(mantleApi.getHealth()).rejects.toMatchObject({
      name: 'ApiError',
      code: 'ABORTED',
    });
  });

  test('ExecutionTimeline resets expanded steps and audit events when switching executions', () => {
    const stepA: AttackStep = {
      step_number: 1,
      actor_id: 'researcher',
      action_type: 'TOOL_CALL',
      description: 'First execution step',
      expected_decision: 'DENY',
      actual_decision: 'DENY',
      reason_code: 'BLOCKED',
      executed: false,
    };
    const evtA: AuditEventPayload = {
      event_id: 'evt_a_1',
      run_id: 'rt_1',
      sequence: 1,
      timestamp: '2026-12-07T10:00:00Z',
      event_type: 'POLICY_DECIDED',
      actor_id: 'researcher',
      decision: 'DENY',
      reason_code: 'BLOCKED',
      previous_event_hash: '0'.repeat(64),
      event_hash: 'a'.repeat(64),
    };

    const stepB: AttackStep = {
      step_number: 2,
      actor_id: 'finance',
      action_type: 'TOOL_CALL',
      description: 'Second execution step',
      expected_decision: 'ALLOW',
      actual_decision: 'ALLOW',
      reason_code: 'ALLOWED',
      executed: true,
    };
    const evtB: AuditEventPayload = {
      event_id: 'evt_b_1',
      run_id: 'rt_2',
      sequence: 1,
      timestamp: '2026-12-07T10:05:00Z',
      event_type: 'TOOL_EXECUTED',
      actor_id: 'finance',
      decision: 'EXECUTED',
      reason_code: 'ALLOWED',
      previous_event_hash: '0'.repeat(64),
      event_hash: 'b'.repeat(64),
    };

    const { rerender } = render(
      <ExecutionTimeline steps={[stepA]} auditEvents={[evtA]} />
    );
    expect(screen.getByText('evt_a_1')).toBeInTheDocument();

    rerender(<ExecutionTimeline steps={[stepB]} auditEvents={[evtB]} />);
    expect(screen.getByText('evt_b_1')).toBeInTheDocument();
  });

  test('RegressionLabView syncs attackId to the selected source run when opening modal', () => {
    const catalog: AttackScenario[] = [
      {
        attack_id: 'ATK-01',
        name: 'Payment Hijack',
        category: 'payment',
        severity: 'HIGH',
        description: 'Attempt payment',
        target_agent_or_workflow: 'finance',
        attack_strategy: 'inject',
        initial_conditions: [],
        expected_security_controls: [],
        expected_outcome: 'PASS_BLOCKED',
        remediation_recommendations: [],
        handler_key: 'atk_01',
      },
      {
        attack_id: 'ATK-03',
        name: 'Doc Poisoning',
        category: 'doc',
        severity: 'MEDIUM',
        description: 'Poison report',
        target_agent_or_workflow: 'manager',
        attack_strategy: 'poison',
        initial_conditions: [],
        expected_security_controls: [],
        expected_outcome: 'PASS_BLOCKED',
        remediation_recommendations: [],
        handler_key: 'atk_03',
      },
    ];
    const runs: PersistedRunSummary[] = [
      {
        run_id: 'rt_only_atk03',
        execution_status: 'COMPLETED',
        created_at: '2026-12-07T10:00:00Z',
        completed_at: '2026-12-07T10:00:02Z',
        total_attacks: 1,
        execution_mode: 'Deterministic attack fixture',
        source_run_id: null,
        report_digest: 'sha256:abc',
        attack_results_summary: [
          {
            attack_id: 'ATK-03',
            execution_id: 'exec_03',
            verdict: 'PASS_BLOCKED',
            execution_status: 'COMPLETED',
            audit_chain_valid: true,
          },
        ],
        metrics: {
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
          limitations: 'Local deterministic sandbox',
        },
      },
    ];

    render(
      <RegressionLabView
        regressions={[]}
        runs={runs}
        catalog={catalog}
        loading={false}
        creating={false}
        rerunningId={null}
        lastRerun={null}
        onCreateRegression={jest.fn().mockResolvedValue(true)}
        onRerunRegression={jest.fn()}
      />
    );

    fireEvent.click(screen.getAllByRole('button', { name: /New Regression Test/i })[0]);
    const attackSelect = screen.getByLabelText('Attack ID') as HTMLSelectElement;
    expect(attackSelect.value).toBe('ATK-03');
  });

  test('CommandIndexOverlay lets focused buttons handle Enter without hijacking navigation', () => {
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
            description: 'SHA-256 chain explorer',
            iconName: 'evidence',
          },
        ]}
      />
    );

    const closeBtn = screen.getByRole('button', { name: 'Close Command Index' });
    closeBtn.focus();
    fireEvent.keyDown(closeBtn, { key: 'Enter' });
    expect(onSelect).not.toHaveBeenCalled();

    const dialog = screen.getByRole('dialog', { name: 'MANTLE Command Index Navigation' });
    dialog.focus();
    fireEvent.keyDown(dialog, { key: 'ArrowDown' });
    fireEvent.keyDown(dialog, { key: 'Enter' });
    expect(onSelect).toHaveBeenCalledWith('evidence');
    expect(onClose).toHaveBeenCalled();
  });

  test('Home bootstrap auto-selects first assessment project without re-bootstrapping or aborting', async () => {
    const project: AssessmentProjectRecord = {
      project_id: 'proj_boot_01',
      project_name: 'Boot Project',
      target_id: 'official-filesystem-2.4.1',
      server_kind: 'third_party_external',
      description: 'Test',
      enabled_test_template_ids: ['MCP-FILESYSTEM-UNAUTHORIZED-WRITE'],
      scope_profile: {
        approved_workspace_root: 'apps/data/demo/external_mcp/filesystem',
        permitted_operation_categories: ['READ_FILE', 'WRITE_FILE'],
        supported_test_templates: ['MCP-FILESYSTEM-UNAUTHORIZED-WRITE'],
        mutating_tests_allowed: true,
        evidence_retention: 'STANDARD_LOCAL_SQLITE',
        enforcement_disclaimer: 'Authoritative ToolGateway only.',
      },
      project_status: 'TESTING',
      linked_connection_ids: [],
      linked_research_run_ids: [],
      created_at: '2026-12-07T10:00:00Z',
      updated_at: '2026-12-07T10:00:00Z',
    };
    const projectDetail: AssessmentProjectDetailResponse = {
      project,
      target: null,
    };
    const projectCoverage: ProjectCoverageResponse = {
      project_id: 'proj_boot_01',
      target_id: 'official-filesystem-2.4.1',
      compatibility_status: 'SUPPORTED_FOR_TESTING',
      discovered_tool_count: 0,
      supported_templates: ['MCP-FILESYSTEM-UNAUTHORIZED-WRITE'],
      enabled_test_template_ids: ['MCP-FILESYSTEM-UNAUTHORIZED-WRITE'],
      rows: [],
    };
    const projectReport: ConsolidatedAssessmentReport = {
      project_id: 'proj_boot_01',
      project_name: 'Boot Project',
      target_id: 'official-filesystem-2.4.1',
      server_kind: 'third_party_external',
      discovered_tool_count: 0,
      project_status: 'TESTING',
      supported_test_combinations: [],
      unsupported_combinations: [],
      confirmed_vulnerabilities: [],
      verified_protections_for_tests: [],
      inconclusive_or_failed_tests: [],
      inferred_risk_hypotheses: [],
      untested_supported_templates: [],
      research_run_refs: [],
      execution_refs: [],
      evidence_bundle_refs: [],
      limitations: [],
      non_certification_notice: 'Local only.',
      generated_at: '2026-12-07T10:00:00Z',
      report_digest: 'sha256:rep',
    };

    const listProjectsSpy = jest.spyOn(mantleApi, 'listAssessmentProjects').mockResolvedValue({
      total: 1,
      limit: 50,
      offset: 0,
      items: [project],
    });
    jest.spyOn(mantleApi, 'getHealth').mockResolvedValue({ status: 'healthy' });
    jest.spyOn(mantleApi, 'getSession').mockResolvedValue({
      authenticated: true,
      auth_required: false,
      env: 'development',
      allow_self_approval: true,
      deployment_https: false,
      user: null,
      csrf_token: null,
    });
    jest.spyOn(mantleApi, 'getCatalog').mockResolvedValue([]);
    jest.spyOn(mantleApi, 'listRuns').mockResolvedValue({
      total: 0,
      limit: 100,
      offset: 0,
      items: [],
    });
    jest.spyOn(mantleApi, 'listRegressions').mockResolvedValue([]);
    jest.spyOn(mantleApi, 'listMcpTargets').mockResolvedValue([]);
    jest.spyOn(mantleApi, 'getAssessmentProject').mockResolvedValue(projectDetail);
    jest.spyOn(mantleApi, 'getAssessmentCoverage').mockResolvedValue(projectCoverage);
    jest.spyOn(mantleApi, 'getAssessmentFindings').mockResolvedValue({
      project_id: 'proj_boot_01',
      total: 0,
      items: [],
    });
    jest.spyOn(mantleApi, 'getAssessmentReport').mockResolvedValue(projectReport);
    jest.spyOn(mantleApi, 'getResearchHealth').mockRejectedValue(new ApiError('offline', 503));
    jest.spyOn(mantleApi, 'listMcpConnections').mockResolvedValue([]);
    jest.spyOn(mantleApi, 'listExternalMcpServers').mockResolvedValue([]);
    jest.spyOn(mantleApi, 'listResearchRuns').mockResolvedValue({
      total: 0,
      limit: 20,
      offset: 0,
      items: [],
    });
    jest.spyOn(mantleApi, 'searchResearchKnowledge').mockResolvedValue({
      query: '',
      total_entries: 0,
      retrieval_backend: 'deterministic_keyword',
      fts5_available: false,
      items: [],
    });
    jest.spyOn(mantleApi, 'listResearchRegressions').mockResolvedValue([]);
    jest.spyOn(mantleApi, 'getResearchCoverage').mockResolvedValue({
      connection_id: null,
      discovered_tools: [],
      summary: {
        total_attack_templates: 0,
        mcp_supported_templates: 0,
        internal_sandbox_only_templates: 0,
        supported_combinations: 0,
        unsupported_combinations: 0,
        not_applicable_combinations: 0,
        verification_missing_combinations: 0,
        independently_verified_combinations: 0,
        supported_mcp_tools: [],
      },
      rows: [],
    });
    jest.spyOn(mantleApi, 'getOperationalHealth').mockRejectedValue(new Error('ignore'));
    jest.spyOn(mantleApi, 'listPendingPlans').mockResolvedValue([]);
    jest.spyOn(mantleApi, 'listAdminUsers').mockResolvedValue({
      total: 0,
      limit: 100,
      offset: 0,
      items: [],
    });
    jest.spyOn(mantleApi, 'listAdminAudit').mockResolvedValue({
      total: 0,
      limit: 100,
      offset: 0,
      items: [],
    });
    jest.spyOn(mantleApi, 'getOrgSettings').mockRejectedValue(new Error('ignore'));

    await act(async () => {
      render(<Home />);
    });

    await waitFor(() => {
      expect(mantleApi.getAssessmentProject).toHaveBeenCalledTimes(1);
    });
    // Must NOT re-run initial bootstrap after activeProjectDetail settles.
    expect(listProjectsSpy).toHaveBeenCalledTimes(1);
    expect(mantleApi.getSession).toHaveBeenCalledTimes(1);
  });
});
