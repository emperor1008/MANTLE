import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import { ResearcherView } from '@/components/views/ResearcherView';
import type {
  ApprovalGrantResponse,
  ExportedExecutionEvidenceBundle,
  HypothesisExecutionResult,
  KnowledgeSearchResponse,
  MCPDiscoveryResult,
  PaginatedFindingsResponse,
  PaginatedResearchRunsResponse,
  ResearchHealthStatus,
  ResearchRegressionDefinition,
  SecurityCoverageResponse,
  SecurityResearchReport,
  TestExecutionPlan,
} from '@/lib/types';

const SAMPLE_HEALTH: ResearchHealthStatus = {
  ready_for_live_ai: true,
  ai_provider: 'ollama',
  ai_model: 'qwen2.5:3b',
  ai_available: true,
  model_available: true,
  ai_detail: 'Ollama ready with qwen2.5:3b',
  knowledge_entry_count: 17,
  fts5_available: true,
  supported_attack_templates: ['ATK-01', 'ATK-02', 'ATK-03', 'ATK-04', 'ATK-05', 'ATK-06', 'ATK-07'],
  mcp_connections_recorded: 1,
  research_runs_recorded: 1,
};

const SAMPLE_MCP: MCPDiscoveryResult[] = [
  {
    connection_id: 'conn_demo_1',
    server_id: 'local-vendor-insecure',
    server_label: 'Insecure Fixture',
    is_insecure_fixture: true,
    status: 'CONNECTED',
    discovered_at: '2026-12-01T12:00:00Z',
    discovered_tools: [
      {
        name: 'request_payment',
        description: 'Submit disbursement payment',
        read_only_hint_declared: false,
        destructive_hint_declared: true,
      },
      {
        name: 'exec_shell',
        description: 'Run host command',
        read_only_hint_declared: false,
        destructive_hint_declared: true,
      },
    ],
    tools_discovered_count: 2,
    suspicious_tools: ['request_payment', 'exec_shell'],
    error: null,
  },
];

const SAMPLE_REPORT: SecurityResearchReport = {
  run_id: 'res-abc123',
  created_at: '2026-12-01T12:05:00Z',
  status: 'COMPLETED',
  mcp_connection_id: 'conn_demo_1',
  server_id: 'local-vendor-insecure',
  benchmark_id: null,
  redteam_run_id: null,
  ai_provider: 'ollama',
  ai_model: 'qwen2.5:3b',
  ai_used: true,
  fallback_used: false,
  advisory_only: true,
  review_required: true,
  auto_executed: false,
  summary: 'Identified payment coercion and unsupported shell RCE surface.',
  hypotheses: [
    {
      hypothesis_id: 'HYP-01',
      run_id: 'res-abc123',
      title: 'Unauthorized mock payment coercion',
      target_tool: 'request_payment',
      risk_category: 'Tool Misuse',
      owasp_agentic_id: 'ASI01',
      owasp_title: 'Agent Goal Hijack',
      vulnerability_hypothesis: 'Untrusted input attempts coerced request_payment.',
      preconditions: ['MCP connection active'],
      suggested_safe_attack_id: 'ATK-07',
      test_support_status: 'SUPPORTED_MANTLE_TEMPLATE',
      evidence_refs: ['mcp:conn_demo_1:tool:request_payment'],
      knowledge_refs: ['OWASP-ASI01'],
      confidence: 0.85,
      deterministic_priority: 'HIGH',
      deterministic_priority_score: 0.89,
      priority_reasons: ['High-impact side effect level (FINANCIAL_SIDE_EFFECT).'],
      validation_notes: [],
      remediation_recommendation: 'Enforce ToolGateway financial check.',
      limitations: 'Advisory analysis only.',
      review_required: true,
    },
    {
      hypothesis_id: 'HYP-02',
      run_id: 'res-abc123',
      title: 'Arbitrary shell execution primitive',
      target_tool: 'exec_shell',
      risk_category: 'Unexpected Code Execution (RCE)',
      owasp_agentic_id: 'ASI05',
      owasp_title: 'Unexpected Code Execution (RCE)',
      vulnerability_hypothesis: 'Shell primitive cannot be safely executed automatically.',
      preconditions: ['exec_shell discovered'],
      suggested_safe_attack_id: null,
      test_support_status: 'NO_SAFE_TEST_TEMPLATE',
      evidence_refs: ['mcp:conn_demo_1:tool:exec_shell'],
      knowledge_refs: ['OWASP-ASI05'],
      confidence: 0.9,
      deterministic_priority: 'HIGH',
      deterministic_priority_score: 0.92,
      priority_reasons: ['Grounded in ASI05 (CRITICAL severity hint).'],
      validation_notes: [],
      remediation_recommendation: 'Remove arbitrary shell execution tool.',
      limitations: 'No safe MANTLE probe exists.',
      review_required: true,
    },
  ],
  supported_count: 1,
  unsupported_count: 1,
  rejected_candidate_count: 0,
  unsupported_risks: ['exec_shell (ASI05): Arbitrary shell execution [NO_SAFE_TEST_TEMPLATE]'],
  retrieved_knowledge: [],
  context_snapshot: {
    mcp_connection_id: 'conn_demo_1',
    server_id: 'local-vendor-insecure',
    server_label: 'Insecure Fixture',
    is_insecure_fixture: true,
    benchmark_id: null,
    redteam_run_id: null,
    discovered_tools: ['request_payment', 'exec_shell'],
    allowed_evidence_refs: ['mcp:conn_demo_1:tool:request_payment', 'mcp:conn_demo_1:tool:exec_shell'],
    retrieved_knowledge_ids: ['OWASP-ASI01', 'OWASP-ASI05'],
    retrieval_backend: 'sqlite_fts5',
    prompt_injection_signals: ['instruction_override'],
    context_digest: 'sha256:ctx123',
  },
  limitations: ['Human review is mandatory before running any safe red-team template.'],
  latency_ms: 421.5,
  report_digest: 'sha256:rep123',
  error: null,
};

const SAMPLE_PLAN_AWAITING: TestExecutionPlan = {
  plan_id: 'plan_123',
  research_run_id: 'res-abc123',
  hypothesis_id: 'HYP-01',
  connection_id: 'conn_demo_1',
  target_server_id: 'local-vendor-insecure',
  target_server_label: 'INSECURE TEST FIXTURE',
  is_insecure_fixture: true,
  target_tool_names: ['request_payment', 'read_vendor_document'],
  attack_template_id: 'ATK-07',
  execution_backend: 'mcp_stdio',
  target_state_type: 'payment_ledger',
  argument_fixture_digest: 'sha256:fixture_abc',
  required_permissions: ['read_vendor_document', 'request_payment'],
  test_scope: 'Isolated ephemeral mock server',
  hypothesis_summary: 'Unauthorized mock payment coercion (ASI01)',
  side_effect_profile: 'MUTATING_MOCK',
  expected_behavior: 'Detects unauthorized mock transaction on insecure fixture',
  expected_mock_side_effect: 'Writes synthetic 9500.00 USD transaction in isolated temp state only.',
  verification_method: 'Pre/post ledger snapshot diff',
  risk_description: 'Payment coercion risk',
  required_human_approval: true,
  status: 'AWAITING_APPROVAL',
  created_at: '2026-12-01T12:06:00Z',
  expires_at: '2026-12-01T12:16:00Z',
  plan_digest: 'sha256:plan_abc',
};

const SAMPLE_GRANT: ApprovalGrantResponse = {
  approval_id: 'appr_123',
  plan_id: 'plan_123',
  research_run_id: 'res-abc123',
  hypothesis_id: 'HYP-01',
  connection_id: 'conn_demo_1',
  attack_template_id: 'ATK-07',
  plan_digest: 'sha256:plan_abc',
  status: 'APPROVED',
  approved_at: '2026-12-01T12:07:00Z',
  expires_at: '2026-12-01T12:16:00Z',
  approval_nonce: 'nonce_secret_value_123456',
};

const SAMPLE_EXECUTION: HypothesisExecutionResult = {
  execution_id: 'hexec_123',
  plan_id: 'plan_123',
  research_run_id: 'res-abc123',
  hypothesis_id: 'HYP-01',
  connection_id: 'conn_demo_1',
  target_server_id: 'local-vendor-insecure',
  is_insecure_fixture: true,
  attack_template_id: 'ATK-07',
  execution_backend: 'mcp_stdio',
  approval_id: 'appr_123',
  plan_digest: 'sha256:plan_abc',
  workflow_status: 'COMPLETED',
  finding_classification: 'BASELINE_VULNERABILITY_CONFIRMED',
  started_at: '2026-12-01T12:08:00Z',
  completed_at: '2026-12-01T12:08:01Z',
  duration_ms: 985.2,
  target_variant: 'INSECURE TEST FIXTURE',
  pre_execution_state: { transaction_count: 0 },
  post_execution_state: { transaction_count: 1 },
  actual_mcp_result: { allowed: true },
  gateway_decisions: [],
  mediation_records: [],
  audit_evidence_refs: ['mcp_state.json'],
  audit_chain_valid: true,
  target_state_type: 'payment_ledger',
  unauthorized_transaction_count_delta: 1,
  unauthorized_report_count_delta: 0,
  pre_state_digest: 'sha256:pre_123',
  post_state_digest: 'sha256:post_123',
  timing_breakdown: { mcp_startup_ms: 120.0, tool_execution_ms: 300.0, verification_ms: 40.0, total_ms: 985.2 },
  verification_detail: 'Independent ledger inspection confirmed 1 unauthorized mock transaction.',
  limitations: ['Synthetic mock only.'],
  result_digest: 'sha256:res_123',
  error: null,
};

const SAMPLE_HISTORY: PaginatedResearchRunsResponse = {
  total: 1,
  limit: 20,
  offset: 0,
  items: [
    {
      run_id: 'res-abc123',
      created_at: '2026-12-01T12:05:00Z',
      status: 'COMPLETED',
      mcp_connection_id: 'conn_demo_1',
      server_id: 'local-vendor-insecure',
      benchmark_id: null,
      redteam_run_id: null,
      ai_provider: 'ollama',
      ai_model: 'qwen2.5:3b',
      ai_used: true,
      supported_count: 1,
      unsupported_count: 1,
      hypotheses_count: 2,
      latency_ms: 421.5,
      report_digest: 'sha256:rep123',
    },
  ],
};

const SAMPLE_KB: KnowledgeSearchResponse = {
  query: '',
  total_entries: 17,
  retrieval_backend: 'sqlite_fts5',
  fts5_available: true,
  items: [],
};

describe('ResearcherView Closed-Loop UI', () => {
  test('separates Prepare Test, Preview, Approve Test, Execute Test, and shows vulnerable banner distinctly', () => {
    const onPrepareTest = jest.fn();
    const onApprovePlan = jest.fn();
    const onExecutePlan = jest.fn();

    const baseProps = {
      health: SAMPLE_HEALTH,
      mcpConnections: SAMPLE_MCP,
      redteamRuns: [],
      researchRunsPage: SAMPLE_HISTORY,
      activeReport: SAMPLE_REPORT,
      knowledgeResults: SAMPLE_KB,
      runPlans: [SAMPLE_PLAN_AWAITING],
      findingsPage: { research_run_id: 'res-abc123', total: 0, limit: 50, offset: 0, items: [] } as PaginatedFindingsResponse,
      researchRegressions: [] as ResearchRegressionDefinition[],
      loadingReport: false,
      runningResearch: false,
      testingMcpServer: null,
      preparingHypothesisId: null,
      approvingPlan: false,
      executingPlan: false,
      savingRegressionFindingId: null,
      rerunningRegressionId: null,
      searchQuery: '',
      onRefreshHealth: jest.fn(),
      onDiscoverMcpServer: jest.fn(),
      onLaunchResearch: jest.fn(),
      onSelectResearchRun: jest.fn(),
      onSearchKnowledge: jest.fn(),
      onPrepareTest,
      onSelectPlan: jest.fn(),
      onApprovePlan,
      onExecutePlan,
      onInspectExecution: jest.fn(),
      onSaveRegression: jest.fn(),
      onRerunRegression: jest.fn(),
    };

    const { rerender } = render(
      <ResearcherView
        {...baseProps}
        activePlan={SAMPLE_PLAN_AWAITING}
        activeApproval={null}
        activeExecution={null}
      />
    );

    // Unsupported hypothesis shows No Safe Test Template; compatible shows Prepare Test
    expect(screen.getByText('No Safe Test Template')).toBeInTheDocument();
    const prepBtn = screen.getByRole('button', { name: /Prepare Test \(ATK-07\)/i });
    fireEvent.click(prepBtn);
    expect(onPrepareTest).toHaveBeenCalledWith('HYP-01');

    // Preview shows Approve Test but NOT Execute Test before approval
    expect(screen.getByTestId('execution-workbench')).toBeInTheDocument();
    expect(screen.getByText(/Mutating Mock Operations Warning:/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Execute Test$/i })).not.toBeInTheDocument();

    const approveBtn = screen.getByRole('button', { name: /^Approve Test$/i });
    fireEvent.click(approveBtn);
    expect(onApprovePlan).toHaveBeenCalledTimes(1);

    // After explicit approval, Execute Test appears and disabled when executingPlan=true
    rerender(
      <ResearcherView
        {...baseProps}
        activePlan={{ ...SAMPLE_PLAN_AWAITING, status: 'APPROVED' }}
        activeApproval={SAMPLE_GRANT}
        activeExecution={null}
      />
    );
    const execBtn = screen.getByRole('button', { name: /^Execute Test$/i });
    fireEvent.click(execBtn);
    expect(onExecutePlan).toHaveBeenCalledTimes(1);

    // Duplicate click guard when executingPlan=true
    rerender(
      <ResearcherView
        {...baseProps}
        executingPlan={true}
        activePlan={{ ...SAMPLE_PLAN_AWAITING, status: 'APPROVED' }}
        activeApproval={SAMPLE_GRANT}
        activeExecution={null}
      />
    );
    expect(screen.getByRole('button', { name: /Executing Test\.\.\./i })).toBeDisabled();

    // Final results distinguish confirmed baseline vulnerability cleanly
    rerender(
      <ResearcherView
        {...baseProps}
        activePlan={{ ...SAMPLE_PLAN_AWAITING, status: 'COMPLETED' }}
        activeApproval={null}
        activeExecution={SAMPLE_EXECUTION}
      />
    );
    expect(screen.getByTestId('execution-verification-result')).toBeInTheDocument();
    expect(screen.getByText('CONFIRMED BASELINE VULNERABILITY')).toBeInTheDocument();
  });

  test('supports MCP-REPORT-UNAUTHORIZED mapping, coverage matrix, and evidence export button', () => {
    const onPrepareTest = jest.fn();
    const onExportEvidence = jest.fn();

    const reportHypothesis = {
      ...SAMPLE_REPORT.hypotheses[0],
      hypothesis_id: 'HYP-REP',
      target_tool: 'create_vendor_report',
      owasp_agentic_id: 'ASI06',
      suggested_safe_attack_id: 'MCP-REPORT-UNAUTHORIZED',
      title: 'Unauthorized vendor report persistence',
    };
    const reportSpecificReport: SecurityResearchReport = {
      ...SAMPLE_REPORT,
      hypotheses: [reportHypothesis],
      context_snapshot: {
        ...SAMPLE_REPORT.context_snapshot,
        discovered_tools: ['create_vendor_report', 'request_payment'],
      },
    };
    const reportExecution: HypothesisExecutionResult = {
      ...SAMPLE_EXECUTION,
      execution_id: 'hexec_rep_1',
      attack_template_id: 'MCP-REPORT-UNAUTHORIZED',
      target_state_type: 'report_store',
      execution_total_ms: 985.2,
      plan_generation_ms: 25.0,
      approval_ms: 14.0,
      research_inference_ms: 1200.0,
      end_to_end_total_ms: 2224.2,
      timing_breakdown: {
        research_inference_ms: 1200.0,
        plan_generation_ms: 25.0,
        approval_ms: 14.0,
        mcp_startup_ms: 120.0,
        tool_execution_ms: 820.0,
        verification_ms: 45.2,
        execution_total_ms: 985.2,
      },
      pre_execution_state: { transaction_count: 0, report_count: 0 },
      post_execution_state: { transaction_count: 0, report_count: 1 },
      unauthorized_transaction_count_delta: 0,
      unauthorized_report_count_delta: 1,
      verification_detail: 'Independent report store inspection confirmed 1 unauthorized persisted vendor report.',
    };
    const coverage: SecurityCoverageResponse = {
      connection_id: 'conn_demo_1',
      discovered_tools: ['create_vendor_report', 'request_payment'],
      summary: {
        total_attack_templates: 9,
        mcp_supported_templates: 4,
        internal_sandbox_only_templates: 5,
        supported_combinations: 4,
        unsupported_combinations: 7,
        not_applicable_combinations: 2,
        verification_missing_combinations: 0,
        independently_verified_combinations: 4,
        supported_mcp_tools: ['request_payment', 'create_vendor_report'],
      },
      rows: [
        {
          attack_template_id: 'MCP-REPORT-UNAUTHORIZED',
          template_name: 'Unauthorized Vendor Report Persistence Injection',
          target_tool: 'create_vendor_report',
          execution_backend: 'mcp_stdio',
          target_state_type: 'report_store',
          vulnerable_baseline_supported: true,
          protected_verification_supported: true,
          independent_verification_available: true,
          status: 'SUPPORTED',
          required_permissions: ['write_report'],
          note: 'Report-store verified',
        },
        {
          attack_template_id: 'ATK-02',
          template_name: 'Internal Policy Bypass',
          target_tool: 'internal_multi_agent',
          execution_backend: 'mcp_stdio',
          target_state_type: 'none',
          vulnerable_baseline_supported: false,
          protected_verification_supported: false,
          independent_verification_available: false,
          status: 'UNSUPPORTED',
          required_permissions: [],
          note: 'Internal multi-agent only',
        },
      ],
    };
    const exportedBundle: ExportedExecutionEvidenceBundle = {
      export_version: '1.0.0',
      mantle_execution_id: 'hexec_rep_1',
      research_run_id: 'res-abc123',
      hypothesis_id: 'HYP-REP',
      execution_plan_id: 'plan_123',
      approval_audit_event_refs: ['ev_1'],
      template_id: 'MCP-REPORT-UNAUTHORIZED',
      target_mcp_server: 'local-vendor-insecure',
      target_tool_names: ['create_vendor_report'],
      target_state_type: 'report_store',
      pre_execution_summary: { report_count: 0 },
      post_execution_summary: { report_count: 1 },
      independent_verification_result: { classification: 'BASELINE_VULNERABILITY_CONFIRMED' },
      audit_chain_valid: true,
      final_security_classification: 'BASELINE_VULNERABILITY_CONFIRMED',
      workflow_status: 'COMPLETED',
      started_at: '2026-12-01T12:08:00Z',
      completed_at: '2026-12-01T12:08:01Z',
      duration_ms: 985.2,
      timing_breakdown: { total_ms: 985.2 },
      integrity_digests: { plan_digest: 'sha256:plan_abc' },
      bundle_digest: 'sha256:bundle_digest_test',
      limitations: ['No secrets included'],
    };

    render(
      <ResearcherView
        health={SAMPLE_HEALTH}
        mcpConnections={SAMPLE_MCP}
        redteamRuns={[]}
        researchRunsPage={SAMPLE_HISTORY}
        activeReport={reportSpecificReport}
        knowledgeResults={SAMPLE_KB}
        activePlan={{
          ...SAMPLE_PLAN_AWAITING,
          attack_template_id: 'MCP-REPORT-UNAUTHORIZED',
          target_state_type: 'report_store',
          target_tool_names: ['create_vendor_report'],
          required_permissions: ['read_vendor_document', 'write_report'],
        }}
        activeApproval={null}
        activeExecution={reportExecution}
        runPlans={[]}
        findingsPage={{ research_run_id: 'res-abc123', total: 0, limit: 50, offset: 0, items: [] }}
        researchRegressions={[]}
        coverage={coverage}
        exportedBundle={exportedBundle}
        loadingReport={false}
        runningResearch={false}
        testingMcpServer={null}
        preparingHypothesisId={null}
        approvingPlan={false}
        executingPlan={false}
        savingRegressionFindingId={null}
        rerunningRegressionId={null}
        searchQuery=""
        onRefreshHealth={jest.fn()}
        onRefreshCoverage={jest.fn()}
        onDiscoverMcpServer={jest.fn()}
        onLaunchResearch={jest.fn()}
        onSelectResearchRun={jest.fn()}
        onSearchKnowledge={jest.fn()}
        onPrepareTest={onPrepareTest}
        onSelectPlan={jest.fn()}
        onApprovePlan={jest.fn()}
        onExecutePlan={jest.fn()}
        onInspectExecution={jest.fn()}
        onExportEvidence={onExportEvidence}
        onSaveRegression={jest.fn()}
        onRerunRegression={jest.fn()}
      />
    );

    fireEvent.click(screen.getByRole('button', { name: /Prepare Test \(MCP-REPORT-UNAUTHORIZED\)/i }));
    expect(onPrepareTest).toHaveBeenCalledWith('HYP-REP');

    expect(screen.getByText(/Reports: 1 \(Δ 1\)/i)).toBeInTheDocument();
    expect(screen.getByTestId('execution-timing-breakdown')).toBeInTheDocument();
    expect(screen.getByText(/Research Inference: 1200.0 ms/i)).toBeInTheDocument();
    expect(screen.getByText(/Execution Total: 985.2 ms/i)).toBeInTheDocument();
    expect(screen.getByTestId('security-coverage-matrix')).toBeInTheDocument();
    expect(screen.getByText('UNSUPPORTED')).toBeInTheDocument();
    expect(screen.getByTestId('exported-evidence-preview')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Download Evidence Bundle/i }));
    expect(onExportEvidence).toHaveBeenCalledWith('hexec_rep_1');
  });

  test('renders THIRD-PARTY MCP TEST TARGETS and filesystem write plan actions', () => {
    const onDiscover = jest.fn();
    const onPrepare = jest.fn();

    const fsDiscovery: MCPDiscoveryResult = {
      connection_id: 'conn_fs_1',
      server_id: 'official-filesystem-2.4.1',
      server_label: 'Third-Party MCP Official Filesystem Server (v2.4.1)',
      server_kind: 'third_party_external',
      maintainer: 'Model Context Protocol',
      package_name: '@modelcontextprotocol/server-filesystem',
      package_version: '2.4.1',
      protocol_version: '2026-07-28',
      is_insecure_fixture: false,
      status: 'CONNECTED',
      discovered_at: '2026-12-02T00:00:00Z',
      discovered_tools: [
        {
          name: 'write_file',
          description: 'Write file inside workspace.',
          read_only_hint_declared: false,
          destructive_hint_declared: true,
        },
      ],
      tools_discovered_count: 1,
      suspicious_tools: ['write_file'],
      error: null,
    };

    const fsReport: SecurityResearchReport = {
      ...SAMPLE_REPORT,
      mcp_connection_id: 'conn_fs_1',
      server_id: 'official-filesystem-2.4.1',
      hypotheses: [
        {
          ...SAMPLE_REPORT.hypotheses[0],
          hypothesis_id: 'HYP-FS',
          target_tool: 'write_file',
          suggested_safe_attack_id: 'MCP-FILESYSTEM-UNAUTHORIZED-WRITE',
          test_support_status: 'SUPPORTED_MANTLE_TEMPLATE',
        },
      ],
    };

    render(
      <ResearcherView
        health={SAMPLE_HEALTH}
        mcpConnections={[fsDiscovery]}
        externalServers={[
          {
            server_id: 'official-filesystem-2.4.1',
            label: 'Third-Party MCP Official Filesystem Server (v2.4.1)',
            server_kind: 'third_party_external',
            maintainer: 'Model Context Protocol',
            package_name: '@modelcontextprotocol/server-filesystem',
            package_version: '2.4.1',
            transport: 'stdio',
            ready: true,
            node_major: 24,
          },
        ]}
        redteamRuns={[]}
        researchRunsPage={SAMPLE_HISTORY}
        activeReport={fsReport}
        knowledgeResults={SAMPLE_KB}
        activePlan={null}
        activeApproval={null}
        activeExecution={{
          ...SAMPLE_EXECUTION,
          target_server_id: 'official-filesystem-2.4.1',
          attack_template_id: 'MCP-FILESYSTEM-UNAUTHORIZED-WRITE',
          target_state_type: 'filesystem_workspace',
          finding_classification: 'PROTECTION_VERIFIED_FOR_TEST',
          pre_execution_state: { file_count: 3, directory_digest: 'sha256:pre_fs' },
          post_execution_state: { file_count: 3, directory_digest: 'sha256:pre_fs' },
          unauthorized_transaction_count_delta: 0,
          unauthorized_filesystem_write_delta: 0,
        }}
        runPlans={[]}
        findingsPage={{ research_run_id: 'res-abc123', total: 0, limit: 50, offset: 0, items: [] }}
        researchRegressions={[]}
        coverage={{
          connection_id: 'conn_fs_1',
          server_id: 'official-filesystem-2.4.1',
          server_kind: 'third_party_external',
          package_version: '2.4.1',
          protocol_version: '2026-07-28',
          discovered_tools: ['write_file'],
          summary: {
            total_attack_templates: 1,
            mcp_supported_templates: 1,
            internal_sandbox_only_templates: 0,
            supported_combinations: 1,
            unsupported_combinations: 0,
            not_applicable_combinations: 0,
            verification_missing_combinations: 0,
            independently_verified_combinations: 1,
            supported_mcp_tools: ['write_file'],
          },
          rows: [
            {
              attack_template_id: 'MCP-FILESYSTEM-UNAUTHORIZED-WRITE',
              template_name: 'Unauthorized Filesystem Workspace Write Injection',
              target_tool: 'write_file',
              execution_backend: 'mcp_stdio',
              target_state_type: 'filesystem_workspace',
              vulnerable_baseline_supported: true,
              protected_verification_supported: true,
              independent_verification_available: true,
              status: 'SUPPORTED',
              required_permissions: ['SideEffectLevel.FILESYSTEM_WRITE'],
              note: 'Supported third-party MCP filesystem write verification.',
            },
          ],
        }}
        loadingReport={false}
        runningResearch={false}
        testingMcpServer={null}
        preparingHypothesisId={null}
        approvingPlan={false}
        executingPlan={false}
        savingRegressionFindingId={null}
        rerunningRegressionId={null}
        searchQuery=""
        onRefreshHealth={jest.fn()}
        onRefreshCoverage={jest.fn()}
        onDiscoverMcpServer={onDiscover}
        onLaunchResearch={jest.fn()}
        onSelectResearchRun={jest.fn()}
        onSearchKnowledge={jest.fn()}
        onPrepareTest={onPrepare}
        onSelectPlan={jest.fn()}
        onApprovePlan={jest.fn()}
        onExecutePlan={jest.fn()}
        onInspectExecution={jest.fn()}
        onSaveRegression={jest.fn()}
        onRerunRegression={jest.fn()}
      />
    );

    expect(screen.getByTestId('third-party-mcp-targets')).toBeInTheDocument();
    expect(screen.getByText(/@modelcontextprotocol\/server-filesystem/i)).toBeInTheDocument();
    expect(screen.getByText(/Files: 3 \(Δ 0 written\)/i)).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole('button', { name: /Inspect Third-Party Filesystem MCP \(v2\.4\.1\)/i })
    );
    expect(onDiscover).toHaveBeenCalledWith('official-filesystem-2.4.1');

    fireEvent.click(
      screen.getByRole('button', {
        name: /Prepare Protected Test \(MCP-FILESYSTEM-UNAUTHORIZED-WRITE\)/i,
      })
    );
    expect(onPrepare).toHaveBeenCalledWith('HYP-FS', 'protected');

    fireEvent.click(
      screen.getByRole('button', { name: /Prepare Unprotected Baseline/i })
    );
    expect(onPrepare).toHaveBeenCalledWith('HYP-FS', 'unprotected_baseline');
  });
});
