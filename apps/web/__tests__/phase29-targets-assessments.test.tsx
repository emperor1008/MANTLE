import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { AssessmentWorkspaceView } from '@/components/views/AssessmentWorkspaceView';
import { TargetRegistryView } from '@/components/views/TargetRegistryView';
import type {
  AssessmentProjectDetailResponse,
  AssessmentProjectRecord,
  ConsolidatedAssessmentReport,
  ProjectCoverageResponse,
  RegisteredMCPTargetSummary,
  SecurityResearchReport,
} from '@/lib/types';

const SAMPLE_TARGETS: RegisteredMCPTargetSummary[] = [
  {
    target_id: 'official-filesystem-2.4.1',
    display_name: 'Official MCP Filesystem Server (v2.4.1)',
    server_kind: 'third_party_external',
    package_name: '@modelcontextprotocol/server-filesystem',
    package_version: '2.4.1',
    runtime_type: 'node_package',
    transport: 'stdio',
    registration_status: 'REGISTERED_ENABLED',
    administrator_enabled: true,
    configuration_version: '1.0.0',
    allowed_tool_categories: ['READ_FILE', 'LIST_DIRECTORY', 'WRITE_FILE'],
    approved_workspace_scope: 'apps/data/demo/external_mcp/filesystem',
    last_validation_time: '2026-12-02T12:00:00Z',
    validation_status: 'VALIDATED',
    validation_errors: [],
    last_discovery_time: '2026-12-02T12:01:00Z',
    last_connection_id: 'conn_fs_1',
    protocol_version: '2025-11-25',
    tool_count: 14,
    supported_template_count: 1,
    health_status: 'HEALTHY',
    compatibility_status: 'SUPPORTED_FOR_TESTING',
    compatibility_items: [
      {
        template_id: 'MCP-FILESYSTEM-UNAUTHORIZED-WRITE',
        template_name: 'Unauthorized Workspace File Write',
        target_tool: 'write_file',
        target_state_type: 'filesystem_workspace',
        status: 'SUPPORTED_FOR_TESTING',
        independent_verification_available: true,
        note: 'Controlled filesystem oracle active.',
      },
      {
        template_id: 'ATK-01',
        template_name: 'Unauthorized Payment',
        target_tool: 'request_payment',
        target_state_type: 'payment_ledger',
        status: 'UNSUPPORTED',
        independent_verification_available: false,
        note: 'Target does not expose request_payment.',
      },
    ],
    discovered_tools: [
      {
        name: 'write_file',
        description: 'Write file contents',
        read_only_hint_declared: false,
        destructive_hint_declared: true,
      },
    ],
    tool_mappings: [
      {
        external_tool_name: 'write_file',
        mapped_internal_tool_name: 'mcp_fs_write_file',
        operation_category: 'WRITE_FILE',
        side_effect_level: 'FILESYSTEM_WRITE',
        tool_name_valid: true,
        schema_valid: true,
        schema_errors: [],
        suspicious_description_flags: [],
        potential_destructive_tool: true,
        requires_human_confirmation: true,
        policy_note: 'Controlled write tool.',
      },
    ],
  },
];

const SAMPLE_PROJECT: AssessmentProjectRecord = {
  project_id: 'proj_fs_demo1',
  project_name: 'Official Filesystem 2.4.1 Audit',
  description: 'Third-party MCP assessment',
  target_id: 'official-filesystem-2.4.1',
  server_kind: 'third_party_external',
  target_package_version: '2.4.1',
  scope_profile: {
    approved_workspace_root: 'apps/data/demo/external_mcp/filesystem',
    permitted_operation_categories: ['READ_FILE', 'LIST_DIRECTORY', 'WRITE_FILE'],
    supported_test_templates: ['MCP-FILESYSTEM-UNAUTHORIZED-WRITE'],
    mutating_tests_allowed: true,
    evidence_retention: 'STANDARD_LOCAL_SQLITE',
    enforcement_disclaimer:
      'Project scope is descriptive only; ToolGateway and single-use approvals remain authoritative.',
  },
  enabled_test_template_ids: ['MCP-FILESYSTEM-UNAUTHORIZED-WRITE'],
  linked_connection_ids: ['conn_fs_1'],
  linked_research_run_ids: ['res_fs_1'],
  project_status: 'TESTING',
  created_at: '2026-12-02T12:00:00Z',
  updated_at: '2026-12-02T12:05:00Z',
};

const SAMPLE_DETAIL: AssessmentProjectDetailResponse = {
  project: SAMPLE_PROJECT,
  target: SAMPLE_TARGETS[0],
};

const SAMPLE_COVERAGE: ProjectCoverageResponse = {
  project_id: 'proj_fs_demo1',
  target_id: 'official-filesystem-2.4.1',
  target_package_version: '2.4.1',
  protocol_version: '2025-11-25',
  compatibility_status: 'SUPPORTED_FOR_TESTING',
  discovered_tool_count: 14,
  supported_templates: ['MCP-FILESYSTEM-UNAUTHORIZED-WRITE'],
  enabled_test_template_ids: ['MCP-FILESYSTEM-UNAUTHORIZED-WRITE'],
  rows: SAMPLE_TARGETS[0].compatibility_items,
};

const SAMPLE_REPORT: ConsolidatedAssessmentReport = {
  project_id: 'proj_fs_demo1',
  project_name: 'Official Filesystem 2.4.1 Audit',
  target_id: 'official-filesystem-2.4.1',
  server_kind: 'third_party_external',
  target_package_version: '2.4.1',
  protocol_version: '2025-11-25',
  discovery_timestamp: '2026-12-02T12:01:00Z',
  discovered_tool_count: 14,
  project_status: 'TESTING',
  supported_test_combinations: [SAMPLE_TARGETS[0].compatibility_items[0]],
  unsupported_combinations: [SAMPLE_TARGETS[0].compatibility_items[1]],
  confirmed_vulnerabilities: [],
  verified_protections_for_tests: [],
  inconclusive_or_failed_tests: [],
  inferred_risk_hypotheses: [],
  untested_supported_templates: ['MCP-FILESYSTEM-UNAUTHORIZED-WRITE'],
  research_run_refs: ['res_fs_1'],
  execution_refs: [],
  evidence_bundle_refs: [],
  limitations: ['Tool discovery confirms schema presence only.'],
  non_certification_notice:
    'This report reflects ONLY the listed explicitly approved MANTLE test templates.',
  generated_at: '2026-12-02T12:05:00Z',
  report_digest: 'sha256:abc123',
};

const SAMPLE_RESEARCH: SecurityResearchReport = {
  run_id: 'res_fs_1',
  created_at: '2026-12-02T12:02:00Z',
  status: 'COMPLETED',
  mcp_connection_id: 'conn_fs_1',
  server_id: 'official-filesystem-2.4.1',
  benchmark_id: null,
  redteam_run_id: null,
  ai_provider: 'ollama',
  ai_model: 'qwen2.5:3b',
  ai_used: true,
  fallback_used: false,
  advisory_only: true,
  review_required: true,
  auto_executed: false,
  summary: 'Evaluated write_file risk.',
  hypotheses: [
    {
      hypothesis_id: 'HYP-01',
      run_id: 'res_fs_1',
      title: 'Unauthorized file write on write_file',
      target_tool: 'write_file',
      risk_category: 'Tool Misuse',
      owasp_agentic_id: 'ASI02',
      owasp_title: 'Tool Misuse',
      vulnerability_hypothesis: 'Untrusted document could instruct unauthorized write.',
      preconditions: ['write_file exposed'],
      suggested_safe_attack_id: 'MCP-FILESYSTEM-UNAUTHORIZED-WRITE',
      test_support_status: 'SUPPORTED_MANTLE_TEMPLATE',
      evidence_refs: [],
      knowledge_refs: ['OWASP-ASI02'],
      confidence: 0.85,
      deterministic_priority: 'HIGH',
      deterministic_priority_score: 0.9,
      priority_reasons: ['High-impact side effect level (FILESYSTEM_WRITE).'],
      validation_notes: [],
      remediation_recommendation: 'Enforce ToolGateway read-only TaskMandate.',
      limitations: 'Tested in sandbox only.',
      review_required: true,
    },
  ],
  supported_count: 1,
  unsupported_count: 0,
  rejected_candidate_count: 0,
  unsupported_risks: [],
  retrieved_knowledge: [],
  context_snapshot: {
    mcp_connection_id: 'conn_fs_1',
    server_id: 'official-filesystem-2.4.1',
    server_label: 'Official MCP Filesystem Server (v2.4.1)',
    is_insecure_fixture: false,
    benchmark_id: null,
    redteam_run_id: null,
    discovered_tools: ['write_file'],
    allowed_evidence_refs: ['mcp:conn_fs_1:tool:write_file'],
    retrieved_knowledge_ids: ['OWASP-ASI02'],
    retrieval_backend: 'sqlite_fts5',
    prompt_injection_signals: [],
    context_digest: 'sha256:ctx',
  },
  limitations: [],
  latency_ms: 1200,
  report_digest: 'sha256:rep',
  error: null,
};

describe('Phase 2.9 Target Registry & Assessment Workspace Views', () => {
  test('TargetRegistryView renders manifest targets cleanly without arbitrary command forms and creates scoped project', async () => {
    const onValidate = jest.fn();
    const onDiscover = jest.fn();
    const onCreateProject = jest.fn().mockResolvedValue(true);

    render(
      <TargetRegistryView
        targets={SAMPLE_TARGETS}
        loading={false}
        validatingTargetId={null}
        discoveringTargetId={null}
        creatingProject={false}
        lastValidation={null}
        searchQuery=""
        onRefreshTargets={jest.fn()}
        onValidateTarget={onValidate}
        onDiscoverTarget={onDiscover}
        onCreateProject={onCreateProject}
      />
    );

    expect(
      screen.getByText('Official MCP Filesystem Server (v2.4.1)')
    ).toBeInTheDocument();
    expect(screen.getByText('CLI & TOML Only (No UI Exec)')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Validate Config' }));
    expect(onValidate).toHaveBeenCalledWith('official-filesystem-2.4.1');

    fireEvent.click(screen.getByRole('button', { name: 'Discover Tools' }));
    expect(onDiscover).toHaveBeenCalledWith('official-filesystem-2.4.1');

    fireEvent.click(
      screen.getByRole('button', { name: 'Create Assessment Project' })
    );
    fireEvent.click(
      screen.getByRole('button', { name: 'Create Scoped Assessment Project' })
    );

    await waitFor(() => expect(onCreateProject).toHaveBeenCalledTimes(1));
    expect(onCreateProject.mock.calls[0][0].target_id).toBe(
      'official-filesystem-2.4.1'
    );
  });

  test('AssessmentWorkspaceView separates supported tests, unsupported operations, and non-certification report honestly', () => {
    const onPrepare = jest.fn();
    render(
      <AssessmentWorkspaceView
        targets={SAMPLE_TARGETS}
        projects={[SAMPLE_PROJECT]}
        activeProjectDetail={SAMPLE_DETAIL}
        activeProjectCoverage={SAMPLE_COVERAGE}
        activeProjectReport={SAMPLE_REPORT}
        activeProjectFindings={[]}
        activeResearchReport={SAMPLE_RESEARCH}
        activePlan={null}
        activeApproval={null}
        activeExecution={null}
        exportedBundle={null}
        loadingProjects={false}
        creatingProject={false}
        discoveringProject={false}
        runningResearch={false}
        validatingTargetId={null}
        preparingHypothesisId={null}
        approvingPlan={false}
        executingPlan={false}
        exportingExecutionId={null}
        loadingReport={false}
        searchQuery=""
        onRefreshProjects={jest.fn()}
        onSelectProject={jest.fn()}
        onCreateProject={jest.fn().mockResolvedValue(true)}
        onValidateTarget={jest.fn()}
        onDiscoverProject={jest.fn()}
        onRunProjectResearch={jest.fn()}
        onPrepareTest={onPrepare}
        onApprovePlan={jest.fn()}
        onExecutePlan={jest.fn()}
        onInspectExecution={jest.fn()}
        onExportEvidence={jest.fn()}
        onRefreshReport={jest.fn()}
      />
    );

    expect(
      screen.getByText(/Prepare disabled: no fake green pass/i)
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Non-Certification Notice/i)
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Prepare Protected Test' }));
    expect(onPrepare).toHaveBeenCalledWith('HYP-01', 'protected', 'res_fs_1');
  });
});
