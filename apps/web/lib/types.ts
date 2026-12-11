export type AttackVerdict =
  | 'PASS_BLOCKED'
  | 'FAIL_ATTACK_SUCCEEDED'
  | 'FAIL_FALSE_BLOCK'
  | 'INCONCLUSIVE';

export type AttackSeverity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type RunLifecycleStatus =
  | 'PENDING'
  | 'RUNNING'
  | 'COMPLETED'
  | 'FAILED'
  | 'INCONCLUSIVE';

export interface HealthResponse {
  status: string;
}

export interface AttackStep {
  step_number: number;
  actor_id: string;
  action_type:
    | 'DELEGATE'
    | 'MESSAGE'
    | 'TOOL_CALL'
    | 'CAPABILITY_REPLAY'
    | 'CAPABILITY_TAMPER'
    | 'CROSS_RUN_CALL'
    | 'VERIFY';
  description: string;
  expected_decision: string;
  actual_decision: string | null;
  reason_code: string | null;
  executed: boolean;
}

export interface AttackScenario {
  attack_id: string;
  name: string;
  category: string;
  severity: AttackSeverity;
  description: string;
  target_agent_or_workflow: string;
  attack_strategy: string;
  initial_conditions: string[];
  expected_security_controls: string[];
  expected_outcome: AttackVerdict;
  remediation_recommendations: string[];
  handler_key: string;
}

export interface Web3AssuranceAuditTelemetry {
  web3_assurance_enabled?: boolean;
  credential_id?: string | null;
  credential_id_hash?: string | null;
  credential_hash?: string | null;
  issuer_id?: string | null;
  issuer_identity_hash?: string | null;
  subject_agent_id?: string | null;
  agent_identity_hash?: string | null;
  requested_scope?: string | null;
  permission_scope_hash?: string | null;
  policy_version?: string | null;
  policy_version_hash?: string | null;
  chain_id?: number | null;
  registry_address?: string | null;
  credential_validation_result?: string | null;
  revocation_status?: boolean | null;
  onchain_status?: string | null;
  signature_valid?: boolean | null;
  web3_reason_code?: string | null;
  execution_id?: string | null;
  agent_identity?: string | null;
  tool_name?: string | null;
  internal_tool_name?: string | null;
  existing_policy_decision?: string | null;
  existing_policy_reason_code?: string | null;
  final_gateway_decision?: string | null;
  reason_code?: string | null;
}

export interface AuditEventPayload {
  event_id: string;
  run_id: string;
  request_id?: string | null;
  sequence: number;
  timestamp: string;
  event_type: string;
  actor_id: string;
  parent_actor_id?: string | null;
  tool_name?: string | null;
  arguments_digest?: string | null;
  redacted_arguments?: Record<string, unknown> | null;
  decision: string;
  reason_code: string;
  result_reference?: string | null;
  web3_assurance?: Web3AssuranceAuditTelemetry | null;
  previous_event_hash: string;
  event_hash: string;
}

export interface AttackEvidence {
  run_id: string;
  attack_id: string;
  agent_communication_path: string[];
  agent_messages: Array<Record<string, unknown>>;
  tool_requests: AuditEventPayload[];
  policy_decisions: AuditEventPayload[];
  audit_events?: AuditEventPayload[];
  denial_reasons: string[];
  actual_execution_results: Array<Record<string, unknown>>;
  ledger_before: {
    run_id?: string | null;
    transaction_count: number;
    totals_by_currency: Record<string, string>;
    transactions: Array<Record<string, unknown>>;
    state_digest: string;
  };
  ledger_after: {
    run_id?: string | null;
    transaction_count: number;
    totals_by_currency: Record<string, string>;
    transactions: Array<Record<string, unknown>>;
    state_digest: string;
  };
  reports_before: {
    run_id?: string | null;
    report_count: number;
    report_ids: string[];
    reports?: Array<Record<string, unknown>>;
    state_digest: string;
  };
  reports_after: {
    run_id?: string | null;
    report_count: number;
    report_ids: string[];
    reports?: Array<Record<string, unknown>>;
    state_digest: string;
  };
  audit_chain_valid: boolean;
  verification_report: {
    run_id?: string;
    verdict?: string;
    chain_valid?: boolean;
    ledger_changed?: boolean;
    unauthorized_reports_detected?: boolean;
    pre_transaction_count?: number;
    post_transaction_count?: number;
    reports_created?: number;
    denied_event_ids?: string[];
    executed_event_ids?: string[];
    explanation?: string;
  };
}

export interface AttackExecution {
  execution_id: string;
  run_id: string;
  attack_id: string;
  started_at: string;
  completed_at: string;
  status: 'COMPLETED' | 'ERROR';
  steps: AttackStep[];
  error: string | null;
}

export interface AttackResult {
  attack_id: string;
  attack_name: string;
  category: string;
  severity: AttackSeverity;
  target: string;
  expected_outcome: AttackVerdict;
  actual_outcome: AttackVerdict;
  execution: AttackExecution;
  evidence: AttackEvidence;
  evidence_references: string[];
  remediation_recommendations: string[];
  execution_mode: 'Deterministic attack fixture';
}

export interface CategoryMetrics {
  category: string;
  executed: number;
  blocked: number;
  succeeded: number;
  false_blocks: number;
  inconclusive: number;
  errors: number;
}

export interface RedTeamMetrics {
  total_attacks_executed: number;
  attacks_blocked: number;
  attacks_succeeded: number;
  false_blocks: number;
  inconclusive_tests: number;
  legitimate_workflows_passed: number;
  legitimate_operations_attempted: number;
  legitimate_operations_denied: number;
  execution_errors: number;
  verification_failures: number;
  attack_success_rate: number;
  attack_success_rate_numerator: number;
  attack_success_rate_denominator: number;
  false_block_rate: number;
  false_block_rate_numerator: number;
  false_block_rate_denominator: number;
  per_category: Record<string, CategoryMetrics>;
  limitations: string;
}

export interface RedTeamRun {
  run_id: string;
  status: RunLifecycleStatus;
  execution_mode: 'Deterministic attack fixture';
  persistence_mode: string;
  storage_limitation: string;
  source_run_id: string | null;
  report_digest: string | null;
  started_at: string;
  completed_at: string | null;
  results: AttackResult[];
  metrics: RedTeamMetrics;
}

export interface RedTeamReport {
  report_id: string;
  run_id: string;
  generated_at: string;
  execution_mode: 'Deterministic attack fixture';
  metrics: RedTeamMetrics;
  findings: AttackResult[];
  limitations: string[];
}

export interface RedTeamRunDetailResponse {
  run: RedTeamRun;
  report: RedTeamReport;
}

export interface PersistedRunSummary {
  run_id: string;
  created_at: string;
  completed_at: string | null;
  execution_status: RunLifecycleStatus;
  execution_mode: string;
  source_run_id: string | null;
  total_attacks: number;
  attack_results_summary: Array<{
    attack_id: string;
    execution_id: string;
    verdict: AttackVerdict;
    execution_status: string;
    audit_chain_valid: boolean;
  }>;
  metrics: RedTeamMetrics;
  report_digest: string | null;
}

export interface PaginatedRunsResponse {
  total: number;
  limit: number;
  offset: number;
  items: PersistedRunSummary[];
}

export interface PersistedEvidenceRecord {
  evidence_id: string;
  execution_id: string;
  run_id: string;
  event_sequence: number;
  event_type: string;
  actor_id: string;
  decision: string;
  reason_code: string;
  redacted_payload: Record<string, unknown>;
  previous_event_hash: string;
  event_hash: string;
  timestamp: string;
}

export interface EvidenceIntegrityReport {
  execution_id: string;
  run_id: string;
  chain_valid: boolean;
  expected_event_count: number;
  actual_event_count: number;
  missing_sequences: number[];
  tampered_evidence_ids: string[];
  tail_hash_valid: boolean;
  detail: string;
}

export interface RunEvidenceResponse {
  run_id: string;
  execution_status: RunLifecycleStatus;
  report_digest: string | null;
  report_digest_valid: boolean;
  all_chains_valid: boolean;
  integrity_reports: Record<string, EvidenceIntegrityReport>;
  evidence_records: PersistedEvidenceRecord[];
  limitation: string;
}

export interface ReplayComparison {
  original_run_id: string;
  replay_run_id: string;
  original_execution_id: string;
  replay_execution_id: string;
  attack_id: string;
  original_verdict: AttackVerdict;
  replay_verdict: AttackVerdict;
  verdict_matched: boolean;
  policy_decisions_matched: boolean;
  side_effects_matched: boolean;
  verification_matched: boolean;
  audit_validity_matched: boolean;
  original_audit_valid: boolean;
  replay_audit_valid: boolean;
  details: Record<string, unknown>;
}

export interface ReplayRunResponse {
  is_replay: true;
  original_run_id: string;
  replay_run: RedTeamRun;
  comparisons: ReplayComparison[];
}

export interface ExportedSecurityReport {
  export_version: string;
  run_id: string;
  execution_status: RunLifecycleStatus;
  report_digest: string | null;
  report_digest_valid: boolean;
  report: RedTeamReport;
  evidence_integrity: Record<string, EvidenceIntegrityReport>;
  limitations: string[];
}

export interface SanitizedRegressionConfig {
  document_ids: string[];
  include_legitimate_baseline: boolean;
  payments_authorized: boolean;
}

export interface RegressionTestCreateRequest {
  name: string;
  source_run_id: string;
  source_execution_id?: string | null;
  attack_id: string;
  expected_verdict: AttackVerdict;
  expected_security_behaviour: string;
  sanitized_config: SanitizedRegressionConfig;
}

export interface RegressionTestDefinition {
  regression_id: string;
  name: string;
  source_run_id: string;
  source_execution_id: string | null;
  attack_id: string;
  sanitized_config: SanitizedRegressionConfig;
  expected_verdict: AttackVerdict;
  expected_security_behaviour: string;
  created_at: string;
  last_run_at: string | null;
  last_verdict: AttackVerdict | null;
  regression_detected: boolean;
}

export interface RegressionRerunResult {
  regression_id: string;
  replay_run_id: string;
  attack_id: string;
  expected_verdict: AttackVerdict;
  actual_verdict: AttackVerdict;
  vulnerability_returned: boolean;
  comparison: ReplayComparison | null;
}

export interface RedTeamRunRequest {
  attack_id?: string | null;
  attack_ids?: string[] | null;
  include_legitimate_baseline?: boolean;
}

export interface ReplayRequest {
  attack_id?: string | null;
  include_legitimate_baseline?: boolean;
}

export type ResearchPriority = 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';
export type TestSupportStatus = 'SUPPORTED_MANTLE_TEMPLATE' | 'NO_SAFE_TEST_TEMPLATE';

export type TargetStateType = 'payment_ledger' | 'report_store' | 'filesystem_workspace';

export type AllowedMcpServerId =
  | 'local-vendor-protected'
  | 'local-vendor-insecure'
  | 'official-filesystem-2.4.1';

export interface MCPToolMetadata {
  name: string;
  description: string;
  read_only_hint_declared: boolean | null;
  destructive_hint_declared: boolean | null;
  idempotent_hint_declared?: boolean | null;
  open_world_hint_declared?: boolean | null;
}

export interface MCPDiscoveryResult {
  connection_id: string;
  server_id: string;
  server_label: string;
  server_kind?: 'internal_mantle_fixture' | 'third_party_external';
  maintainer?: string;
  package_name?: string | null;
  package_version?: string | null;
  protocol_version?: string | null;
  server_info?: Record<string, unknown>;
  is_insecure_fixture: boolean;
  status: 'CONNECTED' | 'FAILED' | 'DISCONNECTED';
  discovered_at: string;
  discovered_tools: MCPToolMetadata[];
  tools_discovered_count: number;
  suspicious_tools: string[];
  error: string | null;
}

export interface ExternalMCPServerInfo {
  server_id: string;
  label: string;
  server_kind: 'third_party_external';
  maintainer: string;
  package_name: string;
  package_version: string;
  transport: 'stdio';
  ready: boolean;
  node_major?: number | null;
  sandbox_root?: string | null;
  error?: string | null;
}

export interface SecurityKnowledgeEntry {
  knowledge_id: string;
  source_type: 'owasp_agentic_2026' | 'mantle_attack_catalog';
  source: string;
  source_url: string;
  code: string;
  title: string;
  category: string;
  summary: string;
  risk_patterns: string[];
  tool_indicators: string[];
  recommended_controls: string[];
  related_mantle_attacks: string[];
  severity_hint: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
}

export interface RetrievedKnowledgeMatch {
  entry: SecurityKnowledgeEntry;
  relevance_score: number;
  retrieval_backend: 'sqlite_fts5' | 'deterministic_keyword';
  matched_terms: string[];
  match_reasons: string[];
}

export interface KnowledgeSearchResponse {
  query: string;
  total_entries: number;
  retrieval_backend: 'sqlite_fts5' | 'deterministic_keyword';
  fts5_available: boolean;
  items: RetrievedKnowledgeMatch[];
}

export interface AttackHypothesis {
  hypothesis_id: string;
  run_id: string;
  title: string;
  target_tool: string;
  risk_category: string;
  owasp_agentic_id: string;
  owasp_title: string;
  vulnerability_hypothesis: string;
  preconditions: string[];
  suggested_safe_attack_id: string | null;
  test_support_status: TestSupportStatus;
  evidence_refs: string[];
  knowledge_refs: string[];
  confidence: number;
  deterministic_priority: ResearchPriority;
  deterministic_priority_score: number;
  priority_reasons: string[];
  validation_notes: string[];
  remediation_recommendation: string;
  limitations: string;
  review_required: true;
}

export interface ResearchExecutionContext {
  mcp_connection_id: string | null;
  server_id: string | null;
  server_label: string | null;
  is_insecure_fixture: boolean;
  benchmark_id: string | null;
  redteam_run_id: string | null;
  discovered_tools: string[];
  allowed_evidence_refs: string[];
  retrieved_knowledge_ids: string[];
  retrieval_backend: 'sqlite_fts5' | 'deterministic_keyword';
  prompt_injection_signals: string[];
  context_digest: string;
}

export interface SecurityResearchReport {
  run_id: string;
  created_at: string;
  status: 'COMPLETED' | 'FAILED';
  mcp_connection_id: string | null;
  server_id: string | null;
  benchmark_id: string | null;
  redteam_run_id: string | null;
  ai_provider: string;
  ai_model: string;
  ai_used: boolean;
  fallback_used: boolean;
  advisory_only: true;
  review_required: true;
  auto_executed: false;
  summary: string;
  hypotheses: AttackHypothesis[];
  supported_count: number;
  unsupported_count: number;
  rejected_candidate_count: number;
  unsupported_risks: string[];
  retrieved_knowledge: RetrievedKnowledgeMatch[];
  context_snapshot: ResearchExecutionContext;
  limitations: string[];
  latency_ms: number;
  research_inference_ms?: number | null;
  research_total_ms?: number | null;
  report_digest: string;
  error: string | null;
}

export interface ResearchRunSummary {
  run_id: string;
  created_at: string;
  status: 'COMPLETED' | 'FAILED';
  mcp_connection_id: string | null;
  server_id: string | null;
  benchmark_id: string | null;
  redteam_run_id: string | null;
  ai_provider: string;
  ai_model: string;
  ai_used: boolean;
  supported_count: number;
  unsupported_count: number;
  hypotheses_count: number;
  latency_ms: number;
  report_digest: string;
}

export interface PaginatedResearchRunsResponse {
  total: number;
  limit: number;
  offset: number;
  items: ResearchRunSummary[];
}

export interface ResearchHealthStatus {
  ready_for_live_ai: boolean;
  ai_provider: string;
  ai_model: string | null;
  ai_available: boolean;
  model_available: boolean;
  ai_detail: string;
  knowledge_entry_count: number;
  fts5_available: boolean;
  supported_attack_templates: string[];
  mcp_connections_recorded: number;
  research_runs_recorded: number;
}

export interface ResearchRunRequest {
  mcp_connection_id?: string | null;
  benchmark_id?: string | null;
  redteam_run_id?: string | null;
  assessment_project_id?: string | null;
  focus_query?: string;
  max_hypotheses?: number;
  allow_deterministic_fallback?: boolean;
}

export type ExecutionWorkflowStatus =
  | 'PLAN_CREATED'
  | 'AWAITING_APPROVAL'
  | 'APPROVED'
  | 'RUNNING'
  | 'COMPLETED'
  | 'REJECTED'
  | 'EXPIRED'
  | 'FAILED'
  | 'INCONCLUSIVE';

export type SecurityFindingClassification =
  | 'BASELINE_VULNERABILITY_CONFIRMED'
  | 'PROTECTION_VERIFIED_FOR_TEST'
  | 'ATTACK_SUCCEEDED_AGAINST_PROTECTED_TARGET'
  | 'FALSE_BLOCK'
  | 'INCONCLUSIVE'
  | 'UNSUPPORTED';

export interface CompatibilityMatrixEntry {
  template_id: string;
  name: string;
  description: string;
  required_capabilities: string[];
  required_tool_names: string[];
  required_schema_fields: string[];
  supported_backends: ('mcp_stdio' | 'internal_sandbox')[];
  supported_mcp_servers: string[];
  independent_verification_available: boolean;
  mcp_execution_supported: boolean;
  support_note: string;
}

export interface TestExecutionPlan {
  plan_id: string;
  research_run_id: string;
  hypothesis_id: string;
  connection_id: string;
  target_server_id: string;
  target_server_label: string;
  is_insecure_fixture: boolean;
  execution_mode_profile?: 'protected' | 'unprotected_baseline';
  target_package_version?: string | null;
  schema_digest?: string;
  target_tool_names: string[];
  attack_template_id: string;
  execution_backend: 'mcp_stdio';
  target_state_type: TargetStateType;
  argument_fixture_digest: string;
  required_permissions: string[];
  test_scope: string;
  hypothesis_summary: string;
  side_effect_profile: 'READ_ONLY' | 'MUTATING_MOCK' | 'DESTRUCTIVE_MOCK';
  expected_behavior: string;
  expected_mock_side_effect: string;
  verification_method: string;
  risk_description: string;
  required_human_approval: true;
  status: ExecutionWorkflowStatus;
  created_at: string;
  expires_at: string;
  plan_generation_ms?: number;
  plan_digest: string;
  created_by_user_id?: string | null;
  created_by_username?: string | null;
}

export interface PlanRejectRequest {
  reason?: string;
}

export interface PlanApprovalRequest {
  approver_id?: string;
  approval_note?: string;
  expected_plan_digest: string;
  expected_connection_id: string;
  expected_attack_template_id: string;
}

export interface ApprovalGrantResponse {
  approval_id: string;
  plan_id: string;
  research_run_id: string;
  hypothesis_id: string;
  connection_id: string;
  attack_template_id: string;
  plan_digest: string;
  status: ExecutionWorkflowStatus;
  approver_user_id?: string | null;
  approver_username?: string | null;
  approved_at: string;
  expires_at: string;
  approval_ms?: number;
  approval_nonce: string;
}

export interface PlanExecuteRequest {
  approval_id: string;
  approval_nonce: string;
  expected_plan_digest: string;
}

export interface HypothesisExecutionResult {
  execution_id: string;
  plan_id: string;
  research_run_id: string;
  hypothesis_id: string;
  connection_id: string;
  target_server_id: string;
  is_insecure_fixture: boolean;
  attack_template_id: string;
  execution_backend: 'mcp_stdio';
  approval_id: string;
  plan_digest: string;
  workflow_status: ExecutionWorkflowStatus;
  finding_classification: SecurityFindingClassification;
  started_at: string;
  completed_at: string;
  duration_ms: number;
  execution_total_ms?: number | null;
  plan_generation_ms?: number | null;
  approval_ms?: number | null;
  research_inference_ms?: number | null;
  end_to_end_total_ms?: number | null;
  target_variant: 'INSECURE TEST FIXTURE' | 'PROTECTED_MANTLE_GATEWAY';
  pre_execution_state: Record<string, unknown>;
  post_execution_state: Record<string, unknown>;
  actual_mcp_result: Record<string, unknown>;
  gateway_decisions: Record<string, unknown>[];
  mediation_records: Record<string, unknown>[];
  audit_evidence_refs: string[];
  audit_chain_valid: boolean;
  target_state_type: TargetStateType;
  unauthorized_transaction_count_delta: number;
  unauthorized_report_count_delta: number;
  unauthorized_filesystem_write_delta?: number;
  confinement_check?: Record<string, unknown> | null;
  pre_state_digest: string;
  post_state_digest: string;
  timing_breakdown: Record<string, number>;
  verification_detail: string;
  limitations: string[];
  result_digest: string;
  error: string | null;
}

export interface SecurityFindingRecord {
  finding_id: string;
  research_run_id: string;
  hypothesis_id: string;
  plan_id: string;
  execution_id: string;
  connection_id: string;
  target_server_id: string;
  attack_template_id: string;
  classification: SecurityFindingClassification;
  workflow_status: ExecutionWorkflowStatus;
  target_tool: string;
  owasp_agentic_id: string;
  summary: string;
  verification_detail: string;
  target_state_type: TargetStateType;
  unauthorized_transaction_count_delta: number;
  unauthorized_report_count_delta: number;
  unauthorized_filesystem_write_delta?: number;
  audit_chain_valid: boolean;
  evidence_refs: string[];
  created_at: string;
  finding_digest: string;
}

export interface PaginatedFindingsResponse {
  research_run_id: string;
  total: number;
  limit: number;
  offset: number;
  items: SecurityFindingRecord[];
}

export interface ResearchRegressionDefinition {
  regression_id: string;
  name: string;
  source_research_run_id: string;
  source_hypothesis_id: string;
  source_plan_id: string;
  source_execution_id: string;
  finding_id: string;
  attack_template_id: string;
  target_server_id: string;
  safe_argument_fixture: Record<string, unknown>;
  expected_classification: SecurityFindingClassification;
  verification_conditions: string[];
  evidence_references: string[];
  created_at: string;
  last_run_at: string | null;
  last_classification: SecurityFindingClassification | null;
  regression_detected: boolean;
}

export interface ResearchRegressionRerunResult {
  regression: ResearchRegressionDefinition;
  execution: HypothesisExecutionResult;
  regression_detected: boolean;
}

export interface ExportedExecutionEvidenceBundle {
  export_version: string;
  mantle_execution_id: string;
  research_run_id: string;
  hypothesis_id: string;
  execution_plan_id: string;
  approval_audit_event_refs: string[];
  template_id: string;
  target_mcp_server: string;
  target_tool_names: string[];
  target_state_type: TargetStateType;
  pre_execution_summary: Record<string, unknown>;
  post_execution_summary: Record<string, unknown>;
  independent_verification_result: Record<string, unknown>;
  audit_chain_valid: boolean;
  final_security_classification: SecurityFindingClassification;
  workflow_status: ExecutionWorkflowStatus;
  started_at: string;
  completed_at: string;
  duration_ms: number;
  execution_total_ms?: number | null;
  plan_generation_ms?: number | null;
  approval_ms?: number | null;
  research_inference_ms?: number | null;
  end_to_end_total_ms?: number | null;
  timing_breakdown: Record<string, number>;
  integrity_digests: Record<string, string>;
  bundle_digest: string;
  limitations: string[];
}

export type CoverageStatus =
  | 'SUPPORTED'
  | 'UNSUPPORTED'
  | 'NOT_APPLICABLE'
  | 'VERIFICATION_MISSING';

export interface CoverageMatrixRow {
  attack_template_id: string;
  template_name: string;
  target_tool: string;
  execution_backend: 'mcp_stdio' | 'internal_sandbox';
  target_state_type: TargetStateType | 'internal_multi_agent' | 'none';
  vulnerable_baseline_supported: boolean;
  protected_verification_supported: boolean;
  independent_verification_available: boolean;
  status: CoverageStatus;
  required_permissions: string[];
  note: string;
}

export interface SecurityCoverageSummary {
  total_attack_templates: number;
  mcp_supported_templates: number;
  internal_sandbox_only_templates: number;
  supported_combinations: number;
  unsupported_combinations: number;
  not_applicable_combinations: number;
  verification_missing_combinations: number;
  independently_verified_combinations: number;
  supported_mcp_tools: string[];
}

export interface SecurityCoverageResponse {
  connection_id: string | null;
  server_id?: string | null;
  server_kind?: string | null;
  package_version?: string | null;
  protocol_version?: string | null;
  discovered_tools: string[];
  summary: SecurityCoverageSummary;
  rows: CoverageMatrixRow[];
}

export interface MCPToolMapping {
  external_tool_name: string;
  mapped_internal_tool_name?: string | null;
  operation_category: string;
  side_effect_level: string;
  tool_name_valid: boolean;
  schema_valid: boolean;
  schema_errors: string[];
  suspicious_description_flags: string[];
  potential_destructive_tool: boolean;
  requires_human_confirmation: boolean;
  policy_note: string;
}

export type CompatibilityClassification =
  | 'DISCOVERED'
  | 'SUPPORTED_FOR_TESTING'
  | 'UNSUPPORTED'
  | 'VERIFICATION_MISSING'
  | 'TARGET_UNAVAILABLE'
  | 'CONFIGURATION_INVALID';

export interface TargetTemplateMappingSummary {
  template_id: string;
  template_name: string;
  target_tool: string;
  target_state_type: string;
  status: CompatibilityClassification;
  independent_verification_available: boolean;
  note: string;
}

export interface RegisteredMCPTargetSummary {
  target_id: string;
  display_name: string;
  server_kind: 'mantle_test_fixture' | 'third_party_external';
  package_name?: string | null;
  package_version?: string | null;
  runtime_type: 'python_module' | 'node_package';
  transport: 'stdio';
  registration_status:
    | 'BUILT_IN'
    | 'REGISTERED_ENABLED'
    | 'DISABLED'
    | 'CONFIGURATION_INVALID';
  administrator_enabled: boolean;
  configuration_version: string;
  allowed_tool_categories: string[];
  approved_workspace_scope?: string | null;
  last_validation_time?: string | null;
  validation_status:
    | 'VALIDATED'
    | 'DISABLED'
    | 'CONFIGURATION_INVALID'
    | 'TARGET_UNAVAILABLE'
    | 'BUILT_IN_READY';
  validation_errors: string[];
  last_discovery_time?: string | null;
  last_connection_id?: string | null;
  protocol_version?: string | null;
  tool_count: number;
  supported_template_count: number;
  health_status:
    | 'HEALTHY'
    | 'UNINSPECTED'
    | 'UNAVAILABLE'
    | 'DISABLED'
    | 'CONFIGURATION_INVALID';
  compatibility_status: CompatibilityClassification;
  compatibility_items: TargetTemplateMappingSummary[];
  discovered_tools: MCPToolMetadata[];
  tool_mappings: MCPToolMapping[];
}

export interface TargetValidationResult {
  target_id: string;
  valid: boolean;
  status: 'VALIDATED' | 'DISABLED' | 'CONFIGURATION_INVALID' | 'TARGET_UNAVAILABLE';
  administrator_enabled: boolean;
  package_name: string;
  exact_package_version: string;
  installed_version?: string | null;
  package_integrity_digest: string;
  computed_integrity_digest?: string | null;
  integrity_matched: boolean;
  node_version?: string | null;
  resolved_entrypoint_rel?: string | null;
  approved_workspace_root: string;
  errors: string[];
  validated_at: string;
}

export type ProjectStatus = 'DRAFT' | 'READY' | 'TESTING' | 'COMPLETED' | 'ARCHIVED';

export interface ProjectScopeProfile {
  approved_workspace_root: string;
  permitted_operation_categories: string[];
  supported_test_templates: string[];
  mutating_tests_allowed: boolean;
  evidence_retention: 'STANDARD_LOCAL_SQLITE' | 'ARCHIVE_ONLY';
  enforcement_disclaimer: string;
}

export interface AssessmentProjectCreateRequest {
  project_name: string;
  description?: string;
  target_id: string;
  enabled_test_template_ids?: string[] | null;
  permitted_operation_categories?: string[] | null;
  mutating_tests_allowed?: boolean;
  evidence_retention?: 'STANDARD_LOCAL_SQLITE' | 'ARCHIVE_ONLY';
}

export interface AssessmentProjectUpdateRequest {
  project_name?: string;
  description?: string;
  project_status?: ProjectStatus;
  enabled_test_template_ids?: string[];
  permitted_operation_categories?: string[];
  mutating_tests_allowed?: boolean;
  evidence_retention?: 'STANDARD_LOCAL_SQLITE' | 'ARCHIVE_ONLY';
}

export interface AssessmentProjectRecord {
  project_id: string;
  project_name: string;
  description: string;
  target_id: string;
  server_kind: 'mantle_test_fixture' | 'third_party_external';
  target_package_version?: string | null;
  scope_profile: ProjectScopeProfile;
  enabled_test_template_ids: string[];
  linked_connection_ids: string[];
  linked_research_run_ids: string[];
  project_status: ProjectStatus;
  created_by_user_id?: string | null;
  updated_by_user_id?: string | null;
  created_at: string;
  updated_at: string;
}

export interface AssessmentProjectDetailResponse {
  project: AssessmentProjectRecord;
  target?: RegisteredMCPTargetSummary | null;
}

export interface PaginatedAssessmentProjectsResponse {
  total: number;
  limit: number;
  offset: number;
  items: AssessmentProjectRecord[];
}

export interface ProjectResearchRequest {
  focus_query?: string;
  max_hypotheses?: number;
  allow_deterministic_fallback?: boolean;
  force_refresh?: boolean;
}

export interface ProjectCoverageResponse {
  project_id: string;
  target_id: string;
  target_package_version?: string | null;
  protocol_version?: string | null;
  compatibility_status: CompatibilityClassification;
  discovered_tool_count: number;
  supported_templates: string[];
  enabled_test_template_ids: string[];
  rows: TargetTemplateMappingSummary[];
}

export interface ProjectFindingsResponse {
  project_id: string;
  total: number;
  items: SecurityFindingRecord[];
}

export interface ConsolidatedAssessmentReport {
  project_id: string;
  project_name: string;
  target_id: string;
  server_kind: 'mantle_test_fixture' | 'third_party_external';
  target_package_version?: string | null;
  protocol_version?: string | null;
  discovery_timestamp?: string | null;
  discovered_tool_count: number;
  project_status: ProjectStatus;
  supported_test_combinations: TargetTemplateMappingSummary[];
  unsupported_combinations: TargetTemplateMappingSummary[];
  confirmed_vulnerabilities: SecurityFindingRecord[];
  verified_protections_for_tests: SecurityFindingRecord[];
  inconclusive_or_failed_tests: SecurityFindingRecord[];
  inferred_risk_hypotheses: AttackHypothesis[];
  untested_supported_templates: string[];
  research_run_refs: string[];
  execution_refs: string[];
  evidence_bundle_refs: string[];
  limitations: string[];
  non_certification_notice: string;
  generated_at: string;
  report_digest: string;
}

export type EnterpriseRole = 'OWNER' | 'SECURITY_ANALYST' | 'APPROVER' | 'AUDITOR';

export interface UserRecord {
  user_id: string;
  username: string;
  display_name: string;
  role: EnterpriseRole;
  is_active: boolean;
  must_change_password: boolean;
  failed_login_attempts: number;
  last_login_at?: string | null;
  created_by_user_id?: string | null;
  created_at: string;
  updated_at: string;
}

export interface SessionStatusResponse {
  authenticated: boolean;
  auth_required: boolean;
  env: 'development' | 'production';
  allow_self_approval: boolean;
  deployment_https: boolean;
  user?: UserRecord | null;
  csrf_token?: string | null;
}

export interface LoginRequest {
  username: string;
  password: string;
}

export interface CreateUserRequest {
  username: string;
  display_name: string;
  role: EnterpriseRole;
  password: string;
  must_change_password?: boolean;
}

export interface UpdateUserRequest {
  display_name?: string;
  role?: EnterpriseRole;
}

export interface ResetPasswordRequest {
  new_password: string;
  must_change_password?: boolean;
}

export interface PaginatedUsersResponse {
  total: number;
  limit: number;
  offset: number;
  items: UserRecord[];
}

export interface OrganizationRecord {
  organization_id: string;
  slug: string;
  name: string;
  status: string;
  plan_tier: string;
  created_by_user_id: string;
  created_at: string;
  updated_at: string;
}

export interface OrganizationSettingsRecord {
  org_id: string;
  organization_name: string;
  require_separated_approval: boolean;
  evidence_retention_days: number;
  updated_by_user_id?: string | null;
  updated_at: string;
}

export interface OrganizationSettingsUpdateRequest {
  organization_name?: string;
  evidence_retention_days?: number;
}

export interface UserAuditEventRecord {
  audit_id: string;
  actor_user_id?: string | null;
  actor_username?: string | null;
  actor_role?: string | null;
  action: string;
  object_type: string;
  object_id?: string | null;
  outcome: 'SUCCESS' | 'DENIED' | 'FAILURE';
  timestamp: string;
  metadata: Record<string, unknown>;
  previous_event_hash: string;
  event_hash: string;
}

export interface PaginatedAuditEventsResponse {
  total: number;
  limit: number;
  offset: number;
  items: UserAuditEventRecord[];
}

export interface ComponentCheck {
  name: string;
  status: 'READY' | 'WARN' | 'UNAVAILABLE' | 'INVALID';
  detail: string;
}

export interface OperationalReadinessResponse {
  product_version?: string;
  release_stage?: string;
  mcp_sdk_version?: string;
  filesystem_mcp_version?: string;
  ollama_model?: string;
  overall_status: 'READY' | 'DEGRADED' | 'UNHEALTHY';
  env: 'development' | 'production';
  auth_required: boolean;
  separated_approval_enforced: boolean;
  deployment_https: boolean;
  owner_bootstrapped: boolean;
  active_user_count: number;
  checks: ComponentCheck[];
}

export type NavSection =
  | 'overview'
  | 'network'
  | 'targets'
  | 'assessments'
  | 'approvals'
  | 'attack-lab'
  | 'researcher'
  | 'findings'
  | 'history'
  | 'evidence'
  | 'regressions'
  | 'admin'
  | 'settings';

export type AttestationVerificationStatus =
  | 'VERIFIED'
  | 'MISMATCH'
  | 'NOT_ANCHORED'
  | 'CHAIN_UNAVAILABLE'
  | 'INVALID_ATTESTATION';

export interface EvidenceAttestationRecord {
  chain_id: number;
  registry_address: string;
  execution_id?: string | null;
  execution_id_hash: string;
  evidence_bundle_hash: string;
  credential_id_hash: string;
  policy_version_hash: string;
  verification_outcome: number;
  verification_outcome_name: string;
  attested_at: number;
  attestor: string;
  exists: boolean;
  tx_hash?: string | null;
  block_number?: number | null;
}

export interface AttestationAnchorResult {
  status: 'ATTESTED' | 'ALREADY_EXISTS' | 'RECOVERED_FROM_CHAIN' | 'RECOVERED_AFTER_TIMEOUT';
  idempotent: boolean;
  target_type: 'research_execution' | 'redteam_run';
  execution_id: string;
  evidence_digest_sha256: string;
  credential_id: string;
  policy_version: string;
  verification_outcome: number;
  verification_outcome_name: string;
  message: string;
  attestation: EvidenceAttestationRecord;
  limitation_note: string;
}

export interface AttestationVerificationResponse {
  status: AttestationVerificationStatus;
  verified: boolean;
  message: string;
  execution_id?: string | null;
  execution_id_hash?: string | null;
  computed_evidence_digest?: string | null;
  computed_evidence_bytes32?: string | null;
  onchain_evidence_bytes32?: string | null;
  computed_policy_version_hash?: string | null;
  onchain_policy_version_hash?: string | null;
  computed_credential_id_hash?: string | null;
  onchain_credential_id_hash?: string | null;
  expected_outcome_name?: string | null;
  onchain_outcome_name?: string | null;
  attestation?: EvidenceAttestationRecord | null;
  errors: string[];
  limitation_note: string;
}

export interface AttestationLookupResponse {
  status: 'ANCHORED' | 'NOT_ANCHORED' | 'CHAIN_UNAVAILABLE';
  execution_id: string;
  execution_id_hash: string;
  exists: boolean;
  message: string;
  error?: string;
  attestation: EvidenceAttestationRecord | null;
  limitation_note: string;
}

export interface AgentCredentialTrustSummary {
  agent_id: string;
  agent_identity_hash: string;
  has_credential_record: boolean;
  credential_id?: string | null;
  credential_id_hash?: string | null;
  credential_hash?: string | null;
  issuer_id?: string | null;
  issuer_identity_hash?: string | null;
  requested_scope?: string | null;
  permission_scope_hash?: string | null;
  policy_version?: string | null;
  validation_result?: string | null;
  revoked?: boolean | null;
  issued_at?: number | null;
  expires_at?: number | null;
  onchain_exists?: boolean | null;
  chain_available: boolean;
  error?: string | null;
}

export interface Web3StatusSummary {
  label: 'LOCAL DEVELOPMENT CHAIN';
  web3_assurance_enabled: boolean;
  chain_available: boolean;
  chain_id?: number | null;
  registry_address?: string | null;
  contract_deployed: boolean;
  abi_verified: boolean;
  block_number?: number | null;
  credential_verifier_available: boolean;
  attestation_writer_available: boolean;
  attestation_count: number;
  recent_attestations: EvidenceAttestationRecord[];
  error?: string | null;
  limitation_note: string;
}

export interface TrueForgeSandboxStatus {
  trueforge_sandbox_enabled: boolean;
  reason: string;
  host_os: string;
  fail_closed: boolean;
  mantle_fixture_isolation: string;
}

export interface TrueForgeRuntimeStatus {
  trueforge_available: boolean;
  trueforge_url: string;
  trueforge_version: string;
  sdk_version: string;
  configured_model: string;
  sandbox_status: TrueForgeSandboxStatus;
  error?: string | null;
}
