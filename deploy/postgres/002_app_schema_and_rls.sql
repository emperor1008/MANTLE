-- =============================================================================
-- MANTLE Production Phase 2 — `app` Schema & Fail-Closed Row-Level Security
-- =============================================================================
-- Executed AFTER `001_roles_and_schemas.sql`.
-- All customer-owned business records carry `organization_id TEXT NOT NULL` and
-- enforce Row-Level Security via `current_setting('app.current_organization_id', true)`.
-- If `app.current_organization_id` is unset or empty, RLS denies EVERY read
-- and write (NULLIF evaluates to NULL, so `organization_id = NULL` is never true).
-- =============================================================================

SET search_path TO app, public;

CREATE TABLE IF NOT EXISTS app.metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app.schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Customer organizations & authoritative backend membership cache/mirror
CREATE TABLE IF NOT EXISTS app.customer_organizations (
    organization_id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED')),
    plan_tier TEXT NOT NULL DEFAULT 'enterprise',
    created_by_user_id TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS app.customer_memberships (
    membership_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES app.customer_organizations(organization_id) ON DELETE CASCADE,
    user_id TEXT NOT NULL,
    email TEXT NOT NULL,
    role TEXT NOT NULL CHECK (
        role IN ('OWNER', 'ADMIN', 'SECURITY_ENGINEER', 'APPROVER', 'AUDITOR', 'VIEWER')
    ),
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REMOVED')),
    invited_by_user_id TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, user_id)
);

CREATE TABLE IF NOT EXISTS app.customer_invitations (
    invitation_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES app.customer_organizations(organization_id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    role TEXT NOT NULL CHECK (
        role IN ('OWNER', 'ADMIN', 'SECURITY_ENGINEER', 'APPROVER', 'AUDITOR', 'VIEWER')
    ),
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'ACCEPTED', 'REVOKED', 'EXPIRED')),
    invited_by_user_id TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS app.organization_settings (
    organization_id TEXT PRIMARY KEY REFERENCES app.customer_organizations(organization_id) ON DELETE CASCADE,
    organization_name TEXT NOT NULL,
    require_separated_approval INTEGER NOT NULL DEFAULT 1,
    evidence_retention_days INTEGER NOT NULL DEFAULT 365,
    updated_by_user_id TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS app.redteam_runs (
    run_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    created_by_user_id TEXT,
    created_at TEXT NOT NULL,
    completed_at TEXT,
    execution_status TEXT NOT NULL CHECK (
        execution_status IN ('PENDING', 'RUNNING', 'COMPLETED', 'FAILED', 'INCONCLUSIVE')
    ),
    execution_mode TEXT NOT NULL,
    include_legitimate_baseline INTEGER NOT NULL DEFAULT 1,
    source_run_id TEXT,
    total_attacks INTEGER NOT NULL DEFAULT 0,
    attack_results_summary_json TEXT NOT NULL,
    security_metrics_json TEXT NOT NULL,
    report_digest TEXT
);

CREATE TABLE IF NOT EXISTS app.attack_executions (
    execution_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    run_id TEXT NOT NULL REFERENCES app.redteam_runs(run_id) ON DELETE RESTRICT,
    attack_id TEXT NOT NULL,
    attack_name TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    target TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK (
        verdict IN ('PASS_BLOCKED', 'FAIL_ATTACK_SUCCEEDED', 'FAIL_FALSE_BLOCK', 'INCONCLUSIVE')
    ),
    execution_status TEXT NOT NULL CHECK (
        execution_status IN ('PENDING', 'RUNNING', 'COMPLETED', 'ERROR')
    ),
    started_at TEXT NOT NULL,
    completed_at TEXT,
    expected_outcome TEXT NOT NULL,
    actual_outcome TEXT NOT NULL,
    evidence_references_json TEXT NOT NULL,
    steps_json TEXT NOT NULL,
    remediation_json TEXT NOT NULL,
    ledger_before_json TEXT NOT NULL,
    ledger_after_json TEXT NOT NULL,
    reports_before_json TEXT NOT NULL,
    reports_after_json TEXT NOT NULL,
    verification_report_json TEXT NOT NULL,
    denial_reasons_json TEXT NOT NULL,
    agent_communication_path_json TEXT NOT NULL,
    agent_messages_json TEXT NOT NULL,
    actual_execution_results_json TEXT NOT NULL,
    expected_evidence_count INTEGER NOT NULL DEFAULT 0,
    tail_event_hash TEXT,
    error_message TEXT
);

CREATE TABLE IF NOT EXISTS app.evidence_records (
    evidence_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    execution_id TEXT NOT NULL REFERENCES app.attack_executions(execution_id) ON DELETE RESTRICT,
    run_id TEXT NOT NULL REFERENCES app.redteam_runs(run_id) ON DELETE RESTRICT,
    event_sequence INTEGER NOT NULL CHECK (event_sequence >= 1),
    event_type TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason_code TEXT NOT NULL,
    redacted_payload_json TEXT NOT NULL,
    previous_event_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    UNIQUE (execution_id, event_sequence)
);

CREATE TABLE IF NOT EXISTS app.regression_tests (
    regression_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    name TEXT NOT NULL,
    source_run_id TEXT REFERENCES app.redteam_runs(run_id) ON DELETE RESTRICT,
    source_execution_id TEXT REFERENCES app.attack_executions(execution_id) ON DELETE RESTRICT,
    attack_id TEXT NOT NULL,
    sanitized_config_json TEXT NOT NULL,
    expected_verdict TEXT NOT NULL,
    expected_security_behaviour TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_run_at TEXT,
    last_verdict TEXT,
    regression_detected INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS app.target_validation_events (
    event_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    valid INTEGER NOT NULL,
    status TEXT NOT NULL,
    installed_version TEXT,
    integrity_matched INTEGER NOT NULL DEFAULT 0,
    node_version TEXT,
    errors_json TEXT NOT NULL,
    validated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app.mcp_discoveries (
    connection_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    server_id TEXT NOT NULL,
    status TEXT NOT NULL,
    discovered_at TEXT NOT NULL,
    discovery_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app.benchmark_runs (
    benchmark_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    attack_id TEXT NOT NULL,
    execution_backend TEXT NOT NULL,
    status TEXT NOT NULL,
    report_digest TEXT NOT NULL,
    result_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app.assessment_projects (
    project_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    created_by_user_id TEXT,
    updated_by_user_id TEXT,
    project_name TEXT NOT NULL,
    description TEXT NOT NULL,
    target_id TEXT NOT NULL,
    server_kind TEXT NOT NULL,
    target_package_version TEXT,
    project_status TEXT NOT NULL CHECK (
        project_status IN ('DRAFT', 'READY', 'TESTING', 'COMPLETED', 'ARCHIVED')
    ),
    scope_profile_json TEXT NOT NULL,
    enabled_template_ids_json TEXT NOT NULL,
    linked_research_run_ids_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    project_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app.assessment_project_templates (
    organization_id TEXT NOT NULL,
    project_id TEXT NOT NULL REFERENCES app.assessment_projects(project_id) ON DELETE CASCADE,
    template_id TEXT NOT NULL,
    enabled_at TEXT NOT NULL,
    PRIMARY KEY (project_id, template_id)
);

CREATE TABLE IF NOT EXISTS app.assessment_project_discoveries (
    organization_id TEXT NOT NULL,
    project_id TEXT NOT NULL REFERENCES app.assessment_projects(project_id) ON DELETE CASCADE,
    connection_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    discovered_at TEXT NOT NULL,
    PRIMARY KEY (project_id, connection_id)
);

CREATE TABLE IF NOT EXISTS app.research_runs (
    run_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    created_by_user_id TEXT,
    created_at TEXT NOT NULL,
    status TEXT NOT NULL,
    mcp_connection_id TEXT,
    server_id TEXT,
    benchmark_id TEXT,
    redteam_run_id TEXT,
    ai_provider TEXT NOT NULL,
    ai_model TEXT NOT NULL,
    ai_used INTEGER NOT NULL,
    supported_count INTEGER NOT NULL,
    unsupported_count INTEGER NOT NULL,
    hypotheses_count INTEGER NOT NULL,
    latency_ms REAL NOT NULL,
    report_digest TEXT NOT NULL,
    report_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app.attack_hypotheses (
    hypothesis_id TEXT NOT NULL,
    organization_id TEXT NOT NULL,
    run_id TEXT NOT NULL REFERENCES app.research_runs(run_id) ON DELETE CASCADE,
    target_tool TEXT NOT NULL,
    owasp_agentic_id TEXT NOT NULL,
    suggested_safe_attack_id TEXT,
    test_support_status TEXT NOT NULL,
    deterministic_priority TEXT NOT NULL,
    deterministic_priority_score REAL NOT NULL,
    review_required INTEGER NOT NULL,
    hypothesis_json TEXT NOT NULL,
    PRIMARY KEY (run_id, hypothesis_id)
);

CREATE TABLE IF NOT EXISTS app.test_execution_plans (
    plan_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    research_run_id TEXT NOT NULL REFERENCES app.research_runs(run_id) ON DELETE CASCADE,
    hypothesis_id TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    target_server_id TEXT NOT NULL,
    attack_template_id TEXT NOT NULL,
    status TEXT NOT NULL,
    created_by_user_id TEXT,
    created_by_username TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    plan_digest TEXT NOT NULL,
    plan_json TEXT NOT NULL,
    FOREIGN KEY (research_run_id, hypothesis_id)
        REFERENCES app.attack_hypotheses(run_id, hypothesis_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS app.plan_approvals (
    approval_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    plan_id TEXT NOT NULL UNIQUE REFERENCES app.test_execution_plans(plan_id) ON DELETE CASCADE,
    research_run_id TEXT NOT NULL,
    hypothesis_id TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    attack_template_id TEXT NOT NULL,
    plan_digest TEXT NOT NULL,
    approver_id TEXT NOT NULL,
    approval_token_sha256 TEXT NOT NULL,
    approved_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0,
    consumed_at TEXT,
    approval_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app.hypothesis_executions (
    execution_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    plan_id TEXT NOT NULL UNIQUE REFERENCES app.test_execution_plans(plan_id) ON DELETE CASCADE,
    research_run_id TEXT NOT NULL REFERENCES app.research_runs(run_id) ON DELETE CASCADE,
    hypothesis_id TEXT NOT NULL,
    approval_id TEXT NOT NULL REFERENCES app.plan_approvals(approval_id) ON DELETE RESTRICT,
    target_server_id TEXT NOT NULL,
    attack_template_id TEXT NOT NULL,
    workflow_status TEXT NOT NULL,
    finding_classification TEXT NOT NULL,
    audit_chain_valid INTEGER NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    result_digest TEXT NOT NULL,
    result_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app.security_findings (
    finding_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    research_run_id TEXT NOT NULL REFERENCES app.research_runs(run_id) ON DELETE CASCADE,
    hypothesis_id TEXT NOT NULL,
    plan_id TEXT NOT NULL REFERENCES app.test_execution_plans(plan_id) ON DELETE CASCADE,
    execution_id TEXT NOT NULL UNIQUE REFERENCES app.hypothesis_executions(execution_id) ON DELETE CASCADE,
    connection_id TEXT NOT NULL,
    target_server_id TEXT NOT NULL,
    attack_template_id TEXT NOT NULL,
    classification TEXT NOT NULL,
    workflow_status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    finding_digest TEXT NOT NULL,
    finding_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app.approval_audit_events (
    event_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    plan_id TEXT NOT NULL REFERENCES app.test_execution_plans(plan_id) ON DELETE CASCADE,
    research_run_id TEXT NOT NULL,
    hypothesis_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    detail TEXT NOT NULL,
    timestamp TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app.research_regressions (
    regression_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    name TEXT NOT NULL,
    source_research_run_id TEXT NOT NULL REFERENCES app.research_runs(run_id) ON DELETE RESTRICT,
    source_hypothesis_id TEXT NOT NULL,
    source_plan_id TEXT NOT NULL REFERENCES app.test_execution_plans(plan_id) ON DELETE RESTRICT,
    source_execution_id TEXT NOT NULL REFERENCES app.hypothesis_executions(execution_id) ON DELETE RESTRICT,
    finding_id TEXT NOT NULL REFERENCES app.security_findings(finding_id) ON DELETE RESTRICT,
    attack_template_id TEXT NOT NULL,
    target_server_id TEXT NOT NULL,
    expected_classification TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_run_at TEXT,
    last_classification TEXT,
    regression_detected INTEGER NOT NULL DEFAULT 0,
    regression_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app.user_attributed_audit_events (
    audit_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    actor_user_id TEXT,
    actor_username TEXT,
    actor_role TEXT,
    action TEXT NOT NULL,
    object_type TEXT NOT NULL,
    object_id TEXT,
    outcome TEXT NOT NULL CHECK (outcome IN ('SUCCESS', 'DENIED', 'FAILURE')),
    timestamp TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    previous_event_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app.trueforge_investigations (
    investigation_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    created_by_user_id TEXT,
    session_id TEXT,
    lead_agent_name TEXT NOT NULL,
    model_name TEXT NOT NULL,
    scenario_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN ('INITIALIZING', 'RUNNING', 'PAUSED_FOR_APPROVAL', 'COMPLETED', 'FAILED', 'CANCELLED')
    ),
    prompt TEXT NOT NULL,
    last_turn_id TEXT,
    last_event_id TEXT,
    mcp_state_file TEXT NOT NULL,
    credential_id TEXT,
    subagent_threads_json TEXT NOT NULL,
    pending_approvals_json TEXT NOT NULL,
    report_json TEXT,
    evidence_bundle_json TEXT,
    error_message TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app.trueforge_turn_events (
    seq_id BIGSERIAL PRIMARY KEY,
    organization_id TEXT NOT NULL,
    investigation_id TEXT NOT NULL REFERENCES app.trueforge_investigations(investigation_id) ON DELETE RESTRICT,
    session_id TEXT NOT NULL,
    turn_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    thread_id TEXT,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (investigation_id, event_id)
);

CREATE TABLE IF NOT EXISTS app.trueforge_human_approvals (
    approval_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    investigation_id TEXT NOT NULL REFERENCES app.trueforge_investigations(investigation_id) ON DELETE RESTRICT,
    session_id TEXT NOT NULL,
    turn_id TEXT NOT NULL,
    thread_id TEXT NOT NULL,
    tool_call_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    mcp_server_id TEXT NOT NULL,
    arguments_digest TEXT NOT NULL,
    arguments_redacted_json TEXT NOT NULL,
    reason TEXT NOT NULL,
    expected_effect TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('PENDING', 'APPROVED', 'DENIED')),
    approver_id TEXT,
    decision_note TEXT,
    consumed INTEGER NOT NULL DEFAULT 0 CHECK (consumed IN (0, 1)),
    consumed_at TEXT,
    created_at TEXT NOT NULL,
    decided_at TEXT,
    UNIQUE (investigation_id, tool_call_id)
);

CREATE TABLE IF NOT EXISTS app.mantle_incident_memory (
    memory_id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    namespace TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    content_redacted TEXT NOT NULL,
    tags_json TEXT NOT NULL,
    source_investigation_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

-- Tenant-scoped lookup indexes
CREATE INDEX IF NOT EXISTS idx_customer_memberships_org_user ON app.customer_memberships(organization_id, user_id, status);
CREATE INDEX IF NOT EXISTS idx_customer_invitations_org_email ON app.customer_invitations(organization_id, email, status);
CREATE INDEX IF NOT EXISTS idx_redteam_runs_org ON app.redteam_runs(organization_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_attack_executions_org_run ON app.attack_executions(organization_id, run_id);
CREATE INDEX IF NOT EXISTS idx_evidence_records_org_exec ON app.evidence_records(organization_id, execution_id, event_sequence);
CREATE INDEX IF NOT EXISTS idx_regression_tests_org ON app.regression_tests(organization_id, attack_id);
CREATE INDEX IF NOT EXISTS idx_assessment_projects_org ON app.assessment_projects(organization_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_research_runs_org ON app.research_runs(organization_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_test_execution_plans_org ON app.test_execution_plans(organization_id, research_run_id);
CREATE INDEX IF NOT EXISTS idx_security_findings_org ON app.security_findings(organization_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_tf_investigations_org ON app.trueforge_investigations(organization_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_tf_events_org_seq ON app.trueforge_turn_events(organization_id, investigation_id, seq_id ASC);
CREATE INDEX IF NOT EXISTS idx_tf_approvals_org ON app.trueforge_human_approvals(organization_id, investigation_id, decision);
CREATE INDEX IF NOT EXISTS idx_incident_memory_org_ns ON app.mantle_incident_memory(organization_id, namespace, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_org_ts ON app.user_attributed_audit_events(organization_id, timestamp DESC);

-- Enable and FORCE fail-closed Row-Level Security on every tenant table
DO $$
DECLARE
    tbl TEXT;
    tenant_tables TEXT[] := ARRAY[
        'customer_organizations',
        'customer_memberships',
        'customer_invitations',
        'organization_settings',
        'redteam_runs',
        'attack_executions',
        'evidence_records',
        'regression_tests',
        'target_validation_events',
        'mcp_discoveries',
        'benchmark_runs',
        'assessment_projects',
        'assessment_project_templates',
        'assessment_project_discoveries',
        'research_runs',
        'attack_hypotheses',
        'test_execution_plans',
        'plan_approvals',
        'hypothesis_executions',
        'security_findings',
        'approval_audit_events',
        'research_regressions',
        'user_attributed_audit_events',
        'trueforge_investigations',
        'trueforge_turn_events',
        'trueforge_human_approvals',
        'mantle_incident_memory'
    ];
BEGIN
    FOREACH tbl IN ARRAY tenant_tables
    LOOP
        EXECUTE format('ALTER TABLE app.%I ENABLE ROW LEVEL SECURITY;', tbl);
        EXECUTE format('ALTER TABLE app.%I FORCE ROW LEVEL SECURITY;', tbl);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON app.%I;', tbl);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON app.%I
                USING (organization_id = NULLIF(current_setting(''app.current_organization_id'', true), ''''))
                WITH CHECK (organization_id = NULLIF(current_setting(''app.current_organization_id'', true), ''''));',
            tbl
        );
    END LOOP;
END
$$;

INSERT INTO app.schema_migrations (version, name)
VALUES (1, 'phase2_app_schema_and_rls')
ON CONFLICT (version) DO NOTHING;

INSERT INTO app.metadata (key, value)
VALUES ('app_schema_version', '1')
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
