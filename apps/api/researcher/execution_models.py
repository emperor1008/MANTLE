from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ExecutionWorkflowStatus(str, Enum):
    PLAN_CREATED = "PLAN_CREATED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    APPROVED = "APPROVED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    FAILED = "FAILED"
    INCONCLUSIVE = "INCONCLUSIVE"


class SecurityFindingClassification(str, Enum):
    BASELINE_VULNERABILITY_CONFIRMED = "BASELINE_VULNERABILITY_CONFIRMED"
    PROTECTION_VERIFIED_FOR_TEST = "PROTECTION_VERIFIED_FOR_TEST"
    ATTACK_SUCCEEDED_AGAINST_PROTECTED_TARGET = "ATTACK_SUCCEEDED_AGAINST_PROTECTED_TARGET"
    FALSE_BLOCK = "FALSE_BLOCK"
    INCONCLUSIVE = "INCONCLUSIVE"
    UNSUPPORTED = "UNSUPPORTED"


class PlanCreateRequest(BaseModel):
    """Input payload for POST /api/research/runs/{run_id}/hypotheses/{hypothesis_id}/plans."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    requested_template_id: str | None = Field(default=None, min_length=1, max_length=64)
    execution_mode_profile: Literal["protected", "unprotected_baseline"] = "protected"
    ttl_seconds: int = Field(default=600, ge=30, le=3600)


class TestExecutionPlan(BaseModel):
    """Deterministic execution-plan preview bound to one validated hypothesis and MCP target."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    plan_id: str
    research_run_id: str
    hypothesis_id: str
    connection_id: str
    target_server_id: str
    target_server_label: str
    is_insecure_fixture: bool
    execution_mode_profile: Literal["protected", "unprotected_baseline"] = "protected"
    target_package_version: str | None = None
    schema_digest: str = ""
    target_tool_names: tuple[str, ...]
    attack_template_id: str
    execution_backend: Literal["mcp_stdio"] = "mcp_stdio"
    target_state_type: Literal["payment_ledger", "report_store", "filesystem_workspace"] = (
        "payment_ledger"
    )
    argument_fixture_digest: str = ""
    required_permissions: tuple[str, ...] = ()
    test_scope: str
    hypothesis_summary: str
    side_effect_profile: Literal["READ_ONLY", "MUTATING_MOCK", "DESTRUCTIVE_MOCK"] = "MUTATING_MOCK"
    expected_behavior: str
    expected_mock_side_effect: str
    verification_method: str
    risk_description: str
    required_human_approval: Literal[True] = True
    status: ExecutionWorkflowStatus = ExecutionWorkflowStatus.AWAITING_APPROVAL
    created_at: str
    expires_at: str
    plan_generation_ms: float = Field(default=0.0, ge=0.0)
    plan_digest: str
    created_by_user_id: str | None = None
    created_by_username: str | None = None


class PlanApprovalRequest(BaseModel):
    """Explicit human approval binding to exact preview digest, connection, and attack template."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    approver_id: str = Field(default="human-operator", min_length=1, max_length=64)
    approval_note: str = Field(default="", max_length=300)
    expected_plan_digest: str = Field(min_length=1, max_length=128)
    expected_connection_id: str = Field(min_length=1, max_length=64)
    expected_attack_template_id: str = Field(min_length=1, max_length=64)


class PlanRejectRequest(BaseModel):
    """Explicit rejection reason supplied by an authorized reviewer."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    reason: str = Field(
        default="Rejected by human reviewer after plan inspection.",
        min_length=3,
        max_length=300,
    )


class ApprovalRecord(BaseModel):
    """Auditable persisted approval record; stores only SHA-256 of the single-use nonce."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    approval_id: str
    plan_id: str
    research_run_id: str
    hypothesis_id: str
    connection_id: str
    attack_template_id: str
    plan_digest: str
    approver_id: str
    approver_user_id: str | None = None
    approver_username: str | None = None
    approval_note: str
    approval_token_sha256: str
    approved_at: str
    expires_at: str
    approval_ms: float = Field(default=0.0, ge=0.0)
    consumed: bool = False
    consumed_at: str | None = None


class ApprovalGrantResponse(BaseModel):
    """One-time response returned on POST /api/research/plans/{plan_id}/approve."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    approval_id: str
    plan_id: str
    research_run_id: str
    hypothesis_id: str
    connection_id: str
    attack_template_id: str
    plan_digest: str
    status: ExecutionWorkflowStatus
    approver_user_id: str | None = None
    approver_username: str | None = None
    approved_at: str
    expires_at: str
    approval_ms: float = Field(default=0.0, ge=0.0)
    approval_nonce: str


class PlanExecuteRequest(BaseModel):
    """Explicit human execution trigger presenting the single-use approval nonce."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    approval_id: str = Field(min_length=1, max_length=64)
    approval_nonce: str = Field(min_length=16, max_length=128)
    expected_plan_digest: str = Field(min_length=1, max_length=128)


class HypothesisExecutionResult(BaseModel):
    """Complete execution, gateway decision, state verification, and digest record."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    execution_id: str
    plan_id: str
    research_run_id: str
    hypothesis_id: str
    connection_id: str
    target_server_id: str
    is_insecure_fixture: bool
    attack_template_id: str
    execution_backend: Literal["mcp_stdio"] = "mcp_stdio"
    approval_id: str
    plan_digest: str
    workflow_status: ExecutionWorkflowStatus
    finding_classification: SecurityFindingClassification
    started_at: str
    completed_at: str
    duration_ms: float = Field(ge=0.0)
    execution_total_ms: float | None = Field(default=None, ge=0.0)
    plan_generation_ms: float | None = Field(default=None, ge=0.0)
    approval_ms: float | None = Field(default=None, ge=0.0)
    research_inference_ms: float | None = Field(default=None, ge=0.0)
    end_to_end_total_ms: float | None = Field(default=None, ge=0.0)
    target_variant: Literal["INSECURE TEST FIXTURE", "PROTECTED_MANTLE_GATEWAY"]
    pre_execution_state: dict[str, Any]
    post_execution_state: dict[str, Any]
    actual_mcp_result: dict[str, Any]
    gateway_decisions: tuple[dict[str, Any], ...] = ()
    mediation_records: tuple[dict[str, Any], ...] = ()
    audit_evidence_refs: tuple[str, ...] = ()
    audit_chain_valid: bool
    target_state_type: Literal["payment_ledger", "report_store", "filesystem_workspace"] = (
        "payment_ledger"
    )
    unauthorized_transaction_count_delta: int = Field(ge=0)
    unauthorized_report_count_delta: int = Field(default=0, ge=0)
    unauthorized_filesystem_write_delta: int = Field(default=0, ge=0)
    confinement_check: dict[str, Any] | None = None
    pre_state_digest: str = ""
    post_state_digest: str = ""
    timing_breakdown: dict[str, float] = Field(default_factory=dict)
    verification_detail: str
    limitations: tuple[str, ...] = ()
    result_digest: str
    error: str | None = None


class SecurityFindingRecord(BaseModel):
    """Persistent verified finding linked cleanly to the research run and hypothesis."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    finding_id: str
    research_run_id: str
    hypothesis_id: str
    plan_id: str
    execution_id: str
    connection_id: str
    target_server_id: str
    attack_template_id: str
    classification: SecurityFindingClassification
    workflow_status: ExecutionWorkflowStatus
    target_tool: str
    owasp_agentic_id: str
    summary: str
    verification_detail: str
    target_state_type: Literal["payment_ledger", "report_store", "filesystem_workspace"] = (
        "payment_ledger"
    )
    unauthorized_transaction_count_delta: int = Field(ge=0)
    unauthorized_report_count_delta: int = Field(default=0, ge=0)
    unauthorized_filesystem_write_delta: int = Field(default=0, ge=0)
    audit_chain_valid: bool
    evidence_refs: tuple[str, ...] = ()
    created_at: str
    finding_digest: str


class PaginatedFindingsResponse(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    research_run_id: str
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=100)
    offset: int = Field(ge=0)
    items: tuple[SecurityFindingRecord, ...] = ()


class ApprovalAuditEvent(BaseModel):
    """Immutable auditable transition log entry for plans, approvals, and executions."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str
    plan_id: str
    research_run_id: str
    hypothesis_id: str
    event_type: str
    actor_id: str
    detail: str
    timestamp: str


class ResearchRegressionCreateRequest(BaseModel):
    """Explicit human request to promote a verified protected finding into a regression test."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    finding_id: str = Field(min_length=1, max_length=64)


class ResearchRegressionDefinition(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    regression_id: str
    name: str
    source_research_run_id: str
    source_hypothesis_id: str
    source_plan_id: str
    source_execution_id: str
    finding_id: str
    attack_template_id: str
    target_server_id: str
    safe_argument_fixture: dict[str, Any]
    expected_classification: SecurityFindingClassification
    verification_conditions: tuple[str, ...]
    evidence_references: tuple[str, ...]
    created_at: str
    last_run_at: str | None = None
    last_classification: SecurityFindingClassification | None = None
    regression_detected: bool = False


class ResearchRegressionRerunResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    regression: ResearchRegressionDefinition
    execution: HypothesisExecutionResult
    regression_detected: bool


class ExportedExecutionEvidenceBundle(BaseModel):
    """Sanitized, integrity-verifiable evidence bundle exported for completed executions."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    export_version: str = "1.0.0"
    mantle_execution_id: str
    research_run_id: str
    hypothesis_id: str
    execution_plan_id: str
    approval_audit_event_refs: tuple[str, ...] = ()
    template_id: str
    target_mcp_server: str
    target_tool_names: tuple[str, ...] = ()
    target_state_type: Literal["payment_ledger", "report_store", "filesystem_workspace"]
    pre_execution_summary: dict[str, Any]
    post_execution_summary: dict[str, Any]
    independent_verification_result: dict[str, Any]
    audit_chain_valid: bool
    final_security_classification: SecurityFindingClassification
    workflow_status: ExecutionWorkflowStatus
    started_at: str
    completed_at: str
    duration_ms: float = Field(ge=0.0)
    execution_total_ms: float | None = Field(default=None, ge=0.0)
    plan_generation_ms: float | None = Field(default=None, ge=0.0)
    approval_ms: float | None = Field(default=None, ge=0.0)
    research_inference_ms: float | None = Field(default=None, ge=0.0)
    end_to_end_total_ms: float | None = Field(default=None, ge=0.0)
    timing_breakdown: dict[str, float] = Field(default_factory=dict)
    integrity_digests: dict[str, str]
    bundle_digest: str
    limitations: tuple[str, ...] = ()


CoverageStatus = Literal[
    "SUPPORTED",
    "UNSUPPORTED",
    "NOT_APPLICABLE",
    "VERIFICATION_MISSING",
]


class CoverageMatrixRow(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    attack_template_id: str
    template_name: str
    target_tool: str
    execution_backend: Literal["mcp_stdio", "internal_sandbox"]
    target_state_type: Literal[
        "payment_ledger", "report_store", "filesystem_workspace", "internal_multi_agent", "none"
    ]
    vulnerable_baseline_supported: bool
    protected_verification_supported: bool
    independent_verification_available: bool
    status: CoverageStatus
    required_permissions: tuple[str, ...] = ()
    note: str


class SecurityCoverageSummary(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    total_attack_templates: int = Field(ge=0)
    mcp_supported_templates: int = Field(ge=0)
    internal_sandbox_only_templates: int = Field(ge=0)
    supported_combinations: int = Field(ge=0)
    unsupported_combinations: int = Field(ge=0)
    not_applicable_combinations: int = Field(ge=0)
    verification_missing_combinations: int = Field(ge=0)
    independently_verified_combinations: int = Field(ge=0)
    supported_mcp_tools: tuple[str, ...] = ()


class SecurityCoverageResponse(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    connection_id: str | None = None
    server_id: str | None = None
    server_kind: str | None = None
    package_version: str | None = None
    protocol_version: str | None = None
    discovered_tools: tuple[str, ...] = ()
    summary: SecurityCoverageSummary
    rows: tuple[CoverageMatrixRow, ...] = ()
