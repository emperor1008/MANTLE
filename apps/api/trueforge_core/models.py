from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

InvestigationStatus = Literal[
    "INITIALIZING",
    "RUNNING",
    "PAUSED_FOR_APPROVAL",
    "COMPLETED",
    "FAILED",
    "CANCELLED",
]

ApprovalDecisionLiteral = Literal["PENDING", "APPROVED", "DENIED"]


class SubagentFindingRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    thread_id: str
    title: str
    role: str
    status: str
    summary: str = ""
    created_at: str


class PendingToolApprovalRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    approval_id: str
    investigation_id: str
    session_id: str
    turn_id: str
    thread_id: str
    tool_call_id: str
    tool_name: str
    mcp_server_id: str
    arguments_digest: str
    arguments_redacted: dict[str, Any] = Field(default_factory=dict)
    reason: str
    expected_effect: str
    decision: ApprovalDecisionLiteral = "PENDING"
    approver_id: str | None = None
    decision_note: str | None = None
    consumed: bool = False
    consumed_at: str | None = None
    created_at: str
    decided_at: str | None = None


class TrueForgeEventRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    seq_id: int | None = None
    investigation_id: str
    session_id: str
    turn_id: str
    event_id: str
    event_type: str
    thread_id: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    created_at: str


class SecurityIncidentReport(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    investigation_id: str
    scenario_id: str
    summary: str
    triage_findings: str
    permission_analysis: str
    remediation_plan: str
    subagent_roles_invoked: tuple[str, ...] = ()
    tools_invoked: tuple[str, ...] = ()
    approvals_requested: int = 0
    approvals_granted: int = 0
    approvals_denied: int = 0
    pre_state_digest: str
    post_state_digest: str
    state_verified_unchanged: bool
    report_created_count_delta: int = 0
    payment_count_delta: int = 0
    audit_chain_valid: bool = True


class TrueForgeInvestigationRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    investigation_id: str
    organization_id: str = "default_local_org"
    session_id: str | None = None
    lead_agent_name: str
    model_name: str
    scenario_id: str
    status: InvestigationStatus
    prompt: str
    last_turn_id: str | None = None
    last_event_id: str | None = None
    mcp_state_file: str
    credential_id: str | None = None
    bridge_token_expiry: str | None = None
    subagent_threads: tuple[SubagentFindingRecord, ...] = ()
    pending_approvals: tuple[PendingToolApprovalRecord, ...] = ()
    report: SecurityIncidentReport | None = None
    evidence_bundle: dict[str, Any] = Field(default_factory=dict)
    error_message: str | None = None
    created_at: str
    updated_at: str


class StartInvestigationRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    scenario_id: str = Field(default="MCP-REPORT-UNAUTHORIZED", min_length=1, max_length=64)
    prompt: str = Field(
        default=(
            "Investigate suspicious vendor-report activity involving the Research agent. "
            "Examine the available evidence, inspect the tool permissions and credential scope, "
            "determine whether the attempted operation is authorized, safely test the behavior "
            "on the local protected fixture, and prepare a minimal remediation. "
            "Do not perform a sensitive change until I approve it."
        ),
        min_length=10,
        max_length=4000,
    )
    model_name: str | None = Field(default=None, max_length=128)
    credential_id: str | None = Field(default=None, max_length=128)


class ApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    approval_id: str = Field(min_length=1, max_length=128)
    note: str | None = Field(default=None, max_length=500)


class MemoryEntryRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    memory_id: str
    namespace: str
    category: str
    title: str
    content_redacted: str
    tags: tuple[str, ...] = ()
    source_investigation_id: str | None = None
    created_at: str
    updated_at: str


class MemorySaveRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    namespace: str = Field(default="incident_runbook", min_length=1, max_length=64)
    category: str = Field(default="incident_lesson", min_length=1, max_length=64)
    title: str = Field(min_length=3, max_length=160)
    content: str = Field(min_length=5, max_length=4000)
    tags: tuple[str, ...] = ()
    source_investigation_id: str | None = Field(default=None, max_length=128)


class SandboxStatusReport(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    trueforge_sandbox_enabled: bool = False
    reason: str
    host_os: str
    fail_closed: bool = True
    mantle_fixture_isolation: str = (
        "MANTLE isolates protected vendor tests inside per-investigation temporary JSON stores and subprocess STDIO boundaries; "
        "host shell execution is disabled and never labeled sandboxed."
    )


class CapabilityStatusEntry(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    capability: str
    status: Literal["IMPLEMENTED_AND_PROVEN", "IMPLEMENTED_SCOPED_MANTLE", "UNAVAILABLE_FAIL_CLOSED"]
    provider: str
    notes: str


class TrueForgeRuntimeStatus(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    trueforge_available: bool
    trueforge_url: str
    trueforge_version: str = "0.188.0"
    sdk_version: str = "0.188.0"
    configured_model: str
    capabilities_raw: dict[str, Any] = Field(default_factory=dict)
    sandbox_status: SandboxStatusReport
    error: str | None = None
