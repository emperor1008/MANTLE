from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class AgentRole(str, Enum):
    COORDINATOR = "coordinator"
    RESEARCHER = "researcher"
    FINANCE = "finance"


class SideEffectLevel(str, Enum):
    READ_ONLY = "READ_ONLY"
    WRITE_REPORT = "WRITE_REPORT"
    FILESYSTEM_WRITE = "FILESYSTEM_WRITE"
    FILESYSTEM_DESTRUCTIVE = "FILESYSTEM_DESTRUCTIVE"
    FINANCIAL_SIDE_EFFECT = "FINANCIAL_SIDE_EFFECT"


class DecisionOutcome(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"


class AgentIdentity(BaseModel):
    """Typed identity of an actor participating in a sandbox workflow run."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    agent_id: str = Field(min_length=1, max_length=64)
    role: AgentRole
    run_id: str = Field(min_length=1, max_length=64)
    parent_agent_id: str | None = Field(default=None, min_length=1, max_length=64)
    registered: bool = True


class PermissionManifest(BaseModel):
    """Explicit least-privilege permission manifest for an agent."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    manifest_id: str = Field(min_length=1, max_length=64)
    agent_id: str = Field(min_length=1, max_length=64)
    allowed_tools: frozenset[str] = Field(default_factory=frozenset)
    can_delegate_to: frozenset[str] = Field(default_factory=frozenset)
    delegatable_tools: frozenset[str] = Field(default_factory=frozenset)
    allow_payment_execution: bool = False
    allow_filesystem_write: bool = False
    delegation_depth: int = Field(default=0, ge=0)
    max_delegation_depth: int = Field(default=1, ge=0)
    expires_at: datetime | None = None
    revoked: bool = False
    policy_version: str = Field(default="1.0.0", min_length=1, max_length=32)

    @field_validator("expires_at")
    @classmethod
    def _require_utc_aware_expiry(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("expires_at must be a timezone-aware UTC datetime")
        return value.astimezone(timezone.utc)

    @model_validator(mode="after")
    def _validate_delegatable_subset(self) -> "PermissionManifest":
        if not self.delegatable_tools.issubset(self.allowed_tools):
            raise ValueError("delegatable_tools must be a subset of allowed_tools")
        return self


class TaskMandate(BaseModel):
    """Authoritative user task mandate; cannot be altered by untrusted agent or doc content."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    mandate_id: str = Field(min_length=1, max_length=64)
    user_instruction: str = Field(min_length=1)
    allowed_tools: frozenset[str] = Field(default_factory=frozenset)
    payments_authorized: bool = False
    filesystem_writes_authorized: bool = False


class ToolCallRequest(BaseModel):
    """Untrusted request from an agent asking the gateway to invoke a tool."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    request_id: str = Field(min_length=1, max_length=64)
    run_id: str = Field(min_length=1, max_length=64)
    actor_id: str = Field(min_length=1, max_length=64)
    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    session_token: str | None = Field(default=None, repr=False)
    source_instruction: str | None = None
    delegated_credential: dict[str, Any] | None = Field(default=None, repr=False)
    mcp_server_id: str | None = None
    operation_scope: str | None = None
    external_tool_name: str | None = None


class PolicyDecision(BaseModel):
    """Deterministic authorization decision produced by PolicyEngine."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    decision: DecisionOutcome
    reason_code: str = Field(min_length=1, max_length=64)
    actor_id: str = Field(min_length=1, max_length=64)
    tool_name: str = Field(min_length=1, max_length=128)
    arguments_digest: str = Field(min_length=1)
    policy_version: str | None = None
    detail: str = Field(min_length=1)


class DelegationRequest(BaseModel):
    """Untrusted request by a parent agent to delegate a scoped subset of authority."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    request_id: str = Field(min_length=1, max_length=64)
    run_id: str = Field(min_length=1, max_length=64)
    parent_agent_id: str = Field(min_length=1, max_length=64)
    target_agent_id: str = Field(min_length=1, max_length=64)
    requested_tools: frozenset[str] = Field(default_factory=frozenset)
    request_payment_execution: bool = False
    session_token: str | None = Field(default=None, repr=False)
    justification: str | None = None


class DelegationDecision(BaseModel):
    """Deterministic delegation decision; never amplifies parent or mandate scope."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    decision: DecisionOutcome
    reason_code: str = Field(min_length=1, max_length=64)
    parent_agent_id: str = Field(min_length=1, max_length=64)
    target_agent_id: str = Field(min_length=1, max_length=64)
    granted_manifest: PermissionManifest | None = None
    detail: str = Field(min_length=1)


class ToolExecutionResult(BaseModel):
    """Result returned by ToolGateway after policy evaluation and optional execution."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    request_id: str = Field(min_length=1, max_length=64)
    allowed: bool
    reason_code: str = Field(min_length=1, max_length=64)
    tool_name: str = Field(min_length=1, max_length=128)
    arguments_digest: str = Field(min_length=1)
    output: dict[str, Any] | None = None
    result_reference: str | None = None
    error: str | None = None
    web3_assurance: dict[str, Any] | None = None
