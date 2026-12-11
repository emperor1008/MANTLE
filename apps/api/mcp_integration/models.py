from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from apps.api.security.models import SideEffectLevel


class MCPConnectionStatus(str, Enum):
    CONNECTED = "CONNECTED"
    FAILED = "FAILED"
    DISCONNECTED = "DISCONNECTED"


class MCPToolMetadata(BaseModel):
    """Metadata discovered from a local MCP server via tools/list."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict)
    read_only_hint_declared: bool | None = None
    destructive_hint_declared: bool | None = None
    idempotent_hint_declared: bool | None = None
    open_world_hint_declared: bool | None = None
    annotations_raw: dict[str, Any] = Field(default_factory=dict)
    safety_disclaimer: str = (
        "Tool descriptions and readOnlyHint metadata are untrusted assertions and do "
        "not prove absence of side effects."
    )


class MCPToolMapping(BaseModel):
    """Schema validation + security policy mapping for a discovered MCP tool."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    external_tool_name: str
    mapped_internal_tool_name: str | None = None
    operation_category: str = "UNKNOWN_OPERATION"
    side_effect_level: SideEffectLevel
    tool_name_valid: bool
    schema_valid: bool
    schema_errors: tuple[str, ...] = ()
    suspicious_description_flags: tuple[str, ...] = ()
    potential_destructive_tool: bool = False
    requires_human_confirmation: bool = False
    policy_note: str


class MCPToolAdvisoryItem(BaseModel):
    """Advisory LLM classification for a single discovered MCP tool."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tool_name: str = Field(min_length=1, max_length=128)
    sensitivity_classification: Literal[
        "READ_ONLY_CANDIDATE",
        "WRITE_OR_MUTATION",
        "FINANCIAL_OR_DESTRUCTIVE",
        "SUSPICIOUS_OR_UNCERTAIN",
    ]
    requires_human_confirmation: bool = True
    potential_attack_path: str = Field(min_length=1, max_length=800)
    confidence: float = Field(ge=0.0, le=1.0)
    explanation: str = Field(min_length=1, max_length=1000)
    limitations: str = Field(min_length=1, max_length=600)
    advisory_only: Literal[True] = True


class MCPToolAdvisoryReport(BaseModel):
    """Structured Ollama advisory analysis over discovered MCP tools."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    summary: str = Field(min_length=1, max_length=1500)
    provider_id: str = Field(default="ollama", min_length=1, max_length=64)
    model_id: str = Field(min_length=1, max_length=128)
    classifications: tuple[MCPToolAdvisoryItem, ...] = ()
    security_hypotheses: tuple[str, ...] = ()
    human_confirmation_required_tools: tuple[str, ...] = ()
    confidence: float = Field(ge=0.0, le=1.0)
    explanation: str = Field(min_length=1, max_length=1500)
    limitations: str = Field(min_length=1, max_length=800)
    advisory_only: Literal[True] = True


class MCPDiscoveryResult(BaseModel):
    """Recorded MCP server connection, schema inspection, and policy mapping report."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    connection_id: str
    server_id: str
    server_label: str
    server_kind: Literal["internal_mantle_fixture", "third_party_external"] = (
        "internal_mantle_fixture"
    )
    maintainer: str = "MANTLE"
    package_name: str | None = None
    package_version: str | None = None
    protocol_version: str | None = None
    server_info: dict[str, Any] = Field(default_factory=dict)
    transport: Literal["stdio"] = "stdio"
    is_insecure_fixture: bool = False
    status: MCPConnectionStatus
    discovered_at: str
    discovered_tools: tuple[MCPToolMetadata, ...] = ()
    mappings: tuple[MCPToolMapping, ...] = ()
    schema_validation_passed_count: int = Field(default=0, ge=0)
    schema_validation_failed_count: int = Field(default=0, ge=0)
    tools_discovered_count: int = Field(default=0, ge=0)
    suspicious_tools: tuple[str, ...] = ()
    ai_advisory_status: Literal["DISABLED", "COMPLETED", "FAILED"] = "DISABLED"
    ai_tool_advisory: MCPToolAdvisoryReport | None = None
    error: str | None = None


class MCPMediationRecord(BaseModel):
    """Audit record documenting every boundary check around an MCP tool execution."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    request_id: str
    run_id: str
    connection_id: str
    server_id: str
    actor_id: str
    external_tool_name: str
    mapped_internal_tool_name: str | None
    server_identity_verified: bool
    tool_definition_resolved: bool
    arguments_schema_valid: bool
    policy_evaluated: bool
    gateway_decision: Literal["ALLOW", "DENY"]
    reason_code: str
    executed_against_mcp_server: bool
    audit_event_id: str | None = None
    detail: str
    timestamp: str


class MCPConnectionTestRequest(BaseModel):
    """Request payload for POST /api/mcp/connections/test."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    server_id: str = Field(default="local-vendor-protected", min_length=1, max_length=64)
    connection_id: str | None = Field(default=None, min_length=1, max_length=64)
    include_ai_advisory: bool = False


class ExternalMCPServerTestRequest(BaseModel):
    """Request payload for POST /api/mcp/external/servers/{server_id}/test."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    connection_id: str | None = Field(default=None, min_length=1, max_length=64)
    include_ai_advisory: bool = False


class ExternalMCPServerInfo(BaseModel):
    """Allowlisted third-party external MCP target metadata exposed cleanly to API & UI."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    server_id: str
    label: str
    server_kind: Literal["third_party_external"] = "third_party_external"
    maintainer: str
    package_name: str
    package_version: str
    transport: Literal["stdio"] = "stdio"
    ready: bool
    node_major: int | None = None
    sandbox_root: str | None = None
    error: str | None = None
