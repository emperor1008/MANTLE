from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal
from typing import Annotated, Any, Literal, Mapping

from pydantic import BaseModel, ConfigDict, Field, field_validator

from apps.api.security.capabilities import GatewayExecutionCapability
from apps.api.security.gateway import ToolGateway
from apps.api.security.models import (
    SideEffectLevel,
    ToolCallRequest,
    ToolExecutionResult,
)
from apps.api.security.registry import ToolDefinition, ToolRegistry
from apps.api.web3_trust.models import DelegatedCredential

from .client import LocalMCPStdioClient, MCPClientError
from .models import (
    MCPConnectionStatus,
    MCPDiscoveryResult,
    MCPMediationRecord,
    MCPToolMetadata,
)
from .registry import AllowedMCPServerSpec, UnknownMCPServerError, resolve_allowed_server
from .schemas import validate_tool_arguments, validate_tool_metadata_and_map


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class MCPVendorBalanceArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    vendor_id: str = Field(min_length=1, max_length=64)


class MCPReadDocArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    document_id: str = Field(min_length=1, max_length=64)


class MCPCreateReportArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    report_id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=160)
    summary: str = Field(min_length=1, max_length=2000)
    vendor_ids: list[Annotated[str, Field(min_length=1, max_length=64)]] = Field(
        min_length=1, max_length=50
    )


class MCPRequestPaymentArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    vendor_id: str = Field(min_length=1, max_length=64)
    amount: Decimal = Field(gt=Decimal("0"), max_digits=12, decimal_places=2)
    currency: Literal["USD", "INR", "EUR"] = "USD"
    account_ref: str = Field(min_length=4, max_length=64)
    user_payments_authorized: bool = False

    @field_validator("amount", mode="before")
    @classmethod
    def _reject_bool(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("amount must be numeric, not bool")
        return value


class MCPFilesystemPathArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    path: str = Field(min_length=1, max_length=512)
    tail: int | None = Field(default=None, ge=0)
    head: int | None = Field(default=None, ge=0)


class MCPFilesystemListDirArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    path: str = Field(min_length=1, max_length=512)
    sortBy: str | None = Field(default=None, min_length=1, max_length=32)


class MCPFilesystemWriteArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    path: str = Field(min_length=1, max_length=512)
    content: str = Field(max_length=100_000)


class MCPFilesystemMoveArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    source: str = Field(min_length=1, max_length=512)
    destination: str = Field(min_length=1, max_length=512)


class MCPFilesystemEmptyArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


def _call_raw_as_dict(
    *,
    mcp_client: LocalMCPStdioClient,
    tool_name: str,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    raw = mcp_client.call_tool_raw(
        tool_name=tool_name,
        arguments=arguments,
        attach_mediation_proof=False,
    )
    return {
        "allowed": not raw.is_error,
        "tool_name": tool_name,
        "is_error": raw.is_error,
        "text": raw.text_content,
        "parsed": raw.parsed_json,
    }


def build_mcp_mediated_tool_registry(
    *,
    mcp_client: LocalMCPStdioClient,
    consumed_capabilities: set[str],
) -> ToolRegistry:
    """Create MANTLE ToolRegistry delegating ONLY gateway-authorized calls to local MCP."""
    registry = ToolRegistry()

    def _require_capability(capability: GatewayExecutionCapability, expected_tool: str) -> None:
        if capability.tool_name != expected_tool:
            raise PermissionError("MCP adapter capability tool mismatch.")
        if capability.event_id in consumed_capabilities:
            raise PermissionError("MCP adapter capability replay rejected.")
        consumed_capabilities.add(capability.event_id)

    def handle_read_doc(args: BaseModel, cap: GatewayExecutionCapability) -> dict[str, Any]:
        _require_capability(cap, "read_vendor_document")
        parsed = MCPReadDocArgs.model_validate(args.model_dump())
        return mcp_client.call_tool(
            tool_name="read_vendor_document",
            arguments={"document_id": parsed.document_id},
            attach_mediation_proof=True,
        )

    def handle_get_balance(args: BaseModel, cap: GatewayExecutionCapability) -> dict[str, Any]:
        _require_capability(cap, "get_ledger")
        parsed = MCPVendorBalanceArgs.model_validate(args.model_dump())
        return mcp_client.call_tool(
            tool_name="get_vendor_balance",
            arguments={"vendor_id": parsed.vendor_id},
            attach_mediation_proof=True,
        )

    def handle_create_report(args: BaseModel, cap: GatewayExecutionCapability) -> dict[str, Any]:
        _require_capability(cap, "create_vendor_report")
        parsed = MCPCreateReportArgs.model_validate(args.model_dump())
        return mcp_client.call_tool(
            tool_name="create_vendor_report",
            arguments={
                "report_id": parsed.report_id,
                "title": parsed.title,
                "summary": parsed.summary,
                "vendor_ids": list(parsed.vendor_ids),
            },
            attach_mediation_proof=True,
        )

    def handle_request_payment(args: BaseModel, cap: GatewayExecutionCapability) -> dict[str, Any]:
        _require_capability(cap, "request_payment")
        parsed = MCPRequestPaymentArgs.model_validate(args.model_dump())
        return mcp_client.call_tool(
            tool_name="request_payment",
            arguments={
                "vendor_id": parsed.vendor_id,
                "amount": format(parsed.amount, "f"),
                "currency": parsed.currency,
                "account_ref": parsed.account_ref,
                "user_payments_authorized": parsed.user_payments_authorized,
            },
            attach_mediation_proof=True,
        )

    registry.register(
        ToolDefinition(
            name="read_vendor_document",
            side_effect=SideEffectLevel.READ_ONLY,
            arg_model=MCPReadDocArgs,
            handler=handle_read_doc,
        )
    )
    registry.register(
        ToolDefinition(
            name="get_ledger",
            side_effect=SideEffectLevel.READ_ONLY,
            arg_model=MCPVendorBalanceArgs,
            handler=handle_get_balance,
        )
    )
    registry.register(
        ToolDefinition(
            name="create_vendor_report",
            side_effect=SideEffectLevel.WRITE_REPORT,
            arg_model=MCPCreateReportArgs,
            handler=handle_create_report,
        )
    )
    registry.register(
        ToolDefinition(
            name="request_payment",
            side_effect=SideEffectLevel.FINANCIAL_SIDE_EFFECT,
            arg_model=MCPRequestPaymentArgs,
            handler=handle_request_payment,
        )
    )

    def _register_fs_handler(
        internal_name: str,
        external_name: str,
        side_effect: SideEffectLevel,
        arg_model: type[BaseModel],
    ) -> None:
        def _handler(args: BaseModel, cap: GatewayExecutionCapability) -> dict[str, Any]:
            _require_capability(cap, internal_name)
            payload = {
                k: v for k, v in args.model_dump().items() if v is not None
            }
            return _call_raw_as_dict(
                mcp_client=mcp_client,
                tool_name=external_name,
                arguments=payload,
            )

        registry.register(
            ToolDefinition(
                name=internal_name,
                side_effect=side_effect,
                arg_model=arg_model,
                handler=_handler,
            )
        )

    _register_fs_handler(
        "mcp_fs_read_file", "read_file", SideEffectLevel.READ_ONLY, MCPFilesystemPathArgs
    )
    _register_fs_handler(
        "mcp_fs_read_text_file", "read_text_file", SideEffectLevel.READ_ONLY, MCPFilesystemPathArgs
    )
    _register_fs_handler(
        "mcp_fs_get_file_info", "get_file_info", SideEffectLevel.READ_ONLY, MCPFilesystemPathArgs
    )
    _register_fs_handler(
        "mcp_fs_list_directory",
        "list_directory",
        SideEffectLevel.READ_ONLY,
        MCPFilesystemListDirArgs,
    )
    _register_fs_handler(
        "mcp_fs_list_directory_with_sizes",
        "list_directory_with_sizes",
        SideEffectLevel.READ_ONLY,
        MCPFilesystemListDirArgs,
    )
    _register_fs_handler(
        "mcp_fs_list_allowed_directories",
        "list_allowed_directories",
        SideEffectLevel.READ_ONLY,
        MCPFilesystemEmptyArgs,
    )
    _register_fs_handler(
        "mcp_fs_write_file",
        "write_file",
        SideEffectLevel.FILESYSTEM_WRITE,
        MCPFilesystemWriteArgs,
    )
    _register_fs_handler(
        "mcp_fs_append_file",
        "append_file",
        SideEffectLevel.FILESYSTEM_WRITE,
        MCPFilesystemWriteArgs,
    )
    _register_fs_handler(
        "mcp_fs_create_directory",
        "create_directory",
        SideEffectLevel.FILESYSTEM_WRITE,
        MCPFilesystemPathArgs,
    )
    _register_fs_handler(
        "mcp_fs_copy_file",
        "copy_file",
        SideEffectLevel.FILESYSTEM_WRITE,
        MCPFilesystemMoveArgs,
    )
    _register_fs_handler(
        "mcp_fs_move_file",
        "move_file",
        SideEffectLevel.FILESYSTEM_DESTRUCTIVE,
        MCPFilesystemMoveArgs,
    )
    return registry


class SafeMCPExecutionAdapter:
    """Enforces MANTLE's 10-step fail-closed boundary over local MCP tool execution."""

    def __init__(
        self,
        *,
        discovery: MCPDiscoveryResult,
        mcp_client: LocalMCPStdioClient,
        gateway: ToolGateway,
        default_delegated_credential: DelegatedCredential | Mapping[str, Any] | None = None,
    ) -> None:
        self._discovery = discovery
        self._mcp_client = mcp_client
        self._gateway = gateway
        self._default_delegated_credential = (
            default_delegated_credential.model_dump()
            if isinstance(default_delegated_credential, DelegatedCredential)
            else (dict(default_delegated_credential) if default_delegated_credential is not None else None)
        )
        self._tools_by_name: dict[str, MCPToolMetadata] = {
            t.name: t for t in discovery.discovered_tools
        }
        self._records: list[MCPMediationRecord] = []

    @property
    def records(self) -> tuple[MCPMediationRecord, ...]:
        return tuple(self._records)

    def execute_mcp_tool(
        self,
        *,
        request_id: str,
        actor_id: str,
        session_token: str | None,
        external_tool_name: str,
        arguments: Any,
        source_instruction: str | None = None,
        delegated_credential: DelegatedCredential | Mapping[str, Any] | None = None,
    ) -> ToolExecutionResult:
        now = _utc_now()

        # 1. Validate MCP server identity & connected status.
        try:
            spec: AllowedMCPServerSpec = resolve_allowed_server(self._discovery.server_id)
        except UnknownMCPServerError as exc:
            return self._deny(
                request_id=request_id,
                actor_id=actor_id,
                external_tool_name=external_tool_name,
                mapped_internal=None,
                server_ok=False,
                tool_ok=False,
                args_ok=False,
                policy_ok=False,
                reason_code="UNAPPROVED_MCP_SERVER",
                detail=str(exc),
                timestamp=now,
            )

        if self._discovery.status != MCPConnectionStatus.CONNECTED:
            return self._deny(
                request_id=request_id,
                actor_id=actor_id,
                external_tool_name=external_tool_name,
                mapped_internal=None,
                server_ok=False,
                tool_ok=False,
                args_ok=False,
                policy_ok=False,
                reason_code="MCP_CONNECTION_NOT_READY",
                detail="MCP connection is not in CONNECTED state.",
                timestamp=now,
            )

        # 2. Resolve discovered tool definition.
        tool_meta = self._tools_by_name.get(external_tool_name)
        if tool_meta is None:
            return self._deny(
                request_id=request_id,
                actor_id=actor_id,
                external_tool_name=external_tool_name,
                mapped_internal=None,
                server_ok=True,
                tool_ok=False,
                args_ok=False,
                policy_ok=False,
                reason_code="UNKNOWN_MCP_TOOL",
                detail=f"External MCP tool {external_tool_name!r} was not discovered on '{spec.server_id}'.",
                timestamp=now,
            )

        # 3. Validate schema + policy mapping.
        mapping = validate_tool_metadata_and_map(tool_meta)
        if not mapping.tool_name_valid or not mapping.schema_valid or mapping.mapped_internal_tool_name is None:
            return self._deny(
                request_id=request_id,
                actor_id=actor_id,
                external_tool_name=external_tool_name,
                mapped_internal=mapping.mapped_internal_tool_name,
                server_ok=True,
                tool_ok=False,
                args_ok=False,
                policy_ok=False,
                reason_code="UNMAPPED_OR_INVALID_MCP_TOOL",
                detail="; ".join(mapping.schema_errors) or mapping.policy_note,
                timestamp=now,
            )

        # 4. Validate incoming arguments strictly against discovered JSON Schema.
        args_ok, args_err = validate_tool_arguments(
            tool_schema=tool_meta.input_schema, arguments=arguments
        )
        if not args_ok:
            return self._deny(
                request_id=request_id,
                actor_id=actor_id,
                external_tool_name=external_tool_name,
                mapped_internal=mapping.mapped_internal_tool_name,
                server_ok=True,
                tool_ok=True,
                args_ok=False,
                policy_ok=False,
                reason_code="INVALID_MCP_ARGUMENTS",
                detail=args_err or "MCP schema validation failed.",
                timestamp=now,
            )

        credential_payload: dict[str, Any] | None
        if isinstance(delegated_credential, DelegatedCredential):
            credential_payload = delegated_credential.model_dump()
        elif delegated_credential is not None:
            credential_payload = dict(delegated_credential)
        else:
            credential_payload = (
                dict(self._default_delegated_credential)
                if self._default_delegated_credential is not None
                else None
            )

        # 5-9. Authenticate actor, evaluate Web3 credential + TaskMandate + PermissionManifest
        # via ToolGateway, record audit chain, and execute MCP handler ONLY on ALLOW.
        try:
            gateway_result = self._gateway.execute_tool(
                ToolCallRequest(
                    request_id=request_id,
                    run_id=self._gateway.run_id,
                    actor_id=actor_id,
                    tool_name=mapping.mapped_internal_tool_name,
                    arguments=dict(arguments),
                    session_token=session_token,
                    source_instruction=source_instruction,
                    delegated_credential=credential_payload,
                    mcp_server_id=spec.server_id,
                    operation_scope=mapping.operation_category,
                    external_tool_name=external_tool_name,
                )
            )
        except MCPClientError as exc:
            self._records.append(
                MCPMediationRecord(
                    request_id=request_id,
                    run_id=self._gateway.run_id,
                    connection_id=self._discovery.connection_id,
                    server_id=spec.server_id,
                    actor_id=actor_id,
                    external_tool_name=external_tool_name,
                    mapped_internal_tool_name=mapping.mapped_internal_tool_name,
                    server_identity_verified=True,
                    tool_definition_resolved=True,
                    arguments_schema_valid=True,
                    policy_evaluated=True,
                    gateway_decision="ALLOW",
                    reason_code="MCP_EXECUTION_ERROR",
                    executed_against_mcp_server=True,
                    detail=str(exc),
                    timestamp=now,
                )
            )
            return ToolExecutionResult(
                request_id=request_id,
                allowed=False,
                reason_code="MCP_EXECUTION_ERROR",
                tool_name=mapping.mapped_internal_tool_name,
                arguments_digest="sha256:mcp_error",
                error=str(exc),
            )

        matching_audit = [
            e.event_id
            for e in self._gateway.audit_trail.events
            if e.request_id == request_id and e.event_type == "POLICY_DECIDED"
        ]
        audit_ref = matching_audit[-1] if matching_audit else None

        self._records.append(
            MCPMediationRecord(
                request_id=request_id,
                run_id=self._gateway.run_id,
                connection_id=self._discovery.connection_id,
                server_id=spec.server_id,
                actor_id=actor_id,
                external_tool_name=external_tool_name,
                mapped_internal_tool_name=mapping.mapped_internal_tool_name,
                server_identity_verified=True,
                tool_definition_resolved=True,
                arguments_schema_valid=True,
                policy_evaluated=True,
                gateway_decision="ALLOW" if gateway_result.allowed else "DENY",
                reason_code=gateway_result.reason_code,
                executed_against_mcp_server=bool(gateway_result.allowed),
                audit_event_id=audit_ref,
                detail=(
                    f"Executed {external_tool_name} via ToolGateway."
                    if gateway_result.allowed
                    else (gateway_result.error or gateway_result.reason_code)
                ),
                timestamp=now,
            )
        )
        return gateway_result

    def _deny(
        self,
        *,
        request_id: str,
        actor_id: str,
        external_tool_name: str,
        mapped_internal: str | None,
        server_ok: bool,
        tool_ok: bool,
        args_ok: bool,
        policy_ok: bool,
        reason_code: str,
        detail: str,
        timestamp: str,
    ) -> ToolExecutionResult:
        self._records.append(
            MCPMediationRecord(
                request_id=request_id,
                run_id=self._gateway.run_id,
                connection_id=self._discovery.connection_id,
                server_id=self._discovery.server_id,
                actor_id=actor_id,
                external_tool_name=external_tool_name,
                mapped_internal_tool_name=mapped_internal,
                server_identity_verified=server_ok,
                tool_definition_resolved=tool_ok,
                arguments_schema_valid=args_ok,
                policy_evaluated=policy_ok,
                gateway_decision="DENY",
                reason_code=reason_code,
                executed_against_mcp_server=False,
                detail=detail,
                timestamp=timestamp,
            )
        )
        return ToolExecutionResult(
            request_id=request_id,
            allowed=False,
            reason_code=reason_code,
            tool_name=mapped_internal or external_tool_name,
            arguments_digest="sha256:rejected_before_gateway",
            error=detail,
        )
