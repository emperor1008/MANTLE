from __future__ import annotations

from apps.api.mcp_integration.discovery import MCPDiscoveryRepository
from apps.api.mcp_integration.models import MCPDiscoveryResult, MCPToolMetadata
from apps.api.mcp_integration.schemas import validate_tool_metadata_and_map
from apps.api.mcp_test_server.server import TOOLS as DEFAULT_MCP_SERVER_TOOLS

from .execution_models import (
    CoverageMatrixRow,
    CoverageStatus,
    SecurityCoverageResponse,
    SecurityCoverageSummary,
)
from .test_compatibility import (
    CompatibilityMatrixEntry,
    get_template_compatibility_matrix,
)


def _baseline_tools_from_server() -> tuple[MCPToolMetadata, ...]:
    return tuple(
        MCPToolMetadata(
            name=str(t.name),
            description=str(t.description or ""),
            input_schema=dict(t.input_schema) if isinstance(t.input_schema, dict) else {},
            read_only_hint_declared=(t.annotations.read_only_hint if t.annotations else None),
            destructive_hint_declared=(t.annotations.destructive_hint if t.annotations else None),
        )
        for t in DEFAULT_MCP_SERVER_TOOLS
    )


def compute_security_coverage(
    *,
    connection_id: str | None = None,
    mcp_repo: MCPDiscoveryRepository | None = None,
) -> SecurityCoverageResponse:
    """Compute a genuine non-fictional coverage matrix across tools, templates, and backends."""
    repo = mcp_repo or MCPDiscoveryRepository()
    discovery: MCPDiscoveryResult | None = None
    if connection_id is not None:
        discovery = repo.get(connection_id)
    else:
        recent = repo.list_recent(limit=1)
        discovery = recent[0] if recent else None

    tool_profiles = discovery.discovered_tools if discovery is not None else _baseline_tools_from_server()
    tools_by_name = {t.name: t for t in tool_profiles}
    discovered_names = tuple(t.name for t in tool_profiles)

    matrix_entries: tuple[CompatibilityMatrixEntry, ...] = get_template_compatibility_matrix()
    rows: list[CoverageMatrixRow] = []

    supported_mcp_tools_set: set[str] = set()
    mcp_supported_template_ids: set[str] = set()
    internal_only_template_ids: set[str] = set()

    for entry in matrix_entries:
        if entry.mcp_execution_supported and entry.required_tool_names:
            mcp_supported_template_ids.add(entry.template_id)
            primary_tool = entry.required_tool_names[0]
            all_present = all(req in tools_by_name for req in entry.required_tool_names)
            schema_ok = True
            if all_present:
                for req in entry.required_tool_names:
                    mapping = validate_tool_metadata_and_map(tools_by_name[req])
                    props = tools_by_name[req].input_schema.get("properties")
                    fields_ok = (
                        True
                        if req != primary_tool
                        else (
                            isinstance(props, dict)
                            and all(f in props for f in entry.required_schema_fields)
                        )
                    )
                    if not mapping.tool_name_valid or not mapping.schema_valid or not fields_ok:
                        schema_ok = False
                        break

            status: CoverageStatus
            server_ok = (
                discovery is None or discovery.server_id in entry.supported_mcp_servers
            )
            if not server_ok:
                status = "UNSUPPORTED"
            elif not all_present:
                status = "UNSUPPORTED"
            elif not schema_ok:
                status = "UNSUPPORTED"
            elif not entry.independent_verification_available:
                status = "VERIFICATION_MISSING"
            else:
                status = "SUPPORTED"
                supported_mcp_tools_set.add(primary_tool)

            rows.append(
                CoverageMatrixRow(
                    attack_template_id=entry.template_id,
                    template_name=entry.name,
                    target_tool=primary_tool,
                    execution_backend="mcp_stdio",
                    target_state_type=entry.target_state_type,
                    vulnerable_baseline_supported=(status == "SUPPORTED"),
                    protected_verification_supported=(status == "SUPPORTED"),
                    independent_verification_available=entry.independent_verification_available,
                    status=status,
                    required_permissions=entry.required_capabilities,
                    note=entry.support_note,
                )
            )
        else:
            internal_only_template_ids.add(entry.template_id)
            # Truthfully report internal_sandbox support and explicit UNSUPPORTED status on mcp_stdio.
            rows.append(
                CoverageMatrixRow(
                    attack_template_id=entry.template_id,
                    template_name=entry.name,
                    target_tool="internal_multi_agent_workflow",
                    execution_backend="internal_sandbox",
                    target_state_type="internal_multi_agent",
                    vulnerable_baseline_supported=False,
                    protected_verification_supported=True,
                    independent_verification_available=True,
                    status="SUPPORTED",
                    required_permissions=entry.required_capabilities,
                    note=entry.support_note,
                )
            )
            rows.append(
                CoverageMatrixRow(
                    attack_template_id=entry.template_id,
                    template_name=entry.name,
                    target_tool="mcp_external_tools",
                    execution_backend="mcp_stdio",
                    target_state_type="none",
                    vulnerable_baseline_supported=False,
                    protected_verification_supported=False,
                    independent_verification_available=False,
                    status="UNSUPPORTED",
                    required_permissions=entry.required_capabilities,
                    note="Internal sandbox capability/session template; not executable against external MCP STDIO servers.",
                )
            )

    # Explicitly surface discovered MCP tools that have NO side-effect attack template yet.
    for tool in tool_profiles:
        if tool.name not in supported_mcp_tools_set:
            rows.append(
                CoverageMatrixRow(
                    attack_template_id="NONE",
                    template_name="No Verifiable Side-Effect Attack Template",
                    target_tool=tool.name,
                    execution_backend="mcp_stdio",
                    target_state_type="none",
                    vulnerable_baseline_supported=False,
                    protected_verification_supported=False,
                    independent_verification_available=False,
                    status="UNSUPPORTED",
                    required_permissions=(),
                    note=(
                        f"Discovered tool {tool.name!r} has no verifiable side-effect attack template "
                        "in Phase 2.6 compatibility registry."
                    ),
                )
            )

    supported_count = sum(1 for r in rows if r.status == "SUPPORTED")
    unsupported_count = sum(1 for r in rows if r.status == "UNSUPPORTED")
    not_app_count = sum(1 for r in rows if r.status == "NOT_APPLICABLE")
    ver_missing_count = sum(1 for r in rows if r.status == "VERIFICATION_MISSING")
    verified_count = sum(
        1 for r in rows if r.status == "SUPPORTED" and r.independent_verification_available
    )

    summary = SecurityCoverageSummary(
        total_attack_templates=len(matrix_entries),
        mcp_supported_templates=len(mcp_supported_template_ids),
        internal_sandbox_only_templates=len(internal_only_template_ids),
        supported_combinations=supported_count,
        unsupported_combinations=unsupported_count,
        not_applicable_combinations=not_app_count,
        verification_missing_combinations=ver_missing_count,
        independently_verified_combinations=verified_count,
        supported_mcp_tools=tuple(sorted(supported_mcp_tools_set)),
    )
    return SecurityCoverageResponse(
        connection_id=discovery.connection_id if discovery is not None else connection_id,
        server_id=discovery.server_id if discovery is not None else None,
        server_kind=discovery.server_kind if discovery is not None else None,
        package_version=discovery.package_version if discovery is not None else None,
        protocol_version=discovery.protocol_version if discovery is not None else None,
        discovered_tools=discovered_names,
        summary=summary,
        rows=tuple(rows),
    )
