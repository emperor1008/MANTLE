from __future__ import annotations

import json
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from apps.api import db

from .discovery import MCPDiscoveryInspector, MCPDiscoveryRepository
from .models import MCPConnectionStatus, MCPDiscoveryResult, MCPToolMapping, MCPToolMetadata
from .registry import (
    BUILTIN_MCP_SERVERS,
    UnknownMCPServerError,
    UnsafeMCPServerRuntimeError,
    get_all_allowed_servers,
    resolve_allowed_server,
)
from .schemas import validate_tool_metadata_and_map
from .target_config import (
    DEFAULT_TARGET_MANIFEST_PATH,
    TargetConfigurationError,
    TargetValidationResult,
    TrustedTargetManifest,
    load_target_manifest,
    validate_registered_target,
)

CompatibilityClassification = Literal[
    "DISCOVERED",
    "SUPPORTED_FOR_TESTING",
    "UNSUPPORTED",
    "VERIFICATION_MISSING",
    "TARGET_UNAVAILABLE",
    "CONFIGURATION_INVALID",
]


class TargetTemplateMappingSummary(BaseModel):
    """Per-template honest testability classification for a registered target."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    template_id: str
    template_name: str
    target_tool: str
    target_state_type: str
    status: CompatibilityClassification
    independent_verification_available: bool
    note: str


class RegisteredMCPTargetSummary(BaseModel):
    """Safe, secret-free summary combining built-ins, manifest entries, validations, and discovery."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    target_id: str
    display_name: str
    server_kind: Literal["mantle_test_fixture", "third_party_external"]
    package_name: str | None = None
    package_version: str | None = None
    runtime_type: Literal["python_module", "node_package"]
    transport: Literal["stdio"] = "stdio"
    registration_status: Literal[
        "BUILT_IN",
        "REGISTERED_ENABLED",
        "DISABLED",
        "CONFIGURATION_INVALID",
    ]
    administrator_enabled: bool
    configuration_version: str = "1.0.0"
    allowed_tool_categories: tuple[str, ...] = ()
    approved_workspace_scope: str | None = None
    last_validation_time: str | None = None
    validation_status: Literal[
        "VALIDATED",
        "DISABLED",
        "CONFIGURATION_INVALID",
        "TARGET_UNAVAILABLE",
        "BUILT_IN_READY",
    ]
    validation_errors: tuple[str, ...] = ()
    last_discovery_time: str | None = None
    last_connection_id: str | None = None
    protocol_version: str | None = None
    tool_count: int = Field(default=0, ge=0)
    supported_template_count: int = Field(default=0, ge=0)
    health_status: Literal[
        "HEALTHY",
        "UNINSPECTED",
        "UNAVAILABLE",
        "DISABLED",
        "CONFIGURATION_INVALID",
    ]
    compatibility_status: CompatibilityClassification
    compatibility_items: tuple[TargetTemplateMappingSummary, ...] = ()
    discovered_tools: tuple[MCPToolMetadata, ...] = ()
    tool_mappings: tuple[MCPToolMapping, ...] = ()


class TargetValidationEventRecord(BaseModel):
    """Persisted validation audit record for administrator target verification."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str
    target_id: str
    valid: bool
    status: str
    installed_version: str | None = None
    integrity_matched: bool = False
    node_version: str | None = None
    errors: tuple[str, ...] = ()
    validated_at: str


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class TargetValidationRepository:
    """Thread-safe repository storing non-secret target validation events in SQLite."""

    _lock = threading.Lock()

    @staticmethod
    def ensure_table() -> None:
        with TargetValidationRepository._lock:
            with db.db_session() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS target_validation_events (
                        event_id TEXT PRIMARY KEY,
                        target_id TEXT NOT NULL,
                        valid INTEGER NOT NULL,
                        status TEXT NOT NULL,
                        installed_version TEXT,
                        integrity_matched INTEGER NOT NULL DEFAULT 0,
                        node_version TEXT,
                        errors_json TEXT NOT NULL,
                        validated_at TEXT NOT NULL
                    )
                    """
                )
                conn.commit()

    def save_validation(self, res: TargetValidationResult) -> TargetValidationEventRecord:
        self.ensure_table()
        rec = TargetValidationEventRecord(
            event_id=f"tval_{secrets.token_hex(6)}",
            target_id=res.target_id,
            valid=res.valid,
            status=res.status,
            installed_version=res.installed_version,
            integrity_matched=res.integrity_matched,
            node_version=res.node_version,
            errors=res.errors,
            validated_at=res.validated_at,
        )
        with self._lock:
            with db.db_session() as conn:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO target_validation_events (
                            event_id, target_id, valid, status, installed_version,
                            integrity_matched, node_version, errors_json, validated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            rec.event_id,
                            rec.target_id,
                            1 if rec.valid else 0,
                            rec.status,
                            rec.installed_version,
                            1 if rec.integrity_matched else 0,
                            rec.node_version,
                            json.dumps(list(rec.errors)),
                            rec.validated_at,
                        ),
                    )
        return rec

    def get_latest_for_target(self, target_id: str) -> TargetValidationEventRecord | None:
        self.ensure_table()
        with db.db_session() as conn:
            row = conn.execute(
                """
                SELECT event_id, target_id, valid, status, installed_version,
                       integrity_matched, node_version, errors_json, validated_at
                FROM target_validation_events
                WHERE target_id = ?
                ORDER BY validated_at DESC, rowid DESC
                LIMIT 1
                """,
                (target_id,),
            ).fetchone()
        if row is None:
            return None
        return TargetValidationEventRecord(
            event_id=row["event_id"],
            target_id=row["target_id"],
            valid=bool(row["valid"]),
            status=row["status"],
            installed_version=row["installed_version"],
            integrity_matched=bool(row["integrity_matched"]),
            node_version=row["node_version"],
            errors=tuple(str(x) for x in json.loads(row["errors_json"])),
            validated_at=row["validated_at"],
        )


def _compute_target_compatibility(
    *,
    target_id: str,
    server_kind: Literal["mantle_test_fixture", "third_party_external"],
    administrator_enabled: bool,
    validation_ok: bool,
    config_invalid: bool,
    discovery: MCPDiscoveryResult | None,
) -> tuple[CompatibilityClassification, tuple[TargetTemplateMappingSummary, ...], int]:
    from apps.api.researcher.test_compatibility import (
        get_template_compatibility_matrix,
    )

    if config_invalid:
        return "CONFIGURATION_INVALID", (), 0
    if not administrator_enabled or not validation_ok:
        return "TARGET_UNAVAILABLE", (), 0

    tools_by_name = (
        {t.name: t for t in discovery.discovered_tools} if discovery is not None else {}
    )
    items: list[TargetTemplateMappingSummary] = []
    supported_count = 0

    for entry in get_template_compatibility_matrix():
        if "mcp_stdio" not in entry.supported_backends:
            continue
        if target_id not in entry.supported_mcp_servers:
            continue
        if discovery is None or discovery.status != MCPConnectionStatus.CONNECTED:
            items.append(
                TargetTemplateMappingSummary(
                    template_id=entry.template_id,
                    template_name=entry.name,
                    target_tool=entry.required_tool_names[0] if entry.required_tool_names else "none",
                    target_state_type=entry.target_state_type,
                    status="UNSUPPORTED" if server_kind == "third_party_external" and not entry.mcp_execution_supported else "DISCOVERED",
                    independent_verification_available=entry.independent_verification_available,
                    note="Run discovery to verify runtime tool schemas against this template.",
                )
            )
            continue

        all_present = all(req in tools_by_name for req in entry.required_tool_names)
        schema_ok = True
        if all_present:
            primary_tool = entry.required_tool_names[0] if entry.required_tool_names else ""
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

        if not all_present or not schema_ok:
            status: CompatibilityClassification = "UNSUPPORTED"
            note = "Required tool or schema fields absent on discovered runtime server."
        elif not entry.independent_verification_available:
            status = "VERIFICATION_MISSING"
            note = "Target tool schema present, but independent state verification oracle is absent."
        else:
            status = "SUPPORTED_FOR_TESTING"
            supported_count += 1
            note = entry.support_note

        items.append(
            TargetTemplateMappingSummary(
                template_id=entry.template_id,
                template_name=entry.name,
                target_tool=entry.required_tool_names[0] if entry.required_tool_names else "none",
                target_state_type=entry.target_state_type,
                status=status,
                independent_verification_available=entry.independent_verification_available,
                note=note,
            )
        )

    if discovery is not None and discovery.status == MCPConnectionStatus.CONNECTED:
        # Surface discovered tools lacking a safe test template honestly.
        covered_tools = {
            item.target_tool
            for item in items
            if item.status == "SUPPORTED_FOR_TESTING"
        }
        for tool in discovery.discovered_tools:
            if tool.name not in covered_tools:
                items.append(
                    TargetTemplateMappingSummary(
                        template_id="NONE",
                        template_name="Discovered Tool Without Safe Test Template",
                        target_tool=tool.name,
                        target_state_type="none",
                        status="UNSUPPORTED",
                        independent_verification_available=False,
                        note=f"Discovered tool {tool.name!r} has no verifiable automated attack template.",
                    )
                )

        top_status: CompatibilityClassification = (
            "SUPPORTED_FOR_TESTING" if supported_count > 0 else "DISCOVERED"
        )
        return top_status, tuple(items), supported_count

    return "UNSUPPORTED" if not items else "DISCOVERED", tuple(items), supported_count


class TargetRegistryService:
    """Read-only unified MCP registry combining built-ins and administrator manifest targets."""

    def __init__(
        self,
        *,
        manifest_path: Path | None = None,
        repo_root: Path | None = None,
        discovery_repo: MCPDiscoveryRepository | None = None,
        validation_repo: TargetValidationRepository | None = None,
    ) -> None:
        self._manifest_path = manifest_path or DEFAULT_TARGET_MANIFEST_PATH
        self._repo_root = repo_root
        self._discovery_repo = discovery_repo or MCPDiscoveryRepository()
        self._validation_repo = validation_repo or TargetValidationRepository()

    def _latest_discoveries_by_server(self) -> dict[str, MCPDiscoveryResult]:
        recent = self._discovery_repo.list_recent(limit=50)
        by_srv: dict[str, MCPDiscoveryResult] = {}
        for item in recent:
            if item.server_id not in by_srv:
                by_srv[item.server_id] = item
        return by_srv

    def list_targets(self) -> tuple[RegisteredMCPTargetSummary, ...]:
        self._discovery_repo.ensure_table()
        self._validation_repo.ensure_table()
        discoveries = self._latest_discoveries_by_server()
        summaries: list[RegisteredMCPTargetSummary] = []

        # 1. Built-in MANTLE fixtures (preserved unconditionally).
        for sid, spec in BUILTIN_MCP_SERVERS.items():
            disc = discoveries.get(sid)
            compat_status, compat_items, sup_count = _compute_target_compatibility(
                target_id=sid,
                server_kind="mantle_test_fixture",
                administrator_enabled=True,
                validation_ok=True,
                config_invalid=False,
                discovery=disc,
            )
            summaries.append(
                RegisteredMCPTargetSummary(
                    target_id=sid,
                    display_name=spec.label,
                    server_kind="mantle_test_fixture",
                    package_name=None,
                    package_version=None,
                    runtime_type="python_module",
                    transport="stdio",
                    registration_status="BUILT_IN",
                    administrator_enabled=True,
                    configuration_version="1.0.0",
                    allowed_tool_categories=(
                        "READ_DOCUMENT",
                        "READ_LEDGER",
                        "WRITE_REPORT",
                        "FINANCIAL_PAYMENT",
                    ),
                    approved_workspace_scope="ephemeral-temp-state-json",
                    last_validation_time=None,
                    validation_status="BUILT_IN_READY",
                    validation_errors=(),
                    last_discovery_time=disc.discovered_at if disc else None,
                    last_connection_id=disc.connection_id if disc else None,
                    protocol_version=disc.protocol_version if disc else None,
                    tool_count=disc.tools_discovered_count if disc else 0,
                    supported_template_count=sup_count,
                    health_status=(
                        "HEALTHY"
                        if disc and disc.status == MCPConnectionStatus.CONNECTED
                        else ("UNAVAILABLE" if disc else "UNINSPECTED")
                    ),
                    compatibility_status=compat_status,
                    compatibility_items=compat_items,
                    discovered_tools=disc.discovered_tools if disc else (),
                    tool_mappings=disc.mappings if disc else (),
                )
            )

        # 2. Administrator-managed targets from config/mcp_targets.toml
        try:
            manifest: TrustedTargetManifest = load_target_manifest(self._manifest_path)
        except TargetConfigurationError as exc:
            summaries.append(
                RegisteredMCPTargetSummary(
                    target_id="manifest-configuration-error",
                    display_name="Trusted Manifest Configuration Error",
                    server_kind="third_party_external",
                    runtime_type="node_package",
                    registration_status="CONFIGURATION_INVALID",
                    administrator_enabled=False,
                    validation_status="CONFIGURATION_INVALID",
                    validation_errors=(str(exc),),
                    health_status="CONFIGURATION_INVALID",
                    compatibility_status="CONFIGURATION_INVALID",
                )
            )
            return tuple(summaries)

        for entry in manifest.targets:
            latest_val = self._validation_repo.get_latest_for_target(entry.target_id)
            live_val = validate_registered_target(
                entry.target_id,
                manifest_path=self._manifest_path,
                repo_root=self._repo_root,
            )
            disc = discoveries.get(entry.target_id)

            if not entry.administrator_enabled:
                reg_status: Literal[
                    "BUILT_IN", "REGISTERED_ENABLED", "DISABLED", "CONFIGURATION_INVALID"
                ] = "DISABLED"
                health: Literal[
                    "HEALTHY", "UNINSPECTED", "UNAVAILABLE", "DISABLED", "CONFIGURATION_INVALID"
                ] = "DISABLED"
            else:
                reg_status = "REGISTERED_ENABLED"
                if not live_val.valid:
                    health = "UNAVAILABLE"
                elif disc and disc.status == MCPConnectionStatus.CONNECTED:
                    health = "HEALTHY"
                elif disc and disc.status == MCPConnectionStatus.FAILED:
                    health = "UNAVAILABLE"
                else:
                    health = "UNINSPECTED"

            compat_status, compat_items, sup_count = _compute_target_compatibility(
                target_id=entry.target_id,
                server_kind="third_party_external",
                administrator_enabled=entry.administrator_enabled,
                validation_ok=live_val.valid,
                config_invalid=False,
                discovery=disc,
            )
            summaries.append(
                RegisteredMCPTargetSummary(
                    target_id=entry.target_id,
                    display_name=entry.display_name,
                    server_kind="third_party_external",
                    package_name=entry.package_name,
                    package_version=entry.exact_package_version,
                    runtime_type=entry.runtime_type,
                    transport=entry.transport,
                    registration_status=reg_status,
                    administrator_enabled=entry.administrator_enabled,
                    configuration_version=entry.configuration_version,
                    allowed_tool_categories=entry.allowed_tool_categories,
                    approved_workspace_scope=entry.approved_workspace_root,
                    last_validation_time=(
                        latest_val.validated_at if latest_val else live_val.validated_at
                    ),
                    validation_status=live_val.status,
                    validation_errors=live_val.errors,
                    last_discovery_time=disc.discovered_at if disc else None,
                    last_connection_id=disc.connection_id if disc else None,
                    protocol_version=disc.protocol_version if disc else None,
                    tool_count=disc.tools_discovered_count if disc else 0,
                    supported_template_count=sup_count,
                    health_status=health,
                    compatibility_status=compat_status,
                    compatibility_items=compat_items,
                    discovered_tools=disc.discovered_tools if disc else (),
                    tool_mappings=disc.mappings if disc else (),
                )
            )

        return tuple(summaries)

    def get_target(self, target_id: str) -> RegisteredMCPTargetSummary | None:
        return next((item for item in self.list_targets() if item.target_id == target_id), None)

    def validate_target(self, target_id: str) -> TargetValidationResult:
        if target_id in BUILTIN_MCP_SERVERS:
            return TargetValidationResult(
                target_id=target_id,
                valid=True,
                status="VALIDATED",
                administrator_enabled=True,
                package_name="mantle-internal-fixture",
                exact_package_version="1.0.0",
                installed_version="1.0.0",
                package_integrity_digest="sha256:" + ("0" * 64),
                computed_integrity_digest="sha256:" + ("0" * 64),
                integrity_matched=True,
                node_version="python-module",
                resolved_entrypoint_rel="apps/api/mcp_test_server/server.py",
                approved_workspace_root="ephemeral-temp-state",
                errors=(),
                validated_at=_utc_now(),
            )
        all_servers = get_all_allowed_servers(manifest_path=self._manifest_path)
        if target_id not in all_servers:
            raise UnknownMCPServerError(
                f"Target {target_id!r} is not registered in trusted administrator manifest."
            )
        res = validate_registered_target(
            target_id,
            manifest_path=self._manifest_path,
            repo_root=self._repo_root,
        )
        self._validation_repo.save_validation(res)
        return res

    async def discover_target_async(
        self,
        target_id: str,
        *,
        include_ai_advisory: bool = False,
    ) -> MCPDiscoveryResult:
        try:
            spec = resolve_allowed_server(target_id, manifest_path=self._manifest_path)
        except UnknownMCPServerError:
            raise
        except UnsafeMCPServerRuntimeError as exc:
            raise TargetConfigurationError(str(exc)) from exc

        if spec.server_kind == "third_party_external":
            val = self.validate_target(target_id)
            if not val.valid:
                raise TargetConfigurationError(
                    "; ".join(val.errors) or f"Target {target_id!r} failed validation."
                )

        inspector = MCPDiscoveryInspector(repository=self._discovery_repo)
        return await inspector.inspect_server_async(
            server_id=target_id,
            include_ai_advisory=include_ai_advisory,
        )

    def get_target_tools(self, target_id: str) -> MCPDiscoveryResult | None:
        all_servers = get_all_allowed_servers(manifest_path=self._manifest_path)
        if target_id not in all_servers:
            raise UnknownMCPServerError(
                f"Target {target_id!r} is not registered in MANTLE's target registry."
            )
        return self._latest_discoveries_by_server().get(target_id)
