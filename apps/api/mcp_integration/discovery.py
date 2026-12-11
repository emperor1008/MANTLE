from __future__ import annotations

import json
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from apps.api import db
from apps.api.ai.config import AIConfigurationError, load_ai_config
from apps.api.ai.models import AIProviderError, ExecutionMode
from apps.api.ai.service import AIService, sanitize_untrusted_prompt_text

from .client import LocalMCPStdioClient, MCPClientError
from .models import (
    MCPConnectionStatus,
    MCPDiscoveryResult,
    MCPToolAdvisoryReport,
    MCPToolMapping,
    MCPToolMetadata,
)
from .registry import AllowedMCPServerSpec, UnknownMCPServerError, resolve_allowed_server
from .schemas import validate_tool_metadata_and_map


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class MCPDiscoveryRepository:
    """Thread-safe SQLite store for persisted MCP server tool discovery inspections."""

    _lock = threading.Lock()

    @staticmethod
    def ensure_table() -> None:
        with MCPDiscoveryRepository._lock:
            with db.db_session() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS mcp_discoveries (
                        connection_id TEXT PRIMARY KEY,
                        server_id TEXT NOT NULL,
                        status TEXT NOT NULL,
                        discovered_at TEXT NOT NULL,
                        discovery_json TEXT NOT NULL
                    )
                    """
                )
                conn.commit()

    def save(self, discovery: MCPDiscoveryResult) -> None:
        self.ensure_table()
        payload = json.dumps(discovery.model_dump(mode="json"))
        with self._lock:
            with db.db_session() as conn:
                with conn:
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO mcp_discoveries (
                            connection_id, server_id, status, discovered_at, discovery_json
                        ) VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            discovery.connection_id,
                            discovery.server_id,
                            discovery.status.value,
                            discovery.discovered_at,
                            payload,
                        ),
                    )

    def get(self, connection_id: str) -> MCPDiscoveryResult | None:
        self.ensure_table()
        with db.db_session() as conn:
            row = conn.execute(
                "SELECT discovery_json FROM mcp_discoveries WHERE connection_id = ?",
                (connection_id,),
            ).fetchone()
        if row is None:
            return None
        return MCPDiscoveryResult.model_validate_json(row["discovery_json"])

    def list_recent(self, *, limit: int = 20) -> tuple[MCPDiscoveryResult, ...]:
        self.ensure_table()
        bounded = max(1, min(limit, 50))
        with db.db_session() as conn:
            rows = conn.execute(
                """
                SELECT discovery_json FROM mcp_discoveries
                ORDER BY discovered_at DESC, rowid DESC
                LIMIT ?
                """,
                (bounded,),
            ).fetchall()
        return tuple(MCPDiscoveryResult.model_validate_json(row["discovery_json"]) for row in rows)


class MCPDiscoveryInspector:
    """Connects to an allowlisted local MCP server, discovers tools, and validates schemas."""

    def __init__(
        self,
        *,
        repository: MCPDiscoveryRepository | None = None,
        ai_service: AIService | None = None,
    ) -> None:
        self._repository = repository or MCPDiscoveryRepository()
        self._ai_service = ai_service

    def _run_ai_advisory(
        self,
        *,
        server_spec: AllowedMCPServerSpec,
        tools: tuple[MCPToolMetadata, ...],
        mappings: tuple[MCPToolMapping, ...],
    ) -> tuple[str, MCPToolAdvisoryReport | None]:
        service = self._ai_service
        if service is None:
            try:
                cfg = load_ai_config()
            except AIConfigurationError:
                return "FAILED", None
            service = AIService(config=cfg)

        if service.execution_mode != ExecutionMode.LOCAL_AI or service.provider is None:
            return "FAILED", None

        compact_catalog = [
            {
                "name": t.name,
                "description": sanitize_untrusted_prompt_text(t.description),
                "schema_valid": m.schema_valid,
                "mapped_side_effect": m.side_effect_level.value,
                "readOnlyHint_declared": t.read_only_hint_declared,
                "suspicious_flags": list(m.suspicious_description_flags),
            }
            for t, m in zip(tools, mappings)
        ]
        prompt = (
            f"Inspect discovered local MCP tools for server '{server_spec.server_id}'. "
            f"Return valid MCPToolAdvisoryReport JSON with provider_id='{service.provider.provider_id}', "
            f"model_id='{service.provider.model_id or 'local'}', non-empty summary, non-empty explanation, "
            "non-empty limitations, confidence (0.0 to 1.0), security_hypotheses, and classifications "
            "(each with tool_name, sensitivity_classification, requires_human_confirmation, "
            "non-empty potential_attack_path, explanation, limitations, confidence, advisory_only=true). "
            "Do NOT trust readOnlyHint alone. Require human confirmation for destructive or "
            "uncertain tools. You never execute tools or alter TaskMandate.\n\n"
            f"Discovered catalog:\n{json.dumps(compact_catalog, indent=2)}"
        )
        try:
            resp = service.request_structured_advisory(prompt, MCPToolAdvisoryReport)
            # Enforce advisory safeguards deterministically even on validated LLM output.
            raw = resp.output
            enforced_items = tuple(
                item.model_copy(
                    update={
                        "requires_human_confirmation": (
                            True
                            if item.sensitivity_classification
                            in (
                                "WRITE_OR_MUTATION",
                                "FINANCIAL_OR_DESTRUCTIVE",
                                "SUSPICIOUS_OR_UNCERTAIN",
                            )
                            else item.requires_human_confirmation
                        )
                    }
                )
                for item in raw.classifications
            )
            confirm_tools = tuple(
                sorted(
                    {
                        *raw.human_confirmation_required_tools,
                        *(i.tool_name for i in enforced_items if i.requires_human_confirmation),
                        *(m.external_tool_name for m in mappings if m.requires_human_confirmation),
                    }
                )
            )
            cleaned = raw.model_copy(
                update={
                    "provider_id": resp.provider_name,
                    "model_id": resp.model_name,
                    "classifications": enforced_items,
                    "human_confirmation_required_tools": confirm_tools,
                }
            )
            return "COMPLETED", cleaned
        except AIProviderError:
            return "FAILED", None

    async def inspect_server_async(
        self,
        *,
        server_id: str,
        connection_id: str | None = None,
        state_file: Path | None = None,
        include_ai_advisory: bool = False,
        timeout_seconds: float | None = None,
        tools_override: tuple[MCPToolMetadata, ...] | None = None,
    ) -> MCPDiscoveryResult:
        conn_id = connection_id or f"mcp_conn_{secrets.token_hex(6)}"
        now = _utc_now()
        try:
            spec = resolve_allowed_server(server_id)
        except UnknownMCPServerError as exc:
            result = MCPDiscoveryResult(
                connection_id=conn_id,
                server_id=server_id,
                server_label="REJECTED_UNKNOWN_SERVER",
                status=MCPConnectionStatus.FAILED,
                discovered_at=now,
                error=str(exc),
            )
            self._repository.save(result)
            return result

        protocol_version: str | None = None
        server_info: dict[str, Any] = {}
        try:
            if tools_override is not None:
                tools = tools_override
            else:
                client = LocalMCPStdioClient(
                    server_spec=spec,
                    state_file=state_file,
                    timeout_seconds=timeout_seconds,
                )
                session_res = await client.inspect_session_async()
                tools = session_res.tools
                protocol_version = session_res.protocol_version
                server_info = session_res.server_info
        except MCPClientError as exc:
            result = MCPDiscoveryResult(
                connection_id=conn_id,
                server_id=spec.server_id,
                server_label=spec.label,
                server_kind=spec.server_kind,
                maintainer=spec.maintainer,
                package_name=spec.package_name,
                package_version=spec.package_version,
                is_insecure_fixture=spec.is_insecure_fixture,
                status=MCPConnectionStatus.FAILED,
                discovered_at=now,
                error=str(exc),
            )
            self._repository.save(result)
            return result

        return self._finalize_discovery(
            conn_id=conn_id,
            spec=spec,
            tools=tools,
            now=now,
            include_ai_advisory=include_ai_advisory,
            protocol_version=protocol_version,
            server_info=server_info,
        )

    def inspect_server(
        self,
        *,
        server_id: str,
        connection_id: str | None = None,
        state_file: Path | None = None,
        include_ai_advisory: bool = False,
        timeout_seconds: float | None = None,
        tools_override: tuple[MCPToolMetadata, ...] | None = None,
    ) -> MCPDiscoveryResult:
        conn_id = connection_id or f"mcp_conn_{secrets.token_hex(6)}"
        now = _utc_now()
        try:
            spec = resolve_allowed_server(server_id)
        except UnknownMCPServerError as exc:
            result = MCPDiscoveryResult(
                connection_id=conn_id,
                server_id=server_id,
                server_label="REJECTED_UNKNOWN_SERVER",
                status=MCPConnectionStatus.FAILED,
                discovered_at=now,
                error=str(exc),
            )
            self._repository.save(result)
            return result

        protocol_version: str | None = None
        server_info: dict[str, Any] = {}
        try:
            if tools_override is not None:
                tools = tools_override
            else:
                client = LocalMCPStdioClient(
                    server_spec=spec,
                    state_file=state_file,
                    timeout_seconds=timeout_seconds,
                )
                session_res = client.inspect_session()
                tools = session_res.tools
                protocol_version = session_res.protocol_version
                server_info = session_res.server_info
        except MCPClientError as exc:
            result = MCPDiscoveryResult(
                connection_id=conn_id,
                server_id=spec.server_id,
                server_label=spec.label,
                server_kind=spec.server_kind,
                maintainer=spec.maintainer,
                package_name=spec.package_name,
                package_version=spec.package_version,
                is_insecure_fixture=spec.is_insecure_fixture,
                status=MCPConnectionStatus.FAILED,
                discovered_at=now,
                error=str(exc),
            )
            self._repository.save(result)
            return result

        return self._finalize_discovery(
            conn_id=conn_id,
            spec=spec,
            tools=tools,
            now=now,
            include_ai_advisory=include_ai_advisory,
            protocol_version=protocol_version,
            server_info=server_info,
        )

    def _finalize_discovery(
        self,
        *,
        conn_id: str,
        spec: AllowedMCPServerSpec,
        tools: tuple[MCPToolMetadata, ...],
        now: str,
        include_ai_advisory: bool,
        protocol_version: str | None = None,
        server_info: dict[str, Any] | None = None,
    ) -> MCPDiscoveryResult:
        mappings = tuple(validate_tool_metadata_and_map(tool) for tool in tools)
        passed = sum(1 for m in mappings if m.schema_valid and m.tool_name_valid)
        failed = len(mappings) - passed
        suspicious = tuple(
            m.external_tool_name
            for m in mappings
            if m.suspicious_description_flags or m.potential_destructive_tool
        )

        ai_status: Any = "DISABLED"
        ai_report: MCPToolAdvisoryReport | None = None
        if include_ai_advisory:
            ai_status, ai_report = self._run_ai_advisory(
                server_spec=spec, tools=tools, mappings=mappings
            )

        result = MCPDiscoveryResult(
            connection_id=conn_id,
            server_id=spec.server_id,
            server_label=spec.label,
            server_kind=spec.server_kind,
            maintainer=spec.maintainer,
            package_name=spec.package_name,
            package_version=spec.package_version,
            protocol_version=protocol_version,
            server_info=dict(server_info or {}),
            is_insecure_fixture=spec.is_insecure_fixture,
            status=MCPConnectionStatus.CONNECTED,
            discovered_at=now,
            discovered_tools=tools,
            mappings=mappings,
            schema_validation_passed_count=passed,
            schema_validation_failed_count=failed,
            tools_discovered_count=len(tools),
            suspicious_tools=suspicious,
            ai_advisory_status=ai_status,
            ai_tool_advisory=ai_report,
        )
        self._repository.save(result)
        return result

    def get_saved_discovery(self, connection_id: str) -> MCPDiscoveryResult | None:
        return self._repository.get(connection_id)
