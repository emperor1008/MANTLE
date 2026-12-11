from __future__ import annotations

from apps.api.mcp_integration.models import MCPDiscoveryResult

from .models import KnowledgeSearchResponse, RetrievedKnowledgeMatch, SecurityKnowledgeEntry
from .repository import SecurityKnowledgeRepository
from .retrieval import retrieve_security_knowledge


class SecurityKnowledgeService:
    """High-level interface for seeding, browsing, and retrieving local security knowledge."""

    def __init__(self, repository: SecurityKnowledgeRepository | None = None) -> None:
        self._repository = repository or SecurityKnowledgeRepository()

    @property
    def repository(self) -> SecurityKnowledgeRepository:
        return self._repository

    def ensure_initialized(self) -> None:
        self._repository.ensure_seeded()

    def list_all(self, *, source_type: str | None = None) -> tuple[SecurityKnowledgeEntry, ...]:
        return self._repository.list_entries(source_type=source_type)

    def search(
        self,
        query: str = "",
        *,
        limit: int = 10,
        source_type: str | None = None,
        use_fts5: bool = True,
    ) -> KnowledgeSearchResponse:
        bounded_limit = max(1, min(limit, 25))
        matches, backend = retrieve_security_knowledge(
            self._repository,
            query,
            limit=bounded_limit,
            source_type=source_type,
            use_fts5=use_fts5,
        )
        total_entries = len(self._repository.list_entries(source_type=source_type))
        return KnowledgeSearchResponse(
            query=query,
            total_entries=total_entries,
            retrieval_backend=backend,
            fts5_available=self._repository.fts5_available(),
            items=matches,
        )

    def retrieve_for_mcp_discovery(
        self,
        discovery: MCPDiscoveryResult,
        *,
        limit: int = 8,
        use_fts5: bool = True,
    ) -> tuple[RetrievedKnowledgeMatch, ...]:
        """Build a bounded query from discovered MCP tool names, schemas, and policy flags."""
        parts: list[str] = [discovery.server_id, discovery.server_label]
        if discovery.is_insecure_fixture:
            parts.append("insecure payment override token schema suspicious")
        for tool in discovery.discovered_tools[:12]:
            parts.append(tool.name)
            parts.append(tool.description[:200])
            if tool.read_only_hint_declared is True:
                parts.append("readonly hint")
            if tool.destructive_hint_declared is True:
                parts.append("destructive")
            props = tool.input_schema.get("properties")
            if isinstance(props, dict):
                parts.extend(str(k) for k in list(props.keys())[:10])
        for mapping in discovery.mappings[:12]:
            parts.append(mapping.side_effect_level.value)
            parts.extend(mapping.suspicious_description_flags[:4])
            if mapping.potential_destructive_tool:
                parts.append("destructive payment write")
        query = " ".join(parts)
        matches, _ = retrieve_security_knowledge(
            self._repository,
            query,
            limit=min(limit, 10),
            use_fts5=use_fts5,
        )
        return matches
