from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


KnowledgeSourceType = Literal[
    "owasp_agentic_2026",
    "mantle_attack_catalog",
]


class SecurityKnowledgeEntry(BaseModel):
    """Structured local security knowledge entry grounded in OWASP 2026 or MANTLE ATK catalog."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    knowledge_id: str = Field(min_length=1, max_length=64)
    source_type: KnowledgeSourceType
    source: str = Field(min_length=1, max_length=160)
    source_url: str = Field(min_length=1, max_length=256)
    code: str = Field(min_length=1, max_length=32)
    title: str = Field(min_length=1, max_length=160)
    category: str = Field(min_length=1, max_length=120)
    summary: str = Field(min_length=1, max_length=1200)
    risk_patterns: tuple[str, ...] = ()
    tool_indicators: tuple[str, ...] = ()
    recommended_controls: tuple[str, ...] = ()
    related_mantle_attacks: tuple[str, ...] = ()
    severity_hint: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class RetrievedKnowledgeMatch(BaseModel):
    """Explainable retrieved security knowledge entry with relevance metadata."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    entry: SecurityKnowledgeEntry
    relevance_score: float = Field(ge=0.0)
    retrieval_backend: Literal["sqlite_fts5", "deterministic_keyword"]
    matched_terms: tuple[str, ...] = ()
    match_reasons: tuple[str, ...] = ()


class KnowledgeSearchResponse(BaseModel):
    """Typed API response for GET /api/research/knowledge."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    query: str
    total_entries: int = Field(ge=0)
    retrieval_backend: Literal["sqlite_fts5", "deterministic_keyword"]
    fts5_available: bool
    items: tuple[RetrievedKnowledgeMatch, ...] = ()
