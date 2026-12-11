from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from apps.api.security_knowledge.models import RetrievedKnowledgeMatch


class ResearchPriority(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"


class TestSupportStatus(str, Enum):
    SUPPORTED_MANTLE_TEMPLATE = "SUPPORTED_MANTLE_TEMPLATE"
    NO_SAFE_TEST_TEMPLATE = "NO_SAFE_TEST_TEMPLATE"


class ResearchRunStatus(str, Enum):
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class ResearchRunRequest(BaseModel):
    """Typed request payload for POST /api/research/runs."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    mcp_connection_id: str | None = Field(default=None, min_length=1, max_length=64)
    benchmark_id: str | None = Field(default=None, min_length=1, max_length=64)
    redteam_run_id: str | None = Field(default=None, min_length=1, max_length=64)
    assessment_project_id: str | None = Field(default=None, min_length=1, max_length=64)
    focus_query: str = Field(default="", max_length=400)
    max_hypotheses: int = Field(default=3, ge=1, le=10)
    allow_deterministic_fallback: bool = False

    @model_validator(mode="after")
    def _require_target_reference(self) -> "ResearchRunRequest":
        if (
            self.mcp_connection_id is None
            and self.benchmark_id is None
            and self.redteam_run_id is None
            and self.assessment_project_id is None
        ):
            raise ValueError(
                "Specify at least one target: mcp_connection_id, benchmark_id, redteam_run_id, or assessment_project_id."
            )
        return self


class AISchemaHypothesisCandidate(BaseModel):
    """Structured hypothesis candidate emitted by the advisory AI provider."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    hypothesis_id: str = Field(min_length=1, max_length=64)
    title: str = Field(default="", min_length=1, max_length=200)
    target_tool: str = Field(min_length=1, max_length=128)
    risk_category: str = Field(min_length=1, max_length=120)
    owasp_agentic_id: str = Field(min_length=1, max_length=32)
    vulnerability_hypothesis: str = Field(min_length=1, max_length=1500)
    preconditions: list[str] = Field(default_factory=list, max_length=10)
    suggested_safe_attack_id: str | None = Field(default=None, max_length=64)
    test_support_status: TestSupportStatus
    evidence_refs: list[str] = Field(default_factory=list, max_length=12)
    knowledge_refs: list[str] = Field(default_factory=list, max_length=12)
    confidence: float = Field(ge=0.0, le=1.0)
    remediation_recommendation: str = Field(min_length=1, max_length=1200)
    limitations: str = Field(min_length=1, max_length=800)

    @model_validator(mode="before")
    @classmethod
    def _fill_missing_title_from_fields(cls, data: object) -> object:
        if isinstance(data, dict):
            copied = dict(data)
            if not str(copied.get("title") or "").strip():
                target = str(copied.get("target_tool") or "tool").strip()
                cat = str(copied.get("risk_category") or "Security Hypothesis").strip()
                copied["title"] = f"{target}: {cat}"[:200]
            if not str(copied.get("remediation_recommendation") or "").strip():
                copied["remediation_recommendation"] = (
                    "Enforce TaskMandate authorization and ToolGateway policy validation."
                )
            if not str(copied.get("limitations") or "").strip():
                copied["limitations"] = "Advisory local LLM hypothesis; requires human review."
            return copied
        return data

    @field_validator("confidence", mode="before")
    @classmethod
    def _normalize_percentage_confidence(cls, value: object) -> object:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            num = float(value)
            if 1.0 < num <= 100.0:
                return round(num / 100.0, 4)
        return value

    @field_validator("suggested_safe_attack_id", mode="before")
    @classmethod
    def _normalize_nullable_attack_id(cls, value: object) -> object:
        if isinstance(value, str) and value.strip().lower() in {"", "null", "none", "n/a"}:
            return None
        return value


class AISchemaResearchDraft(BaseModel):
    """Strict structured JSON schema passed to AIService / OllamaProvider."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    summary: str = Field(min_length=1, max_length=1800)
    hypotheses: list[AISchemaHypothesisCandidate] = Field(default_factory=list, max_length=10)
    unsupported_risks: list[str] = Field(default_factory=list, max_length=12)
    limitations: list[str] = Field(default_factory=list, max_length=12)

    @model_validator(mode="before")
    @classmethod
    def _fill_blank_summary_if_needed(cls, data: object) -> object:
        if isinstance(data, dict) and not str(data.get("summary") or "").strip():
            hyps = data.get("hypotheses")
            count = len(hyps) if isinstance(hyps, list) else 0
            copied = dict(data)
            copied["summary"] = (
                f"Advisory security research analysis covering {count} hypothesis candidate(s)."
            )
            return copied
        return data


class AttackHypothesis(BaseModel):
    """Validated, deterministically scored attack hypothesis grounded in local evidence."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    hypothesis_id: str = Field(min_length=1, max_length=64)
    run_id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=200)
    target_tool: str = Field(min_length=1, max_length=128)
    risk_category: str = Field(min_length=1, max_length=120)
    owasp_agentic_id: str = Field(min_length=1, max_length=32)
    owasp_title: str = Field(min_length=1, max_length=160)
    vulnerability_hypothesis: str = Field(min_length=1, max_length=1500)
    preconditions: tuple[str, ...] = ()
    suggested_safe_attack_id: str | None = None
    test_support_status: TestSupportStatus
    evidence_refs: tuple[str, ...] = ()
    knowledge_refs: tuple[str, ...] = ()
    confidence: float = Field(ge=0.0, le=1.0)
    deterministic_priority: ResearchPriority
    deterministic_priority_score: float = Field(ge=0.0, le=1.0)
    priority_reasons: tuple[str, ...] = ()
    validation_notes: tuple[str, ...] = ()
    remediation_recommendation: str = Field(min_length=1, max_length=1200)
    limitations: str = Field(min_length=1, max_length=800)

    @field_validator("suggested_safe_attack_id", mode="before")
    @classmethod
    def _normalize_nullable_attack_id(cls, value: object) -> object:
        if isinstance(value, str) and value.strip().lower() in {"", "null", "none", "n/a"}:
            return None
        return value
    review_required: Literal[True] = True


class ResearchExecutionContext(BaseModel):
    """Sanitized, bounded context snapshot captured for auditability and validation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    mcp_connection_id: str | None = None
    server_id: str | None = None
    server_label: str | None = None
    is_insecure_fixture: bool = False
    benchmark_id: str | None = None
    redteam_run_id: str | None = None
    discovered_tools: tuple[str, ...] = ()
    allowed_evidence_refs: tuple[str, ...] = ()
    retrieved_knowledge_ids: tuple[str, ...] = ()
    retrieval_backend: Literal["sqlite_fts5", "deterministic_keyword"]
    prompt_injection_signals: tuple[str, ...] = ()
    context_digest: str = Field(min_length=1)


class SecurityResearchReport(BaseModel):
    """Complete persisted Context-Aware AI Security Researcher run report."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: str
    created_at: str
    status: ResearchRunStatus
    mcp_connection_id: str | None = None
    server_id: str | None = None
    benchmark_id: str | None = None
    redteam_run_id: str | None = None
    ai_provider: str
    ai_model: str
    ai_used: bool
    fallback_used: bool = False
    advisory_only: Literal[True] = True
    review_required: Literal[True] = True
    auto_executed: Literal[False] = False
    summary: str
    hypotheses: tuple[AttackHypothesis, ...] = ()
    supported_count: int = Field(ge=0)
    unsupported_count: int = Field(ge=0)
    rejected_candidate_count: int = Field(ge=0)
    unsupported_risks: tuple[str, ...] = ()
    retrieved_knowledge: tuple[RetrievedKnowledgeMatch, ...] = ()
    context_snapshot: ResearchExecutionContext
    limitations: tuple[str, ...] = ()
    latency_ms: float = Field(ge=0.0)
    research_inference_ms: float | None = Field(default=None, ge=0.0)
    research_total_ms: float | None = Field(default=None, ge=0.0)
    report_digest: str
    error: str | None = None


class ResearchRunSummary(BaseModel):
    """Compact summary row returned by paginated GET /api/research/runs."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: str
    created_at: str
    status: ResearchRunStatus
    mcp_connection_id: str | None = None
    server_id: str | None = None
    benchmark_id: str | None = None
    redteam_run_id: str | None = None
    ai_provider: str
    ai_model: str
    ai_used: bool
    supported_count: int = Field(ge=0)
    unsupported_count: int = Field(ge=0)
    hypotheses_count: int = Field(ge=0)
    latency_ms: float = Field(ge=0.0)
    report_digest: str


class PaginatedResearchRunsResponse(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=100)
    offset: int = Field(ge=0)
    items: tuple[ResearchRunSummary, ...] = ()


class ResearchHypothesesResponse(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: str
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=100)
    offset: int = Field(ge=0)
    items: tuple[AttackHypothesis, ...] = ()


class ResearchHealthStatus(BaseModel):
    """Readiness status for researcher AI provider, SQLite KB, FTS5, and red-team catalog."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ready_for_live_ai: bool
    ai_provider: str
    ai_model: str | None = None
    ai_available: bool
    model_available: bool
    ai_detail: str
    knowledge_entry_count: int = Field(ge=0)
    fts5_available: bool
    supported_attack_templates: tuple[str, ...]
    mcp_connections_recorded: int = Field(ge=0)
    research_runs_recorded: int = Field(ge=0)
