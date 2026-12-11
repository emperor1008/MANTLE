from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from apps.api.mcp_integration.target_registry import (
    CompatibilityClassification,
    RegisteredMCPTargetSummary,
    TargetTemplateMappingSummary,
)
from apps.api.researcher.execution_models import SecurityFindingRecord
from apps.api.researcher.models import AttackHypothesis

from .project_scope import ProjectScopeProfile

ProjectStatus = Literal["DRAFT", "READY", "TESTING", "COMPLETED", "ARCHIVED"]


class AssessmentProjectCreateRequest(BaseModel):
    """Strict browser/API request for creating a scoped assessment project (no arbitrary paths/executables)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    project_name: str = Field(min_length=2, max_length=128)
    description: str = Field(default="", max_length=600)
    target_id: str = Field(min_length=2, max_length=64)
    enabled_test_template_ids: tuple[str, ...] | None = None
    permitted_operation_categories: tuple[str, ...] | None = None
    mutating_tests_allowed: bool = True
    evidence_retention: Literal["STANDARD_LOCAL_SQLITE", "ARCHIVE_ONLY"] = "STANDARD_LOCAL_SQLITE"


class AssessmentProjectUpdateRequest(BaseModel):
    """Safe metadata or scope update for an existing assessment project."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    project_name: str | None = Field(default=None, min_length=2, max_length=128)
    description: str | None = Field(default=None, max_length=600)
    project_status: ProjectStatus | None = None
    enabled_test_template_ids: tuple[str, ...] | None = None
    permitted_operation_categories: tuple[str, ...] | None = None
    mutating_tests_allowed: bool | None = None
    evidence_retention: Literal["STANDARD_LOCAL_SQLITE", "ARCHIVE_ONLY"] | None = None


class AssessmentProjectRecord(BaseModel):
    """Persisted customer-managed security assessment project linked to a registered target."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    project_id: str
    project_name: str
    description: str
    target_id: str
    server_kind: Literal["mantle_test_fixture", "third_party_external"]
    target_package_version: str | None = None
    scope_profile: ProjectScopeProfile
    enabled_test_template_ids: tuple[str, ...] = ()
    linked_connection_ids: tuple[str, ...] = ()
    linked_research_run_ids: tuple[str, ...] = ()
    project_status: ProjectStatus = "DRAFT"
    created_by_user_id: str | None = None
    updated_by_user_id: str | None = None
    created_at: str
    updated_at: str


class AssessmentProjectDetailResponse(BaseModel):
    """Hydrated project view with live target metadata, linked findings, and coverage summary."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    project: AssessmentProjectRecord
    target: RegisteredMCPTargetSummary | None = None


class PaginatedAssessmentProjectsResponse(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=100)
    offset: int = Field(ge=0)
    items: tuple[AssessmentProjectRecord, ...] = ()


class ProjectResearchRequest(BaseModel):
    """Trigger/reuse research scoped to a validated assessment project."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    focus_query: str = Field(default="", max_length=400)
    max_hypotheses: int = Field(default=6, ge=1, le=10)
    allow_deterministic_fallback: bool = False
    force_refresh: bool = False


class ProjectCoverageResponse(BaseModel):
    """Honest testability coverage specific to one project and its registered target."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    project_id: str
    target_id: str
    target_package_version: str | None = None
    protocol_version: str | None = None
    compatibility_status: CompatibilityClassification
    discovered_tool_count: int = Field(ge=0)
    supported_templates: tuple[str, ...] = ()
    enabled_test_template_ids: tuple[str, ...] = ()
    rows: tuple[TargetTemplateMappingSummary, ...] = ()


class ConsolidatedAssessmentReport(BaseModel):
    """Honest project-level security report without fictional numeric scores."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    project_id: str
    project_name: str
    target_id: str
    server_kind: Literal["mantle_test_fixture", "third_party_external"]
    target_package_version: str | None = None
    protocol_version: str | None = None
    discovery_timestamp: str | None = None
    discovered_tool_count: int = Field(ge=0)
    project_status: ProjectStatus
    supported_test_combinations: tuple[TargetTemplateMappingSummary, ...] = ()
    unsupported_combinations: tuple[TargetTemplateMappingSummary, ...] = ()
    confirmed_vulnerabilities: tuple[SecurityFindingRecord, ...] = ()
    verified_protections_for_tests: tuple[SecurityFindingRecord, ...] = ()
    inconclusive_or_failed_tests: tuple[SecurityFindingRecord, ...] = ()
    inferred_risk_hypotheses: tuple[AttackHypothesis, ...] = ()
    untested_supported_templates: tuple[str, ...] = ()
    research_run_refs: tuple[str, ...] = ()
    execution_refs: tuple[str, ...] = ()
    evidence_bundle_refs: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    non_certification_notice: str = (
        "This report reflects ONLY the listed explicitly approved MANTLE test templates executed "
        "against the declared sandboxed target. Passing tests do not constitute universal security "
        "certification for untested tools, parameters, or runtime configurations."
    )
    generated_at: str
    report_digest: str
