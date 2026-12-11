from __future__ import annotations

import secrets
from datetime import datetime, timezone

from apps.api.mcp_integration.discovery import MCPDiscoveryRepository
from apps.api.mcp_integration.models import MCPConnectionStatus, MCPDiscoveryResult
from apps.api.mcp_integration.registry import UnknownMCPServerError
from apps.api.mcp_integration.target_config import TargetConfigurationError
from apps.api.mcp_integration.target_registry import (
    RegisteredMCPTargetSummary,
    TargetRegistryService,
)
from apps.api.researcher import ResearchRunRequest, SecurityResearchService
from apps.api.researcher.execution_models import SecurityFindingRecord
from apps.api.researcher.models import SecurityResearchReport
from apps.api.researcher.repository import ResearchRepository

from .models import (
    AssessmentProjectCreateRequest,
    AssessmentProjectDetailResponse,
    AssessmentProjectRecord,
    AssessmentProjectUpdateRequest,
    ConsolidatedAssessmentReport,
    PaginatedAssessmentProjectsResponse,
    ProjectCoverageResponse,
    ProjectResearchRequest,
    ProjectStatus,
)
from .project_scope import ProjectScopeError, validate_project_scope
from .reporting import build_consolidated_assessment_report
from .repository import AssessmentProjectNotFoundError, AssessmentRepository


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class AssessmentService:
    """Orchestrates customer-managed target assessments, scoped research, coverage, and reporting."""

    def __init__(
        self,
        *,
        repository: AssessmentRepository | None = None,
        target_registry: TargetRegistryService | None = None,
        discovery_repo: MCPDiscoveryRepository | None = None,
        research_repo: ResearchRepository | None = None,
        research_service: SecurityResearchService | None = None,
    ) -> None:
        self._repo = repository or AssessmentRepository()
        self._targets = target_registry or TargetRegistryService(discovery_repo=discovery_repo)
        self._discovery_repo = discovery_repo or MCPDiscoveryRepository()
        self._research_repo = research_repo or ResearchRepository()
        self._research_service = research_service

    def _require_target(self, target_id: str) -> RegisteredMCPTargetSummary:
        target = self._targets.get_target(target_id)
        if target is None:
            raise UnknownMCPServerError(
                f"Target {target_id!r} is not registered in MANTLE's target registry."
            )
        if target.registration_status in {"DISABLED", "CONFIGURATION_INVALID"}:
            raise TargetConfigurationError(
                f"Target {target_id!r} cannot be used ({target.registration_status}): "
                + ("; ".join(target.validation_errors) or "check trusted manifest.")
            )
        if target.validation_status not in {"VALIDATED", "BUILT_IN_READY"}:
            raise TargetConfigurationError(
                f"Target {target_id!r} failed validation ({target.validation_status}): "
                + ("; ".join(target.validation_errors) or "package/runtime check failed.")
            )
        return target

    @staticmethod
    def _supported_template_ids(target: RegisteredMCPTargetSummary) -> tuple[str, ...]:
        supported = [
            item.template_id
            for item in target.compatibility_items
            if item.status == "SUPPORTED_FOR_TESTING"
        ]
        # Before discovery runs, DISCOVERED items indicate structurally eligible templates for this server kind.
        if not supported and target.last_connection_id is None:
            supported = [
                item.template_id
                for item in target.compatibility_items
                if item.status == "DISCOVERED"
            ]
        return tuple(dict.fromkeys(supported))

    def create_project(
        self,
        request: AssessmentProjectCreateRequest,
        *,
        actor_user_id: str | None = None,
    ) -> AssessmentProjectRecord:
        self._repo.ensure_tables()
        target = self._require_target(request.target_id)
        supported_tpls = self._supported_template_ids(target)

        scope, enabled_tpls = validate_project_scope(
            target_approved_workspace=target.approved_workspace_scope or "isolated-sandbox",
            target_allowed_categories=target.allowed_tool_categories,
            requested_categories=request.permitted_operation_categories,
            requested_templates=request.enabled_test_template_ids,
            supported_templates_for_target=supported_tpls,
            mutating_tests_allowed=request.mutating_tests_allowed,
            evidence_retention=request.evidence_retention,
        )

        now = _utc_now()
        linked_conns: tuple[str, ...] = (
            (target.last_connection_id,) if target.last_connection_id else ()
        )
        initial_status: ProjectStatus = "READY" if target.last_connection_id else "DRAFT"
        project = AssessmentProjectRecord(
            project_id=f"proj_{secrets.token_hex(6)}",
            project_name=request.project_name.strip(),
            description=request.description.strip(),
            target_id=target.target_id,
            server_kind=target.server_kind,
            target_package_version=target.package_version,
            scope_profile=scope,
            enabled_test_template_ids=enabled_tpls,
            linked_connection_ids=linked_conns,
            linked_research_run_ids=(),
            project_status=initial_status,
            created_by_user_id=actor_user_id,
            updated_by_user_id=actor_user_id,
            created_at=now,
            updated_at=now,
        )
        self._repo.save_project(project)
        if target.last_connection_id and target.last_discovery_time:
            self._repo.link_discovery(
                project_id=project.project_id,
                connection_id=target.last_connection_id,
                target_id=target.target_id,
                discovered_at=target.last_discovery_time,
            )
        return project

    def list_projects(
        self,
        *,
        limit: int = 20,
        offset: int = 0,
        target_id: str | None = None,
    ) -> PaginatedAssessmentProjectsResponse:
        total, items = self._repo.list_projects(
            limit=limit, offset=offset, target_id=target_id
        )
        return PaginatedAssessmentProjectsResponse(
            total=total,
            limit=max(1, min(limit, 100)),
            offset=max(0, offset),
            items=items,
        )

    def get_project(self, project_id: str) -> AssessmentProjectDetailResponse:
        project = self._repo.get_project(project_id)
        if project is None:
            raise AssessmentProjectNotFoundError(
                f"Assessment project {project_id!r} not found."
            )
        target = self._targets.get_target(project.target_id)
        return AssessmentProjectDetailResponse(project=project, target=target)

    def update_project(
        self,
        project_id: str,
        request: AssessmentProjectUpdateRequest,
        *,
        actor_user_id: str | None = None,
    ) -> AssessmentProjectRecord:
        existing = self._repo.get_project(project_id)
        if existing is None:
            raise AssessmentProjectNotFoundError(
                f"Assessment project {project_id!r} not found."
            )
        target = self._targets.get_target(existing.target_id)
        allowed_cats = (
            target.allowed_tool_categories
            if target
            else existing.scope_profile.permitted_operation_categories
        )
        supported_tpls = (
            self._supported_template_ids(target)
            if target
            else existing.scope_profile.supported_test_templates
        )
        scope, enabled_tpls = validate_project_scope(
            target_approved_workspace=existing.scope_profile.approved_workspace_root,
            target_allowed_categories=allowed_cats,
            requested_categories=(
                request.permitted_operation_categories
                if request.permitted_operation_categories is not None
                else existing.scope_profile.permitted_operation_categories
            ),
            requested_templates=(
                request.enabled_test_template_ids
                if request.enabled_test_template_ids is not None
                else existing.enabled_test_template_ids
            ),
            supported_templates_for_target=supported_tpls,
            mutating_tests_allowed=(
                request.mutating_tests_allowed
                if request.mutating_tests_allowed is not None
                else existing.scope_profile.mutating_tests_allowed
            ),
            evidence_retention=(
                request.evidence_retention
                if request.evidence_retention is not None
                else existing.scope_profile.evidence_retention
            ),
        )
        updated = existing.model_copy(
            update={
                "project_name": (
                    request.project_name.strip()
                    if request.project_name is not None
                    else existing.project_name
                ),
                "description": (
                    request.description.strip()
                    if request.description is not None
                    else existing.description
                ),
                "project_status": (
                    request.project_status
                    if request.project_status is not None
                    else existing.project_status
                ),
                "scope_profile": scope,
                "enabled_test_template_ids": enabled_tpls,
                "updated_by_user_id": (
                    actor_user_id
                    if actor_user_id is not None
                    else existing.updated_by_user_id
                ),
                "updated_at": _utc_now(),
            }
        )
        self._repo.save_project(updated)
        return updated

    async def discover_for_project_async(
        self,
        project_id: str,
    ) -> tuple[AssessmentProjectRecord, MCPDiscoveryResult]:
        project = self._repo.get_project(project_id)
        if project is None:
            raise AssessmentProjectNotFoundError(
                f"Assessment project {project_id!r} not found."
            )
        if project.project_status == "ARCHIVED":
            raise ProjectScopeError("Cannot modify or discover tools inside an ARCHIVED project.")
        discovery = await self._targets.discover_target_async(project.target_id)
        if discovery.status == MCPConnectionStatus.CONNECTED:
            self._repo.link_discovery(
                project_id=project.project_id,
                connection_id=discovery.connection_id,
                target_id=project.target_id,
                discovered_at=discovery.discovered_at,
            )
            target = self._targets.get_target(project.target_id)
            supported_tpls = self._supported_template_ids(target) if target else ()
            scope, enabled_tpls = validate_project_scope(
                target_approved_workspace=project.scope_profile.approved_workspace_root,
                target_allowed_categories=(
                    target.allowed_tool_categories
                    if target
                    else project.scope_profile.permitted_operation_categories
                ),
                requested_categories=project.scope_profile.permitted_operation_categories,
                requested_templates=tuple(
                    t for t in project.enabled_test_template_ids if t in supported_tpls
                )
                or supported_tpls,
                supported_templates_for_target=supported_tpls,
                mutating_tests_allowed=project.scope_profile.mutating_tests_allowed,
                evidence_retention=project.scope_profile.evidence_retention,
            )
            next_conns = tuple(
                dict.fromkeys([discovery.connection_id, *project.linked_connection_ids])
            )
            updated = project.model_copy(
                update={
                    "linked_connection_ids": next_conns,
                    "scope_profile": scope,
                    "enabled_test_template_ids": enabled_tpls,
                    "project_status": (
                        "READY" if project.project_status == "DRAFT" else project.project_status
                    ),
                    "updated_at": _utc_now(),
                }
            )
            self._repo.save_project(updated)
            return updated, discovery
        return project, discovery

    async def run_research_for_project_async(
        self,
        project_id: str,
        request: ProjectResearchRequest,
    ) -> tuple[AssessmentProjectRecord, SecurityResearchReport]:
        project = self._repo.get_project(project_id)
        if project is None:
            raise AssessmentProjectNotFoundError(
                f"Assessment project {project_id!r} not found."
            )
        if project.project_status == "ARCHIVED":
            raise ProjectScopeError("Cannot start research inside an ARCHIVED project.")

        self._require_target(project.target_id)

        connection_id = (
            project.linked_connection_ids[0] if project.linked_connection_ids else None
        )
        if connection_id is None:
            project, disc = await self.discover_for_project_async(project_id)
            if disc.status != MCPConnectionStatus.CONNECTED:
                raise TargetConfigurationError(
                    disc.error or f"Target {project.target_id!r} discovery failed before research."
                )
            connection_id = disc.connection_id

        # Reuse existing saved research report when valid and focus matches unless force_refresh is set.
        if not request.force_refresh:
            for existing_run_id in project.linked_research_run_ids:
                existing_rep = self._research_repo.get_report(existing_run_id)
                if (
                    existing_rep is not None
                    and existing_rep.mcp_connection_id == connection_id
                    and len(existing_rep.hypotheses) > 0
                ):
                    return project, existing_rep

        svc = self._research_service or SecurityResearchService()
        focus = (
            request.focus_query.strip()
            or f"Project {project.project_name}: evaluate {project.target_id} ({', '.join(project.enabled_test_template_ids) or 'read-only'})"
        )
        report = svc.run_research(
            ResearchRunRequest(
                mcp_connection_id=connection_id,
                assessment_project_id=project_id,
                focus_query=focus,
                max_hypotheses=request.max_hypotheses,
                allow_deterministic_fallback=request.allow_deterministic_fallback,
            )
        )
        next_runs = tuple(dict.fromkeys([report.run_id, *project.linked_research_run_ids]))
        next_status: ProjectStatus = (
            "TESTING" if project.project_status in {"DRAFT", "READY"} else project.project_status
        )
        updated = project.model_copy(
            update={
                "linked_research_run_ids": next_runs,
                "project_status": next_status,
                "updated_at": _utc_now(),
            }
        )
        self._repo.save_project(updated)
        return updated, report

    def get_project_coverage(self, project_id: str) -> ProjectCoverageResponse:
        project = self._repo.get_project(project_id)
        if project is None:
            raise AssessmentProjectNotFoundError(
                f"Assessment project {project_id!r} not found."
            )
        target = self._targets.get_target(project.target_id)
        if target is None:
            return ProjectCoverageResponse(
                project_id=project.project_id,
                target_id=project.target_id,
                target_package_version=project.target_package_version,
                compatibility_status="TARGET_UNAVAILABLE",
                discovered_tool_count=0,
                supported_templates=(),
                enabled_test_template_ids=project.enabled_test_template_ids,
                rows=(),
            )
        supported = tuple(
            r.template_id
            for r in target.compatibility_items
            if r.status == "SUPPORTED_FOR_TESTING"
        )
        return ProjectCoverageResponse(
            project_id=project.project_id,
            target_id=target.target_id,
            target_package_version=target.package_version,
            protocol_version=target.protocol_version,
            compatibility_status=target.compatibility_status,
            discovered_tool_count=target.tool_count,
            supported_templates=supported,
            enabled_test_template_ids=project.enabled_test_template_ids,
            rows=target.compatibility_items,
        )

    def get_project_findings(self, project_id: str) -> tuple[SecurityFindingRecord, ...]:
        project = self._repo.get_project(project_id)
        if project is None:
            raise AssessmentProjectNotFoundError(
                f"Assessment project {project_id!r} not found."
            )
        return self._repo.list_linked_findings(
            target_id=project.target_id,
            research_run_ids=project.linked_research_run_ids,
            connection_ids=project.linked_connection_ids,
        )

    def get_project_report(self, project_id: str) -> ConsolidatedAssessmentReport:
        project = self._repo.get_project(project_id)
        if project is None:
            raise AssessmentProjectNotFoundError(
                f"Assessment project {project_id!r} not found."
            )
        target = self._targets.get_target(project.target_id)
        findings = self.get_project_findings(project_id)
        reports: list[SecurityResearchReport] = []
        for run_id in project.linked_research_run_ids:
            rep = self._research_repo.get_report(run_id)
            if rep is not None:
                reports.append(rep)
        return build_consolidated_assessment_report(
            project=project,
            target=target,
            research_reports=tuple(reports),
            findings=findings,
        )
