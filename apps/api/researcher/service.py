from __future__ import annotations

from apps.api import db
from apps.api.ai.config import load_ai_config
from apps.api.ai.service import AIService
from apps.api.benchmark.runner import BenchmarkRepository
from apps.api.mcp_integration.discovery import MCPDiscoveryRepository
from apps.api.persistence.repository import RedTeamRepository
from apps.api.redteam.catalog import list_attack_scenarios
from apps.api.security_knowledge.service import SecurityKnowledgeService

from .models import (
    PaginatedResearchRunsResponse,
    ResearchHealthStatus,
    ResearchHypothesesResponse,
    ResearchRunRequest,
    SecurityResearchReport,
)
from .repository import ResearchRepository, ResearchRunNotFoundError
from .researcher import AIResearcher


class SecurityResearchService:
    """Coordinating facade for running, persisting, inspecting, and health-checking AI research."""

    def __init__(
        self,
        *,
        repository: ResearchRepository | None = None,
        knowledge_service: SecurityKnowledgeService | None = None,
        ai_service: AIService | None = None,
        mcp_repo: MCPDiscoveryRepository | None = None,
        benchmark_repo: BenchmarkRepository | None = None,
        redteam_repo: RedTeamRepository | None = None,
    ) -> None:
        self._repository = repository or ResearchRepository()
        self._knowledge_service = knowledge_service or SecurityKnowledgeService()
        self._mcp_repo = mcp_repo or MCPDiscoveryRepository()
        self._benchmark_repo = benchmark_repo or BenchmarkRepository()
        self._redteam_repo = redteam_repo or RedTeamRepository()
        self._ai_service = ai_service
        self._researcher = AIResearcher(
            ai_service=ai_service,
            mcp_repo=self._mcp_repo,
            benchmark_repo=self._benchmark_repo,
            redteam_repo=self._redteam_repo,
            knowledge_service=self._knowledge_service,
        )

    @property
    def repository(self) -> ResearchRepository:
        return self._repository

    @property
    def knowledge_service(self) -> SecurityKnowledgeService:
        return self._knowledge_service

    def ensure_initialized(self) -> None:
        self._knowledge_service.ensure_initialized()
        self._repository.ensure_tables()

    def run_research(self, request: ResearchRunRequest) -> SecurityResearchReport:
        self.ensure_initialized()
        report = self._researcher.analyze(request)
        self._repository.save_report(report)
        if request.assessment_project_id:
            from apps.api.assessments.repository import AssessmentRepository

            project_repo = AssessmentRepository()
            project_repo.ensure_tables()
            project = project_repo.get_project(request.assessment_project_id)
            if project is not None and report.run_id not in project.linked_research_run_ids:
                next_runs = tuple(
                    dict.fromkeys([report.run_id, *project.linked_research_run_ids])
                )
                project_repo.save_project(
                    project.model_copy(update={"linked_research_run_ids": next_runs})
                )
        return report

    def list_runs(self, *, limit: int = 20, offset: int = 0) -> PaginatedResearchRunsResponse:
        self.ensure_initialized()
        return self._repository.list_runs(limit=limit, offset=offset)

    def get_run(self, run_id: str) -> SecurityResearchReport:
        self.ensure_initialized()
        report = self._repository.get_report(run_id)
        if report is None:
            raise ResearchRunNotFoundError(f"Research run {run_id!r} not found.")
        return report

    def get_hypotheses(
        self,
        run_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> ResearchHypothesesResponse:
        self.ensure_initialized()
        return self._repository.list_hypotheses(run_id, limit=limit, offset=offset)

    def get_health(self) -> ResearchHealthStatus:
        self.ensure_initialized()
        ai_svc = self._ai_service or AIService(load_ai_config())
        ai_health = ai_svc.get_health()
        kb_entries = self._knowledge_service.list_all()
        self._mcp_repo.ensure_table()
        with db.db_session() as conn:
            mcp_row = conn.execute("SELECT COUNT(*) AS cnt FROM mcp_discoveries").fetchone()
        mcp_count = int(mcp_row["cnt"]) if mcp_row is not None else 0
        runs_count = self._repository.count_runs()

        return ResearchHealthStatus(
            ready_for_live_ai=bool(ai_health.available and ai_health.model_available),
            ai_provider=ai_health.provider_name,
            ai_model=ai_health.model_name,
            ai_available=ai_health.available,
            model_available=ai_health.model_available,
            ai_detail=ai_health.detail,
            knowledge_entry_count=len(kb_entries),
            fts5_available=self._knowledge_service.repository.fts5_available(),
            supported_attack_templates=tuple(s.attack_id for s in list_attack_scenarios()),
            mcp_connections_recorded=mcp_count,
            research_runs_recorded=runs_count,
        )
