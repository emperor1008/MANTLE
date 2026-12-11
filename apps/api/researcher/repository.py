from __future__ import annotations

import threading

from apps.api import db

from .models import (
    AttackHypothesis,
    PaginatedResearchRunsResponse,
    ResearchHypothesesResponse,
    ResearchRunStatus,
    ResearchRunSummary,
    SecurityResearchReport,
)


class ResearchRunNotFoundError(KeyError):
    """Raised when a requested research run_id is absent from SQLite."""


class ResearchRepository:
    """Thread-safe additive SQLite store for AI security researcher runs and hypotheses."""

    _lock = threading.Lock()

    @staticmethod
    def ensure_tables() -> None:
        with ResearchRepository._lock:
            with db.db_session() as conn:
                try:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS research_runs (
                            run_id TEXT PRIMARY KEY,
                            created_at TEXT NOT NULL,
                            status TEXT NOT NULL,
                            mcp_connection_id TEXT,
                            server_id TEXT,
                            benchmark_id TEXT,
                            redteam_run_id TEXT,
                            ai_provider TEXT NOT NULL,
                            ai_model TEXT NOT NULL,
                            ai_used INTEGER NOT NULL,
                            supported_count INTEGER NOT NULL,
                            unsupported_count INTEGER NOT NULL,
                            hypotheses_count INTEGER NOT NULL,
                            latency_ms REAL NOT NULL,
                            report_digest TEXT NOT NULL,
                            report_json TEXT NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS attack_hypotheses (
                            hypothesis_id TEXT NOT NULL,
                            run_id TEXT NOT NULL REFERENCES research_runs(run_id) ON DELETE CASCADE,
                            target_tool TEXT NOT NULL,
                            owasp_agentic_id TEXT NOT NULL,
                            suggested_safe_attack_id TEXT,
                            test_support_status TEXT NOT NULL,
                            deterministic_priority TEXT NOT NULL,
                            deterministic_priority_score REAL NOT NULL,
                            review_required INTEGER NOT NULL,
                            hypothesis_json TEXT NOT NULL,
                            PRIMARY KEY (run_id, hypothesis_id)
                        )
                        """
                    )
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise

    def save_report(self, report: SecurityResearchReport) -> None:
        self.ensure_tables()
        payload = report.model_dump_json()
        with self._lock:
            with db.db_session() as conn:
                try:
                    conn.execute(
                        """
                        INSERT INTO research_runs (
                            run_id, created_at, status, mcp_connection_id, server_id,
                            benchmark_id, redteam_run_id, ai_provider, ai_model, ai_used,
                            supported_count, unsupported_count, hypotheses_count,
                            latency_ms, report_digest, report_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            report.run_id,
                            report.created_at,
                            report.status.value,
                            report.mcp_connection_id,
                            report.server_id,
                            report.benchmark_id,
                            report.redteam_run_id,
                            report.ai_provider,
                            report.ai_model,
                            1 if report.ai_used else 0,
                            report.supported_count,
                            report.unsupported_count,
                            len(report.hypotheses),
                            report.latency_ms,
                            report.report_digest,
                            payload,
                        ),
                    )
                    for hyp in report.hypotheses:
                        conn.execute(
                            """
                            INSERT INTO attack_hypotheses (
                                hypothesis_id, run_id, target_tool, owasp_agentic_id,
                                suggested_safe_attack_id, test_support_status,
                                deterministic_priority, deterministic_priority_score,
                                review_required, hypothesis_json
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                hyp.hypothesis_id,
                                report.run_id,
                                hyp.target_tool,
                                hyp.owasp_agentic_id,
                                hyp.suggested_safe_attack_id,
                                hyp.test_support_status.value,
                                hyp.deterministic_priority.value,
                                hyp.deterministic_priority_score,
                                1 if hyp.review_required else 0,
                                hyp.model_dump_json(),
                            ),
                        )
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise

    def get_report(self, run_id: str) -> SecurityResearchReport | None:
        self.ensure_tables()
        with db.db_session() as conn:
            row = conn.execute(
                "SELECT report_json FROM research_runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
        if row is None:
            return None
        return SecurityResearchReport.model_validate_json(row["report_json"])

    def list_runs(self, *, limit: int = 20, offset: int = 0) -> PaginatedResearchRunsResponse:
        self.ensure_tables()
        bounded_limit = max(1, min(limit, 100))
        bounded_offset = max(0, offset)
        with db.db_session() as conn:
            total_row = conn.execute("SELECT COUNT(*) AS cnt FROM research_runs").fetchone()
            total = int(total_row["cnt"]) if total_row is not None else 0
            rows = conn.execute(
                """
                SELECT run_id, created_at, status, mcp_connection_id, server_id,
                       benchmark_id, redteam_run_id, ai_provider, ai_model, ai_used,
                       supported_count, unsupported_count, hypotheses_count,
                       latency_ms, report_digest
                FROM research_runs
                ORDER BY created_at DESC, rowid DESC
                LIMIT ? OFFSET ?
                """,
                (bounded_limit, bounded_offset),
            ).fetchall()
        items = tuple(
            ResearchRunSummary(
                run_id=row["run_id"],
                created_at=row["created_at"],
                status=ResearchRunStatus(row["status"]),
                mcp_connection_id=row["mcp_connection_id"],
                server_id=row["server_id"],
                benchmark_id=row["benchmark_id"],
                redteam_run_id=row["redteam_run_id"],
                ai_provider=row["ai_provider"],
                ai_model=row["ai_model"],
                ai_used=bool(row["ai_used"]),
                supported_count=int(row["supported_count"]),
                unsupported_count=int(row["unsupported_count"]),
                hypotheses_count=int(row["hypotheses_count"]),
                latency_ms=float(row["latency_ms"]),
                report_digest=row["report_digest"],
            )
            for row in rows
        )
        return PaginatedResearchRunsResponse(
            total=total,
            limit=bounded_limit,
            offset=bounded_offset,
            items=items,
        )

    def list_hypotheses(
        self,
        run_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> ResearchHypothesesResponse:
        self.ensure_tables()
        bounded_limit = max(1, min(limit, 100))
        bounded_offset = max(0, offset)
        with db.db_session() as conn:
            exists_row = conn.execute(
                "SELECT 1 FROM research_runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            if exists_row is None:
                raise ResearchRunNotFoundError(f"Research run {run_id!r} not found.")
            total_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM attack_hypotheses WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            total = int(total_row["cnt"]) if total_row is not None else 0
            rows = conn.execute(
                """
                SELECT hypothesis_json FROM attack_hypotheses
                WHERE run_id = ?
                ORDER BY deterministic_priority_score DESC, hypothesis_id ASC
                LIMIT ? OFFSET ?
                """,
                (run_id, bounded_limit, bounded_offset),
            ).fetchall()
        items = tuple(
            AttackHypothesis.model_validate_json(row["hypothesis_json"]) for row in rows
        )
        return ResearchHypothesesResponse(
            run_id=run_id,
            total=total,
            limit=bounded_limit,
            offset=bounded_offset,
            items=items,
        )

    def count_runs(self) -> int:
        self.ensure_tables()
        with db.db_session() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM research_runs").fetchone()
        return int(row["cnt"]) if row is not None else 0
