from __future__ import annotations

import json
import threading
from typing import Iterable

from apps.api import db
from apps.api.researcher.execution_models import SecurityFindingRecord

from .models import AssessmentProjectRecord


class AssessmentProjectNotFoundError(KeyError):
    """Raised when a requested assessment project_id does not exist."""


class AssessmentRepository:
    """Thread-safe additive SQLite store for assessment projects referencing existing records."""

    _lock = threading.Lock()

    @staticmethod
    def ensure_tables() -> None:
        with AssessmentRepository._lock:
            with db.db_session() as conn:
                conn.execute("PRAGMA foreign_keys = ON;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS assessment_projects (
                        project_id TEXT PRIMARY KEY,
                        project_name TEXT NOT NULL,
                        description TEXT NOT NULL,
                        target_id TEXT NOT NULL,
                        server_kind TEXT NOT NULL,
                        target_package_version TEXT,
                        project_status TEXT NOT NULL CHECK (
                            project_status IN ('DRAFT', 'READY', 'TESTING', 'COMPLETED', 'ARCHIVED')
                        ),
                        scope_profile_json TEXT NOT NULL,
                        enabled_template_ids_json TEXT NOT NULL,
                        linked_research_run_ids_json TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        project_json TEXT NOT NULL,
                        created_by_user_id TEXT,
                        updated_by_user_id TEXT
                    )
                    """
                )
                cols = {
                    str(r["name"])
                    for r in conn.execute("PRAGMA table_info(assessment_projects);").fetchall()
                }
                for col in ("created_by_user_id", "updated_by_user_id"):
                    if col not in cols:
                        conn.execute(f"ALTER TABLE assessment_projects ADD COLUMN {col} TEXT;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS assessment_project_templates (
                        project_id TEXT NOT NULL REFERENCES assessment_projects(project_id) ON DELETE CASCADE,
                        template_id TEXT NOT NULL,
                        enabled_at TEXT NOT NULL,
                        PRIMARY KEY (project_id, template_id)
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS assessment_project_discoveries (
                        project_id TEXT NOT NULL REFERENCES assessment_projects(project_id) ON DELETE CASCADE,
                        connection_id TEXT NOT NULL,
                        target_id TEXT NOT NULL,
                        discovered_at TEXT NOT NULL,
                        PRIMARY KEY (project_id, connection_id)
                    )
                    """
                )
                conn.commit()

    def save_project(self, project: AssessmentProjectRecord) -> None:
        self.ensure_tables()
        payload = json.dumps(project.model_dump(mode="json"))
        with self._lock:
            with db.db_session() as conn:
                with conn:
                    conn.execute("PRAGMA foreign_keys = ON;")
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO assessment_projects (
                            project_id, project_name, description, target_id, server_kind,
                            target_package_version, project_status, scope_profile_json,
                            enabled_template_ids_json, linked_research_run_ids_json,
                            created_at, updated_at, project_json,
                            created_by_user_id, updated_by_user_id
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            project.project_id,
                            project.project_name,
                            project.description,
                            project.target_id,
                            project.server_kind,
                            project.target_package_version,
                            project.project_status,
                            json.dumps(project.scope_profile.model_dump(mode="json")),
                            json.dumps(list(project.enabled_test_template_ids)),
                            json.dumps(list(project.linked_research_run_ids)),
                            project.created_at,
                            project.updated_at,
                            payload,
                            project.created_by_user_id,
                            project.updated_by_user_id,
                        ),
                    )
                    conn.execute(
                        "DELETE FROM assessment_project_templates WHERE project_id = ?",
                        (project.project_id,),
                    )
                    for tpl in project.enabled_test_template_ids:
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO assessment_project_templates (
                                project_id, template_id, enabled_at
                            ) VALUES (?, ?, ?)
                            """,
                            (project.project_id, tpl, project.updated_at),
                        )

    def link_discovery(
        self,
        *,
        project_id: str,
        connection_id: str,
        target_id: str,
        discovered_at: str,
    ) -> None:
        self.ensure_tables()
        with self._lock:
            with db.db_session() as conn:
                with conn:
                    conn.execute("PRAGMA foreign_keys = ON;")
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO assessment_project_discoveries (
                            project_id, connection_id, target_id, discovered_at
                        ) VALUES (?, ?, ?, ?)
                        """,
                        (project_id, connection_id, target_id, discovered_at),
                    )

    def get_project(self, project_id: str) -> AssessmentProjectRecord | None:
        self.ensure_tables()
        with db.db_session() as conn:
            row = conn.execute(
                "SELECT project_json FROM assessment_projects WHERE project_id = ?",
                (project_id,),
            ).fetchone()
            if row is None:
                return None
            disc_rows = conn.execute(
                """
                SELECT connection_id FROM assessment_project_discoveries
                WHERE project_id = ?
                ORDER BY discovered_at DESC
                """,
                (project_id,),
            ).fetchall()
        project = AssessmentProjectRecord.model_validate_json(row["project_json"])
        linked_conns = tuple(
            dict.fromkeys(
                [*project.linked_connection_ids, *(str(r["connection_id"]) for r in disc_rows)]
            )
        )
        if linked_conns != project.linked_connection_ids:
            return project.model_copy(update={"linked_connection_ids": linked_conns})
        return project

    def list_projects(
        self,
        *,
        limit: int = 20,
        offset: int = 0,
        target_id: str | None = None,
    ) -> tuple[int, tuple[AssessmentProjectRecord, ...]]:
        self.ensure_tables()
        bounded_limit = max(1, min(limit, 100))
        bounded_offset = max(0, offset)
        with db.db_session() as conn:
            if target_id:
                total_row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM assessment_projects WHERE target_id = ?",
                    (target_id,),
                ).fetchone()
                rows = conn.execute(
                    """
                    SELECT project_json FROM assessment_projects
                    WHERE target_id = ?
                    ORDER BY updated_at DESC, rowid DESC
                    LIMIT ? OFFSET ?
                    """,
                    (target_id, bounded_limit, bounded_offset),
                ).fetchall()
            else:
                total_row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM assessment_projects"
                ).fetchone()
                rows = conn.execute(
                    """
                    SELECT project_json FROM assessment_projects
                    ORDER BY updated_at DESC, rowid DESC
                    LIMIT ? OFFSET ?
                    """,
                    (bounded_limit, bounded_offset),
                ).fetchall()
        total = int(total_row["cnt"]) if total_row else 0
        items = tuple(AssessmentProjectRecord.model_validate_json(r["project_json"]) for r in rows)
        return total, items

    def list_linked_findings(
        self,
        *,
        target_id: str,
        research_run_ids: Iterable[str],
        connection_ids: Iterable[str],
    ) -> tuple[SecurityFindingRecord, ...]:
        self.ensure_tables()
        run_list = list(dict.fromkeys(r for r in research_run_ids if r))
        conn_list = list(dict.fromkeys(c for c in connection_ids if c))
        if not run_list and not conn_list:
            return ()
        with db.db_session() as conn:
            exists = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='security_findings'"
            ).fetchone()
            if exists is None:
                return ()
            rows = conn.execute(
                """
                SELECT finding_json, research_run_id, connection_id
                FROM security_findings
                WHERE target_server_id = ?
                ORDER BY created_at DESC, rowid DESC
                """,
                (target_id,),
            ).fetchall()
        matched: list[SecurityFindingRecord] = []
        run_set = set(run_list)
        conn_set = set(conn_list)
        for row in rows:
            if row["research_run_id"] in run_set or row["connection_id"] in conn_set:
                matched.append(SecurityFindingRecord.model_validate_json(row["finding_json"]))
        return tuple(matched)
