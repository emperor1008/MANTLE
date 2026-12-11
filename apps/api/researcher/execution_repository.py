from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
from typing import Any

from apps.api import db
from apps.api.security.canonical import canonical_json

from .approval import (
    ApprovalError,
    DuplicateExecutionError,
    ExecutionNotFoundError,
    PlanExpiredError,
    PlanNotFoundError,
    PlanValidationError,
    is_expired,
    utc_iso,
    verify_plan_integrity,
)
from .execution_models import (
    ApprovalAuditEvent,
    ApprovalRecord,
    ExecutionWorkflowStatus,
    HypothesisExecutionResult,
    PaginatedFindingsResponse,
    ResearchRegressionDefinition,
    SecurityFindingClassification,
    SecurityFindingRecord,
    TestExecutionPlan,
)
from .repository import ResearchRepository


class ResearchExecutionRepository:
    """Thread-safe additive SQLite repository for plans, approvals, executions, findings, and regressions."""

    _lock = threading.Lock()

    @staticmethod
    def ensure_tables() -> None:
        ResearchRepository.ensure_tables()
        with ResearchExecutionRepository._lock:
            with db.db_session() as conn:
                try:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS test_execution_plans (
                            plan_id TEXT PRIMARY KEY,
                            research_run_id TEXT NOT NULL REFERENCES research_runs(run_id) ON DELETE CASCADE,
                            hypothesis_id TEXT NOT NULL,
                            connection_id TEXT NOT NULL,
                            target_server_id TEXT NOT NULL,
                            attack_template_id TEXT NOT NULL,
                            status TEXT NOT NULL,
                            created_at TEXT NOT NULL,
                            expires_at TEXT NOT NULL,
                            plan_digest TEXT NOT NULL,
                            plan_json TEXT NOT NULL,
                            FOREIGN KEY (research_run_id, hypothesis_id)
                                REFERENCES attack_hypotheses(run_id, hypothesis_id) ON DELETE CASCADE
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS plan_approvals (
                            approval_id TEXT PRIMARY KEY,
                            plan_id TEXT NOT NULL UNIQUE REFERENCES test_execution_plans(plan_id) ON DELETE CASCADE,
                            research_run_id TEXT NOT NULL,
                            hypothesis_id TEXT NOT NULL,
                            connection_id TEXT NOT NULL,
                            attack_template_id TEXT NOT NULL,
                            plan_digest TEXT NOT NULL,
                            approver_id TEXT NOT NULL,
                            approval_token_sha256 TEXT NOT NULL,
                            approved_at TEXT NOT NULL,
                            expires_at TEXT NOT NULL,
                            consumed INTEGER NOT NULL DEFAULT 0,
                            consumed_at TEXT,
                            approval_json TEXT NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS hypothesis_executions (
                            execution_id TEXT PRIMARY KEY,
                            plan_id TEXT NOT NULL UNIQUE REFERENCES test_execution_plans(plan_id) ON DELETE CASCADE,
                            research_run_id TEXT NOT NULL REFERENCES research_runs(run_id) ON DELETE CASCADE,
                            hypothesis_id TEXT NOT NULL,
                            approval_id TEXT NOT NULL REFERENCES plan_approvals(approval_id) ON DELETE RESTRICT,
                            target_server_id TEXT NOT NULL,
                            attack_template_id TEXT NOT NULL,
                            workflow_status TEXT NOT NULL,
                            finding_classification TEXT NOT NULL,
                            audit_chain_valid INTEGER NOT NULL,
                            started_at TEXT NOT NULL,
                            completed_at TEXT NOT NULL,
                            result_digest TEXT NOT NULL,
                            result_json TEXT NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS security_findings (
                            finding_id TEXT PRIMARY KEY,
                            research_run_id TEXT NOT NULL REFERENCES research_runs(run_id) ON DELETE CASCADE,
                            hypothesis_id TEXT NOT NULL,
                            plan_id TEXT NOT NULL REFERENCES test_execution_plans(plan_id) ON DELETE CASCADE,
                            execution_id TEXT NOT NULL UNIQUE REFERENCES hypothesis_executions(execution_id) ON DELETE CASCADE,
                            connection_id TEXT NOT NULL,
                            target_server_id TEXT NOT NULL,
                            attack_template_id TEXT NOT NULL,
                            classification TEXT NOT NULL,
                            workflow_status TEXT NOT NULL,
                            created_at TEXT NOT NULL,
                            finding_digest TEXT NOT NULL,
                            finding_json TEXT NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS approval_audit_events (
                            event_id TEXT PRIMARY KEY,
                            plan_id TEXT NOT NULL REFERENCES test_execution_plans(plan_id) ON DELETE CASCADE,
                            research_run_id TEXT NOT NULL,
                            hypothesis_id TEXT NOT NULL,
                            event_type TEXT NOT NULL,
                            actor_id TEXT NOT NULL,
                            detail TEXT NOT NULL,
                            timestamp TEXT NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS research_regressions (
                            regression_id TEXT PRIMARY KEY,
                            name TEXT NOT NULL,
                            source_research_run_id TEXT NOT NULL REFERENCES research_runs(run_id) ON DELETE RESTRICT,
                            source_hypothesis_id TEXT NOT NULL,
                            source_plan_id TEXT NOT NULL REFERENCES test_execution_plans(plan_id) ON DELETE RESTRICT,
                            source_execution_id TEXT NOT NULL REFERENCES hypothesis_executions(execution_id) ON DELETE RESTRICT,
                            finding_id TEXT NOT NULL REFERENCES security_findings(finding_id) ON DELETE RESTRICT,
                            attack_template_id TEXT NOT NULL,
                            target_server_id TEXT NOT NULL,
                            expected_classification TEXT NOT NULL,
                            created_at TEXT NOT NULL,
                            last_run_at TEXT,
                            last_classification TEXT,
                            regression_detected INTEGER NOT NULL DEFAULT 0,
                            regression_json TEXT NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE INDEX IF NOT EXISTS idx_exec_plans_run
                            ON test_execution_plans(research_run_id, hypothesis_id)
                        """
                    )
                    conn.execute(
                        """
                        CREATE INDEX IF NOT EXISTS idx_findings_run
                            ON security_findings(research_run_id, created_at)
                        """
                    )
                    conn.execute(
                        """
                        CREATE INDEX IF NOT EXISTS idx_approval_audit_plan
                            ON approval_audit_events(plan_id, timestamp)
                        """
                    )
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO metadata (key, value)
                        VALUES ('research_execution_schema_version', '1')
                        """
                    )
                    for tbl, col in (
                        ("test_execution_plans", "created_by_user_id"),
                        ("test_execution_plans", "created_by_username"),
                        ("plan_approvals", "approver_user_id"),
                        ("plan_approvals", "approver_username"),
                    ):
                        cols = {
                            str(r["name"])
                            for r in conn.execute(f"PRAGMA table_info({tbl});").fetchall()
                        }
                        if col not in cols:
                            conn.execute(f"ALTER TABLE {tbl} ADD COLUMN {col} TEXT;")
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise

    @staticmethod
    def _insert_audit_event(conn: sqlite3.Connection, event: ApprovalAuditEvent) -> None:
        conn.execute(
            """
            INSERT INTO approval_audit_events (
                event_id, plan_id, research_run_id, hypothesis_id,
                event_type, actor_id, detail, timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.event_id,
                event.plan_id,
                event.research_run_id,
                event.hypothesis_id,
                event.event_type,
                event.actor_id,
                event.detail,
                event.timestamp,
            ),
        )

    def save_plan(self, plan: TestExecutionPlan, audit_event: ApprovalAuditEvent) -> None:
        self.ensure_tables()
        payload = plan.model_dump_json()
        with self._lock:
            with db.db_session() as conn:
                try:
                    conn.execute(
                        """
                        INSERT INTO test_execution_plans (
                            plan_id, research_run_id, hypothesis_id, connection_id,
                            target_server_id, attack_template_id, status,
                            created_at, expires_at, plan_digest, plan_json,
                            created_by_user_id, created_by_username
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            plan.plan_id,
                            plan.research_run_id,
                            plan.hypothesis_id,
                            plan.connection_id,
                            plan.target_server_id,
                            plan.attack_template_id,
                            plan.status.value,
                            plan.created_at,
                            plan.expires_at,
                            plan.plan_digest,
                            payload,
                            plan.created_by_user_id,
                            plan.created_by_username,
                        ),
                    )
                    self._insert_audit_event(conn, audit_event)
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise

    @staticmethod
    def _decode_plan_row(row: sqlite3.Row) -> TestExecutionPlan:
        plan = TestExecutionPlan.model_validate_json(row["plan_json"])
        # Ensure indexed columns cannot silently diverge from stored JSON.
        reconstructed = plan.model_copy(
            update={
                "status": ExecutionWorkflowStatus(str(row["status"])),
                "target_server_id": str(row["target_server_id"]),
                "attack_template_id": str(row["attack_template_id"]),
                "connection_id": str(row["connection_id"]),
                "hypothesis_id": str(row["hypothesis_id"]),
                "research_run_id": str(row["research_run_id"]),
                "expires_at": str(row["expires_at"]),
                "plan_digest": str(row["plan_digest"]),
            }
        )
        return reconstructed

    def get_plan(self, plan_id: str) -> TestExecutionPlan | None:
        self.ensure_tables()
        with db.db_session() as conn:
            row = conn.execute(
                "SELECT * FROM test_execution_plans WHERE plan_id = ?",
                (plan_id,),
            ).fetchone()
        if row is None:
            return None
        return self._decode_plan_row(row)

    def list_plans_for_run(self, research_run_id: str) -> tuple[TestExecutionPlan, ...]:
        self.ensure_tables()
        with db.db_session() as conn:
            rows = conn.execute(
                """
                SELECT * FROM test_execution_plans
                WHERE research_run_id = ?
                ORDER BY created_at DESC, rowid DESC
                """,
                (research_run_id,),
            ).fetchall()
        return tuple(self._decode_plan_row(r) for r in rows)

    def list_pending_plans(self, *, limit: int = 50) -> tuple[TestExecutionPlan, ...]:
        self.ensure_tables()
        safe_limit = max(1, min(limit, 100))
        with db.db_session() as conn:
            rows = conn.execute(
                """
                SELECT * FROM test_execution_plans
                WHERE status IN ('AWAITING_APPROVAL', 'APPROVED')
                ORDER BY created_at DESC, rowid DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        return tuple(self._decode_plan_row(r) for r in rows)

    def update_plan_status(
        self,
        plan_id: str,
        new_status: ExecutionWorkflowStatus,
        *,
        audit_event: ApprovalAuditEvent | None = None,
    ) -> TestExecutionPlan:
        self.ensure_tables()
        with self._lock:
            with db.db_session() as conn:
                try:
                    row = conn.execute(
                        "SELECT * FROM test_execution_plans WHERE plan_id = ?",
                        (plan_id,),
                    ).fetchone()
                    if row is None:
                        raise PlanNotFoundError(f"Execution plan {plan_id!r} not found.")
                    updated = self._decode_plan_row(row).model_copy(
                        update={"status": new_status}
                    )
                    conn.execute(
                        """
                        UPDATE test_execution_plans
                        SET status = ?, plan_json = ?
                        WHERE plan_id = ?
                        """,
                        (new_status.value, updated.model_dump_json(), plan_id),
                    )
                    if audit_event is not None:
                        self._insert_audit_event(conn, audit_event)
                    conn.commit()
                    return updated
                except Exception:
                    conn.rollback()
                    raise

    def record_approval_atomically(
        self,
        *,
        plan_id: str,
        approval: ApprovalRecord,
        expected_plan_digest: str,
        expected_connection_id: str,
        expected_attack_template_id: str,
        audit_event: ApprovalAuditEvent,
        require_separated_approval: bool = False,
    ) -> TestExecutionPlan:
        """Atomically record a single approval per plan under lock, rejecting races/replays."""
        self.ensure_tables()
        with self._lock:
            with db.db_session() as conn:
                try:
                    row = conn.execute(
                        "SELECT * FROM test_execution_plans WHERE plan_id = ?",
                        (plan_id,),
                    ).fetchone()
                    if row is None:
                        raise PlanNotFoundError(f"Execution plan {plan_id!r} not found.")
                    plan = self._decode_plan_row(row)
                    verify_plan_integrity(plan)

                    if plan.status != ExecutionWorkflowStatus.AWAITING_APPROVAL:
                        raise ApprovalError(
                            f"Plan {plan_id} cannot be approved from status {plan.status.value}."
                        )
                    if is_expired(plan.expires_at):
                        raise PlanExpiredError(f"Execution plan {plan_id} has expired.")
                    if not hmac.compare_digest(expected_plan_digest, plan.plan_digest):
                        raise PlanValidationError("Approval digest does not match stored plan.")
                    if expected_connection_id != plan.connection_id:
                        raise ApprovalError("Cross-connection approval blocked.")
                    if expected_attack_template_id != plan.attack_template_id:
                        raise ApprovalError("Cross-template approval blocked.")
                    if require_separated_approval:
                        if not approval.approver_user_id or (
                            plan.created_by_user_id
                            and approval.approver_user_id == plan.created_by_user_id
                        ):
                            raise ApprovalError(
                                "Separation of duties violation: plan creator cannot approve their own execution plan."
                            )

                    existing = conn.execute(
                        "SELECT approval_id FROM plan_approvals WHERE plan_id = ?",
                        (plan_id,),
                    ).fetchone()
                    if existing is not None:
                        raise ApprovalError(
                            f"Duplicate approval blocked for plan {plan_id}."
                        )

                    conn.execute(
                        """
                        INSERT INTO plan_approvals (
                            approval_id, plan_id, research_run_id, hypothesis_id,
                            connection_id, attack_template_id, plan_digest,
                            approver_id, approver_user_id, approver_username,
                            approval_token_sha256, approved_at,
                            expires_at, consumed, consumed_at, approval_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?)
                        """,
                        (
                            approval.approval_id,
                            approval.plan_id,
                            approval.research_run_id,
                            approval.hypothesis_id,
                            approval.connection_id,
                            approval.attack_template_id,
                            approval.plan_digest,
                            approval.approver_id,
                            approval.approver_user_id,
                            approval.approver_username,
                            approval.approval_token_sha256,
                            approval.approved_at,
                            approval.expires_at,
                            approval.model_dump_json(),
                        ),
                    )
                    updated_plan = plan.model_copy(
                        update={"status": ExecutionWorkflowStatus.APPROVED}
                    )
                    conn.execute(
                        """
                        UPDATE test_execution_plans
                        SET status = ?, plan_json = ?
                        WHERE plan_id = ?
                        """,
                        (
                            ExecutionWorkflowStatus.APPROVED.value,
                            updated_plan.model_dump_json(),
                            plan_id,
                        ),
                    )
                    self._insert_audit_event(conn, audit_event)
                    conn.commit()
                    return updated_plan
                except Exception:
                    conn.rollback()
                    raise

    def consume_approval_and_mark_running(
        self,
        *,
        plan_id: str,
        approval_id: str,
        presented_nonce_sha256: str,
        expected_plan_digest: str,
        audit_event: ApprovalAuditEvent,
        require_separated_approval: bool = False,
    ) -> tuple[TestExecutionPlan, ApprovalRecord]:
        """Atomically verify & burn single-use approval nonce and mark plan RUNNING."""
        self.ensure_tables()
        consumed_at = utc_iso()
        with self._lock:
            with db.db_session() as conn:
                try:
                    plan_row = conn.execute(
                        "SELECT * FROM test_execution_plans WHERE plan_id = ?",
                        (plan_id,),
                    ).fetchone()
                    if plan_row is None:
                        raise PlanNotFoundError(f"Execution plan {plan_id!r} not found.")
                    plan = self._decode_plan_row(plan_row)
                    verify_plan_integrity(plan)

                    existing_exec = conn.execute(
                        "SELECT execution_id FROM hypothesis_executions WHERE plan_id = ?",
                        (plan_id,),
                    ).fetchone()
                    if existing_exec is not None or plan.status in {
                        ExecutionWorkflowStatus.RUNNING,
                        ExecutionWorkflowStatus.COMPLETED,
                        ExecutionWorkflowStatus.FAILED,
                        ExecutionWorkflowStatus.INCONCLUSIVE,
                    }:
                        raise DuplicateExecutionError(
                            f"Plan {plan_id} has already executed or is currently running."
                        )

                    if plan.status != ExecutionWorkflowStatus.APPROVED:
                        raise ApprovalError(
                            f"Explicit human approval required before execution (current status: {plan.status.value})."
                        )
                    if is_expired(plan.expires_at):
                        raise PlanExpiredError(f"Execution plan {plan_id} has expired.")
                    if not hmac.compare_digest(expected_plan_digest, plan.plan_digest):
                        raise PlanValidationError(
                            "Execution aborted: plan_digest does not match inspected plan."
                        )

                    app_row = conn.execute(
                        "SELECT * FROM plan_approvals WHERE approval_id = ? AND plan_id = ?",
                        (approval_id, plan_id),
                    ).fetchone()
                    if app_row is None:
                        raise ApprovalError(
                            f"Approval {approval_id!r} is missing or bound to another plan."
                        )
                    approval = ApprovalRecord.model_validate_json(app_row["approval_json"])
                    if int(app_row["consumed"]) != 0 or approval.consumed:
                        raise ApprovalError(
                            "Approval token replay rejected: single-use approval was already consumed."
                        )
                    if is_expired(str(app_row["expires_at"])):
                        raise PlanExpiredError("Approval token has expired.")
                    if (
                        str(app_row["connection_id"]) != plan.connection_id
                        or str(app_row["hypothesis_id"]) != plan.hypothesis_id
                        or str(app_row["attack_template_id"]) != plan.attack_template_id
                        or not hmac.compare_digest(str(app_row["plan_digest"]), plan.plan_digest)
                    ):
                        raise ApprovalError("Approval binding mismatch against execution plan.")
                    if require_separated_approval:
                        if not approval.approver_user_id or (
                            plan.created_by_user_id
                            and approval.approver_user_id == plan.created_by_user_id
                        ):
                            raise ApprovalError(
                                "Separation of duties violation: separate approver identity required before execution."
                            )
                    if not hmac.compare_digest(
                        presented_nonce_sha256, str(app_row["approval_token_sha256"])
                    ):
                        raise ApprovalError("Invalid single-use approval nonce.")

                    cursor = conn.execute(
                        """
                        UPDATE plan_approvals
                        SET consumed = 1, consumed_at = ?
                        WHERE approval_id = ? AND plan_id = ? AND consumed = 0
                        """,
                        (consumed_at, approval_id, plan_id),
                    )
                    if cursor.rowcount != 1:
                        raise ApprovalError("Concurrent approval replay blocked.")

                    burned_approval = approval.model_copy(
                        update={"consumed": True, "consumed_at": consumed_at}
                    )
                    conn.execute(
                        "UPDATE plan_approvals SET approval_json = ? WHERE approval_id = ?",
                        (burned_approval.model_dump_json(), approval_id),
                    )
                    running_plan = plan.model_copy(
                        update={"status": ExecutionWorkflowStatus.RUNNING}
                    )
                    conn.execute(
                        "UPDATE test_execution_plans SET status = ?, plan_json = ? WHERE plan_id = ?",
                        (
                            ExecutionWorkflowStatus.RUNNING.value,
                            running_plan.model_dump_json(),
                            plan_id,
                        ),
                    )
                    self._insert_audit_event(conn, audit_event)
                    conn.commit()
                    return running_plan, burned_approval
                except Exception:
                    conn.rollback()
                    raise

    def save_execution_and_finding(
        self,
        *,
        execution: HypothesisExecutionResult,
        finding: SecurityFindingRecord,
        audit_event: ApprovalAuditEvent,
    ) -> None:
        self.ensure_tables()
        with self._lock:
            with db.db_session() as conn:
                try:
                    plan_row = conn.execute(
                        "SELECT * FROM test_execution_plans WHERE plan_id = ?",
                        (execution.plan_id,),
                    ).fetchone()
                    if plan_row is None:
                        raise PlanNotFoundError(f"Execution plan {execution.plan_id!r} not found.")
                    final_plan = self._decode_plan_row(plan_row).model_copy(
                        update={"status": execution.workflow_status}
                    )
                    conn.execute(
                        "UPDATE test_execution_plans SET status = ?, plan_json = ? WHERE plan_id = ?",
                        (
                            execution.workflow_status.value,
                            final_plan.model_dump_json(),
                            execution.plan_id,
                        ),
                    )
                    conn.execute(
                        """
                        INSERT INTO hypothesis_executions (
                            execution_id, plan_id, research_run_id, hypothesis_id,
                            approval_id, target_server_id, attack_template_id,
                            workflow_status, finding_classification, audit_chain_valid,
                            started_at, completed_at, result_digest, result_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            execution.execution_id,
                            execution.plan_id,
                            execution.research_run_id,
                            execution.hypothesis_id,
                            execution.approval_id,
                            execution.target_server_id,
                            execution.attack_template_id,
                            execution.workflow_status.value,
                            execution.finding_classification.value,
                            1 if execution.audit_chain_valid else 0,
                            execution.started_at,
                            execution.completed_at,
                            execution.result_digest,
                            execution.model_dump_json(),
                        ),
                    )
                    conn.execute(
                        """
                        INSERT INTO security_findings (
                            finding_id, research_run_id, hypothesis_id, plan_id,
                            execution_id, connection_id, target_server_id,
                            attack_template_id, classification, workflow_status,
                            created_at, finding_digest, finding_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            finding.finding_id,
                            finding.research_run_id,
                            finding.hypothesis_id,
                            finding.plan_id,
                            finding.execution_id,
                            finding.connection_id,
                            finding.target_server_id,
                            finding.attack_template_id,
                            finding.classification.value,
                            finding.workflow_status.value,
                            finding.created_at,
                            finding.finding_digest,
                            finding.model_dump_json(),
                        ),
                    )
                    self._insert_audit_event(conn, audit_event)
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise

    def get_execution(self, execution_id: str) -> HypothesisExecutionResult | None:
        self.ensure_tables()
        with db.db_session() as conn:
            row = conn.execute(
                "SELECT result_json FROM hypothesis_executions WHERE execution_id = ?",
                (execution_id,),
            ).fetchone()
        if row is None:
            return None
        return HypothesisExecutionResult.model_validate_json(row["result_json"])

    def get_approval_for_plan(self, plan_id: str) -> ApprovalRecord | None:
        self.ensure_tables()
        with db.db_session() as conn:
            row = conn.execute(
                "SELECT approval_json FROM plan_approvals WHERE plan_id = ?",
                (plan_id,),
            ).fetchone()
        if row is None:
            return None
        return ApprovalRecord.model_validate_json(row["approval_json"])

    def get_finding(self, finding_id: str) -> SecurityFindingRecord | None:
        self.ensure_tables()
        with db.db_session() as conn:
            row = conn.execute(
                "SELECT finding_json FROM security_findings WHERE finding_id = ?",
                (finding_id,),
            ).fetchone()
        if row is None:
            return None
        return SecurityFindingRecord.model_validate_json(row["finding_json"])

    def get_finding_by_execution(self, execution_id: str) -> SecurityFindingRecord | None:
        self.ensure_tables()
        with db.db_session() as conn:
            row = conn.execute(
                "SELECT finding_json FROM security_findings WHERE execution_id = ?",
                (execution_id,),
            ).fetchone()
        if row is None:
            return None
        return SecurityFindingRecord.model_validate_json(row["finding_json"])

    def list_findings(
        self,
        research_run_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> PaginatedFindingsResponse:
        self.ensure_tables()
        bounded_limit = max(1, min(limit, 100))
        bounded_offset = max(0, offset)
        with db.db_session() as conn:
            total_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM security_findings WHERE research_run_id = ?",
                (research_run_id,),
            ).fetchone()
            total = int(total_row["cnt"]) if total_row is not None else 0
            rows = conn.execute(
                """
                SELECT finding_json FROM security_findings
                WHERE research_run_id = ?
                ORDER BY created_at DESC, rowid DESC
                LIMIT ? OFFSET ?
                """,
                (research_run_id, bounded_limit, bounded_offset),
            ).fetchall()
        items = tuple(
            SecurityFindingRecord.model_validate_json(r["finding_json"]) for r in rows
        )
        return PaginatedFindingsResponse(
            research_run_id=research_run_id,
            total=total,
            limit=bounded_limit,
            offset=bounded_offset,
            items=items,
        )

    def list_audit_events(self, plan_id: str) -> tuple[ApprovalAuditEvent, ...]:
        self.ensure_tables()
        with db.db_session() as conn:
            rows = conn.execute(
                """
                SELECT * FROM approval_audit_events
                WHERE plan_id = ?
                ORDER BY timestamp ASC, rowid ASC
                """,
                (plan_id,),
            ).fetchall()
        return tuple(
            ApprovalAuditEvent(
                event_id=str(r["event_id"]),
                plan_id=str(r["plan_id"]),
                research_run_id=str(r["research_run_id"]),
                hypothesis_id=str(r["hypothesis_id"]),
                event_type=str(r["event_type"]),
                actor_id=str(r["actor_id"]),
                detail=str(r["detail"]),
                timestamp=str(r["timestamp"]),
            )
            for r in rows
        )

    def save_regression(self, regression: ResearchRegressionDefinition) -> None:
        self.ensure_tables()
        with self._lock:
            with db.db_session() as conn:
                try:
                    conn.execute(
                        """
                        INSERT INTO research_regressions (
                            regression_id, name, source_research_run_id, source_hypothesis_id,
                            source_plan_id, source_execution_id, finding_id, attack_template_id,
                            target_server_id, expected_classification, created_at,
                            last_run_at, last_classification, regression_detected, regression_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            regression.regression_id,
                            regression.name,
                            regression.source_research_run_id,
                            regression.source_hypothesis_id,
                            regression.source_plan_id,
                            regression.source_execution_id,
                            regression.finding_id,
                            regression.attack_template_id,
                            regression.target_server_id,
                            regression.expected_classification.value,
                            regression.created_at,
                            regression.last_run_at,
                            (
                                regression.last_classification.value
                                if regression.last_classification
                                else None
                            ),
                            1 if regression.regression_detected else 0,
                            regression.model_dump_json(),
                        ),
                    )
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise

    def get_regression(self, regression_id: str) -> ResearchRegressionDefinition | None:
        self.ensure_tables()
        with db.db_session() as conn:
            row = conn.execute(
                "SELECT regression_json FROM research_regressions WHERE regression_id = ?",
                (regression_id,),
            ).fetchone()
        if row is None:
            return None
        return ResearchRegressionDefinition.model_validate_json(row["regression_json"])

    def list_regressions(self) -> tuple[ResearchRegressionDefinition, ...]:
        self.ensure_tables()
        with db.db_session() as conn:
            rows = conn.execute(
                "SELECT regression_json FROM research_regressions ORDER BY created_at DESC, rowid DESC"
            ).fetchall()
        return tuple(
            ResearchRegressionDefinition.model_validate_json(r["regression_json"]) for r in rows
        )

    def update_regression_rerun(self, regression: ResearchRegressionDefinition) -> None:
        self.ensure_tables()
        with self._lock:
            with db.db_session() as conn:
                try:
                    conn.execute(
                        """
                        UPDATE research_regressions
                        SET last_run_at = ?, last_classification = ?, regression_detected = ?,
                            regression_json = ?
                        WHERE regression_id = ?
                        """,
                        (
                            regression.last_run_at,
                            (
                                regression.last_classification.value
                                if regression.last_classification
                                else None
                            ),
                            1 if regression.regression_detected else 0,
                            regression.model_dump_json(),
                            regression.regression_id,
                        ),
                    )
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
