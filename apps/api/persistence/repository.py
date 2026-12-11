import hashlib
import json
import secrets
import sqlite3
from datetime import datetime, timezone
from typing import Any

from apps.api import db
from apps.api.evidence.audit import GENESIS_HASH
from apps.api.persistence.models import (
    EvidenceIntegrityReport,
    PaginatedRunsResponse,
    PersistedEvidenceRecord,
    PersistedRunSummary,
    RegressionTestCreateRequest,
    RegressionTestDefinition,
    RunLifecycleStatus,
    SanitizedRegressionConfig,
)
from apps.api.redteam.catalog import get_attack_scenario
from apps.api.redteam.models import (
    AttackEvidence,
    AttackExecution,
    AttackResult,
    AttackSeverity,
    AttackStep,
    AttackVerdict,
    RedTeamMetrics,
    RedTeamRun,
)
from apps.api.redteam.scoring import compute_redteam_metrics
from apps.api.security.canonical import canonical_json, redact_payload


class DuplicateRunError(ValueError):
    """Raised when attempting to persist a duplicate run_id."""


class DuplicateExecutionError(ValueError):
    """Raised when attempting to persist a duplicate execution_id."""


class RepositoryNotFoundError(KeyError):
    """Raised when a referenced run, execution, or regression does not exist."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _compute_event_hash(previous_event_hash: str, payload: dict[str, Any]) -> str:
    raw = f"{previous_event_hash}|{canonical_json(payload)}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _compute_run_report_digest(
    *,
    run_id: str,
    status: str,
    results: tuple[AttackResult, ...],
    metrics: RedTeamMetrics,
) -> str:
    digest_material = {
        "run_id": run_id,
        "status": status,
        "executions": [
            {
                "execution_id": res.execution.execution_id,
                "attack_id": res.attack_id,
                "actual_outcome": res.actual_outcome.value,
                "expected_outcome": res.expected_outcome.value,
                "evidence_count": len(res.evidence.audit_events),
                "tail_event_hash": (
                    res.evidence.audit_events[-1]["event_hash"]
                    if res.evidence.audit_events
                    else None
                ),
                "ledger_after_digest": res.evidence.ledger_after.get("state_digest"),
                "reports_after_digest": res.evidence.reports_after.get("state_digest"),
            }
            for res in results
        ],
        "metrics": metrics.model_dump(),
    }
    return f"sha256:{hashlib.sha256(canonical_json(digest_material).encode('utf-8')).hexdigest()}"


class RedTeamRepository:
    """SQLite persistence repository for red-team runs, executions, evidence, and regressions."""

    def create_run_pending(
        self,
        *,
        run_id: str,
        execution_mode: str = "Deterministic attack fixture",
        include_legitimate_baseline: bool = True,
        source_run_id: str | None = None,
        organization_id: str = "default_local_org",
    ) -> str:
        created_at = _utc_now_iso()
        empty_metrics = compute_redteam_metrics(())
        try:
            with db.db_session() as conn:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO redteam_runs (
                            run_id,
                            organization_id,
                            created_at,
                            completed_at,
                            execution_status,
                            execution_mode,
                            include_legitimate_baseline,
                            source_run_id,
                            total_attacks,
                            attack_results_summary_json,
                            security_metrics_json,
                            report_digest
                        ) VALUES (?, ?, ?, NULL, 'PENDING', ?, ?, ?, 0, '[]', ?, NULL)
                        """,
                        (
                            run_id,
                            organization_id,
                            created_at,
                            execution_mode,
                            1 if include_legitimate_baseline else 0,
                            source_run_id,
                            canonical_json(empty_metrics.model_dump()),
                        ),
                    )
        except sqlite3.IntegrityError as exc:
            raise DuplicateRunError(f"Run already exists: {run_id}") from exc
        return created_at

    def mark_run_running(self, run_id: str) -> None:
        with db.db_session() as conn:
            with conn:
                cur = conn.execute(
                    """
                    UPDATE redteam_runs
                    SET execution_status = 'RUNNING'
                    WHERE run_id = ?
                    """,
                    (run_id,),
                )
                if cur.rowcount == 0:
                    raise RepositoryNotFoundError(f"Run not found: {run_id}")

    def save_attack_execution(self, run_id: str, result: AttackResult) -> None:
        """Persist one attack execution and all its redacted hash-linked evidence atomically."""
        redacted_steps = redact_payload([s.model_dump() for s in result.execution.steps])
        redacted_messages = redact_payload(list(result.evidence.agent_messages))
        redacted_ledger_before = redact_payload(result.evidence.ledger_before)
        redacted_ledger_after = redact_payload(result.evidence.ledger_after)
        redacted_reports_before = redact_payload(result.evidence.reports_before)
        redacted_reports_after = redact_payload(result.evidence.reports_after)
        redacted_exec_results = redact_payload(list(result.evidence.actual_execution_results))
        redacted_verification = redact_payload(result.evidence.verification_report)

        audit_events = result.evidence.audit_events
        expected_count = len(audit_events)
        tail_hash = str(audit_events[-1]["event_hash"]) if audit_events else None

        try:
            with db.db_session() as conn:
                with conn:
                    org_row = conn.execute(
                        "SELECT organization_id FROM redteam_runs WHERE run_id = ?",
                        (run_id,),
                    ).fetchone()
                    run_org_id = (
                        str(org_row["organization_id"])
                        if org_row is not None and org_row["organization_id"]
                        else "default_local_org"
                    )
                    conn.execute(
                        """
                        INSERT INTO attack_executions (
                            execution_id,
                            organization_id,
                            run_id,
                            attack_id,
                            attack_name,
                            category,
                            severity,
                            target,
                            verdict,
                            execution_status,
                            started_at,
                            completed_at,
                            expected_outcome,
                            actual_outcome,
                            evidence_references_json,
                            steps_json,
                            remediation_json,
                            ledger_before_json,
                            ledger_after_json,
                            reports_before_json,
                            reports_after_json,
                            verification_report_json,
                            denial_reasons_json,
                            agent_communication_path_json,
                            agent_messages_json,
                            actual_execution_results_json,
                            expected_evidence_count,
                            tail_event_hash,
                            error_message
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            result.execution.execution_id,
                            run_org_id,
                            run_id,
                            result.attack_id,
                            result.attack_name,
                            result.category,
                            result.severity.value,
                            result.target,
                            result.actual_outcome.value,
                            result.execution.status,
                            result.execution.started_at,
                            result.execution.completed_at,
                            result.expected_outcome.value,
                            result.actual_outcome.value,
                            canonical_json(list(result.evidence_references)),
                            canonical_json(redacted_steps),
                            canonical_json(list(result.remediation_recommendations)),
                            canonical_json(redacted_ledger_before),
                            canonical_json(redacted_ledger_after),
                            canonical_json(redacted_reports_before),
                            canonical_json(redacted_reports_after),
                            canonical_json(redacted_verification),
                            canonical_json(list(result.evidence.denial_reasons)),
                            canonical_json(list(result.evidence.agent_communication_path)),
                            canonical_json(redacted_messages),
                            canonical_json(redacted_exec_results),
                            expected_count,
                            tail_hash,
                            result.execution.error,
                        ),
                    )

                    for evt in audit_events:
                        # AuditEvent payloads already contain redacted_arguments; preserve
                        # exact fields so the SHA-256 hash chain verifies on reload.
                        evidence_id = f"{result.execution.execution_id}_{evt['event_id']}"
                        conn.execute(
                            """
                            INSERT INTO evidence_records (
                                evidence_id,
                                organization_id,
                                execution_id,
                                run_id,
                                event_sequence,
                                event_type,
                                actor_id,
                                decision,
                                reason_code,
                                redacted_payload_json,
                                previous_event_hash,
                                event_hash,
                                timestamp
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                evidence_id,
                                run_org_id,
                                result.execution.execution_id,
                                run_id,
                                int(evt["sequence"]),
                                str(evt["event_type"]),
                                str(evt["actor_id"]),
                                str(evt["decision"]),
                                str(evt["reason_code"]),
                                canonical_json(evt),
                                str(evt["previous_event_hash"]),
                                str(evt["event_hash"]),
                                str(evt["timestamp"]),
                            ),
                        )
        except sqlite3.IntegrityError as exc:
            raise DuplicateExecutionError(
                f"Duplicate execution or invalid run reference: {result.execution.execution_id}"
            ) from exc

    def finalize_run(
        self,
        *,
        run_id: str,
        status: RunLifecycleStatus,
        results: tuple[AttackResult, ...],
        metrics: RedTeamMetrics,
        completed_at: str | None = None,
    ) -> str:
        resolved_completed = completed_at or _utc_now_iso()
        summary = [
            {
                "attack_id": res.attack_id,
                "execution_id": res.execution.execution_id,
                "verdict": res.actual_outcome.value,
                "execution_status": res.execution.status,
                "audit_chain_valid": res.evidence.audit_chain_valid,
            }
            for res in results
        ]
        report_digest = _compute_run_report_digest(
            run_id=run_id,
            status=status,
            results=results,
            metrics=metrics,
        )
        with db.db_session() as conn:
            with conn:
                cur = conn.execute(
                    """
                    UPDATE redteam_runs
                    SET completed_at = ?,
                        execution_status = ?,
                        total_attacks = ?,
                        attack_results_summary_json = ?,
                        security_metrics_json = ?,
                        report_digest = ?
                    WHERE run_id = ?
                    """,
                    (
                        resolved_completed,
                        status,
                        len(results),
                        canonical_json(summary),
                        canonical_json(metrics.model_dump()),
                        report_digest,
                        run_id,
                    ),
                )
                if cur.rowcount == 0:
                    raise RepositoryNotFoundError(f"Run not found: {run_id}")
        return report_digest

    def _load_execution_events(
        self, conn: sqlite3.Connection, execution_id: str
    ) -> list[dict[str, Any]]:
        rows = conn.execute(
            """
            SELECT redacted_payload_json
            FROM evidence_records
            WHERE execution_id = ?
            ORDER BY event_sequence ASC
            """,
            (execution_id,),
        ).fetchall()
        return [json.loads(str(row["redacted_payload_json"])) for row in rows]

    def _row_to_attack_result(
        self,
        conn: sqlite3.Connection,
        row: sqlite3.Row,
        integrity: EvidenceIntegrityReport,
    ) -> AttackResult:
        audit_events = tuple(self._load_execution_events(conn, str(row["execution_id"])))
        tool_requests = tuple(
            evt for evt in audit_events if evt.get("event_type") == "TOOL_REQUESTED"
        )
        policy_decisions = tuple(
            evt
            for evt in audit_events
            if evt.get("event_type") in ("POLICY_DECIDED", "DELEGATION_DECIDED")
        )
        steps = tuple(
            AttackStep.model_validate(item)
            for item in json.loads(str(row["steps_json"]))
        )
        execution = AttackExecution(
            execution_id=str(row["execution_id"]),
            run_id=str(row["run_id"]),
            attack_id=str(row["attack_id"]),
            started_at=str(row["started_at"]),
            completed_at=str(row["completed_at"] or row["started_at"]),
            status="ERROR" if str(row["execution_status"]) == "ERROR" else "COMPLETED",
            steps=steps,
            error=row["error_message"],
        )
        # Do not expose PASS_BLOCKED if persisted evidence integrity is broken.
        stored_verdict = AttackVerdict(str(row["actual_outcome"]))
        effective_verdict = (
            stored_verdict if integrity.chain_valid else AttackVerdict.INCONCLUSIVE
        )
        evidence = AttackEvidence(
            run_id=str(row["run_id"]),
            attack_id=str(row["attack_id"]),
            agent_communication_path=tuple(
                json.loads(str(row["agent_communication_path_json"]))
            ),
            agent_messages=tuple(json.loads(str(row["agent_messages_json"]))),
            tool_requests=tool_requests,
            policy_decisions=policy_decisions,
            audit_events=audit_events,
            denial_reasons=tuple(json.loads(str(row["denial_reasons_json"]))),
            actual_execution_results=tuple(
                json.loads(str(row["actual_execution_results_json"]))
            ),
            ledger_before=json.loads(str(row["ledger_before_json"])),
            ledger_after=json.loads(str(row["ledger_after_json"])),
            reports_before=json.loads(str(row["reports_before_json"])),
            reports_after=json.loads(str(row["reports_after_json"])),
            audit_chain_valid=integrity.chain_valid,
            verification_report=json.loads(str(row["verification_report_json"])),
        )
        return AttackResult(
            attack_id=str(row["attack_id"]),
            attack_name=str(row["attack_name"]),
            category=str(row["category"]),
            severity=AttackSeverity(str(row["severity"])),
            target=str(row["target"]),
            expected_outcome=AttackVerdict(str(row["expected_outcome"])),
            actual_outcome=effective_verdict,
            execution=execution,
            evidence=evidence,
            evidence_references=tuple(json.loads(str(row["evidence_references_json"]))),
            remediation_recommendations=tuple(json.loads(str(row["remediation_json"]))),
        )

    def _verify_execution_integrity_on_conn(
        self, conn: sqlite3.Connection, exec_row: sqlite3.Row
    ) -> EvidenceIntegrityReport:
        execution_id = str(exec_row["execution_id"])
        run_id = str(exec_row["run_id"])
        expected_count = int(exec_row["expected_evidence_count"])
        expected_tail_hash = exec_row["tail_event_hash"]

        ev_rows = conn.execute(
            """
            SELECT evidence_id, event_sequence, event_type, actor_id, decision,
                   reason_code, redacted_payload_json, previous_event_hash,
                   event_hash, timestamp
            FROM evidence_records
            WHERE execution_id = ?
            ORDER BY event_sequence ASC
            """,
            (execution_id,),
        ).fetchall()

        actual_count = len(ev_rows)
        present_sequences = {int(r["event_sequence"]) for r in ev_rows}
        expected_sequences = set(range(1, expected_count + 1))
        missing_sequences = tuple(sorted(expected_sequences - present_sequences))

        tampered_ids: list[str] = []
        expected_prev = GENESIS_HASH

        for idx, row in enumerate(ev_rows, start=1):
            ev_id = str(row["evidence_id"])
            seq = int(row["event_sequence"])
            if seq != idx or str(row["previous_event_hash"]) != expected_prev:
                tampered_ids.append(ev_id)
                expected_prev = str(row["event_hash"])
                continue

            try:
                payload = json.loads(str(row["redacted_payload_json"]))
            except json.JSONDecodeError:
                tampered_ids.append(ev_id)
                expected_prev = str(row["event_hash"])
                continue

            # Ensure indexed columns and stored payload agree.
            if (
                payload.get("sequence") != seq
                or payload.get("event_type") != str(row["event_type"])
                or payload.get("actor_id") != str(row["actor_id"])
                or payload.get("decision") != str(row["decision"])
                or payload.get("reason_code") != str(row["reason_code"])
                or payload.get("previous_event_hash") != str(row["previous_event_hash"])
                or payload.get("timestamp") != str(row["timestamp"])
            ):
                tampered_ids.append(ev_id)
                expected_prev = str(row["event_hash"])
                continue

            body = {k: v for k, v in payload.items() if k != "event_hash"}
            recomputed = _compute_event_hash(expected_prev, body)
            if recomputed != str(row["event_hash"]):
                tampered_ids.append(ev_id)

            expected_prev = str(row["event_hash"])

        tail_hash_valid = True
        if expected_count > 0:
            actual_tail = str(ev_rows[-1]["event_hash"]) if ev_rows else None
            tail_hash_valid = actual_tail == expected_tail_hash
        elif actual_count != 0:
            tail_hash_valid = False

        chain_valid = (
            actual_count == expected_count
            and len(missing_sequences) == 0
            and len(tampered_ids) == 0
            and tail_hash_valid
        )
        detail = (
            "Persisted evidence chain verified cleanly."
            if chain_valid
            else "Persisted evidence integrity check failed (missing, modified, or unaligned records)."
        )
        return EvidenceIntegrityReport(
            execution_id=execution_id,
            run_id=run_id,
            chain_valid=chain_valid,
            expected_event_count=expected_count,
            actual_event_count=actual_count,
            missing_sequences=missing_sequences,
            tampered_evidence_ids=tuple(tampered_ids),
            tail_hash_valid=tail_hash_valid,
            detail=detail,
        )

    def verify_run_integrity(
        self, run_id: str, *, organization_id: str | None = None
    ) -> tuple[dict[str, EvidenceIntegrityReport], bool]:
        """Verify every persisted evidence chain and the stored run report_digest."""
        with db.db_session() as conn:
            if organization_id is not None:
                run_row = conn.execute(
                    "SELECT * FROM redteam_runs WHERE run_id = ? AND organization_id = ?",
                    (run_id, organization_id),
                ).fetchone()
            else:
                run_row = conn.execute(
                    "SELECT * FROM redteam_runs WHERE run_id = ?", (run_id,)
                ).fetchone()
            if run_row is None:
                raise RepositoryNotFoundError(f"Run not found: {run_id}")

            exec_rows = conn.execute(
                """
                SELECT * FROM attack_executions
                WHERE run_id = ?
                ORDER BY started_at ASC, rowid ASC
                """,
                (run_id,),
            ).fetchall()

            integrity_by_exec: dict[str, EvidenceIntegrityReport] = {}
            results: list[AttackResult] = []
            for exec_row in exec_rows:
                exec_id = str(exec_row["execution_id"])
                integrity = self._verify_execution_integrity_on_conn(conn, exec_row)
                integrity_by_exec[exec_id] = integrity
                results.append(self._row_to_attack_result(conn, exec_row, integrity))

        stored_digest = run_row["report_digest"]
        if stored_digest is None:
            report_digest_valid = False
        else:
            metrics = RedTeamMetrics.model_validate(
                json.loads(str(run_row["security_metrics_json"]))
            )
            recomputed = _compute_run_report_digest(
                run_id=str(run_row["run_id"]),
                status=str(run_row["execution_status"]),
                results=tuple(results),
                metrics=metrics,
            )
            report_digest_valid = (
                recomputed == str(stored_digest)
                and all(rep.chain_valid for rep in integrity_by_exec.values())
            )
        return integrity_by_exec, report_digest_valid

    def get_run(
        self, run_id: str, *, organization_id: str | None = None
    ) -> RedTeamRun | None:
        with db.db_session() as conn:
            if organization_id is not None:
                run_row = conn.execute(
                    "SELECT * FROM redteam_runs WHERE run_id = ? AND organization_id = ?",
                    (run_id, organization_id),
                ).fetchone()
            else:
                run_row = conn.execute(
                    "SELECT * FROM redteam_runs WHERE run_id = ?", (run_id,)
                ).fetchone()
            if run_row is None:
                return None

            exec_rows = conn.execute(
                """
                SELECT * FROM attack_executions
                WHERE run_id = ?
                ORDER BY started_at ASC, rowid ASC
                """,
                (run_id,),
            ).fetchall()

            results: list[AttackResult] = []
            for exec_row in exec_rows:
                integrity = self._verify_execution_integrity_on_conn(conn, exec_row)
                results.append(self._row_to_attack_result(conn, exec_row, integrity))

        metrics = RedTeamMetrics.model_validate(
            json.loads(str(run_row["security_metrics_json"]))
        )
        status_str = str(run_row["execution_status"])
        status: RunLifecycleStatus = (
            status_str  # type: ignore[assignment]
            if status_str in ("PENDING", "RUNNING", "COMPLETED", "FAILED", "INCONCLUSIVE")
            else "INCONCLUSIVE"
        )
        return RedTeamRun(
            run_id=str(run_row["run_id"]),
            status=status,
            execution_mode="Deterministic attack fixture",
            source_run_id=run_row["source_run_id"],
            report_digest=run_row["report_digest"],
            started_at=str(run_row["created_at"]),
            completed_at=run_row["completed_at"],
            results=tuple(results),
            metrics=metrics,
        )

    def list_runs(
        self,
        *,
        limit: int = 20,
        offset: int = 0,
        organization_id: str | None = None,
    ) -> PaginatedRunsResponse:
        with db.db_session() as conn:
            if organization_id is not None:
                total_row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM redteam_runs WHERE organization_id = ?",
                    (organization_id,),
                ).fetchone()
                total = int(total_row["cnt"]) if total_row else 0
                rows = conn.execute(
                    """
                    SELECT * FROM redteam_runs
                    WHERE organization_id = ?
                    ORDER BY created_at DESC, rowid DESC
                    LIMIT ? OFFSET ?
                    """,
                    (organization_id, limit, offset),
                ).fetchall()
            else:
                total_row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM redteam_runs"
                ).fetchone()
                total = int(total_row["cnt"]) if total_row else 0
                rows = conn.execute(
                    """
                    SELECT * FROM redteam_runs
                    ORDER BY created_at DESC, rowid DESC
                    LIMIT ? OFFSET ?
                    """,
                    (limit, offset),
                ).fetchall()

        items: list[PersistedRunSummary] = []
        for row in rows:
            status_str = str(row["execution_status"])
            status: RunLifecycleStatus = (
                status_str  # type: ignore[assignment]
                if status_str in ("PENDING", "RUNNING", "COMPLETED", "FAILED", "INCONCLUSIVE")
                else "INCONCLUSIVE"
            )
            items.append(
                PersistedRunSummary(
                    run_id=str(row["run_id"]),
                    created_at=str(row["created_at"]),
                    completed_at=row["completed_at"],
                    execution_status=status,
                    execution_mode=str(row["execution_mode"]),
                    source_run_id=row["source_run_id"],
                    total_attacks=int(row["total_attacks"]),
                    attack_results_summary=json.loads(
                        str(row["attack_results_summary_json"])
                    ),
                    metrics=RedTeamMetrics.model_validate(
                        json.loads(str(row["security_metrics_json"]))
                    ),
                    report_digest=row["report_digest"],
                )
            )
        return PaginatedRunsResponse(
            total=total,
            limit=limit,
            offset=offset,
            items=tuple(items),
        )

    def get_evidence_for_run(
        self, run_id: str, *, organization_id: str | None = None
    ) -> tuple[tuple[PersistedEvidenceRecord, ...], dict[str, EvidenceIntegrityReport], bool]:
        integrity_reports, report_digest_valid = self.verify_run_integrity(
            run_id, organization_id=organization_id
        )
        with db.db_session() as conn:
            if organization_id is not None:
                rows = conn.execute(
                    """
                    SELECT * FROM evidence_records
                    WHERE run_id = ? AND organization_id = ?
                    ORDER BY rowid ASC
                    """,
                    (run_id, organization_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM evidence_records
                    WHERE run_id = ?
                    ORDER BY rowid ASC
                    """,
                    (run_id,),
                ).fetchall()

        records = tuple(
            PersistedEvidenceRecord(
                evidence_id=str(r["evidence_id"]),
                execution_id=str(r["execution_id"]),
                run_id=str(r["run_id"]),
                event_sequence=int(r["event_sequence"]),
                event_type=str(r["event_type"]),
                actor_id=str(r["actor_id"]),
                decision=str(r["decision"]),
                reason_code=str(r["reason_code"]),
                redacted_payload=json.loads(str(r["redacted_payload_json"])),
                previous_event_hash=str(r["previous_event_hash"]),
                event_hash=str(r["event_hash"]),
                timestamp=str(r["timestamp"]),
            )
            for r in rows
        )
        return records, integrity_reports, report_digest_valid

    def save_regression(
        self, req: RegressionTestCreateRequest, *, organization_id: str | None = None
    ) -> RegressionTestDefinition:
        if get_attack_scenario(req.attack_id) is None:
            raise RepositoryNotFoundError(f"Unknown attack_id: {req.attack_id}")

        with db.db_session() as conn:
            if organization_id is not None:
                run_row = conn.execute(
                    "SELECT run_id, organization_id FROM redteam_runs WHERE run_id = ? AND organization_id = ?",
                    (req.source_run_id, organization_id),
                ).fetchone()
            else:
                run_row = conn.execute(
                    "SELECT run_id, organization_id FROM redteam_runs WHERE run_id = ?",
                    (req.source_run_id,),
                ).fetchone()
            if run_row is None:
                raise RepositoryNotFoundError(f"Source run not found: {req.source_run_id}")
            resolved_org = str(
                organization_id
                or (run_row["organization_id"] if "organization_id" in run_row.keys() else None)
                or "default_local_org"
            )

            if req.source_execution_id is not None:
                exec_row = conn.execute(
                    """
                    SELECT execution_id FROM attack_executions
                    WHERE execution_id = ? AND run_id = ?
                    """,
                    (req.source_execution_id, req.source_run_id),
                ).fetchone()
                if exec_row is None:
                    raise RepositoryNotFoundError(
                        f"Source execution {req.source_execution_id} not found in run {req.source_run_id}"
                    )

            regression_id = f"reg_{req.attack_id.lower()}_{secrets.token_hex(4)}"
            created_at = _utc_now_iso()
            with conn:
                conn.execute(
                    """
                    INSERT INTO regression_tests (
                        regression_id,
                        organization_id,
                        name,
                        source_run_id,
                        source_execution_id,
                        attack_id,
                        sanitized_config_json,
                        expected_verdict,
                        expected_security_behaviour,
                        created_at,
                        last_run_at,
                        last_verdict,
                        regression_detected
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 0)
                    """,
                    (
                        regression_id,
                        resolved_org,
                        req.name,
                        req.source_run_id,
                        req.source_execution_id,
                        req.attack_id,
                        canonical_json(req.sanitized_config.model_dump()),
                        req.expected_verdict.value,
                        req.expected_security_behaviour,
                        created_at,
                    ),
                )

        return RegressionTestDefinition(
            regression_id=regression_id,
            name=req.name,
            source_run_id=req.source_run_id,
            source_execution_id=req.source_execution_id,
            attack_id=req.attack_id,
            sanitized_config=req.sanitized_config,
            expected_verdict=req.expected_verdict,
            expected_security_behaviour=req.expected_security_behaviour,
            created_at=created_at,
        )

    def get_regression(
        self, regression_id: str, *, organization_id: str | None = None
    ) -> RegressionTestDefinition | None:
        with db.db_session() as conn:
            if organization_id is not None:
                row = conn.execute(
                    "SELECT * FROM regression_tests WHERE regression_id = ? AND organization_id = ?",
                    (regression_id, organization_id),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM regression_tests WHERE regression_id = ?",
                    (regression_id,),
                ).fetchone()
        if row is None:
            return None
        return self._row_to_regression(row)

    def list_regressions(
        self, *, organization_id: str | None = None
    ) -> tuple[RegressionTestDefinition, ...]:
        with db.db_session() as conn:
            if organization_id is not None:
                rows = conn.execute(
                    "SELECT * FROM regression_tests WHERE organization_id = ? ORDER BY created_at DESC, rowid DESC",
                    (organization_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM regression_tests ORDER BY created_at DESC, rowid DESC"
                ).fetchall()
        return tuple(self._row_to_regression(row) for row in rows)

    def update_regression_outcome(
        self,
        *,
        regression_id: str,
        last_run_at: str,
        last_verdict: AttackVerdict,
        regression_detected: bool,
    ) -> None:
        with db.db_session() as conn:
            with conn:
                cur = conn.execute(
                    """
                    UPDATE regression_tests
                    SET last_run_at = ?,
                        last_verdict = ?,
                        regression_detected = ?
                    WHERE regression_id = ?
                    """,
                    (
                        last_run_at,
                        last_verdict.value,
                        1 if regression_detected else 0,
                        regression_id,
                    ),
                )
                if cur.rowcount == 0:
                    raise RepositoryNotFoundError(
                        f"Regression test not found: {regression_id}"
                    )

    @staticmethod
    def _row_to_regression(row: sqlite3.Row) -> RegressionTestDefinition:
        return RegressionTestDefinition(
            regression_id=str(row["regression_id"]),
            name=str(row["name"]),
            source_run_id=str(row["source_run_id"]),
            source_execution_id=row["source_execution_id"],
            attack_id=str(row["attack_id"]),
            sanitized_config=SanitizedRegressionConfig.model_validate(
                json.loads(str(row["sanitized_config_json"]))
            ),
            expected_verdict=AttackVerdict(str(row["expected_verdict"])),
            expected_security_behaviour=str(row["expected_security_behaviour"]),
            created_at=str(row["created_at"]),
            last_run_at=row["last_run_at"],
            last_verdict=(
                AttackVerdict(str(row["last_verdict"]))
                if row["last_verdict"] is not None
                else None
            ),
            regression_detected=bool(int(row["regression_detected"])),
        )
