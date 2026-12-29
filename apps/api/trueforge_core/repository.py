from __future__ import annotations

import json
import secrets
from datetime import datetime, timezone
from typing import Any

from apps.api.db import db_session
from apps.api.security.canonical import canonical_json, digest_arguments, redact_payload

from .models import (
    ApprovalDecisionLiteral,
    InvestigationStatus,
    PendingToolApprovalRecord,
    SecurityIncidentReport,
    SubagentFindingRecord,
    TrueForgeEventRecord,
    TrueForgeInvestigationRecord,
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_expiry_utc(expiry: str | None) -> datetime | None:
    """Parse a persisted timestamp as an aware datetime, in explicit UTC.

    Accepts Z-suffix, numeric offsets and legacy naive timestamps (interpreted
    as UTC, the only instant the writers ever produced). Returns None when the
    value is empty or unparsable — callers fail closed on None.
    """
    if not expiry:
        return None
    try:
        parsed = datetime.fromisoformat(str(expiry).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def expiry_elapsed_utc(expiry: str | None, *, now: datetime | None = None) -> bool:
    """Fail closed: True when the expiry is absent, unparsable or in the past."""
    parsed = parse_expiry_utc(expiry)
    if parsed is None:
        return True
    return (now or datetime.now(timezone.utc)) > parsed


class TrueForgeRepository:
    """Durable SQLite persistence for TrueForge investigations, event cursors, and human approvals."""

    def create_investigation(
        self,
        *,
        investigation_id: str,
        lead_agent_name: str,
        model_name: str,
        scenario_id: str,
        prompt: str,
        mcp_state_file: str,
        credential_id: str | None = None,
        session_id: str | None = None,
        organization_id: str = "default_local_org",
        created_by_user_id: str | None = None,
        bridge_token_expiry: str | None = None,
    ) -> TrueForgeInvestigationRecord:
        now = _utc_now()
        with db_session() as conn:
            conn.execute(
                """
                INSERT INTO trueforge_investigations (
                    investigation_id, organization_id, session_id,
                    lead_agent_name, model_name, scenario_id, status, prompt,
                    last_turn_id, last_event_id, mcp_state_file, credential_id,
                    bridge_token_expiry,
                    subagent_threads_json, pending_approvals_json, report_json,
                    evidence_bundle_json, error_message, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'INITIALIZING', ?, NULL, NULL, ?, ?, ?,
                          '[]', '[]', NULL, NULL, NULL, ?, ?)
                """,
                (
                    investigation_id,
                    organization_id,
                    session_id,
                    lead_agent_name,
                    model_name,
                    scenario_id,
                    prompt,
                    mcp_state_file,
                    credential_id,
                    bridge_token_expiry,
                    now,
                    now,
                ),
            )
            conn.commit()
        return self.get_investigation(investigation_id)

    def update_investigation(
        self,
        investigation_id: str,
        *,
        session_id: str | None = None,
        status: InvestigationStatus | None = None,
        last_turn_id: str | None = None,
        last_event_id: str | None = None,
        subagent_threads: tuple[SubagentFindingRecord, ...] | None = None,
        report: SecurityIncidentReport | None = None,
        evidence_bundle: dict[str, Any] | None = None,
        error_message: str | None = None,
        bridge_token_expiry: str | None = None,
    ) -> TrueForgeInvestigationRecord:
        current = self.get_investigation(investigation_id)
        now = _utc_now()
        next_session = session_id if session_id is not None else current.session_id
        next_status = status if status is not None else current.status
        next_turn = last_turn_id if last_turn_id is not None else current.last_turn_id
        next_event = last_event_id if last_event_id is not None else current.last_event_id
        next_expiry = bridge_token_expiry if bridge_token_expiry is not None else current.bridge_token_expiry
        next_threads = (
            json.dumps([t.model_dump() for t in subagent_threads])
            if subagent_threads is not None
            else json.dumps([t.model_dump() for t in current.subagent_threads])
        )
        next_report = (
            canonical_json(report.model_dump())
            if report is not None
            else (canonical_json(current.report.model_dump()) if current.report is not None else None)
        )
        next_bundle = (
            canonical_json(evidence_bundle)
            if evidence_bundle is not None
            else (canonical_json(current.evidence_bundle) if current.evidence_bundle else None)
        )
        next_err = error_message if error_message is not None else current.error_message

        with db_session() as conn:
            conn.execute(
                """
                UPDATE trueforge_investigations
                SET session_id = ?, status = ?, last_turn_id = ?, last_event_id = ?,
                    bridge_token_expiry = ?,
                    subagent_threads_json = ?, report_json = ?, evidence_bundle_json = ?,
                    error_message = ?, updated_at = ?
                WHERE investigation_id = ?
                """,
                (
                    next_session,
                    next_status,
                    next_turn,
                    next_event,
                    next_expiry,
                    next_threads,
                    next_report,
                    next_bundle,
                    next_err,
                    now,
                    investigation_id,
                ),
            )
            conn.commit()
        return self.get_investigation(investigation_id)

    def record_turn_event(
        self,
        *,
        investigation_id: str,
        session_id: str,
        turn_id: str,
        event_id: str,
        event_type: str,
        thread_id: str | None,
        payload: dict[str, Any],
        created_at: str | None = None,
    ) -> None:
        ts = created_at or _utc_now()
        redacted = redact_payload(payload)
        safe_payload = redacted if isinstance(redacted, dict) else {"raw": str(redacted)}
        with db_session() as conn:
            org_row = conn.execute(
                "SELECT organization_id FROM trueforge_investigations WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
            org_id = (
                str(org_row["organization_id"])
                if org_row is not None and org_row["organization_id"]
                else "default_local_org"
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO trueforge_turn_events (
                    organization_id, investigation_id, session_id, turn_id, event_id,
                    event_type, thread_id, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    org_id,
                    investigation_id,
                    session_id,
                    turn_id,
                    event_id,
                    event_type,
                    thread_id,
                    json.dumps(safe_payload),
                    ts,
                ),
            )
            conn.execute(
                """
                UPDATE trueforge_investigations
                SET last_turn_id = ?, last_event_id = ?, updated_at = ?
                WHERE investigation_id = ?
                """,
                (turn_id, event_id, _utc_now(), investigation_id),
            )
            conn.commit()

    def list_turn_events(self, investigation_id: str) -> list[TrueForgeEventRecord]:
        with db_session() as conn:
            rows = conn.execute(
                """
                SELECT seq_id, investigation_id, session_id, turn_id, event_id,
                       event_type, thread_id, payload_json, created_at
                FROM trueforge_turn_events
                WHERE investigation_id = ?
                ORDER BY seq_id ASC
                """,
                (investigation_id,),
            ).fetchall()
        return [
            TrueForgeEventRecord(
                seq_id=int(r["seq_id"]),
                investigation_id=str(r["investigation_id"]),
                session_id=str(r["session_id"]),
                turn_id=str(r["turn_id"]),
                event_id=str(r["event_id"]),
                event_type=str(r["event_type"]),
                thread_id=r["thread_id"],
                payload=json.loads(str(r["payload_json"])),
                created_at=str(r["created_at"]),
            )
            for r in rows
        ]

    def upsert_pending_approval(
        self,
        *,
        investigation_id: str,
        session_id: str,
        turn_id: str,
        thread_id: str,
        tool_call_id: str,
        tool_name: str,
        mcp_server_id: str,
        arguments: dict[str, Any],
        reason: str,
        expected_effect: str,
    ) -> PendingToolApprovalRecord:
        now = _utc_now()
        args_digest = digest_arguments(arguments)
        redacted = redact_payload(arguments)
        safe_args = redacted if isinstance(redacted, dict) else {}
        with db_session() as conn:
            existing = conn.execute(
                """
                SELECT approval_id FROM trueforge_human_approvals
                WHERE investigation_id = ? AND tool_call_id = ?
                """,
                (investigation_id, tool_call_id),
            ).fetchone()
            if existing:
                approval_id = str(existing["approval_id"])
            else:
                org_row = conn.execute(
                    "SELECT organization_id FROM trueforge_investigations WHERE investigation_id = ?",
                    (investigation_id,),
                ).fetchone()
                org_id = (
                    str(org_row["organization_id"])
                    if org_row is not None and org_row["organization_id"]
                    else "default_local_org"
                )
                approval_id = f"tfappr_{secrets.token_hex(6)}"
                conn.execute(
                    """
                    INSERT INTO trueforge_human_approvals (
                        approval_id, organization_id, investigation_id, session_id, turn_id, thread_id,
                        tool_call_id, tool_name, mcp_server_id, arguments_digest,
                        arguments_redacted_json, reason, expected_effect,
                        decision, approver_id, decision_note, consumed, consumed_at,
                        created_at, decided_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', NULL, NULL, 0, NULL, ?, NULL)
                    """,
                    (
                        approval_id,
                        org_id,
                        investigation_id,
                        session_id,
                        turn_id,
                        thread_id,
                        tool_call_id,
                        tool_name,
                        mcp_server_id,
                        args_digest,
                        json.dumps(safe_args),
                        reason,
                        expected_effect,
                        now,
                    ),
                )
                conn.commit()
        return self.get_approval(approval_id)

    def get_approval(self, approval_id: str) -> PendingToolApprovalRecord:
        with db_session() as conn:
            row = conn.execute(
                "SELECT * FROM trueforge_human_approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
        if not row:
            raise KeyError(f"Approval record {approval_id!r} not found.")
        return self._row_to_approval(row)

    def list_approvals(self, investigation_id: str) -> list[PendingToolApprovalRecord]:
        with db_session() as conn:
            rows = conn.execute(
                "SELECT * FROM trueforge_human_approvals WHERE investigation_id = ? ORDER BY created_at ASC",
                (investigation_id,),
            ).fetchall()
        return [self._row_to_approval(r) for r in rows]

    def decide_approval(
        self,
        *,
        approval_id: str,
        decision: ApprovalDecisionLiteral,
        approver_id: str,
        note: str | None = None,
    ) -> PendingToolApprovalRecord:
        if decision not in ("APPROVED", "DENIED"):
            raise ValueError("Decision must be APPROVED or DENIED.")
        now = _utc_now()
        with db_session() as conn:
            cur = conn.execute(
                """
                UPDATE trueforge_human_approvals
                SET decision = ?, approver_id = ?, decision_note = ?, decided_at = ?
                WHERE approval_id = ? AND decision = 'PENDING'
                """,
                (decision, approver_id, note, now, approval_id),
            )
            conn.commit()
            if cur.rowcount != 1:
                raise PermissionError(f"Approval {approval_id!r} is no longer PENDING and cannot be re-decided.")
        return self.get_approval(approval_id)

    def consume_matching_approval(
        self,
        *,
        investigation_id: str,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> PendingToolApprovalRecord | None:
        """Atomically verify and consume one explicit APPROVED single-use human approval for exact args."""
        args_digest = digest_arguments(arguments)
        now = _utc_now()
        with db_session() as conn:
            row = conn.execute(
                """
                SELECT approval_id FROM trueforge_human_approvals
                WHERE investigation_id = ? AND tool_name = ? AND arguments_digest = ?
                  AND decision = 'APPROVED' AND consumed = 0
                ORDER BY decided_at DESC LIMIT 1
                """,
                (investigation_id, tool_name, args_digest),
            ).fetchone()
            if not row:
                # Record audit trail for missing/expired approval attempt.
                # We need investigation_id to look up bridge_token_expiry.
                inv_row = conn.execute(
                    "SELECT organization_id, bridge_token_expiry FROM trueforge_investigations WHERE investigation_id = ?",
                    (investigation_id,),
                ).fetchone()
                expiry_str = inv_row["bridge_token_expiry"] if inv_row else None
                if expiry_str and expiry_elapsed_utc(expiry_str, now=datetime.fromisoformat(now.replace("Z", "+00:00"))):
                    # Approval window past token expiry — reject as expired.
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO trueforge_turn_events (
                            organization_id, investigation_id, session_id, turn_id, event_id,
                            event_type, thread_id, payload_json, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            inv_row["organization_id"] if inv_row else "default_local_org",
                            investigation_id,
                            "",
                            "",
                            f"approval_expired_{investigation_id}",
                            "RECOVERY_FAILED",
                            None,
                            json.dumps({"reason": "approval_expired_bridge_token_exceeded"}),
                            now,
                        ),
                    )
                    conn.commit()
                return None
            approval_id = str(row["approval_id"])
            # Check approval expiry against investigation bridge_token_expiry.
            inv_row = conn.execute(
                "SELECT organization_id, bridge_token_expiry FROM trueforge_investigations WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
            expiry_str = inv_row["bridge_token_expiry"] if inv_row else None
            if expiry_str and expiry_elapsed_utc(expiry_str, now=datetime.fromisoformat(now.replace("Z", "+00:00"))):
                # Token lifecycle rotated — cannot safely consume approval.
                conn.execute(
                    """
                    INSERT OR IGNORE INTO trueforge_turn_events (
                        organization_id, investigation_id, session_id, turn_id, event_id,
                        event_type, thread_id, payload_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        inv_row["organization_id"] if inv_row else "default_local_org",
                        investigation_id,
                        "",
                        "",
                        f"approval_expired_{investigation_id}",
                        "RECOVERY_FAILED",
                        None,
                        json.dumps({"reason": "approval_expired_bridge_token_exceeded"}),
                        now,
                    ),
                )
                conn.commit()
                return None
            cur = conn.execute(
                """
                UPDATE trueforge_human_approvals
                SET consumed = 1, consumed_at = ?
                WHERE approval_id = ? AND decision = 'APPROVED' AND consumed = 0
                """,
                (now, approval_id),
            )
            conn.commit()
            if cur.rowcount != 1:
                return None
        return self.get_approval(approval_id)

    def get_investigation(
        self, investigation_id: str, *, organization_id: str | None = None
    ) -> TrueForgeInvestigationRecord:
        with db_session() as conn:
            if organization_id is not None:
                row = conn.execute(
                    "SELECT * FROM trueforge_investigations WHERE investigation_id = ? AND organization_id = ?",
                    (investigation_id, organization_id),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM trueforge_investigations WHERE investigation_id = ?",
                    (investigation_id,),
                ).fetchone()
            if not row:
                raise KeyError(f"Investigation {investigation_id!r} not found.")
            approvals = conn.execute(
                "SELECT * FROM trueforge_human_approvals WHERE investigation_id = ? ORDER BY created_at ASC",
                (investigation_id,),
            ).fetchall()
        report_raw = row["report_json"]
        bundle_raw = row["evidence_bundle_json"]
        threads_raw = json.loads(str(row["subagent_threads_json"] or "[]"))
        org_value = (
            str(row["organization_id"])
            if "organization_id" in row.keys() and row["organization_id"]
            else "default_local_org"
        )
        return TrueForgeInvestigationRecord(
            investigation_id=str(row["investigation_id"]),
            organization_id=org_value,
            session_id=row["session_id"],
            lead_agent_name=str(row["lead_agent_name"]),
            model_name=str(row["model_name"]),
            scenario_id=str(row["scenario_id"]),
            status=row["status"],
            prompt=str(row["prompt"]),
            last_turn_id=row["last_turn_id"],
            last_event_id=row["last_event_id"],
            mcp_state_file=str(row["mcp_state_file"]),
            credential_id=row["credential_id"],
            bridge_token_expiry=row["bridge_token_expiry"],
            subagent_threads=tuple(SubagentFindingRecord(**t) for t in threads_raw),
            pending_approvals=tuple(self._row_to_approval(a) for a in approvals),
            report=SecurityIncidentReport(**json.loads(str(report_raw))) if report_raw else None,
            evidence_bundle=json.loads(str(bundle_raw)) if bundle_raw else {},
            error_message=row["error_message"],
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def list_investigations(
        self, *, limit: int = 25, organization_id: str | None = None
    ) -> list[TrueForgeInvestigationRecord]:
        with db_session() as conn:
            if organization_id is not None:
                rows = conn.execute(
                    "SELECT investigation_id FROM trueforge_investigations WHERE organization_id = ? ORDER BY updated_at DESC LIMIT ?",
                    (organization_id, max(1, min(limit, 100))),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT investigation_id FROM trueforge_investigations ORDER BY updated_at DESC LIMIT ?",
                    (max(1, min(limit, 100)),),
                ).fetchall()
        return [
            self.get_investigation(str(r["investigation_id"]), organization_id=organization_id)
            for r in rows
        ]

    @staticmethod
    def _row_to_approval(row: Any) -> PendingToolApprovalRecord:
        return PendingToolApprovalRecord(
            approval_id=str(row["approval_id"]),
            investigation_id=str(row["investigation_id"]),
            session_id=str(row["session_id"]),
            turn_id=str(row["turn_id"]),
            thread_id=str(row["thread_id"]),
            tool_call_id=str(row["tool_call_id"]),
            tool_name=str(row["tool_name"]),
            mcp_server_id=str(row["mcp_server_id"]),
            arguments_digest=str(row["arguments_digest"]),
            arguments_redacted=json.loads(str(row["arguments_redacted_json"] or "{}")),
            reason=str(row["reason"]),
            expected_effect=str(row["expected_effect"]),
            decision=row["decision"],
            approver_id=row["approver_id"],
            decision_note=row["decision_note"],
            consumed=bool(row["consumed"]),
            consumed_at=row["consumed_at"],
            created_at=str(row["created_at"]),
            decided_at=row["decided_at"],
        )
