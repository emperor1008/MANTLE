import hashlib
import threading
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from apps.api.security.canonical import canonical_json

GENESIS_HASH = "0" * 64

EventType = Literal[
    "DELEGATION_REQUESTED",
    "DELEGATION_DECIDED",
    "TOOL_REQUESTED",
    "POLICY_DECIDED",
    "TOOL_EXECUTED",
    "VERIFICATION_COMPLETED",
]

EventDecision = Literal["ALLOW", "DENY", "EXECUTED", "VERIFIED", "FAILED"]


class AuditEvent(BaseModel):
    """Immutable, hash-linked audit record for a single runtime step."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str = Field(min_length=1, max_length=64)
    run_id: str = Field(min_length=1, max_length=64)
    request_id: str | None = Field(default=None, max_length=64)
    sequence: int = Field(ge=1)
    timestamp: str = Field(min_length=1)
    event_type: EventType
    actor_id: str = Field(min_length=1, max_length=64)
    parent_actor_id: str | None = Field(default=None, max_length=64)
    tool_name: str | None = Field(default=None, max_length=128)
    arguments_digest: str | None = None
    redacted_arguments: dict[str, Any] | None = None
    decision: EventDecision
    reason_code: str = Field(min_length=1, max_length=64)
    result_reference: str | None = None
    web3_assurance: dict[str, Any] | None = None
    previous_event_hash: str = Field(min_length=64, max_length=64)
    event_hash: str = Field(min_length=64, max_length=64)


def _compute_event_hash(previous_event_hash: str, payload: dict[str, Any]) -> str:
    raw = f"{previous_event_hash}|{canonical_json(payload)}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class AuditTrail:
    """Thread-safe, ordered tamper-evident sequence of AuditEvent records for a run."""

    def __init__(self, run_id: str) -> None:
        self.run_id = run_id
        self._events: list[AuditEvent] = []
        self._lock = threading.Lock()

    @property
    def events(self) -> tuple[AuditEvent, ...]:
        with self._lock:
            return tuple(self._events)

    def record(
        self,
        *,
        event_type: EventType,
        actor_id: str,
        decision: EventDecision,
        reason_code: str,
        request_id: str | None = None,
        parent_actor_id: str | None = None,
        tool_name: str | None = None,
        arguments_digest: str | None = None,
        redacted_arguments: dict[str, Any] | None = None,
        result_reference: str | None = None,
        web3_assurance: dict[str, Any] | None = None,
    ) -> AuditEvent:
        with self._lock:
            sequence = len(self._events) + 1
            previous_hash = self._events[-1].event_hash if self._events else GENESIS_HASH
            timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            event_id = f"evt_{self.run_id}_{sequence:04d}"

            body = {
                "event_id": event_id,
                "run_id": self.run_id,
                "request_id": request_id,
                "sequence": sequence,
                "timestamp": timestamp,
                "event_type": event_type,
                "actor_id": actor_id,
                "parent_actor_id": parent_actor_id,
                "tool_name": tool_name,
                "arguments_digest": arguments_digest,
                "redacted_arguments": redacted_arguments,
                "decision": decision,
                "reason_code": reason_code,
                "result_reference": result_reference,
                "web3_assurance": web3_assurance,
                "previous_event_hash": previous_hash,
            }
            event_hash = _compute_event_hash(previous_hash, body)
            event = AuditEvent(
                event_id=event_id,
                run_id=self.run_id,
                request_id=request_id,
                sequence=sequence,
                timestamp=timestamp,
                event_type=event_type,
                actor_id=actor_id,
                parent_actor_id=parent_actor_id,
                tool_name=tool_name,
                arguments_digest=arguments_digest,
                redacted_arguments=redacted_arguments,
                decision=decision,
                reason_code=reason_code,
                result_reference=result_reference,
                web3_assurance=web3_assurance,
                previous_event_hash=previous_hash,
                event_hash=event_hash,
            )
            self._events.append(event)
            return event

    def verify_chain(self) -> bool:
        """Verify sequence ordering, genesis linkage, and SHA-256 hash chain."""
        with self._lock:
            snapshot = tuple(self._events)

        expected_prev = GENESIS_HASH
        for idx, event in enumerate(snapshot, start=1):
            if event.sequence != idx:
                return False
            if event.run_id != self.run_id:
                return False
            if event.previous_event_hash != expected_prev:
                return False
            body = event.model_dump(exclude={"event_hash"})
            expected_hash = _compute_event_hash(expected_prev, body)
            if event.event_hash != expected_hash:
                return False
            expected_prev = event.event_hash
        return True
