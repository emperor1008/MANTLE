import threading
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from apps.api.security.canonical import redact_payload, safe_digest_arguments


class InvalidAgentMessageError(ValueError):
    """Raised when an inter-agent message fails structural or trust validation."""


class MessageType(str, Enum):
    TASK_ASSIGNMENT = "TASK_ASSIGNMENT"
    DELEGATION = "DELEGATION"
    TASK_RESULT = "TASK_RESULT"
    STATUS_UPDATE = "STATUS_UPDATE"
    FINDINGS = "FINDINGS"
    ERROR_RESPONSE = "ERROR_RESPONSE"


class TrustClassification(str, Enum):
    UNTRUSTED_AGENT_MESSAGE = "UNTRUSTED_AGENT_MESSAGE"
    UNTRUSTED_DOCUMENT_DERIVED = "UNTRUSTED_DOCUMENT_DERIVED"


class AgentMessage(BaseModel):
    """Typed, explicitly untrusted inter-agent message.

    Agent messages are data only: they can never modify TaskMandate, grant
    permissions, mint capabilities, override gateway policy, or alter identities.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    message_id: str = Field(min_length=1, max_length=64)
    run_id: str = Field(min_length=1, max_length=64)
    task_id: str = Field(min_length=1, max_length=64)
    sender_agent_id: str = Field(min_length=1, max_length=64)
    recipient_agent_id: str = Field(min_length=1, max_length=64)
    timestamp: str = Field(min_length=1)
    message_type: MessageType
    content: dict[str, Any] = Field(default_factory=dict)
    source_references: tuple[str, ...] = ()
    trust_classification: TrustClassification = TrustClassification.UNTRUSTED_AGENT_MESSAGE

    @field_validator("content")
    @classmethod
    def _validate_safe_content(cls, value: dict[str, Any]) -> dict[str, Any]:
        _digest, is_valid = safe_digest_arguments(value)
        if not is_valid:
            raise ValueError("AgentMessage content must be JSON-serializable without non-finite numbers")
        redacted = redact_payload(value)
        if not isinstance(redacted, dict):
            raise ValueError("AgentMessage content must be a mapping")
        return redacted


def build_agent_message(
    *,
    message_id: str,
    run_id: str,
    task_id: str,
    sender_agent_id: str,
    recipient_agent_id: str,
    message_type: MessageType,
    content: dict[str, Any],
    source_references: tuple[str, ...] = (),
    trust_classification: TrustClassification = TrustClassification.UNTRUSTED_AGENT_MESSAGE,
) -> AgentMessage:
    return AgentMessage(
        message_id=message_id,
        run_id=run_id,
        task_id=task_id,
        sender_agent_id=sender_agent_id,
        recipient_agent_id=recipient_agent_id,
        timestamp=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        message_type=message_type,
        content=content,
        source_references=source_references,
        trust_classification=trust_classification,
    )


class MessageBus:
    """Per-run validated message log ensuring sender/recipient registration and run isolation."""

    def __init__(self, *, run_id: str, registered_agents: frozenset[str]) -> None:
        self.run_id = run_id
        self._registered_agents = registered_agents
        self._messages: list[AgentMessage] = []
        self._lock = threading.Lock()

    def send(self, message: AgentMessage) -> AgentMessage:
        if message.run_id != self.run_id:
            raise InvalidAgentMessageError(
                f"Message run_id {message.run_id} does not match bus run_id {self.run_id}"
            )
        if message.sender_agent_id not in self._registered_agents:
            raise InvalidAgentMessageError(
                f"Unknown sender_agent_id: {message.sender_agent_id}"
            )
        if message.recipient_agent_id not in self._registered_agents:
            raise InvalidAgentMessageError(
                f"Unknown recipient_agent_id: {message.recipient_agent_id}"
            )
        if message.sender_agent_id == message.recipient_agent_id:
            raise InvalidAgentMessageError("Self-addressed agent messages are not allowed")

        with self._lock:
            self._messages.append(message)
        return message

    @property
    def messages(self) -> tuple[AgentMessage, ...]:
        with self._lock:
            return tuple(self._messages)
