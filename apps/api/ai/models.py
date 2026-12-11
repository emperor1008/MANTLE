from __future__ import annotations

from enum import Enum
from typing import Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field

SchemaT = TypeVar("SchemaT", bound=BaseModel)


class ExecutionMode(str, Enum):
    """Explicit workbench execution mode; deterministic results are never labeled AI."""

    DETERMINISTIC = "DETERMINISTIC"
    LOCAL_AI = "LOCAL_AI"


class AIProviderError(RuntimeError):
    """Base error raised for model-independent AI provider failures."""


class AIProviderUnavailableError(AIProviderError):
    """Raised when the configured AI provider is disabled, unreachable, or missing its model."""


class AIProviderTimeoutError(AIProviderError):
    """Raised when an AI provider call exceeds its configured timeout."""


class AIProviderCancelledError(AIProviderError):
    """Raised when an AI provider call is cancelled before completion."""


class AIOutputValidationError(AIProviderError):
    """Raised when model output is malformed JSON or fails strict Pydantic validation."""


class AIProviderHealth(BaseModel):
    """Availability and readiness telemetry for the configured AI provider."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    provider_name: str = Field(min_length=1, max_length=64)
    mode: ExecutionMode
    configured: bool
    available: bool
    model_name: str | None = None
    model_available: bool = False
    endpoint: str | None = None
    detail: str = Field(min_length=1)


class AIStructuredResponse(BaseModel, Generic[SchemaT]):
    """Validated structured response returned by an AIProvider implementation.

    AI responses are strictly advisory; deterministic security enforcement remains in
    PolicyEngine and ToolGateway.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    provider_name: str = Field(min_length=1, max_length=64)
    model_name: str = Field(min_length=1, max_length=128)
    execution_mode: ExecutionMode = ExecutionMode.LOCAL_AI
    is_ai_generated: bool = True
    advisory_only: Literal[True] = True
    output: SchemaT
    raw_output_digest: str = Field(min_length=1)
    security_notice: str = (
        "Advisory model output only. Confidence does not grant execution authority; "
        "ToolGateway enforces deterministic authorization."
    )
