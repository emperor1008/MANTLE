from __future__ import annotations

import threading
from abc import ABC, abstractmethod
from typing import TypeVar

from pydantic import BaseModel

from .models import AIProviderHealth, AIStructuredResponse

SchemaT = TypeVar("SchemaT", bound=BaseModel)


class AIProvider(ABC):
    """Model-independent provider interface for structured advisory AI generation."""

    @property
    @abstractmethod
    def provider_id(self) -> str:
        """Stable identifier for the backing provider implementation (e.g. 'ollama')."""

    @property
    @abstractmethod
    def model_id(self) -> str | None:
        """Configured model identifier, or None if unconfigured."""

    @abstractmethod
    def health_check(
        self,
        *,
        cancel_event: threading.Event | None = None,
    ) -> AIProviderHealth:
        """Verify local/remote provider readiness without fabricating availability."""

    @abstractmethod
    def generate_structured(
        self,
        prompt: str,
        response_model: type[SchemaT],
        *,
        system_instruction: str,
        timeout_seconds: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> AIStructuredResponse[SchemaT]:
        """Request structured JSON matching response_model and validate strictly via Pydantic."""
