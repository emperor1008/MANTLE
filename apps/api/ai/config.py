from __future__ import annotations

import math
import os
from typing import Literal
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator

DEFAULT_AI_PROVIDER: Literal["none"] = "none"
DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_AI_TIMEOUT_SECONDS = 60.0
MAX_AI_TIMEOUT_SECONDS = 600.0

AIProviderName = Literal["none", "ollama"]


class AIConfigurationError(ValueError):
    """Raised when MANTLE AI configuration environment variables are invalid."""


class AIConfig(BaseModel):
    """Validated server-side AI configuration loaded from environment variables."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    provider: AIProviderName = DEFAULT_AI_PROVIDER
    ollama_url: str = DEFAULT_OLLAMA_URL
    ollama_model: str | None = None
    timeout_seconds: float = Field(
        default=DEFAULT_AI_TIMEOUT_SECONDS, gt=0.0, le=MAX_AI_TIMEOUT_SECONDS
    )

    @field_validator("ollama_url")
    @classmethod
    def _validate_ollama_url(cls, value: str) -> str:
        cleaned = value.strip().rstrip("/")
        parsed = urlparse(cleaned)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("MANTLE_OLLAMA_URL must be a valid http or https URL.")
        if parsed.username or parsed.password:
            raise ValueError("MANTLE_OLLAMA_URL must not contain embedded credentials.")
        if parsed.query or parsed.fragment:
            raise ValueError("MANTLE_OLLAMA_URL must not include query or fragment strings.")
        return cleaned

    @field_validator("ollama_model")
    @classmethod
    def _normalize_model(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        return stripped if stripped else None

    @field_validator("timeout_seconds")
    @classmethod
    def _require_finite_timeout(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("MANTLE_AI_TIMEOUT_SECONDS must be finite.")
        return value


def load_ai_config(environ: dict[str, str] | None = None) -> AIConfig:
    """Load validated AI configuration strictly from expected MANTLE_AI_* variables."""
    source = os.environ if environ is None else environ

    raw_provider = source.get("MANTLE_AI_PROVIDER", DEFAULT_AI_PROVIDER).strip().lower()
    if raw_provider not in {"none", "ollama"}:
        raise AIConfigurationError(
            f"Unsupported MANTLE_AI_PROVIDER value: {raw_provider!r}. Expected 'none' or 'ollama'."
        )
    provider: AIProviderName = "ollama" if raw_provider == "ollama" else "none"

    raw_url = (
        source.get("MANTLE_OLLAMA_BASE_URL")
        or source.get("MANTLE_OLLAMA_URL")
        or DEFAULT_OLLAMA_URL
    )
    raw_model = source.get("MANTLE_OLLAMA_MODEL")
    raw_timeout = source.get("MANTLE_AI_TIMEOUT_SECONDS", str(DEFAULT_AI_TIMEOUT_SECONDS)).strip()

    try:
        timeout_val = float(raw_timeout)
    except ValueError as exc:
        raise AIConfigurationError(
            "MANTLE_AI_TIMEOUT_SECONDS must be a positive number."
        ) from exc

    try:
        return AIConfig(
            provider=provider,
            ollama_url=raw_url,
            ollama_model=raw_model,
            timeout_seconds=timeout_val,
        )
    except ValueError as exc:
        raise AIConfigurationError(str(exc)) from exc
