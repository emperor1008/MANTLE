from __future__ import annotations

import hashlib
import json
import threading
from typing import Any, NoReturn, TypeVar

import httpx
from pydantic import BaseModel, ValidationError

from apps.api.ai.config import AIConfig
from apps.api.ai.models import (
    AIOutputValidationError,
    AIProviderCancelledError,
    AIProviderHealth,
    AIProviderTimeoutError,
    AIProviderUnavailableError,
    AIStructuredResponse,
    ExecutionMode,
)
from apps.api.ai.provider import AIProvider
from apps.api.security.canonical import canonical_json

SchemaT = TypeVar("SchemaT", bound=BaseModel)


def _reject_non_finite(constant: str) -> NoReturn:
    raise ValueError(f"Invalid non-finite JSON constant: {constant}")


def _parse_json_strict(raw_text: str) -> Any:
    return json.loads(raw_text, parse_constant=_reject_non_finite)


def _model_matches(configured_model: str, available_names: set[str]) -> bool:
    if configured_model in available_names:
        return True
    if ":" not in configured_model and f"{configured_model}:latest" in available_names:
        return True
    return False


def _normalize_schema_for_ollama(
    node: Any,
    defs: dict[str, Any] | None = None,
) -> Any:
    """Inline $defs/$ref and drop grammar-incompatible bounds; Pydantic still validates strictly."""
    if defs is None and isinstance(node, dict):
        raw_defs = node.get("$defs")
        defs = raw_defs if isinstance(raw_defs, dict) else {}

    if isinstance(node, dict):
        if "$ref" in node and defs is not None:
            ref_path = str(node["$ref"])
            ref_name = ref_path.rsplit("/", 1)[-1]
            if ref_name in defs:
                return _normalize_schema_for_ollama(defs[ref_name], defs)
        cleaned: dict[str, Any] = {}
        for key, value in node.items():
            if key in (
                "$defs",
                "title",
                "description",
                "default",
                "minLength",
                "maxLength",
                "minimum",
                "maximum",
            ):
                continue
            if key == "const":
                cleaned["enum"] = [value]
                cleaned.setdefault("type", "boolean" if isinstance(value, bool) else "string")
            else:
                cleaned[key] = _normalize_schema_for_ollama(value, defs)
        return cleaned

    if isinstance(node, list):
        return [_normalize_schema_for_ollama(item, defs) for item in node]

    return node


class OllamaProvider(AIProvider):
    """Local Ollama provider using /api/tags and /api/chat with strict JSON Schema output."""

    def __init__(
        self,
        config: AIConfig,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._config = config
        self._transport = transport

    @property
    def provider_id(self) -> str:
        return "ollama"

    @property
    def model_id(self) -> str | None:
        return self._config.ollama_model

    def _build_client(self, timeout_seconds: float) -> httpx.Client:
        return httpx.Client(
            base_url=self._config.ollama_url,
            timeout=httpx.Timeout(timeout_seconds),
            transport=self._transport,
            follow_redirects=False,
        )

    def _send_with_cancel(
        self,
        method: str,
        path: str,
        *,
        timeout_seconds: float,
        json_body: dict[str, Any] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> httpx.Response:
        if cancel_event is not None and cancel_event.is_set():
            raise AIProviderCancelledError("Ollama request was cancelled before dispatch.")

        done_event = threading.Event()
        with self._build_client(timeout_seconds) as client:
            watcher: threading.Thread | None = None
            if cancel_event is not None:

                def _watch() -> None:
                    while not done_event.is_set():
                        if cancel_event.wait(timeout=0.05):
                            client.close()
                            return

                watcher = threading.Thread(target=_watch, daemon=True)
                watcher.start()

            try:
                response = (
                    client.get(path)
                    if method == "GET"
                    else client.post(path, json=json_body)
                )
                if cancel_event is not None and cancel_event.is_set():
                    raise AIProviderCancelledError("Ollama request was cancelled.")
                return response
            except httpx.TimeoutException as exc:
                if cancel_event is not None and cancel_event.is_set():
                    raise AIProviderCancelledError("Ollama request cancelled.") from exc
                raise AIProviderTimeoutError(
                    f"Ollama request timed out after {timeout_seconds}s."
                ) from exc
            except httpx.ConnectError as exc:
                if cancel_event is not None and cancel_event.is_set():
                    raise AIProviderCancelledError("Ollama request cancelled.") from exc
                raise AIProviderUnavailableError(
                    "Local Ollama service is unavailable at configured endpoint."
                ) from exc
            except httpx.HTTPError as exc:
                if cancel_event is not None and cancel_event.is_set():
                    raise AIProviderCancelledError("Ollama request cancelled.") from exc
                raise AIProviderUnavailableError(
                    "Communication failure with local Ollama service."
                ) from exc
            except RuntimeError as exc:
                # Closing an in-flight client from watcher raises RuntimeError in httpx.
                if cancel_event is not None and cancel_event.is_set():
                    raise AIProviderCancelledError("Ollama request cancelled.") from exc
                raise AIProviderUnavailableError(
                    "Ollama client closed unexpectedly."
                ) from exc
            finally:
                done_event.set()
                if watcher is not None:
                    watcher.join(timeout=1.0)

    def health_check(
        self,
        *,
        cancel_event: threading.Event | None = None,
    ) -> AIProviderHealth:
        configured_model = self._config.ollama_model
        probe_timeout = min(self._config.timeout_seconds, 5.0)
        try:
            response = self._send_with_cancel(
                "GET",
                "/api/tags",
                timeout_seconds=probe_timeout,
                cancel_event=cancel_event,
            )
        except AIProviderCancelledError:
            return AIProviderHealth(
                provider_name=self.provider_id,
                mode=ExecutionMode.LOCAL_AI,
                configured=True,
                available=False,
                model_name=configured_model,
                model_available=False,
                endpoint=self._config.ollama_url,
                detail="Health check was cancelled.",
            )
        except (AIProviderTimeoutError, AIProviderUnavailableError) as exc:
            return AIProviderHealth(
                provider_name=self.provider_id,
                mode=ExecutionMode.LOCAL_AI,
                configured=True,
                available=False,
                model_name=configured_model,
                model_available=False,
                endpoint=self._config.ollama_url,
                detail=str(exc),
            )

        if response.status_code != 200:
            return AIProviderHealth(
                provider_name=self.provider_id,
                mode=ExecutionMode.LOCAL_AI,
                configured=True,
                available=False,
                model_name=configured_model,
                model_available=False,
                endpoint=self._config.ollama_url,
                detail=f"Ollama /api/tags returned HTTP {response.status_code}.",
            )

        try:
            payload = _parse_json_strict(response.text)
        except (ValueError, TypeError):
            return AIProviderHealth(
                provider_name=self.provider_id,
                mode=ExecutionMode.LOCAL_AI,
                configured=True,
                available=False,
                model_name=configured_model,
                model_available=False,
                endpoint=self._config.ollama_url,
                detail="Ollama /api/tags returned invalid JSON.",
            )

        raw_models = payload.get("models") if isinstance(payload, dict) else None
        if not isinstance(raw_models, list):
            return AIProviderHealth(
                provider_name=self.provider_id,
                mode=ExecutionMode.LOCAL_AI,
                configured=True,
                available=False,
                model_name=configured_model,
                model_available=False,
                endpoint=self._config.ollama_url,
                detail="Ollama /api/tags response lacked a valid models list.",
            )

        available_names = {
            str(entry.get("name"))
            for entry in raw_models
            if isinstance(entry, dict) and isinstance(entry.get("name"), str)
        }

        if not configured_model:
            return AIProviderHealth(
                provider_name=self.provider_id,
                mode=ExecutionMode.LOCAL_AI,
                configured=True,
                available=True,
                model_name=None,
                model_available=False,
                endpoint=self._config.ollama_url,
                detail="Ollama reachable, but MANTLE_OLLAMA_MODEL is not configured.",
            )

        model_present = _model_matches(configured_model, available_names)
        detail = (
            f"Ollama reachable and model '{configured_model}' is installed locally."
            if model_present
            else (
                f"Ollama reachable, but configured model '{configured_model}' is not "
                "installed locally (automatic download is disabled)."
            )
        )
        return AIProviderHealth(
            provider_name=self.provider_id,
            mode=ExecutionMode.LOCAL_AI,
            configured=True,
            available=True,
            model_name=configured_model,
            model_available=model_present,
            endpoint=self._config.ollama_url,
            detail=detail,
        )

    def generate_structured(
        self,
        prompt: str,
        response_model: type[SchemaT],
        *,
        system_instruction: str,
        timeout_seconds: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> AIStructuredResponse[SchemaT]:
        if not self._config.ollama_model:
            raise AIProviderUnavailableError(
                "MANTLE_OLLAMA_MODEL is not configured; automatic model downloads are disabled."
            )

        effective_timeout = (
            timeout_seconds
            if timeout_seconds is not None and timeout_seconds > 0
            else self._config.timeout_seconds
        )
        schema = _normalize_schema_for_ollama(response_model.model_json_schema())

        request_payload: dict[str, Any] = {
            "model": self._config.ollama_model,
            "messages": [
                {"role": "system", "content": system_instruction},
                {"role": "user", "content": prompt},
            ],
            "stream": False,
            "format": schema,
            "options": {"temperature": 0.0},
        }

        response = self._send_with_cancel(
            "POST",
            "/api/chat",
            timeout_seconds=effective_timeout,
            json_body=request_payload,
            cancel_event=cancel_event,
        )

        if response.status_code == 404:
            raise AIProviderUnavailableError(
                f"Configured Ollama model '{self._config.ollama_model}' was not found locally."
            )
        if response.status_code >= 400:
            raise AIProviderUnavailableError(
                f"Ollama /api/chat returned HTTP {response.status_code}."
            )

        try:
            outer = _parse_json_strict(response.text)
        except (ValueError, TypeError) as exc:
            raise AIOutputValidationError("Ollama returned invalid outer JSON.") from exc

        if not isinstance(outer, dict) or not isinstance(outer.get("message"), dict):
            raise AIOutputValidationError(
                "Ollama response lacked the expected 'message' object."
            )

        content = outer["message"].get("content")
        if not isinstance(content, str) or not content.strip():
            raise AIOutputValidationError(
                "Ollama message contained empty or non-string content."
            )

        try:
            structured_raw = _parse_json_strict(content)
        except (ValueError, TypeError) as exc:
            raise AIOutputValidationError(
                "Model output content was not valid finite JSON."
            ) from exc

        try:
            validated = response_model.model_validate(structured_raw)
        except ValidationError as exc:
            raise AIOutputValidationError(
                f"Model output failed {response_model.__name__} schema validation."
            ) from exc

        digest_source = canonical_json(validated.model_dump(mode="json")).encode("utf-8")
        digest = "sha256:" + hashlib.sha256(digest_source).hexdigest()

        return AIStructuredResponse[SchemaT](
            provider_name=self.provider_id,
            model_name=self._config.ollama_model,
            execution_mode=ExecutionMode.LOCAL_AI,
            is_ai_generated=True,
            output=validated,
            raw_output_digest=digest,
        )
