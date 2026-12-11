from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Mapping
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field

_REPO_ROOT = Path(__file__).resolve().parents[3]
_DEFAULT_AUTH_FILE = _REPO_ROOT / "apps" / "data" / "trueforge" / "trueforge_auth.json"
_DEFAULT_BRIDGE_SECRET_FILE = _REPO_ROOT / "apps" / "data" / "trueforge" / "bridge_secret.txt"


def _validate_loopback_http_url(url: str, *, var_name: str) -> str:
    cleaned = url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or parsed.hostname not in {"127.0.0.1", "localhost"}:
        raise ValueError(
            f"{var_name} must point to loopback 127.0.0.1 or localhost, got {url!r}."
        )
    if parsed.username or parsed.password:
        raise ValueError(f"{var_name} must not embed credentials.")
    return cleaned


class TrueForgeSettings(BaseModel):
    """Validated local TrueForge runtime and Ollama integration configuration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    trueforge_url: str = "http://127.0.0.1:8790"
    api_key: str | None = None
    ollama_base_url: str = "http://127.0.0.1:11434/v1"
    provider_name: str = "ollama-local"
    model_name: str = "qwen2.5:3b"
    model_alias: str = "qwen25-3b"
    max_output_tokens: int = Field(default=4096, ge=256, le=32768)
    context_length: int = Field(default=32768, ge=4096, le=131072)
    request_timeout_seconds: float = Field(default=240.0, gt=5.0, le=600.0)
    mediated_mcp_url: str = "http://127.0.0.1:8000/api/trueforge/mcp"
    mediated_mcp_server_name: str = "mantle-mediated-mcp"
    lead_agent_name: str = "mantle-ops-lead"
    auth_file: Path = _DEFAULT_AUTH_FILE


def load_trueforge_settings(environ: Mapping[str, str] | None = None) -> TrueForgeSettings:
    """Load TrueForge adapter configuration cleanly from environment variables and isolated auth file."""
    source = os.environ if environ is None else environ

    tf_url = _validate_loopback_http_url(
        source.get("MANTLE_TRUEFORGE_URL", "http://127.0.0.1:8790"),
        var_name="MANTLE_TRUEFORGE_URL",
    )
    ollama_raw = source.get("MANTLE_TRUEFORGE_OLLAMA_BASE_URL", "http://127.0.0.1:11434/v1")
    ollama_url = _validate_loopback_http_url(ollama_raw, var_name="MANTLE_TRUEFORGE_OLLAMA_BASE_URL")
    mcp_url = _validate_loopback_http_url(
        source.get("MANTLE_TRUEFORGE_MCP_URL", "http://127.0.0.1:8000/api/trueforge/mcp"),
        var_name="MANTLE_TRUEFORGE_MCP_URL",
    )

    auth_file_raw = source.get("MANTLE_TRUEFORGE_AUTH_FILE", "").strip()
    auth_file = Path(auth_file_raw).expanduser().resolve() if auth_file_raw else _DEFAULT_AUTH_FILE

    api_key = (source.get("MANTLE_TRUEFORGE_API_KEY") or "").strip() or None
    if api_key is None and auth_file.exists():
        try:
            data = json.loads(auth_file.read_text(encoding="utf-8-sig"))
            file_key = str(data.get("api_key", "")).strip()
            if file_key:
                api_key = file_key
        except Exception:
            pass

    model_name = (source.get("MANTLE_TRUEFORGE_MODEL", "qwen2.5:3b") or "qwen2.5:3b").strip()
    if model_name == "llama3.1:8b":
        alias = "llama31-8b"
    elif model_name == "qwen2.5:3b":
        alias = "qwen25-3b"
    else:
        alias = model_name.replace(":", "-").replace("/", "-").replace(".", "-")
    model_alias = (source.get("MANTLE_TRUEFORGE_MODEL_ALIAS", alias) or alias).strip()
    timeout_s = float(source.get("MANTLE_TRUEFORGE_TIMEOUT_SECONDS", "240.0"))

    return TrueForgeSettings(
        trueforge_url=tf_url,
        api_key=api_key,
        ollama_base_url=ollama_url,
        model_name=model_name,
        model_alias=model_alias,
        request_timeout_seconds=timeout_s,
        mediated_mcp_url=mcp_url,
        auth_file=auth_file,
    )
