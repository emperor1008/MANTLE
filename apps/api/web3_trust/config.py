from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Mapping
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field

_REPO_ROOT = Path(__file__).resolve().parents[3]
_DEFAULT_DEPLOYMENT_MANIFEST = _REPO_ROOT / "apps" / "chain" / "deployments" / "local-deployment.json"
_DEFAULT_TRUSTED_ISSUERS_FILE = _REPO_ROOT / "apps" / "data" / "demo" / "web3_keys" / "trusted_issuers.json"
_DEFAULT_ATTESTOR_CONFIG_FILE = _REPO_ROOT / "apps" / "data" / "demo" / "web3_keys" / "attestor_config.json"


def _parse_bool(raw: str | None, *, default: bool) -> bool:
    if raw is None or not raw.strip():
        return default
    norm = raw.strip().lower()
    if norm in {"1", "true", "yes", "on"}:
        return True
    if norm in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"Invalid boolean setting value for Web3 assurance config: {raw!r}.")


def is_web3_assurance_enabled(environ: Mapping[str, str] | None = None) -> bool:
    """Return True only when MANTLE_WEB3_ASSURANCE_ENABLED is explicitly enabled (default False)."""
    source = os.environ if environ is None else environ
    return _parse_bool(source.get("MANTLE_WEB3_ASSURANCE_ENABLED"), default=False)


def _validate_local_verifier_url(url: str, *, var_name: str = "MANTLE_WEB3_VERIFIER_URL") -> str:
    cleaned = url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or parsed.hostname not in {"127.0.0.1", "localhost"}:
        raise ValueError(
            f"{var_name} must point to loopback 127.0.0.1 or localhost, got {url!r}."
        )
    return cleaned


def _read_manifest_contract_address(manifest_path: Path) -> str | None:
    if not manifest_path.exists():
        return None
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        addr = str(data.get("contractAddress", "")).strip()
        return addr or None
    except Exception:
        return None


class Web3AssuranceSettings(BaseModel):
    """Explicit opt-in configuration for MANTLE Web3 Trust Layer verification."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: bool = False
    verifier_url: str = "http://127.0.0.1:8555"
    attestor_url: str = "http://127.0.0.1:8556"
    expected_chain_id: int = Field(default=31337, gt=0)
    expected_registry_address: str | None = None
    expected_policy_version: str = "1.0.0"
    request_timeout_seconds: float = Field(default=3.0, gt=0.1, le=30.0)
    trusted_issuers_path: Path = _DEFAULT_TRUSTED_ISSUERS_FILE
    attestor_config_path: Path = _DEFAULT_ATTESTOR_CONFIG_FILE


def load_web3_settings(environ: Mapping[str, str] | None = None) -> Web3AssuranceSettings:
    """Load Web3 assurance settings from environment with secure defaults (disabled by default)."""
    source = os.environ if environ is None else environ
    enabled = is_web3_assurance_enabled(source)
    verifier_url = _validate_local_verifier_url(
        source.get("MANTLE_WEB3_VERIFIER_URL", "http://127.0.0.1:8555"),
        var_name="MANTLE_WEB3_VERIFIER_URL",
    )
    attestor_url = _validate_local_verifier_url(
        source.get("MANTLE_WEB3_ATTESTOR_URL", "http://127.0.0.1:8556"),
        var_name="MANTLE_WEB3_ATTESTOR_URL",
    )
    chain_id = int(source.get("MANTLE_WEB3_CHAIN_ID", "31337"))
    timeout = float(source.get("MANTLE_WEB3_TIMEOUT_SECONDS", "3.0"))
    policy_version = source.get("MANTLE_WEB3_EXPECTED_POLICY_VERSION", "1.0.0").strip() or "1.0.0"

    raw_issuers_path = source.get("MANTLE_WEB3_TRUSTED_ISSUERS_PATH", "").strip()
    issuers_path = Path(raw_issuers_path) if raw_issuers_path else _DEFAULT_TRUSTED_ISSUERS_FILE

    raw_att_cfg = source.get("MANTLE_ATTESTOR_CONFIG_PATH", "").strip()
    att_cfg_path = Path(raw_att_cfg) if raw_att_cfg else _DEFAULT_ATTESTOR_CONFIG_FILE

    raw_addr = source.get("MANTLE_WEB3_REGISTRY_ADDRESS", "").strip()
    expected_address = raw_addr if raw_addr else _read_manifest_contract_address(_DEFAULT_DEPLOYMENT_MANIFEST)

    return Web3AssuranceSettings(
        enabled=enabled,
        verifier_url=verifier_url,
        attestor_url=attestor_url,
        expected_chain_id=chain_id,
        expected_registry_address=expected_address,
        expected_policy_version=policy_version,
        request_timeout_seconds=timeout,
        trusted_issuers_path=issuers_path,
        attestor_config_path=att_cfg_path,
    )


def load_attestor_auth_token(
    settings: Web3AssuranceSettings | None = None,
    environ: Mapping[str, str] | None = None,
) -> str | None:
    """Resolve backend-to-writer bearer secret server-side without ever exposing it to browser callers."""
    source = os.environ if environ is None else environ
    env_tok = str(source.get("MANTLE_ATTESTATION_SERVICE_TOKEN", "")).strip()
    if env_tok:
        return env_tok
    cfg = settings or load_web3_settings(source)
    if cfg.attestor_config_path.exists():
        try:
            data = json.loads(cfg.attestor_config_path.read_text(encoding="utf-8"))
            tok = str(data.get("authToken", "")).strip()
            return tok or None
        except Exception:
            return None
    return None
