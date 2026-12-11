from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

_REPO_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_DATA_DIR = _REPO_ROOT / "apps" / "data"
_DEFAULT_MANIFEST_PATH = _REPO_ROOT / "config" / "mcp_targets.toml"


class RuntimeConfigurationError(ValueError):
    """Raised when production environment configuration is missing required secrets or unsafe."""


def _parse_bool(raw: str | None, *, default: bool) -> bool:
    if raw is None or not raw.strip():
        return default
    norm = raw.strip().lower()
    if norm in {"1", "true", "yes", "on"}:
        return True
    if norm in {"0", "false", "no", "off"}:
        return False
    raise RuntimeConfigurationError(f"Invalid boolean setting value: {raw!r}.")


def _parse_int(raw: str | None, *, default: int, name: str, minimum: int, maximum: int) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        val = int(raw.strip())
    except ValueError as exc:
        raise RuntimeConfigurationError(f"{name} must be an integer.") from exc
    if val < minimum or val > maximum:
        raise RuntimeConfigurationError(f"{name} must be between {minimum} and {maximum}.")
    return val


class MantleRuntimeSettings(BaseModel):
    """Validated deployment and authentication configuration (fail-closed in production)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    env: Literal["development", "production"] = "development"
    auth_required: bool = False
    customer_auth_enabled: bool = False
    allow_dev_self_approval: bool = True
    database_backend: Literal["auto", "sqlite", "postgresql"] = "auto"
    database_url: str | None = None
    database_path: Path
    data_directory: Path
    target_manifest_path: Path
    deployment_https: bool = False
    session_cookie_secure: bool = False
    session_cookie_name: str = "mantle_session"
    csrf_cookie_name: str = "mantle_csrf"
    session_ttl_minutes: int = Field(default=480, ge=5, le=10080)
    session_secret: str | None = None
    csrf_secret: str | None = None
    better_auth_jwks_url: str | None = None
    jwt_issuer: str | None = None
    jwt_audience: str | None = None
    login_max_attempts: int = Field(default=5, ge=2, le=50)
    login_window_seconds: int = Field(default=300, ge=30, le=3600)
    trusted_origins: tuple[str, ...] = (
        "http://127.0.0.1:3000",
        "http://localhost:3000",
    )

    @field_validator("session_cookie_name", "csrf_cookie_name")
    @classmethod
    def _validate_cookie_name(cls, val: str) -> str:
        cleaned = val.strip()
        if not cleaned or any(ch in cleaned for ch in ";, \t\r\n="):
            raise ValueError(f"Invalid cookie name: {val!r}.")
        return cleaned


def load_runtime_settings(environ: dict[str, str] | None = None) -> MantleRuntimeSettings:
    """Load deployment settings strictly from environment variables; fail closed in production."""
    source = os.environ if environ is None else environ

    raw_env = source.get("MANTLE_ENV", "development").strip().lower() or "development"
    if raw_env not in {"development", "production"}:
        raise RuntimeConfigurationError(
            f"Unsupported MANTLE_ENV value {raw_env!r}; expected 'development' or 'production'."
        )
    env: Literal["development", "production"] = (
        "production" if raw_env == "production" else "development"
    )

    auth_required = (
        True
        if env == "production"
        else _parse_bool(source.get("MANTLE_AUTH_REQUIRED"), default=False)
    )

    # Separation of duties CANNOT be disabled in production.
    if env == "production":
        allow_dev_self_approval = False
    else:
        allow_dev_self_approval = _parse_bool(
            source.get("MANTLE_ALLOW_DEV_SELF_APPROVAL"), default=True
        )

    raw_db = source.get("MANTLE_DATABASE_PATH") or source.get("DB_PATH")
    db_path = (
        Path(raw_db).expanduser().resolve()
        if raw_db and raw_db.strip()
        else (_DEFAULT_DATA_DIR / "mantle.db").resolve()
    )

    raw_data_dir = source.get("MANTLE_DATA_DIRECTORY")
    data_dir = (
        Path(raw_data_dir).expanduser().resolve()
        if raw_data_dir and raw_data_dir.strip()
        else db_path.parent
    )

    raw_manifest = source.get("MANTLE_TARGET_MANIFEST_PATH")
    manifest_path = (
        Path(raw_manifest).expanduser().resolve()
        if raw_manifest and raw_manifest.strip()
        else _DEFAULT_MANIFEST_PATH.resolve()
    )

    deployment_https = _parse_bool(
        source.get("MANTLE_DEPLOYMENT_HTTPS"), default=False
    )
    cookie_secure_raw = source.get("MANTLE_SESSION_COOKIE_SECURE")
    cookie_secure = _parse_bool(
        cookie_secure_raw, default=deployment_https
    )

    if env == "production" and deployment_https and not cookie_secure:
        raise RuntimeConfigurationError(
            "MANTLE_SESSION_COOKIE_SECURE must be true when MANTLE_DEPLOYMENT_HTTPS=true."
        )
    if cookie_secure and not deployment_https and env == "production":
        # Wait: browsers reject Secure cookies over plain HTTP except localhost; fail closed on mismatch.
        allow_insecure_local_http = _parse_bool(
            source.get("MANTLE_ALLOW_HTTP_LOOPBACK_DEPLOY"), default=False
        )
        if not allow_insecure_local_http:
            raise RuntimeConfigurationError(
                "MANTLE_SESSION_COOKIE_SECURE=true requires MANTLE_DEPLOYMENT_HTTPS=true "
                "(or explicit reverse-proxy TLS termination)."
            )

    session_secret = (source.get("MANTLE_SESSION_SECRET") or "").strip() or None
    csrf_secret = (source.get("MANTLE_CSRF_SECRET") or "").strip() or None

    if env == "production":
        if session_secret is None or len(session_secret) < 32:
            raise RuntimeConfigurationError(
                "Production startup blocked: MANTLE_SESSION_SECRET must be set to at least 32 characters."
            )
        if csrf_secret is None or len(csrf_secret) < 32:
            raise RuntimeConfigurationError(
                "Production startup blocked: MANTLE_CSRF_SECRET must be set to at least 32 characters."
            )
        if session_secret == csrf_secret:
            raise RuntimeConfigurationError(
                "Production startup blocked: MANTLE_SESSION_SECRET and MANTLE_CSRF_SECRET must be distinct."
            )
    else:
        # In development mode only, derive an ephemeral non-hardcoded fallback secret when unset.
        if session_secret is None:
            session_secret = _dev_ephemeral_secret("session")
        if csrf_secret is None:
            csrf_secret = _dev_ephemeral_secret("csrf")

    raw_origins = source.get("MANTLE_TRUSTED_ORIGINS")
    if raw_origins and raw_origins.strip():
        origins = tuple(
            o.strip().rstrip("/") for o in raw_origins.split(",") if o.strip()
        )
    else:
        origins = ("http://127.0.0.1:3000", "http://localhost:3000")

    customer_auth_enabled = _parse_bool(
        source.get("MANTLE_CUSTOMER_AUTH_ENABLED"),
        default=False,
    )

    raw_backend = (
        (source.get("MANTLE_DATABASE_BACKEND") or "auto").strip().lower() or "auto"
    )
    if raw_backend not in {"auto", "sqlite", "postgresql"}:
        raise RuntimeConfigurationError(
            f"Unsupported MANTLE_DATABASE_BACKEND value {raw_backend!r}; expected 'auto', 'sqlite', or 'postgresql'."
        )
    raw_db_url = (source.get("DATABASE_URL") or "").strip() or None
    if raw_db_url is not None and not (
        raw_db_url.startswith("postgresql://")
        or raw_db_url.startswith("postgres://")
    ):
        raise RuntimeConfigurationError(
            "DATABASE_URL must be a postgresql:// or postgres:// connection URI."
        )

    effective_backend: Literal["auto", "sqlite", "postgresql"]
    if raw_backend == "postgresql":
        if raw_db_url is None:
            raise RuntimeConfigurationError(
                "MANTLE_DATABASE_BACKEND=postgresql requires DATABASE_URL; SQLite fallback is blocked."
            )
        effective_backend = "postgresql"
    elif raw_backend == "sqlite":
        if env == "production" and customer_auth_enabled:
            raise RuntimeConfigurationError(
                "Production startup blocked: SQLite cannot be used when MANTLE_CUSTOMER_AUTH_ENABLED=true."
            )
        effective_backend = "sqlite"
    else:
        effective_backend = "postgresql" if raw_db_url is not None else "sqlite"

    jwks_url = (source.get("BETTER_AUTH_JWKS_URL") or "").strip() or None
    jwt_issuer = (source.get("MANTLE_JWT_ISSUER") or "").strip() or None
    jwt_audience = (source.get("MANTLE_JWT_AUDIENCE") or "").strip() or None

    if env == "production" and customer_auth_enabled:
        if effective_backend != "postgresql" or raw_db_url is None:
            raise RuntimeConfigurationError(
                "Production startup blocked: PostgreSQL DATABASE_URL is required for customer identity mode."
            )
        if not jwks_url:
            raise RuntimeConfigurationError(
                "Production startup blocked: BETTER_AUTH_JWKS_URL is required when MANTLE_CUSTOMER_AUTH_ENABLED=true."
            )
        if not jwt_issuer or not jwt_audience:
            raise RuntimeConfigurationError(
                "Production startup blocked: MANTLE_JWT_ISSUER and MANTLE_JWT_AUDIENCE are required."
            )

    return MantleRuntimeSettings(
        env=env,
        auth_required=auth_required,
        customer_auth_enabled=customer_auth_enabled,
        allow_dev_self_approval=allow_dev_self_approval,
        database_backend=effective_backend,
        database_url=raw_db_url,
        database_path=db_path,
        data_directory=data_dir,
        target_manifest_path=manifest_path,
        deployment_https=deployment_https,
        session_cookie_secure=cookie_secure,
        session_ttl_minutes=_parse_int(
            source.get("MANTLE_SESSION_TTL_MINUTES"),
            default=480,
            name="MANTLE_SESSION_TTL_MINUTES",
            minimum=5,
            maximum=10080,
        ),
        session_secret=session_secret,
        csrf_secret=csrf_secret,
        better_auth_jwks_url=jwks_url,
        jwt_issuer=jwt_issuer,
        jwt_audience=jwt_audience,
        login_max_attempts=_parse_int(
            source.get("MANTLE_LOGIN_MAX_ATTEMPTS"),
            default=5,
            name="MANTLE_LOGIN_MAX_ATTEMPTS",
            minimum=2,
            maximum=50,
        ),
        login_window_seconds=_parse_int(
            source.get("MANTLE_LOGIN_WINDOW_SECONDS"),
            default=300,
            name="MANTLE_LOGIN_WINDOW_SECONDS",
            minimum=30,
            maximum=3600,
        ),
        trusted_origins=origins,
    )


@lru_cache(maxsize=2)
def _dev_ephemeral_secret(purpose: str) -> str:
    import secrets

    return secrets.token_hex(32)
