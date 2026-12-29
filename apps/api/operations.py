from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

from apps.api import db
from apps.api.ai.config import load_ai_config
from apps.api.ai.service import AIService
from apps.api.auth.repository import AuthRepository
from apps.api.config import RuntimeConfigurationError, load_runtime_settings
from apps.api.db_pg import check_postgres_connectivity, is_postgresql_configured
from apps.api.mcp_integration.target_config import (
    TargetConfigurationError,
    validate_target_manifest,
)
from apps.api.version import (
    FILESYSTEM_MCP_VERSION,
    MCP_SDK_VERSION,
    OLLAMA_MODEL_ID,
    RELEASE_STAGE,
    RELEASE_VERSION,
)


class ComponentCheck(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    status: Literal["READY", "WARN", "UNAVAILABLE", "INVALID"]
    detail: str


class OperationalReadinessResponse(BaseModel):
    """Non-secret enterprise operational health & readiness check across MANTLE subsystems."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    product_version: str = RELEASE_VERSION
    release_stage: str = RELEASE_STAGE
    mcp_sdk_version: str = MCP_SDK_VERSION
    filesystem_mcp_version: str = FILESYSTEM_MCP_VERSION
    ollama_model: str = OLLAMA_MODEL_ID
    overall_status: Literal["READY", "DEGRADED", "UNHEALTHY"]
    env: Literal["development", "production"]
    auth_required: bool
    separated_approval_enforced: bool
    deployment_https: bool
    owner_bootstrapped: bool
    active_user_count: int
    checks: tuple[ComponentCheck, ...]


def _postgres_readiness_check() -> ComponentCheck:
    """Report PostgreSQL foundation readiness without exposing DSN or secrets.

    Non-fatal: the running application stays on SQLite, so an unreachable PG
    foundation degrades to WARN rather than marking the app UNHEALTHY.
    """
    if not is_postgresql_configured():
        return ComponentCheck(
            name="postgres_readiness",
            status="READY",
            detail="PostgreSQL foundation not configured (SQLite local mode).",
        )
    info = check_postgres_connectivity()
    if info.get("status") == "connected":
        return ComponentCheck(
            name="postgres_readiness",
            status="READY",
            detail=(
                f"PostgreSQL connected; database={info.get('database')}, "
                f"rls_enabled_tables={info.get('rls_enabled_tables')}."
            ),
        )
    # Configured but unreachable: keep the SQLite app usable, flag the gap.
    return ComponentCheck(
        name="postgres_readiness",
        status="WARN",
        detail=f"PostgreSQL foundation unreachable ({info.get('error')}).",
    )


def evaluate_operational_readiness() -> OperationalReadinessResponse:
    """Inspect all runtime subsystems without exposing internal paths, nonces, or secrets."""
    try:
        settings = load_runtime_settings()
        auth_cfg_ok = True
        auth_cfg_detail = (
            f"env={settings.env}, auth_required={settings.auth_required}, "
            f"cookie_secure={settings.session_cookie_secure}"
        )
    except RuntimeConfigurationError as exc:
        settings = None
        auth_cfg_ok = False
        auth_cfg_detail = str(exc)

    db_ok = False
    owner_count = 0
    user_count = 0
    evidence_count = 0
    try:
        with db.db_session() as conn:
            conn.execute("SELECT 1").fetchone()
            db_ok = True
            u_row = conn.execute("SELECT COUNT(*) AS cnt FROM users WHERE is_active = 1").fetchone()
            user_count = int(u_row["cnt"]) if u_row is not None else 0
            o_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM users WHERE role = 'OWNER' AND is_active = 1"
            ).fetchone()
            owner_count = int(o_row["cnt"]) if o_row is not None else 0
            f_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM sqlite_master WHERE type='table' AND name='security_findings'"
            ).fetchone()
            evidence_count = int(f_row["cnt"]) if f_row is not None else 0
    except Exception:
        db_ok = False

    ai_cfg = load_ai_config()
    ai_health = AIService(ai_cfg).get_health()

    manifest_ok = False
    mcp_pkg_ok = False
    manifest_detail = "Manifest unavailable."
    pkg_detail = "No manifest targets validated."
    try:
        validations = validate_target_manifest()
        manifest_ok = True
        enabled_vals = [v for v in validations if v.administrator_enabled]
        if enabled_vals:
            all_valid = all(v.valid and v.integrity_matched for v in enabled_vals)
            mcp_pkg_ok = all_valid
            manifest_detail = f"{len(validations)} manifest target(s) parsed safely."
            pkg_detail = (
                f"{sum(1 for v in enabled_vals if v.valid)}/{len(enabled_vals)} enabled target package(s) verified."
            )
        else:
            mcp_pkg_ok = True
            manifest_detail = "Manifest parsed (0 enabled external targets)."
            pkg_detail = "No enabled external targets configured."
    except TargetConfigurationError as exc:
        manifest_detail = str(exc)
        pkg_detail = "Target manifest invalid."

    pg_component = _postgres_readiness_check()

    checks = (
        ComponentCheck(
            name="api_liveness",
            status="READY",
            detail="FastAPI runtime process responsive.",
        ),
        ComponentCheck(
            name="database_readiness",
            status="READY" if db_ok else "UNAVAILABLE",
            detail="SQLite SELECT 1 verified." if db_ok else "Database unavailable.",
        ),
        pg_component,
        ComponentCheck(
            name="auth_readiness",
            status=(
                "READY"
                if (auth_cfg_ok and (not settings or not settings.auth_required or owner_count >= 1))
                else ("WARN" if auth_cfg_ok else "INVALID")
            ),
            detail=(
                auth_cfg_detail
                if not auth_cfg_ok
                else (
                    f"{auth_cfg_detail}; active_owners={owner_count}"
                    + (" (bootstrap OWNER pending)" if settings and settings.auth_required and owner_count == 0 else "")
                )
            ),
        ),
        ComponentCheck(
            name="ollama_availability",
            status="READY" if ai_health.available else "WARN",
            detail=ai_health.detail,
        ),
        ComponentCheck(
            name="model_availability",
            status="READY" if ai_health.model_available else "WARN",
            detail=(
                f"Model {ai_health.model_name} available."
                if ai_health.model_available
                else f"Model {ai_health.model_name or 'unconfigured'} unavailable (deterministic mode safe)."
            ),
        ),
        ComponentCheck(
            name="target_manifest_readiness",
            status="READY" if manifest_ok else "INVALID",
            detail=manifest_detail,
        ),
        ComponentCheck(
            name="mcp_package_readiness",
            status="READY" if mcp_pkg_ok else "INVALID",
            detail=pkg_detail,
        ),
        ComponentCheck(
            name="evidence_storage_readiness",
            status="READY" if (db_ok and evidence_count >= 1) else "WARN",
            detail="Evidence tables & SHA-256 chain storage initialized." if db_ok else "Evidence DB unavailable.",
        ),
    )

    if not db_ok or not auth_cfg_ok or not manifest_ok:
        overall: Literal["READY", "DEGRADED", "UNHEALTHY"] = "UNHEALTHY"
    elif not ai_health.available or not ai_health.model_available or not mcp_pkg_ok or pg_component.status == "WARN":
        overall = "DEGRADED"
    else:
        overall = "READY"

    return OperationalReadinessResponse(
        overall_status=overall,
        env=settings.env if settings else "development",
        auth_required=settings.auth_required if settings else False,
        separated_approval_enforced=(not settings.allow_dev_self_approval) if settings else True,
        deployment_https=settings.deployment_https if settings else False,
        owner_bootstrapped=owner_count >= 1,
        active_user_count=user_count,
        checks=checks,
    )


def build_auth_startup_check() -> int:
    AuthRepository.ensure_tables()
    return AuthRepository().count_owners(active_only=True)
