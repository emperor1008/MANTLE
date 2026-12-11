from __future__ import annotations

import os
from contextlib import contextmanager
from typing import Any, Iterator

from apps.api.config import RuntimeConfigurationError, load_runtime_settings


class PostgresUnavailableError(RuntimeError):
    """Raised fail-closed when PostgreSQL is configured but unreachable."""


def is_postgresql_configured() -> bool:
    settings = load_runtime_settings()
    return settings.database_backend == "postgresql"


def _get_postgres_dsn(*, role: str = "app") -> str:
    if role == "identity_reader":
        override = (os.getenv("MANTLE_IDENTITY_READ_DATABASE_URL") or "").strip()
        if override:
            return override
    settings = load_runtime_settings()
    if settings.database_backend != "postgresql" or not settings.database_url:
        raise RuntimeConfigurationError(
            "PostgreSQL backend is not configured (set DATABASE_URL)."
        )
    return settings.database_url


def _import_psycopg() -> Any:
    try:
        import psycopg
        from psycopg.rows import dict_row

        return psycopg, dict_row
    except Exception as exc:  # pragma: no cover - runtime dependency guard
        raise PostgresUnavailableError(
            "psycopg is required for PostgreSQL mode."
        ) from exc


@contextmanager
def pg_tenant_session(organization_id: str) -> Iterator[Any]:
    """Open a PostgreSQL transaction scoped to ``organization_id`` via RLS GUC.

    Executes ``SET LOCAL app.current_organization_id`` inside the transaction so
    PostgreSQL Row-Level Security (`tenant_isolation` policy) deterministically
    restricts every query and mutation to ``organization_id``.
    """
    org_id = organization_id.strip()
    if not org_id:
        raise ValueError("organization_id must be a non-empty string for tenant queries.")

    psycopg, dict_row = _import_psycopg()
    dsn = _get_postgres_dsn(role="app")
    try:
        conn = psycopg.connect(dsn, connect_timeout=5, row_factory=dict_row)
    except Exception as exc:
        raise PostgresUnavailableError(
            f"Unable to connect to PostgreSQL backend: {exc.__class__.__name__}"
        ) from exc

    try:
        with conn.transaction():
            conn.execute("SET LOCAL search_path TO app, public;")
            conn.execute(
                "SELECT set_config('app.current_organization_id', %s, true);",
                (org_id,),
            )
            yield conn
    finally:
        conn.close()


@contextmanager
def pg_identity_reader_session() -> Iterator[Any]:
    """Read-only PostgreSQL session constrained to Better Auth non-secret membership views."""
    psycopg, dict_row = _import_psycopg()
    dsn = _get_postgres_dsn(role="identity_reader")
    try:
        conn = psycopg.connect(dsn, connect_timeout=5, row_factory=dict_row)
    except Exception as exc:
        raise PostgresUnavailableError(
            f"Unable to connect to PostgreSQL identity reader: {exc.__class__.__name__}"
        ) from exc

    try:
        with conn.transaction():
            conn.execute("SET TRANSACTION READ ONLY;")
            yield conn
    finally:
        conn.close()


def check_postgres_connectivity() -> dict[str, Any]:
    """Verify live PostgreSQL reachability, schema presence, and RLS enablement."""
    settings = load_runtime_settings()
    if settings.database_backend != "postgresql":
        return {
            "backend": "sqlite",
            "configured": False,
            "connected": False,
            "status": "sqlite_local_mode",
        }
    psycopg, dict_row = _import_psycopg()
    try:
        with psycopg.connect(
            settings.database_url, connect_timeout=5, row_factory=dict_row
        ) as conn:
            row = conn.execute(
                "SELECT current_database() AS db, current_user AS role_name;"
            ).fetchone()
            rls_row = conn.execute(
                """
                SELECT COUNT(*) AS rls_tables
                FROM pg_tables
                WHERE schemaname = 'app' AND rowsecurity = TRUE;
                """
            ).fetchone()
            return {
                "backend": "postgresql",
                "configured": True,
                "connected": True,
                "status": "connected",
                "database": str(row["db"]) if row else None,
                "rls_enabled_tables": int(rls_row["rls_tables"]) if rls_row else 0,
            }
    except Exception as exc:
        return {
            "backend": "postgresql",
            "configured": True,
            "connected": False,
            "status": "unreachable",
            "error": exc.__class__.__name__,
        }
