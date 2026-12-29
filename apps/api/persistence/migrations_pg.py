"""Versioned PostgreSQL deployment-migration runner.

Applies the ordered, idempotent scripts in ``deploy/postgres/`` to a real
PostgreSQL server and records what it has applied in a runner-owned tracking
table (``mantle_migrations.applied``), so a re-run skips already-applied files
and a crash never leaves a half-applied migration.

This is a deploy-time tool. It runs as the deployment/migration owner (the role
able to CREATE ROLE / SCHEMA). The application's least-privilege runtime roles
(``mantle_app``, NOBYPASSRLS) are created *by* the scripts, not by this runner.

NOTE: ``001_roles_and_schemas.sql`` ships placeholder ``CHANGE_ME_*`` role
passwords. Substitute strong generated secrets (never committed to Git) in a
deployment copy before executing in staging/production.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from apps.api.db_pg import _import_psycopg, PostgresUnavailableError

# Ordered deploy scripts. 001 must precede 002 (roles/schemas before RLS DDL).
MIGRATION_FILES: tuple[str, ...] = (
    "001_roles_and_schemas.sql",
    "002_app_schema_and_rls.sql",
)

_TRACKING_SETUP = """
CREATE SCHEMA IF NOT EXISTS mantle_migrations;
CREATE TABLE IF NOT EXISTS mantle_migrations.applied (
    version INTEGER PRIMARY KEY,
    filename TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
"""


def _read_script(path: Path) -> str:
    sql = path.read_text(encoding="utf-8")
    if "CHANGE_ME" in sql:
        raise MigrationRunnerError(
            f"{path.name} still contains placeholder credentials (CHANGE_ME_*); "
            "substitute strong generated secrets in a deployment copy first."
        )
    return sql


class MigrationRunnerError(RuntimeError):
    """Raised when a deploy migration file is missing or unreadable."""


def _deploy_dir() -> Path:
    return Path(__file__).resolve().parents[3] / "deploy" / "postgres"


def _applied_versions(conn: Any) -> set[int]:
    rows = conn.execute("SELECT version FROM mantle_migrations.applied").fetchall()
    return {int(r["version"]) for r in rows}


def apply_postgres_migrations(*, dsn: str | None = None) -> dict[str, Any]:
    """Apply unapplied deploy/postgres migrations in order, one transaction each.

    Idempotent and crash-safe: a migration file and its version record commit in
    the same transaction, so the server never records a migration that did not
    fully apply. The connection runs in autocommit so the bare catalog read below
    never pins an implicit top-level transaction; each ``conn.transaction()``
    block is therefore a real top-level COMMIT, and ``applied:`` is reported only
    after that block commits.
    """
    psycopg, dict_row = _import_psycopg()

    if dsn is None:
        from apps.api.config import load_runtime_settings

        settings = load_runtime_settings()
        dsn = settings.database_url
        if not dsn:
            raise PostgresUnavailableError(
                "No DSN provided and DATABASE_URL is unset for migration."
            )

    try:
        conn = psycopg.connect(
            dsn, connect_timeout=5, row_factory=dict_row, autocommit=True
        )
    except Exception as exc:
        raise PostgresUnavailableError(
            f"Unable to connect to PostgreSQL for migration: {exc.__class__.__name__}"
        ) from exc

    versions = {v: name for v, name in enumerate(MIGRATION_FILES, start=1)}
    results: list[str] = []
    try:
        with conn.transaction():
            conn.execute(_TRACKING_SETUP)
        done = _applied_versions(conn)

        for version, filename in versions.items():
            if version in done:
                results.append(f"skip:{filename}")
                continue
            path = _deploy_dir() / filename
            if not path.is_file():
                raise MigrationRunnerError(f"Migration file not found: {path}")
            sql = _read_script(path)
            with conn.transaction():
                conn.execute(sql)
                conn.execute(
                    "INSERT INTO mantle_migrations.applied (version, filename) "
                    "VALUES (%s, %s) ON CONFLICT (version) DO NOTHING;",
                    (version, filename),
                )
            results.append(f"applied:{filename}")
    finally:
        conn.close()

    return {"results": results, "tracking_table": "mantle_migrations.applied"}
