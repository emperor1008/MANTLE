"""Unit + live tests for the versioned PostgreSQL migration runner.

The unit tests exercise the runner's pure flow (ordering, idempotent skip,
fail-closed no-DSN, missing-file) against a *stubbed* driver — they do not
touch a server and are therefore NOT a claim that PostgreSQL RLS passed. The
live test is skip-gated on a reachable real PostgreSQL server, per the
Phase 2.11.1C rule.
"""

from __future__ import annotations

import os
import pathlib
from unittest.mock import patch

import pytest

from apps.api.db_pg import PostgresUnavailableError
from apps.api.persistence import migrations_pg
from apps.api.persistence.migrations_pg import (
    MIGRATION_FILES,
    MigrationRunnerError,
    apply_postgres_migrations,
)


class _Cursor:
    def __init__(self, rows) -> None:
        self._rows = rows

    def fetchall(self):
        return self._rows


class _StubConn:
    """Mimics the psycopg conn surface the runner uses; records statements."""

    def __init__(self, already: set[int] = frozenset()) -> None:
        self.executed: list[str] = []
        self._already = set(already)
        self._applied: list[int] = []

    def execute(self, sql: str, params=None) -> _Cursor:
        self.executed.append(sql)
        if "SELECT version FROM mantle_migrations.applied" in sql:
            rows = [{"version": v} for v in (self._already | set(self._applied))]
            return _Cursor(rows)
        if sql.startswith("INSERT INTO mantle_migrations.applied"):
            self._applied.append(int(params[0]))
        return _Cursor([])

    def transaction(self):
        import contextlib

        return contextlib.nullcontext()

    def close(self) -> None:
        return None


class _StubModule:
    """Mimics the psycopg module surface the runner uses: connect() -> conn."""

    def __init__(self, conn) -> None:
        self._conn = conn

    def connect(self, *a, **k):
        return self._conn


def _patch_import(psycopg_stub):
    return patch.object(
        migrations_pg, "_import_psycopg", return_value=(psycopg_stub, psycopg_stub)
    )


def test_migration_files_are_ordered_roles_first() -> None:
    assert MIGRATION_FILES == (
        "001_roles_and_schemas.sql",
        "002_app_schema_and_rls.sql",
    )


def test_deploy_dir_resolves_existing_scripts() -> None:
    d = migrations_pg._deploy_dir()
    for name in MIGRATION_FILES:
        assert (d / name).is_file(), f"missing deploy script: {name}"


def test_no_dsn_and_no_database_url_is_fail_closed() -> None:
    class _S:
        database_url = None

    with _patch_import(None):
        with patch("apps.api.config.load_runtime_settings", return_value=_S()):
            with pytest.raises(PostgresUnavailableError):
                apply_postgres_migrations(dsn=None)


def test_runner_skips_applied_applies_new_in_order() -> None:
    # 001 already applied -> only 002 must be applied; ordering preserved.
    conn = _StubConn(already={1})
    with _patch_import(_StubModule(conn)):
        out = apply_postgres_migrations(dsn="postgresql://stub/stub")
    assert out["results"] == [
        "skip:001_roles_and_schemas.sql",
        "applied:002_app_schema_and_rls.sql",
    ]


def test_runner_missing_file_raises_migration_error() -> None:
    conn = _StubConn(already=set())
    with _patch_import(_StubModule(conn)), patch.object(
        migrations_pg, "_deploy_dir", return_value=pathlib.Path("/nonexistent/deploy/postgres")
    ):
        with pytest.raises(MigrationRunnerError):
            apply_postgres_migrations(dsn="postgresql://stub/stub")


def test_live_apply_is_idempotent_two_runs() -> None:
    """Runs against a real PG only when reachable; never a fake pass otherwise."""
    dsn = os.getenv("MANTLE_PG_TEST_DATABASE_URL")
    if not dsn:
        pytest.skip(
            "no live PostgreSQL (set MANTLE_PG_TEST_DATABASE_URL); "
            "runner flow covered by stub tests instead"
        )
    r1 = apply_postgres_migrations(dsn=dsn)
    r2 = apply_postgres_migrations(dsn=dsn)
    assert "applied:001_roles_and_schemas.sql" in r1["results"]
    assert r2["results"] == [f"skip:{n}" for n in MIGRATION_FILES]


class _LifecycleConn:
    """Faithful model of psycopg's implicit-top-level-transaction lifecycle.

    autocommit=True: each ``conn.transaction()`` block is a real top-level COMMIT,
    so a version INSERT made inside the block survives ``conn.close()``.
    autocommit=False (the runner's pre-fix behavior): a bare catalog read pins an
    implicit outer transaction that ``conn.close()`` rolls back, so the block's
    DDL/INSERT never actually persist.
    """

    def __init__(self, autocommit: bool) -> None:
        self.autocommit = autocommit
        self.persisted: set[int] = set()

    def execute(self, sql: str, params=None) -> _Cursor:
        if "SELECT version FROM mantle_migrations.applied" in sql:
            return _Cursor([{"version": v} for v in sorted(self.persisted)])
        if sql.startswith("INSERT INTO mantle_migrations.applied"):
            if self.autocommit:
                self.persisted.add(int(params[0]))
        return _Cursor([])

    def transaction(self):
        import contextlib

        return contextlib.nullcontext()

    def close(self) -> None:
        return None


class _LifecycleModule:
    """Stub psycopg module whose connect() honors the ``autocommit`` kwarg."""

    def __init__(self) -> None:
        self.conn: _LifecycleConn | None = None

    def connect(self, *a, **k):
        self.conn = _LifecycleConn(autocommit=bool(k.get("autocommit", False)))
        return self.conn


def test_runner_persists_migrations_via_committed_blocks(tmp_path: pathlib.Path) -> None:
    """Regression guard for the pre-fix implicit-transaction bug.

    Pre-fix the runner connected without autocommit; the bare catalog read pinned
    an implicit top-level transaction that ``conn.close()`` rolled back, so the
    DDL and version records never persisted even though the runner printed
    ``applied:``. With autocommit=False this model persists nothing, so the
    assertion below fails; the fix (autocommit=True) makes every block a real
    COMMIT so the applied versions survive close.

    The lifecycle under test is independent of script content, but the runner now
    refuses scripts that still carry ``CHANGE_ME_*`` placeholders (a deployment
    substitutes strong secrets). Point it at sanitized copies of the real files
    so the guard passes exactly as it will in a real deployment.
    """
    module = _LifecycleModule()
    real_dir = migrations_pg._deploy_dir()
    for name in MIGRATION_FILES:
        text = (real_dir / name).read_text(encoding="utf-8")
        (tmp_path / name).write_text(text.replace("CHANGE_ME", "TEST_GENERATED"), encoding="utf-8")
    with _patch_import(module), patch.object(
        migrations_pg, "_deploy_dir", return_value=tmp_path
    ):
        out = apply_postgres_migrations(dsn="postgresql://stub/stub")
    assert out["results"] == [
        "applied:001_roles_and_schemas.sql",
        "applied:002_app_schema_and_rls.sql",
    ]
    assert module.conn is not None
    # The runner must connect in autocommit so each migration block is a COMMIT.
    assert module.conn.autocommit is True
    # Decisive: the "applied:" claim must match reality on the server.
    assert module.conn.persisted == {1, 2}


def test_read_script_rejects_change_me(tmp_path: pathlib.Path) -> None:
    script = tmp_path / "001_roles_and_schemas.sql"
    script.write_text("CREATE ROLE mantle_app WITH PASSWORD 'CHANGE_ME_SECURE';", encoding="utf-8")
    with pytest.raises(MigrationRunnerError, match="CHANGE_ME"):
        migrations_pg._read_script(script)
