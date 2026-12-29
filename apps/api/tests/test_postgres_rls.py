"""Live RLS verification under the non-superuser runtime role.

Skip-gated: runs only against a reachable real PostgreSQL server, connecting
as the least-privilege ``mantle_app`` runtime role via ``MANTLE_PG_APP_ROLE_DSN``
(LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS).
Without that DSN (or an unreachable server) every test skips, so this file can
never report a pass without a real non-superuser connection.

This is the authoritative evidence for the Phase 2.11.1C release-readiness rule:
"a release-ready claim is prohibited if real PostgreSQL RLS has not been tested
under a non-superuser role." A green run of this suite (no skips) is that proof.

Fixture rows are seeded with a stable ``organization_id``/``slug`` and inserted
with ``ON CONFLICT DO NOTHING`` so the suite is idempotent and re-runnable.
"""

from __future__ import annotations

import os
from contextlib import contextmanager
from typing import Iterator

import pytest

from apps.api.db_pg import _import_psycopg

_APP_ROLE_DSN_ENV = "MANTLE_PG_APP_ROLE_DSN"

_ORG_ALPHA = "org_alpha"
_ORG_BETA = "org_beta"


def _app_role_dsn() -> str | None:
    return (os.getenv(_APP_ROLE_DSN_ENV) or "").strip() or None


def _require_app_role_dsn() -> str:
    dsn = _app_role_dsn()
    if not dsn:
        pytest.skip(
            f"no live non-superuser role DSN: set {_APP_ROLE_DSN_ENV} to run "
            "RLS tests; skipping so no fake pass is reported"
        )
    return dsn


@pytest.fixture()
def app_conn():
    dsn = _require_app_role_dsn()
    psycopg, dict_row = _import_psycopg()
    try:
        conn = psycopg.connect(dsn, connect_timeout=5, row_factory=dict_row)
    except Exception as exc:
        pytest.skip(f"cannot reach live PG as the app role: {exc.__class__.__name__}")
    yield conn
    conn.close()


def _tenant_txn(conn, org_id: str):
    @contextmanager
    def _ctx() -> Iterator:
        with conn.transaction():
            conn.execute("SET LOCAL search_path TO app, public;")
            conn.execute(
                "SELECT set_config('app.current_organization_id', %s, true);",
                (org_id,),
            )
            yield conn

    return _ctx()


def _seed_organizations(conn) -> None:
    """Idempotently insert the two fixture orgs, each scoped to its own GUC."""
    for org in (_ORG_ALPHA, _ORG_BETA):
        with _tenant_txn(conn, org):
            conn.execute(
                """
                INSERT INTO app.customer_organizations
                    (organization_id, slug, name, status, created_by_user_id)
                VALUES (%s, %s, %s, 'ACTIVE', 'seed-user')
                ON CONFLICT (organization_id) DO NOTHING;
                """,
                (org, f"slug-{org}", org),
            )


def test_role_is_least_privilege_no_bypassrls(app_conn) -> None:
    _seed_organizations(app_conn)
    row = app_conn.execute(
        "SELECT rolsuper, rolbypassrls, rolname FROM pg_roles "
        "WHERE rolname = current_user"
    ).fetchone()
    assert row is not None
    assert row["rolsuper"] is False, "app role must not be a superuser"
    assert row["rolbypassrls"] is False, "app role must not BYPASS RLS"


def test_rls_scopes_reads_to_current_org(app_conn) -> None:
    _seed_organizations(app_conn)
    with _tenant_txn(app_conn, _ORG_ALPHA):
        rows = app_conn.execute(
            "SELECT organization_id FROM app.customer_organizations"
        ).fetchall()
    assert {r["organization_id"] for r in rows} == {_ORG_ALPHA}

    with _tenant_txn(app_conn, _ORG_BETA):
        rows = app_conn.execute(
            "SELECT organization_id FROM app.customer_organizations"
        ).fetchall()
    assert {r["organization_id"] for r in rows} == {_ORG_BETA}


def test_rls_fail_closed_when_guc_unset(app_conn) -> None:
    _seed_organizations(app_conn)
    # A fresh transaction with NO app.current_organization_id set: the policy's
    # NULLIF(...) makes the USING predicate NULL, so every row is hidden.
    with app_conn.transaction():
        app_conn.execute("SET LOCAL search_path TO app, public;")
        rows = app_conn.execute(
            "SELECT count(*) AS n FROM app.customer_organizations"
        ).fetchone()
    assert int(rows["n"]) == 0, "empty/absent GUC must hide all rows (fail-closed)"


def test_app_role_cannot_read_auth_schema(app_conn) -> None:
    """The deploy REVOKE barrier: mantle_app must have no USAGE on `auth`."""
    row = app_conn.execute(
        "SELECT has_schema_privilege(current_user, 'auth', 'USAGE') AS has_usage"
    ).fetchone()
    assert row is not None
    assert row["has_usage"] is False, "mantle_app must not read the auth schema"
