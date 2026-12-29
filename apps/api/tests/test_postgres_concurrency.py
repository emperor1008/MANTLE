"""Live concurrency and connection-reuse safety for the RLS tenant session.

Skip-gated on a reachable real PostgreSQL server, connecting as the least-privilege
``mantle_app`` runtime role via ``MANTLE_PG_APP_ROLE_DSN``. Without it (or an
unreachable server) every test skips, so this file can never report a pass
without a real non-superuser connection.

The property under test is the one the pooled per-call connection model relies on:
the transaction-local GUC (``app.current_organization_id``) must not leak across
transactions, across threads, or on a reused connection. A single shared DSN
does not imply shared tenant state.
"""

from __future__ import annotations

import os
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from typing import Iterator

import pytest

from apps.api.db_pg import _import_psycopg

_APP_ROLE_DSN_ENV = "MANTLE_PG_APP_ROLE_DSN"
_ORG_ALPHA = "org_alpha"
_ORG_BETA = "org_beta"


def _app_role_dsn() -> str | None:
    return (os.getenv(_APP_ROLE_DSN_ENV) or "").strip() or None


def _require_dsn() -> str:
    dsn = _app_role_dsn()
    if not dsn:
        pytest.skip(
            f"no live non-superuser role DSN: set {_APP_ROLE_DSN_ENV} to run "
            "concurrency tests; skipping so no fake pass is reported"
        )
    return dsn


def _open():
    psycopg, dict_row = _import_psycopg()
    try:
        return psycopg.connect(_require_dsn(), connect_timeout=5, row_factory=dict_row)
    except Exception as exc:
        pytest.skip(f"cannot reach live PG as the app role: {exc.__class__.__name__}")


def _tenant_txn(conn, org_id: str):
    """Mirror of db_pg.pg_tenant_session's GUC scoping, bound to a given conn."""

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


def _seed_both_orgs() -> None:
    conn = _open()
    try:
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
    finally:
        conn.close()


def test_reused_connection_does_not_leak_guc_across_transactions() -> None:
    """One connection, three transactions: A, B, then unset. The GUC is
    transaction-local, so a reused connection never carries tenant state."""
    _seed_both_orgs()
    conn = _open()
    try:
        with _tenant_txn(conn, _ORG_ALPHA):
            got = {r["organization_id"] for r in conn.execute(
                "SELECT organization_id FROM app.customer_organizations").fetchall()}
        assert got == {_ORG_ALPHA}

        with _tenant_txn(conn, _ORG_BETA):
            got = {r["organization_id"] for r in conn.execute(
                "SELECT organization_id FROM app.customer_organizations").fetchall()}
        assert got == {_ORG_BETA}

        # Third transaction on the SAME connection with no org set: fail-closed.
        with conn.transaction():
            conn.execute("SET LOCAL search_path TO app, public;")
            n = conn.execute(
                "SELECT count(*) AS n FROM app.customer_organizations").fetchone()["n"]
        assert int(n) == 0, "reused connection must not leak the previous org's GUC"
    finally:
        conn.close()


def test_concurrent_tenant_sessions_are_isolated() -> None:
    """N threads, each its own connection and org. No thread may ever observe
    another org's rows — the isolation the shared DSN does not itself provide."""
    _seed_both_orgs()
    orgs = [_ORG_ALPHA, _ORG_BETA]
    iterations = 8
    errors: list[str] = []
    barrier = threading.Barrier(len(orgs))

    def _worker(org: str) -> None:
        conn = _open()
        try:
            for _ in range(iterations):
                barrier.wait()
                with _tenant_txn(conn, org):
                    got = {r["organization_id"] for r in conn.execute(
                        "SELECT organization_id FROM app.customer_organizations"
                    ).fetchall()}
                if got != {org}:
                    errors.append(f"thread for {org} saw {sorted(got)}")
        finally:
            conn.close()

    with ThreadPoolExecutor(max_workers=len(orgs)) as pool:
        futures = [pool.submit(_worker, org) for org in orgs]
        for f in futures:
            f.result()  # propagate any connection error

    assert not errors, errors


def test_concurrent_connection_burst_succeeds() -> None:
    """A burst of simultaneous connections on the app role all open, run a
    trivial statement, and close — confirms max_connections headroom for the
    per-call connection model the app uses."""
    _seed_both_orgs()
    n = 12
    barrier = threading.Barrier(n)
    errors: list[str] = []
    lock = threading.Lock()

    def _worker() -> None:
        conn = _open()
        try:
            barrier.wait()
            row = conn.execute("SELECT 1 AS ok").fetchone()
            if row["ok"] != 1:
                with lock:
                    errors.append("burst select returned unexpected value")
        finally:
            conn.close()

    with ThreadPoolExecutor(max_workers=n) as pool:
        futures = [pool.submit(_worker) for _ in range(n)]
        for f in futures:
            f.result()

    assert not errors, errors
