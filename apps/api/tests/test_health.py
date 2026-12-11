import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from apps.api import db
from apps.api.main import app


class _RecordingConnectionProxy:
    """Thin proxy around a real sqlite3.Connection for controlled test checks."""

    def __init__(self, real_conn: sqlite3.Connection, fail_on_select_1: bool = False) -> None:
        self._conn = real_conn
        self._fail_on_select_1 = fail_on_select_1
        self.executed_queries: list[str] = []
        self.closed = False

    def execute(self, sql: str, *args, **kwargs):
        self.executed_queries.append(sql)
        if self._fail_on_select_1 and sql.strip().upper() == "SELECT 1":
            raise sqlite3.OperationalError("simulated SELECT 1 failure: internal-db-detail")
        return self._conn.execute(sql, *args, **kwargs)

    def close(self) -> None:
        self.closed = True
        self._conn.close()

    def __getattr__(self, name: str):
        return getattr(self._conn, name)


@pytest.fixture
def temp_db_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    db_file = tmp_path / "test_health.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    return db_file


@pytest.fixture
def client(temp_db_file: Path):
    with TestClient(app) as test_client:
        yield test_client


def test_health_lifespan_initializes_db_and_returns_200(
    client: TestClient, temp_db_file: Path
) -> None:
    assert temp_db_file.exists(), "Application lifespan must initialize the SQLite database"

    conn = sqlite3.connect(temp_db_file)
    try:
        row = conn.execute(
            "SELECT value FROM metadata WHERE key = 'schema_version'"
        ).fetchone()
    finally:
        conn.close()
    assert row is not None and row[0] == "1"

    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "healthy"}


def test_health_executes_real_select_1(
    temp_db_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proxies: list[_RecordingConnectionProxy] = []
    real_get_connection = db.get_connection

    def spy_get_connection():
        proxy = _RecordingConnectionProxy(real_get_connection())
        proxies.append(proxy)
        return proxy

    monkeypatch.setattr(db, "get_connection", spy_get_connection)

    with TestClient(app) as test_client:
        response = test_client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "healthy"}
    # At least two connections: lifespan init_db() and GET /health.
    assert len(proxies) >= 2
    health_proxy = proxies[-1]
    assert "SELECT 1" in health_proxy.executed_queries
    assert all(proxy.closed for proxy in proxies)


def test_health_returns_503_on_connection_failure(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Point DB_PATH to a directory so sqlite3.connect raises OperationalError.
    monkeypatch.setenv("DB_PATH", str(tmp_path))

    response = client.get("/health")
    assert response.status_code == 503
    assert response.json() == {"detail": "unhealthy"}
    assert str(tmp_path) not in response.text
    assert "OperationalError" not in response.text
    assert "unable to open" not in response.text.lower()


def test_health_returns_503_on_query_failure(
    client: TestClient, temp_db_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proxies: list[_RecordingConnectionProxy] = []
    real_get_connection = db.get_connection

    def failing_query_connection():
        proxy = _RecordingConnectionProxy(real_get_connection(), fail_on_select_1=True)
        proxies.append(proxy)
        return proxy

    monkeypatch.setattr(db, "get_connection", failing_query_connection)

    response = client.get("/health")
    assert response.status_code == 503
    assert response.json() == {"detail": "unhealthy"}
    assert "internal-db-detail" not in response.text
    assert "OperationalError" not in response.text
    assert len(proxies) == 1
    assert proxies[0].closed is True
