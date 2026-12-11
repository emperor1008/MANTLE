import os
import sqlite3
from contextlib import contextmanager
from typing import Iterator

# Updated SQLite utilities – no global connection cache.

def _get_db_path() -> str:
    """Resolve the SQLite file path from environment.

    Checks ``MANTLE_DATABASE_PATH`` then ``DB_PATH``; defaults to ``apps/data/mantle.db``.
    The parent directory is created on demand.
    """
    default_path = os.path.join(os.path.dirname(__file__), "..", "data", "mantle.db")
    db_path = os.getenv("MANTLE_DATABASE_PATH") or os.getenv("DB_PATH") or default_path
    db_path = os.path.abspath(db_path)
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    return db_path

def get_connection() -> sqlite3.Connection:
    """Create a fresh SQLite connection.

    Each call returns a new connection that the caller must close.  The
    connection has a 30‑second timeout, a ``Row`` factory for dictionary‑like
    access, and foreign‑key enforcement enabled.
    """
    conn = sqlite3.connect(
        _get_db_path(), timeout=30.0, check_same_thread=False
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn

@contextmanager
def db_session() -> Iterator[sqlite3.Connection]:
    """Yield a fresh SQLite connection and guarantee it is closed on exit."""
    conn = get_connection()
    try:
        yield conn
    finally:
        conn.close()


def init_db() -> None:
    """Idempotent database creation and additive migration execution.

    Executes the base SQL in ``schema.sql`` and applies versioned additive
    migrations without destroying existing data.  Called once during FastAPI
    lifespan, not on module import.
    """
    from apps.api.config import load_runtime_settings

    load_runtime_settings()

    from apps.api.assessments.repository import AssessmentRepository
    from apps.api.auth.repository import AuthRepository
    from apps.api.mcp_integration.discovery import MCPDiscoveryRepository
    from apps.api.mcp_integration.target_registry import TargetValidationRepository
    from apps.api.persistence.migrations import (
        apply_migrations,
        ensure_additive_organization_columns,
    )
    from apps.api.researcher.execution_repository import ResearchExecutionRepository
    from apps.api.researcher.repository import ResearchRepository
    from apps.api.security_knowledge.repository import SecurityKnowledgeRepository

    with db_session() as conn:
        schema_path = os.path.join(os.path.dirname(__file__), "schema.sql")
        with open(schema_path, "r", encoding="utf-8") as f:
            sql = f.read()
        conn.executescript(sql)
        apply_migrations(conn)
        conn.commit()

    SecurityKnowledgeRepository().ensure_seeded()
    MCPDiscoveryRepository.ensure_table()
    TargetValidationRepository.ensure_table()
    ResearchRepository.ensure_tables()
    ResearchExecutionRepository.ensure_tables()
    AssessmentRepository.ensure_tables()
    AuthRepository.ensure_tables()

    with db_session() as conn:
        ensure_additive_organization_columns(conn)
        conn.commit()
