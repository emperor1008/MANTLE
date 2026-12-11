import importlib
import sqlite3
from pathlib import Path

import pytest

from apps.api import db


def test_import_does_not_initialize_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "no_init_on_import.db"
    monkeypatch.setenv("DB_PATH", str(db_file))

    importlib.reload(db)

    assert not db_file.exists()


def test_database_initialization(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "init.db"
    monkeypatch.setenv("DB_PATH", str(db_file))

    db.init_db()

    assert db_file.exists()
    with db.db_session() as conn:
        row = conn.execute(
            "SELECT value FROM metadata WHERE key = 'schema_version'"
        ).fetchone()
    assert row is not None
    assert row["value"] == "1"


def test_repeated_initialization_preserves_records(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "idempotent.db"
    monkeypatch.setenv("DB_PATH", str(db_file))

    db.init_db()
    with db.db_session() as conn:
        conn.execute(
            "INSERT INTO metadata (key, value) VALUES ('custom_key', 'preserved_value')"
        )
        conn.commit()

    db.init_db()

    with db.db_session() as conn:
        version_row = conn.execute(
            "SELECT value FROM metadata WHERE key = 'schema_version'"
        ).fetchone()
        custom_row = conn.execute(
            "SELECT value FROM metadata WHERE key = 'custom_key'"
        ).fetchone()

    assert version_row is not None and version_row["value"] == "1"
    assert custom_row is not None and custom_row["value"] == "preserved_value"


def test_foreign_key_enforcement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "fk.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    db.init_db()

    with db.db_session() as conn:
        fk_status = conn.execute("PRAGMA foreign_keys;").fetchone()
        assert fk_status is not None and fk_status[0] == 1

        conn.executescript(
            """
            CREATE TABLE parent (id INTEGER PRIMARY KEY);
            CREATE TABLE child (
                id INTEGER PRIMARY KEY,
                parent_id INTEGER NOT NULL REFERENCES parent(id)
            );
            """
        )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("INSERT INTO child (id, parent_id) VALUES (1, 999)")


def test_database_connection_closing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "closing.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    db.init_db()

    with db.db_session() as conn:
        assert conn.execute("SELECT 1").fetchone()[0] == 1

    with pytest.raises(sqlite3.ProgrammingError):
        conn.execute("SELECT 1")

    with pytest.raises(RuntimeError):
        with db.db_session() as err_conn:
            raise RuntimeError("simulated error inside session")

    with pytest.raises(sqlite3.ProgrammingError):
        err_conn.execute("SELECT 1")

    conn1 = db.get_connection()
    conn2 = db.get_connection()
    try:
        assert conn1 is not conn2
    finally:
        conn1.close()
        conn2.close()


def test_temporary_database_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    default_db = Path(db.__file__).resolve().parent.parent / "data" / "mantle.db"
    existed_before = default_db.exists()
    mtime_before = default_db.stat().st_mtime_ns if existed_before else None

    temp_db = tmp_path / "isolated.db"
    monkeypatch.setenv("DB_PATH", str(temp_db))

    assert Path(db._get_db_path()) == temp_db.resolve()
    db.init_db()
    with db.db_session() as conn:
        conn.execute(
            "INSERT INTO metadata (key, value) VALUES ('isolation_check', 'temp_only')"
        )
        conn.commit()

    assert temp_db.exists()
    assert default_db.exists() == existed_before
    if existed_before:
        assert default_db.stat().st_mtime_ns == mtime_before
