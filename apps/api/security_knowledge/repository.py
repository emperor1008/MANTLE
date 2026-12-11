from __future__ import annotations

import json
import sqlite3
import threading

from apps.api import db

from .models import SecurityKnowledgeEntry
from .seed_data import build_seed_knowledge_entries


class SecurityKnowledgeRepository:
    """Thread-safe additive SQLite store + optional FTS5 index for local security knowledge."""

    _lock = threading.Lock()

    def __init__(self) -> None:
        self._fts5_supported: bool | None = None

    def ensure_seeded(self) -> None:
        """Create knowledge tables idempotently and upsert OWASP + MANTLE seed entries."""
        entries = build_seed_knowledge_entries()
        with self._lock:
            with db.db_session() as conn:
                try:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS security_knowledge (
                            knowledge_id TEXT PRIMARY KEY,
                            source_type TEXT NOT NULL,
                            source TEXT NOT NULL,
                            source_url TEXT NOT NULL,
                            code TEXT NOT NULL,
                            title TEXT NOT NULL,
                            category TEXT NOT NULL,
                            severity_hint TEXT NOT NULL,
                            searchable_text TEXT NOT NULL,
                            entry_json TEXT NOT NULL
                        )
                        """
                    )
                    fts_ok = self._ensure_fts5_table(conn)
                    self._fts5_supported = fts_ok
                    for entry in entries:
                        searchable_text = self._build_searchable_text(entry)
                        conn.execute(
                            """
                            INSERT OR REPLACE INTO security_knowledge (
                                knowledge_id, source_type, source, source_url, code,
                                title, category, severity_hint, searchable_text, entry_json
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                entry.knowledge_id,
                                entry.source_type,
                                entry.source,
                                entry.source_url,
                                entry.code,
                                entry.title,
                                entry.category,
                                entry.severity_hint,
                                searchable_text,
                                entry.model_dump_json(),
                            ),
                        )
                    if fts_ok:
                        conn.execute("DELETE FROM security_knowledge_fts")
                        for entry in entries:
                            conn.execute(
                                """
                                INSERT INTO security_knowledge_fts (
                                    knowledge_id, code, title, category, body_text
                                ) VALUES (?, ?, ?, ?, ?)
                                """,
                                (
                                    entry.knowledge_id,
                                    entry.code,
                                    entry.title,
                                    entry.category,
                                    self._build_searchable_text(entry),
                                ),
                            )
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise

    @staticmethod
    def _ensure_fts5_table(conn: sqlite3.Connection) -> bool:
        try:
            conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS security_knowledge_fts USING fts5(
                    knowledge_id UNINDEXED,
                    code,
                    title,
                    category,
                    body_text
                )
                """
            )
            return True
        except sqlite3.OperationalError:
            return False

    @staticmethod
    def _build_searchable_text(entry: SecurityKnowledgeEntry) -> str:
        return " ".join(
            [
                entry.knowledge_id,
                entry.code,
                entry.title,
                entry.category,
                entry.summary,
                " ".join(entry.risk_patterns),
                " ".join(entry.tool_indicators),
                " ".join(entry.recommended_controls),
                " ".join(entry.related_mantle_attacks),
            ]
        )

    def fts5_available(self) -> bool:
        self.ensure_seeded()
        return bool(self._fts5_supported)

    def list_entries(self, *, source_type: str | None = None) -> tuple[SecurityKnowledgeEntry, ...]:
        self.ensure_seeded()
        with db.db_session() as conn:
            if source_type is not None:
                rows = conn.execute(
                    """
                    SELECT entry_json FROM security_knowledge
                    WHERE source_type = ?
                    ORDER BY knowledge_id ASC
                    """,
                    (source_type,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT entry_json FROM security_knowledge
                    ORDER BY knowledge_id ASC
                    """
                ).fetchall()
        return tuple(SecurityKnowledgeEntry.model_validate_json(row["entry_json"]) for row in rows)

    def get_entry(self, knowledge_id: str) -> SecurityKnowledgeEntry | None:
        self.ensure_seeded()
        with db.db_session() as conn:
            row = conn.execute(
                "SELECT entry_json FROM security_knowledge WHERE knowledge_id = ?",
                (knowledge_id,),
            ).fetchone()
        if row is None:
            return None
        return SecurityKnowledgeEntry.model_validate_json(row["entry_json"])

    def get_all_knowledge_ids(self) -> frozenset[str]:
        return frozenset(entry.knowledge_id for entry in self.list_entries())

    def search_fts5_raw(
        self,
        match_expression: str,
        *,
        limit: int = 8,
        source_type: str | None = None,
    ) -> list[tuple[SecurityKnowledgeEntry, float]]:
        self.ensure_seeded()
        if not self._fts5_supported or not match_expression.strip():
            return []
        bounded_limit = max(1, min(limit, 20))
        with db.db_session() as conn:
            if source_type is not None:
                rows = conn.execute(
                    """
                    SELECT k.entry_json, bm25(security_knowledge_fts) AS rank_score
                    FROM security_knowledge_fts
                    JOIN security_knowledge k
                      ON k.knowledge_id = security_knowledge_fts.knowledge_id
                    WHERE security_knowledge_fts MATCH ?
                      AND k.source_type = ?
                    ORDER BY rank_score ASC, k.knowledge_id ASC
                    LIMIT ?
                    """,
                    (match_expression, source_type, bounded_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT k.entry_json, bm25(security_knowledge_fts) AS rank_score
                    FROM security_knowledge_fts
                    JOIN security_knowledge k
                      ON k.knowledge_id = security_knowledge_fts.knowledge_id
                    WHERE security_knowledge_fts MATCH ?
                    ORDER BY rank_score ASC, k.knowledge_id ASC
                    LIMIT ?
                    """,
                    (match_expression, bounded_limit),
                ).fetchall()
        results: list[tuple[SecurityKnowledgeEntry, float]] = []
        for row in rows:
            entry = SecurityKnowledgeEntry.model_validate_json(row["entry_json"])
            raw_bm25 = float(row["rank_score"])
            # bm25() returns negative scores where more negative means stronger match.
            positive_score = round(max(0.1, 1.0 / (1.0 + max(0.0, 5.0 + raw_bm25))), 4)
            results.append((entry, positive_score))
        return results
