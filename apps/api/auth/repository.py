from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
from typing import Any

from apps.api import db
from apps.api.evidence.audit import GENESIS_HASH
from apps.api.security.canonical import canonical_json, redact_payload

from .models import (
    EnterpriseRole,
    OrganizationSettingsRecord,
    UserAuditEventRecord,
    UserRecord,
)
from .sessions import parse_utc_iso, utc_iso, utc_now


class DuplicateUsernameError(ValueError):
    """Raised when attempting to register a duplicate username."""


class UserNotFoundError(KeyError):
    """Raised when a target user_id or username does not exist."""


class LastOwnerProtectionError(ValueError):
    """Raised when an action would remove or deactivate the last active OWNER."""


class OwnerAlreadyExistsError(ValueError):
    """Raised when bootstrap_admin is asked to create a second initial OWNER."""


def _compute_audit_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    raw = f"{prev_hash}|{canonical_json(payload)}".encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


class AuthRepository:
    """Thread-safe SQLite repository for users, hashed sessions, org settings, and user audit events."""

    _lock = threading.Lock()
    # shortcut: _lock is per-process, so the audit hash chain (read-prev-hash ->
    # append -> commit) only serialises within one uvicorn worker. MANTLE runs
    # single-worker; under multi-worker the chain would fork. Upgrade by moving
    # read+append into one BEGIN IMMEDIATE (or PG SELECT ... FOR UPDATE on the
    # last row) when the PG cutover lands.

    @staticmethod
    def ensure_tables() -> None:
        with AuthRepository._lock:
            with db.db_session() as conn:
                conn.execute("PRAGMA foreign_keys = ON;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS users (
                        user_id TEXT PRIMARY KEY,
                        username TEXT NOT NULL UNIQUE,
                        display_name TEXT NOT NULL,
                        role TEXT NOT NULL CHECK (
                            role IN ('OWNER', 'SECURITY_ANALYST', 'APPROVER', 'AUDITOR')
                        ),
                        password_hash TEXT NOT NULL,
                        is_active INTEGER NOT NULL DEFAULT 1,
                        must_change_password INTEGER NOT NULL DEFAULT 0,
                        failed_login_attempts INTEGER NOT NULL DEFAULT 0,
                        last_login_at TEXT,
                        created_by_user_id TEXT,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS user_sessions (
                        session_id TEXT PRIMARY KEY,
                        user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
                        token_sha256 TEXT NOT NULL UNIQUE,
                        csrf_token_sha256 TEXT NOT NULL,
                        issued_at TEXT NOT NULL,
                        expires_at TEXT NOT NULL,
                        last_seen_at TEXT NOT NULL,
                        revoked INTEGER NOT NULL DEFAULT 0,
                        revoked_at TEXT,
                        client_ip TEXT,
                        user_agent_summary TEXT
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS organization_settings (
                        org_id TEXT PRIMARY KEY,
                        organization_name TEXT NOT NULL,
                        require_separated_approval INTEGER NOT NULL DEFAULT 1,
                        evidence_retention_days INTEGER NOT NULL DEFAULT 365,
                        updated_by_user_id TEXT,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS user_attributed_audit_events (
                        audit_id TEXT PRIMARY KEY,
                        actor_user_id TEXT,
                        actor_username TEXT,
                        actor_role TEXT,
                        action TEXT NOT NULL,
                        object_type TEXT NOT NULL,
                        object_id TEXT,
                        outcome TEXT NOT NULL CHECK (
                            outcome IN ('SUCCESS', 'DENIED', 'FAILURE')
                        ),
                        timestamp TEXT NOT NULL,
                        metadata_json TEXT NOT NULL,
                        previous_event_hash TEXT NOT NULL,
                        event_hash TEXT NOT NULL
                    )
                    """
                )
                now = utc_iso()
                conn.execute(
                    """
                    INSERT OR IGNORE INTO organization_settings (
                        org_id, organization_name, require_separated_approval,
                        evidence_retention_days, updated_by_user_id, updated_at
                    ) VALUES ('default_org', 'MANTLE Self-Hosted Organization', 1, 365, NULL, ?)
                    """,
                    (now,),
                )
                conn.commit()

    @staticmethod
    def _decode_user(row: sqlite3.Row) -> UserRecord:
        return UserRecord(
            user_id=str(row["user_id"]),
            username=str(row["username"]),
            display_name=str(row["display_name"]),
            role=EnterpriseRole(str(row["role"])),
            is_active=bool(row["is_active"]),
            must_change_password=bool(row["must_change_password"]),
            failed_login_attempts=int(row["failed_login_attempts"]),
            last_login_at=row["last_login_at"],
            created_by_user_id=row["created_by_user_id"],
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def count_owners(self, *, active_only: bool = True) -> int:
        self.ensure_tables()
        with db.db_session() as conn:
            if active_only:
                row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM users WHERE role = 'OWNER' AND is_active = 1"
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM users WHERE role = 'OWNER'"
                ).fetchone()
        return int(row["cnt"]) if row is not None else 0

    def get_user_with_hash_by_username(
        self, username: str
    ) -> tuple[UserRecord, str] | None:
        self.ensure_tables()
        cleaned = username.strip().lower()
        with db.db_session() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE username = ?",
                (cleaned,),
            ).fetchone()
        if row is None:
            return None
        return self._decode_user(row), str(row["password_hash"])

    def get_user_by_id(self, user_id: str) -> UserRecord | None:
        self.ensure_tables()
        with db.db_session() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE user_id = ?",
                (user_id,),
            ).fetchone()
        return self._decode_user(row) if row is not None else None

    def get_user_by_username(self, username: str) -> UserRecord | None:
        self.ensure_tables()
        with db.db_session() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE username = ?",
                (username.strip().lower(),),
            ).fetchone()
        return self._decode_user(row) if row is not None else None

    def list_users(self, *, limit: int = 50, offset: int = 0) -> tuple[int, tuple[UserRecord, ...]]:
        self.ensure_tables()
        safe_limit = max(1, min(limit, 100))
        safe_offset = max(0, offset)
        with db.db_session() as conn:
            total_row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            total = int(total_row["cnt"]) if total_row is not None else 0
            rows = conn.execute(
                """
                SELECT * FROM users
                ORDER BY created_at ASC, username ASC
                LIMIT ? OFFSET ?
                """,
                (safe_limit, safe_offset),
            ).fetchall()
        return total, tuple(self._decode_user(r) for r in rows)

    def create_user(
        self,
        *,
        username: str,
        display_name: str,
        role: EnterpriseRole,
        password_hash: str,
        must_change_password: bool = False,
        created_by_user_id: str | None = None,
        require_no_existing_owner: bool = False,
    ) -> UserRecord:
        self.ensure_tables()
        now = utc_iso()
        user_id = f"usr_{secrets.token_hex(8)}"
        norm_username = username.strip().lower()
        with self._lock:
            with db.db_session() as conn:
                try:
                    if require_no_existing_owner:
                        cnt_row = conn.execute(
                            "SELECT COUNT(*) AS cnt FROM users WHERE role = 'OWNER'"
                        ).fetchone()
                        if cnt_row is not None and int(cnt_row["cnt"]) > 0:
                            raise OwnerAlreadyExistsError(
                                "An initial OWNER account already exists in this organization."
                            )
                    existing = conn.execute(
                        "SELECT user_id FROM users WHERE username = ?",
                        (norm_username,),
                    ).fetchone()
                    if existing is not None:
                        raise DuplicateUsernameError(
                            f"Username {norm_username!r} is already registered."
                        )
                    conn.execute(
                        """
                        INSERT INTO users (
                            user_id, username, display_name, role, password_hash,
                            is_active, must_change_password, failed_login_attempts,
                            last_login_at, created_by_user_id, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, 1, ?, 0, NULL, ?, ?, ?)
                        """,
                        (
                            user_id,
                            norm_username,
                            display_name.strip(),
                            role.value,
                            password_hash,
                            1 if must_change_password else 0,
                            created_by_user_id,
                            now,
                            now,
                        ),
                    )
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
        created = self.get_user_by_id(user_id)
        if created is None:
            raise UserNotFoundError(f"User {user_id!r} was just written but could not be re-fetched.")
        return created

    def record_login_attempt(self, user_id: str, *, success: bool) -> None:
        self.ensure_tables()
        now = utc_iso()
        with self._lock:
            with db.db_session() as conn:
                try:
                    if success:
                        conn.execute(
                            """
                            UPDATE users
                            SET failed_login_attempts = 0, last_login_at = ?, updated_at = ?
                            WHERE user_id = ?
                            """,
                            (now, now, user_id),
                        )
                    else:
                        conn.execute(
                            """
                            UPDATE users
                            SET failed_login_attempts = failed_login_attempts + 1, updated_at = ?
                            WHERE user_id = ?
                            """,
                            (now, user_id),
                        )
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise

    def update_user(
        self,
        user_id: str,
        *,
        display_name: str | None = None,
        role: EnterpriseRole | None = None,
    ) -> UserRecord:
        self.ensure_tables()
        now = utc_iso()
        with self._lock:
            with db.db_session() as conn:
                try:
                    row = conn.execute(
                        "SELECT * FROM users WHERE user_id = ?",
                        (user_id,),
                    ).fetchone()
                    if row is None:
                        raise UserNotFoundError(f"User {user_id!r} not found.")
                    current_role = EnterpriseRole(str(row["role"]))
                    is_active = bool(row["is_active"])
                    if (
                        role is not None
                        and current_role == EnterpriseRole.OWNER
                        and role != EnterpriseRole.OWNER
                        and is_active
                    ):
                        cnt = conn.execute(
                            "SELECT COUNT(*) AS cnt FROM users WHERE role = 'OWNER' AND is_active = 1"
                        ).fetchone()
                        if cnt is not None and int(cnt["cnt"]) <= 1:
                            raise LastOwnerProtectionError(
                                "Cannot demote the last active OWNER account."
                            )
                    next_name = (
                        display_name.strip()
                        if display_name is not None
                        else str(row["display_name"])
                    )
                    next_role = role.value if role is not None else current_role.value
                    conn.execute(
                        """
                        UPDATE users
                        SET display_name = ?, role = ?, updated_at = ?
                        WHERE user_id = ?
                        """,
                        (next_name, next_role, now, user_id),
                    )
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
        updated = self.get_user_by_id(user_id)
        if updated is None:
            raise UserNotFoundError(f"User {user_id!r} could not be re-fetched after update.")
        return updated

    def deactivate_user(self, user_id: str) -> UserRecord:
        self.ensure_tables()
        now = utc_iso()
        with self._lock:
            with db.db_session() as conn:
                try:
                    row = conn.execute(
                        "SELECT * FROM users WHERE user_id = ?",
                        (user_id,),
                    ).fetchone()
                    if row is None:
                        raise UserNotFoundError(f"User {user_id!r} not found.")
                    current_role = EnterpriseRole(str(row["role"]))
                    if current_role == EnterpriseRole.OWNER and bool(row["is_active"]):
                        cnt = conn.execute(
                            "SELECT COUNT(*) AS cnt FROM users WHERE role = 'OWNER' AND is_active = 1"
                        ).fetchone()
                        if cnt is not None and int(cnt["cnt"]) <= 1:
                            raise LastOwnerProtectionError(
                                "Cannot deactivate the last active OWNER account."
                            )
                    conn.execute(
                        """
                        UPDATE users
                        SET is_active = 0, updated_at = ?
                        WHERE user_id = ?
                        """,
                        (now, user_id),
                    )
                    conn.execute(
                        """
                        UPDATE user_sessions
                        SET revoked = 1, revoked_at = ?
                        WHERE user_id = ? AND revoked = 0
                        """,
                        (now, user_id),
                    )
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
        updated = self.get_user_by_id(user_id)
        if updated is None:
            raise UserNotFoundError(f"User {user_id!r} could not be re-fetched after update.")
        return updated

    def reset_password(
        self,
        user_id: str,
        *,
        password_hash: str,
        must_change_password: bool = False,
    ) -> UserRecord:
        self.ensure_tables()
        now = utc_iso()
        with self._lock:
            with db.db_session() as conn:
                try:
                    row = conn.execute(
                        "SELECT user_id FROM users WHERE user_id = ?",
                        (user_id,),
                    ).fetchone()
                    if row is None:
                        raise UserNotFoundError(f"User {user_id!r} not found.")
                    conn.execute(
                        """
                        UPDATE users
                        SET password_hash = ?, must_change_password = ?,
                            failed_login_attempts = 0, updated_at = ?
                        WHERE user_id = ?
                        """,
                        (
                            password_hash,
                            1 if must_change_password else 0,
                            now,
                            user_id,
                        ),
                    )
                    # Revoke prior active sessions on password reset.
                    conn.execute(
                        """
                        UPDATE user_sessions
                        SET revoked = 1, revoked_at = ?
                        WHERE user_id = ? AND revoked = 0
                        """,
                        (now, user_id),
                    )
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
        updated = self.get_user_by_id(user_id)
        if updated is None:
            raise UserNotFoundError(f"User {user_id!r} could not be re-fetched after update.")
        return updated

    def create_session(
        self,
        *,
        session_id: str,
        user_id: str,
        token_sha256: str,
        csrf_token_sha256: str,
        expires_at: str,
        client_ip: str | None = None,
        user_agent_summary: str | None = None,
        revoke_existing_session_sha256: str | None = None,
    ) -> None:
        self.ensure_tables()
        now = utc_iso()
        with self._lock:
            with db.db_session() as conn:
                try:
                    if revoke_existing_session_sha256:
                        conn.execute(
                            """
                            UPDATE user_sessions
                            SET revoked = 1, revoked_at = ?
                            WHERE token_sha256 = ? AND revoked = 0
                            """,
                            (now, revoke_existing_session_sha256),
                        )
                    conn.execute(
                        """
                        INSERT INTO user_sessions (
                            session_id, user_id, token_sha256, csrf_token_sha256,
                            issued_at, expires_at, last_seen_at, revoked, revoked_at,
                            client_ip, user_agent_summary
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, ?)
                        """,
                        (
                            session_id,
                            user_id,
                            token_sha256,
                            csrf_token_sha256,
                            now,
                            expires_at,
                            now,
                            (client_ip or "")[:64],
                            (user_agent_summary or "")[:120],
                        ),
                    )
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise

    def lookup_active_session(
        self, token_sha256: str
    ) -> tuple[str, str, UserRecord] | None:
        """Return (session_id, csrf_token_sha256, UserRecord) if session is valid & active."""
        self.ensure_tables()
        with db.db_session() as conn:
            row = conn.execute(
                """
                SELECT s.session_id, s.csrf_token_sha256, s.expires_at, s.revoked,
                       u.*
                FROM user_sessions s
                JOIN users u ON u.user_id = s.user_id
                WHERE s.token_sha256 = ?
                """,
                (token_sha256,),
            ).fetchone()
        if row is None:
            return None
        if int(row["revoked"]) != 0 or not bool(row["is_active"]):
            return None
        if parse_utc_iso(str(row["expires_at"])) <= utc_now():
            self.revoke_session(token_sha256)
            return None
        user = self._decode_user(row)
        return str(row["session_id"]), str(row["csrf_token_sha256"]), user

    def touch_session(self, session_id: str) -> None:
        now = utc_iso()
        with self._lock:
            with db.db_session() as conn:
                conn.execute(
                    "UPDATE user_sessions SET last_seen_at = ? WHERE session_id = ?",
                    (now, session_id),
                )
                conn.commit()

    def revoke_session(self, token_sha256: str) -> None:
        self.ensure_tables()
        now = utc_iso()
        with self._lock:
            with db.db_session() as conn:
                conn.execute(
                    """
                    UPDATE user_sessions
                    SET revoked = 1, revoked_at = ?
                    WHERE token_sha256 = ? AND revoked = 0
                    """,
                    (now, token_sha256),
                )
                conn.commit()

    def get_organization_settings(self) -> OrganizationSettingsRecord:
        self.ensure_tables()
        with db.db_session() as conn:
            row = conn.execute(
                "SELECT * FROM organization_settings WHERE org_id = 'default_org'"
            ).fetchone()
        if row is None:
            raise RuntimeError(
                "Invariant violation: 'default_org' organization_settings row is missing. "
                "It is always seeded by ensure_tables(); the database is in an unexpected state."
            )
        return OrganizationSettingsRecord(
            org_id=str(row["org_id"]),
            organization_name=str(row["organization_name"]),
            require_separated_approval=bool(row["require_separated_approval"]),
            evidence_retention_days=int(row["evidence_retention_days"]),
            updated_by_user_id=row["updated_by_user_id"],
            updated_at=str(row["updated_at"]),
        )

    def update_organization_settings(
        self,
        *,
        organization_name: str | None = None,
        evidence_retention_days: int | None = None,
        updated_by_user_id: str | None = None,
    ) -> OrganizationSettingsRecord:
        current = self.get_organization_settings()
        now = utc_iso()
        next_name = (
            organization_name.strip()
            if organization_name is not None
            else current.organization_name
        )
        next_retention = (
            evidence_retention_days
            if evidence_retention_days is not None
            else current.evidence_retention_days
        )
        with self._lock:
            with db.db_session() as conn:
                conn.execute(
                    """
                    UPDATE organization_settings
                    SET organization_name = ?, require_separated_approval = 1,
                        evidence_retention_days = ?, updated_by_user_id = ?, updated_at = ?
                    WHERE org_id = 'default_org'
                    """,
                    (next_name, next_retention, updated_by_user_id, now),
                )
                conn.commit()
        return self.get_organization_settings()

    def append_audit_event(
        self,
        *,
        actor_user_id: str | None,
        actor_username: str | None,
        actor_role: str | None,
        action: str,
        object_type: str,
        object_id: str | None,
        outcome: str,
        metadata: dict[str, Any] | None = None,
    ) -> UserAuditEventRecord:
        self.ensure_tables()
        audit_id = f"uaud_{secrets.token_hex(8)}"
        ts = utc_iso()
        safe_meta = redact_payload(metadata or {})
        if not isinstance(safe_meta, dict):
            safe_meta = {}
        with self._lock:
            with db.db_session() as conn:
                try:
                    # Begin an immediate transaction to make the read-prev-hash +
                    # append atomic, preventing concurrent writers from interleaving
                    # (see: shortcut comment lines 48-52). BEGIN IMMEDIATE acquires a
                    # RESERVED lock that blocks other writers until COMMIT.
                    conn.execute('BEGIN IMMEDIATE')
                    prev_row = conn.execute(
                        """
                        SELECT event_hash FROM user_attributed_audit_events
                        ORDER BY rowid DESC LIMIT 1
                        """
                    ).fetchone()
                    prev_hash = str(prev_row["event_hash"]) if prev_row is not None else GENESIS_HASH
                    material = {
                        "audit_id": audit_id,
                        "actor_user_id": actor_user_id,
                        "actor_username": actor_username,
                        "actor_role": actor_role,
                        "action": action,
                        "object_type": object_type,
                        "object_id": object_id,
                        "outcome": outcome,
                        "timestamp": ts,
                        "metadata": safe_meta,
                    }
                    event_hash = _compute_audit_hash(prev_hash, material)
                    conn.execute(
                        """
                        INSERT INTO user_attributed_audit_events (
                            audit_id, actor_user_id, actor_username, actor_role,
                            action, object_type, object_id, outcome, timestamp,
                            metadata_json, previous_event_hash, event_hash
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            audit_id,
                            actor_user_id,
                            actor_username,
                            actor_role,
                            action,
                            object_type,
                            object_id,
                            outcome,
                            ts,
                            json.dumps(safe_meta, sort_keys=True),
                            prev_hash,
                            event_hash,
                        ),
                    )
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
        norm_outcome = outcome if outcome in {"SUCCESS", "DENIED", "FAILURE"} else "FAILURE"
        return UserAuditEventRecord(
            audit_id=audit_id,
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            actor_role=actor_role,
            action=action,
            object_type=object_type,
            object_id=object_id,
            outcome=norm_outcome,  # type: ignore[arg-type]
            timestamp=ts,
            metadata=safe_meta,
            previous_event_hash=prev_hash,
            event_hash=event_hash,
        )

    def list_audit_events(
        self, *, limit: int = 50, offset: int = 0
    ) -> tuple[int, tuple[UserAuditEventRecord, ...]]:
        self.ensure_tables()
        safe_limit = max(1, min(limit, 200))
        safe_offset = max(0, offset)
        with db.db_session() as conn:
            total_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM user_attributed_audit_events"
            ).fetchone()
            total = int(total_row["cnt"]) if total_row is not None else 0
            rows = conn.execute(
                """
                SELECT * FROM user_attributed_audit_events
                ORDER BY rowid DESC
                LIMIT ? OFFSET ?
                """,
                (safe_limit, safe_offset),
            ).fetchall()
        items: list[UserAuditEventRecord] = []
        for r in rows:
            meta_obj = json.loads(str(r["metadata_json"]))
            items.append(
                UserAuditEventRecord(
                    audit_id=str(r["audit_id"]),
                    actor_user_id=r["actor_user_id"],
                    actor_username=r["actor_username"],
                    actor_role=r["actor_role"],
                    action=str(r["action"]),
                    object_type=str(r["object_type"]),
                    object_id=r["object_id"],
                    outcome=str(r["outcome"]),  # type: ignore[arg-type]
                    timestamp=str(r["timestamp"]),
                    metadata=meta_obj if isinstance(meta_obj, dict) else {},
                    previous_event_hash=str(r["previous_event_hash"]),
                    event_hash=str(r["event_hash"]),
                )
            )
        return total, tuple(items)
