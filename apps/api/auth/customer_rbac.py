from __future__ import annotations

import os
import re
import sqlite3
import threading
import uuid
from enum import Enum
from pathlib import Path
from typing import Any

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from apps.api import db
from apps.api.db_pg import is_postgresql_configured, pg_identity_reader_session, pg_tenant_session

from .dependencies import get_current_principal
from .models import EnterpriseRole, SessionPrincipal
from .sessions import utc_iso

DEFAULT_LOCAL_ORG_ID = "default_local_org"


class CustomerOrgRole(str, Enum):
    OWNER = "OWNER"
    ADMIN = "ADMIN"
    SECURITY_ENGINEER = "SECURITY_ENGINEER"
    APPROVER = "APPROVER"
    AUDITOR = "AUDITOR"
    VIEWER = "VIEWER"


CUSTOMER_ROLE_PERMISSIONS: dict[CustomerOrgRole, frozenset[str]] = {
    CustomerOrgRole.OWNER: frozenset(
        {
            "organization:update",
            "organization:delete",
            "member:create",
            "member:update",
            "member:delete",
            "invitation:create",
            "invitation:cancel",
            "workspace:read",
            "workspace:configure",
            "investigation:read",
            "investigation:create",
            "investigation:execute",
            "investigation:cancel",
            "redteam:read",
            "redteam:execute",
            "findings:read",
            "findings:triage",
            "approvals:read",
            "approvals:decide",
            "evidence:read",
            "evidence:export",
            "evidence:verify",
            "credentials:read",
            "credentials:manage",
            "credentials:revoke",
            "security_config:read",
            "security_config:manage",
            "audit:read",
        }
    ),
    CustomerOrgRole.ADMIN: frozenset(
        {
            "organization:update",
            "member:create",
            "member:update",
            "member:delete",
            "invitation:create",
            "invitation:cancel",
            "workspace:read",
            "workspace:configure",
            "investigation:read",
            "investigation:create",
            "investigation:execute",
            "investigation:cancel",
            "redteam:read",
            "redteam:execute",
            "findings:read",
            "findings:triage",
            "approvals:read",
            "evidence:read",
            "evidence:export",
            "evidence:verify",
            "credentials:read",
            "credentials:manage",
            "credentials:revoke",
            "security_config:read",
            "security_config:manage",
            "audit:read",
        }
    ),
    CustomerOrgRole.SECURITY_ENGINEER: frozenset(
        {
            "workspace:read",
            "investigation:read",
            "investigation:create",
            "investigation:execute",
            "investigation:cancel",
            "redteam:read",
            "redteam:execute",
            "findings:read",
            "findings:triage",
            "approvals:read",
            "evidence:read",
            "evidence:export",
            "evidence:verify",
            "credentials:read",
            "security_config:read",
        }
    ),
    CustomerOrgRole.APPROVER: frozenset(
        {
            "workspace:read",
            "investigation:read",
            "redteam:read",
            "findings:read",
            "approvals:read",
            "approvals:decide",
            "evidence:read",
            "evidence:verify",
            "credentials:read",
            "security_config:read",
        }
    ),
    CustomerOrgRole.AUDITOR: frozenset(
        {
            "workspace:read",
            "investigation:read",
            "redteam:read",
            "findings:read",
            "approvals:read",
            "evidence:read",
            "evidence:export",
            "evidence:verify",
            "credentials:read",
            "security_config:read",
            "audit:read",
        }
    ),
    CustomerOrgRole.VIEWER: frozenset(
        {
            "workspace:read",
            "investigation:read",
            "redteam:read",
            "findings:read",
            "approvals:read",
            "evidence:read",
        }
    ),
}

_ENTERPRISE_TO_CUSTOMER_ROLE: dict[EnterpriseRole, CustomerOrgRole] = {
    EnterpriseRole.OWNER: CustomerOrgRole.OWNER,
    EnterpriseRole.SECURITY_ANALYST: CustomerOrgRole.SECURITY_ENGINEER,
    EnterpriseRole.APPROVER: CustomerOrgRole.APPROVER,
    EnterpriseRole.AUDITOR: CustomerOrgRole.AUDITOR,
}

_CUSTOMER_TO_ENTERPRISE_ROLE: dict[CustomerOrgRole, EnterpriseRole] = {
    CustomerOrgRole.OWNER: EnterpriseRole.OWNER,
    CustomerOrgRole.ADMIN: EnterpriseRole.OWNER,
    CustomerOrgRole.SECURITY_ENGINEER: EnterpriseRole.SECURITY_ANALYST,
    CustomerOrgRole.APPROVER: EnterpriseRole.APPROVER,
    CustomerOrgRole.AUDITOR: EnterpriseRole.AUDITOR,
    CustomerOrgRole.VIEWER: EnterpriseRole.AUDITOR,
}


def map_customer_to_enterprise_role(role: CustomerOrgRole) -> EnterpriseRole:
    return _CUSTOMER_TO_ENTERPRISE_ROLE[role]


def effective_customer_role(principal: SessionPrincipal) -> CustomerOrgRole:
    if principal.customer_role:
        return CustomerOrgRole(principal.customer_role)
    return _ENTERPRISE_TO_CUSTOMER_ROLE[principal.role]


def permissions_for_customer_role(role: CustomerOrgRole) -> tuple[str, ...]:
    return tuple(sorted(CUSTOMER_ROLE_PERMISSIONS[role]))


class OrganizationRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    organization_id: str
    slug: str
    name: str
    status: str
    plan_tier: str
    created_by_user_id: str
    created_at: str
    updated_at: str


class MembershipRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    membership_id: str
    organization_id: str
    user_id: str
    email: str
    role: CustomerOrgRole
    status: str
    invited_by_user_id: str | None = None
    created_at: str
    updated_at: str


class CreateCustomerOrgRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    organization_id: str | None = Field(default=None, min_length=3, max_length=128)
    name: str = Field(min_length=2, max_length=120)
    slug: str | None = Field(default=None, min_length=2, max_length=80)


class UpsertMembershipRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    user_id: str = Field(min_length=2, max_length=128)
    email: str = Field(min_length=3, max_length=254)
    role: CustomerOrgRole
    status: str = Field(default="ACTIVE", pattern=r"^(ACTIVE|SUSPENDED|REMOVED)$")


class CustomerOrganizationRepository:
    """Thread-safe repository storing customer organizations and authoritative memberships."""

    _lock = threading.Lock()

    @staticmethod
    def ensure_tables() -> None:
        with CustomerOrganizationRepository._lock:
            with db.db_session() as conn:
                conn.execute("PRAGMA foreign_keys = ON;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS customer_organizations (
                        organization_id TEXT PRIMARY KEY,
                        slug TEXT NOT NULL UNIQUE,
                        name TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (
                            status IN ('ACTIVE', 'SUSPENDED')
                        ),
                        plan_tier TEXT NOT NULL DEFAULT 'enterprise',
                        created_by_user_id TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS customer_memberships (
                        membership_id TEXT PRIMARY KEY,
                        organization_id TEXT NOT NULL REFERENCES customer_organizations(organization_id) ON DELETE CASCADE,
                        user_id TEXT NOT NULL,
                        email TEXT NOT NULL,
                        role TEXT NOT NULL CHECK (
                            role IN ('OWNER', 'ADMIN', 'SECURITY_ENGINEER', 'APPROVER', 'AUDITOR', 'VIEWER')
                        ),
                        status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (
                            status IN ('ACTIVE', 'SUSPENDED', 'REMOVED')
                        ),
                        invited_by_user_id TEXT,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        UNIQUE (organization_id, user_id)
                    )
                    """
                )
                conn.commit()

    def create_organization_with_owner(
        self,
        *,
        organization_id: str | None,
        name: str,
        slug: str | None,
        owner_user_id: str,
        owner_email: str,
    ) -> OrganizationRecord:
        org_id = (organization_id or f"org_{uuid.uuid4().hex[:16]}").strip()
        cleaned_slug = _slugify(slug or name)
        now = utc_iso()

        if is_postgresql_configured():
            with pg_tenant_session(org_id) as pg_conn:
                pg_conn.execute(
                    """
                    INSERT INTO app.customer_organizations (
                        organization_id, slug, name, status, plan_tier,
                        created_by_user_id, created_at, updated_at
                    ) VALUES (%s, %s, %s, 'ACTIVE', 'enterprise', %s, %s, %s)
                    ON CONFLICT (organization_id) DO NOTHING;
                    """,
                    (org_id, cleaned_slug, name.strip(), owner_user_id, now, now),
                )
                pg_conn.execute(
                    """
                    INSERT INTO app.customer_memberships (
                        membership_id, organization_id, user_id, email,
                        role, status, invited_by_user_id, created_at, updated_at
                    ) VALUES (%s, %s, %s, %s, 'OWNER', 'ACTIVE', %s, %s, %s)
                    ON CONFLICT (organization_id, user_id) DO UPDATE
                    SET role = EXCLUDED.role, status = 'ACTIVE', updated_at = EXCLUDED.updated_at;
                    """,
                    (
                        f"mem_{uuid.uuid4().hex[:16]}",
                        org_id,
                        owner_user_id,
                        owner_email.strip().lower(),
                        owner_user_id,
                        now,
                        now,
                    ),
                )
                pg_conn.execute(
                    """
                    INSERT INTO app.organization_settings (
                        organization_id, organization_name, require_separated_approval,
                        evidence_retention_days, updated_by_user_id, updated_at
                    ) VALUES (%s, %s, 1, 365, %s, %s)
                    ON CONFLICT (organization_id) DO NOTHING;
                    """,
                    (org_id, name.strip(), owner_user_id, now),
                )
            return OrganizationRecord(
                organization_id=org_id,
                slug=cleaned_slug,
                name=name.strip(),
                status="ACTIVE",
                plan_tier="enterprise",
                created_by_user_id=owner_user_id,
                created_at=now,
                updated_at=now,
            )

        self.ensure_tables()
        with self._lock:
            with db.db_session() as conn:
                with conn:
                    existing_org = conn.execute(
                        "SELECT organization_id, created_by_user_id FROM customer_organizations WHERE organization_id = ?",
                        (org_id,),
                    ).fetchone()
                    if (
                        existing_org is not None
                        and str(existing_org["created_by_user_id"]) != owner_user_id
                    ):
                        raise PermissionError(
                            f"Organization {org_id!r} already exists under another owner."
                        )
                    conn.execute(
                        """
                        INSERT INTO customer_organizations (
                            organization_id, slug, name, status, plan_tier,
                            created_by_user_id, created_at, updated_at
                        ) VALUES (?, ?, ?, 'ACTIVE', 'enterprise', ?, ?, ?)
                        ON CONFLICT(organization_id) DO UPDATE SET
                            name = excluded.name,
                            updated_at = excluded.updated_at
                        """,
                        (org_id, cleaned_slug, name.strip(), owner_user_id, now, now),
                    )
                    conn.execute(
                        """
                        INSERT INTO customer_memberships (
                            membership_id, organization_id, user_id, email,
                            role, status, invited_by_user_id, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, 'OWNER', 'ACTIVE', ?, ?, ?)
                        ON CONFLICT(organization_id, user_id) DO UPDATE SET
                            role = 'OWNER',
                            status = 'ACTIVE',
                            updated_at = excluded.updated_at
                        """,
                        (
                            f"mem_{uuid.uuid4().hex[:16]}",
                            org_id,
                            owner_user_id,
                            owner_email.strip().lower(),
                            owner_user_id,
                            now,
                            now,
                        ),
                    )
        return OrganizationRecord(
            organization_id=org_id,
            slug=cleaned_slug,
            name=name.strip(),
            status="ACTIVE",
            plan_tier="enterprise",
            created_by_user_id=owner_user_id,
            created_at=now,
            updated_at=now,
        )

    def upsert_membership(
        self,
        *,
        organization_id: str,
        user_id: str,
        email: str,
        role: CustomerOrgRole,
        status: str = "ACTIVE",
        actor_user_id: str | None = None,
    ) -> MembershipRecord:
        now = utc_iso()
        membership_id = f"mem_{uuid.uuid4().hex[:16]}"
        cleaned_email = email.strip().lower()

        if is_postgresql_configured():
            with pg_tenant_session(organization_id) as pg_conn:
                row = pg_conn.execute(
                    """
                    INSERT INTO app.customer_memberships (
                        membership_id, organization_id, user_id, email, role,
                        status, invited_by_user_id, created_at, updated_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (organization_id, user_id) DO UPDATE SET
                        email = EXCLUDED.email,
                        role = EXCLUDED.role,
                        status = EXCLUDED.status,
                        updated_at = EXCLUDED.updated_at
                    RETURNING *;
                    """,
                    (
                        membership_id,
                        organization_id,
                        user_id,
                        cleaned_email,
                        role.value,
                        status,
                        actor_user_id,
                        now,
                        now,
                    ),
                ).fetchone()
            assert row is not None
            return MembershipRecord(
                membership_id=str(row["membership_id"]),
                organization_id=str(row["organization_id"]),
                user_id=str(row["user_id"]),
                email=str(row["email"]),
                role=CustomerOrgRole(str(row["role"])),
                status=str(row["status"]),
                invited_by_user_id=row["invited_by_user_id"],
                created_at=str(row["created_at"]),
                updated_at=str(row["updated_at"]),
            )

        self.ensure_tables()
        with self._lock:
            with db.db_session() as conn:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO customer_memberships (
                            membership_id, organization_id, user_id, email, role,
                            status, invited_by_user_id, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(organization_id, user_id) DO UPDATE SET
                            email = excluded.email,
                            role = excluded.role,
                            status = excluded.status,
                            updated_at = excluded.updated_at
                        """,
                        (
                            membership_id,
                            organization_id,
                            user_id,
                            cleaned_email,
                            role.value,
                            status,
                            actor_user_id,
                            now,
                            now,
                        ),
                    )
                row = conn.execute(
                    """
                    SELECT * FROM customer_memberships
                    WHERE organization_id = ? AND user_id = ?
                    """,
                    (organization_id, user_id),
                ).fetchone()
        assert row is not None
        return MembershipRecord(
            membership_id=str(row["membership_id"]),
            organization_id=str(row["organization_id"]),
            user_id=str(row["user_id"]),
            email=str(row["email"]),
            role=CustomerOrgRole(str(row["role"])),
            status=str(row["status"]),
            invited_by_user_id=row["invited_by_user_id"],
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def resolve_active_membership(
        self,
        *,
        user_id: str,
        organization_id: str,
    ) -> tuple[OrganizationRecord, MembershipRecord] | None:
        if is_postgresql_configured():
            # Authoritative lookup across Better Auth `auth.*` membership view first,
            # falling back to `app.customer_memberships` scoped by tenant RLS.
            with pg_identity_reader_session() as reader_conn:
                row = reader_conn.execute(
                    """
                    SELECT
                        m.membership_id,
                        m.organization_id,
                        m.organization_name,
                        m.organization_slug,
                        m.user_id,
                        m.email,
                        m.org_role,
                        m.created_at
                    FROM auth.v_member_authorizations m
                    WHERE m.user_id = %s AND m.organization_id = %s
                    LIMIT 1;
                    """,
                    (user_id, organization_id),
                ).fetchone()
            if row is not None:
                org = OrganizationRecord(
                    organization_id=str(row["organization_id"]),
                    slug=str(row["organization_slug"]),
                    name=str(row["organization_name"]),
                    status="ACTIVE",
                    plan_tier="enterprise",
                    created_by_user_id=user_id,
                    created_at=str(row["created_at"]),
                    updated_at=str(row["created_at"]),
                )
                member = MembershipRecord(
                    membership_id=str(row["membership_id"]),
                    organization_id=str(row["organization_id"]),
                    user_id=str(row["user_id"]),
                    email=str(row["email"]),
                    role=CustomerOrgRole(str(row["org_role"]).upper()),
                    status="ACTIVE",
                    created_at=str(row["created_at"]),
                    updated_at=str(row["created_at"]),
                )
                return org, member
            with pg_tenant_session(organization_id) as app_conn:
                row = app_conn.execute(
                    """
                    SELECT
                        o.organization_id, o.slug, o.name, o.status AS org_status,
                        o.plan_tier, o.created_by_user_id, o.created_at AS org_created_at,
                        o.updated_at AS org_updated_at,
                        m.membership_id, m.user_id, m.email, m.role, m.status AS member_status,
                        m.invited_by_user_id, m.created_at AS member_created_at,
                        m.updated_at AS member_updated_at
                    FROM app.customer_memberships m
                    JOIN app.customer_organizations o ON o.organization_id = m.organization_id
                    WHERE m.organization_id = %s AND m.user_id = %s
                      AND m.status = 'ACTIVE' AND o.status = 'ACTIVE'
                    LIMIT 1;
                    """,
                    (organization_id, user_id),
                ).fetchone()
            if row is None:
                return None
            return _row_to_org_and_member(row)

        self.ensure_tables()
        with self._lock:
            with db.db_session() as conn:
                row = conn.execute(
                    """
                    SELECT
                        o.organization_id, o.slug, o.name, o.status AS org_status,
                        o.plan_tier, o.created_by_user_id, o.created_at AS org_created_at,
                        o.updated_at AS org_updated_at,
                        m.membership_id, m.user_id, m.email, m.role, m.status AS member_status,
                        m.invited_by_user_id, m.created_at AS member_created_at,
                        m.updated_at AS member_updated_at
                    FROM customer_memberships m
                    JOIN customer_organizations o ON o.organization_id = m.organization_id
                    WHERE m.organization_id = ? AND m.user_id = ?
                      AND m.status = 'ACTIVE' AND o.status = 'ACTIVE'
                    LIMIT 1
                    """,
                    (organization_id, user_id),
                ).fetchone()
        if row is not None:
            return _row_to_org_and_member(row)
        return _resolve_better_auth_sqlite_membership(
            user_id=user_id, organization_id=organization_id
        )

    def list_user_organizations(self, user_id: str) -> list[dict[str, Any]]:
        if is_postgresql_configured():
            with pg_identity_reader_session() as reader_conn:
                rows = reader_conn.execute(
                    """
                    SELECT organization_id, organization_name AS name,
                           organization_slug AS slug, org_role AS role, created_at
                    FROM auth.v_member_authorizations
                    WHERE user_id = %s
                    ORDER BY created_at ASC;
                    """,
                    (user_id,),
                ).fetchall()
            return [dict(r) for r in rows]

        self.ensure_tables()
        with self._lock:
            with db.db_session() as conn:
                rows = conn.execute(
                    """
                    SELECT o.organization_id, o.name, o.slug, m.role, m.status, o.created_at
                    FROM customer_memberships m
                    JOIN customer_organizations o ON o.organization_id = m.organization_id
                    WHERE m.user_id = ? AND m.status = 'ACTIVE' AND o.status = 'ACTIVE'
                    ORDER BY o.created_at ASC
                    """,
                    (user_id,),
                ).fetchall()
        results = [dict(r) for r in rows]
        seen = {str(r["organization_id"]) for r in results}
        for ba_org in _list_better_auth_sqlite_user_orgs(user_id):
            if str(ba_org["organization_id"]) not in seen:
                results.append(ba_org)
                seen.add(str(ba_org["organization_id"]))
        return results

    def list_organization_members(self, organization_id: str) -> list[dict[str, Any]]:
        if is_postgresql_configured():
            with pg_tenant_session(organization_id) as conn:
                rows = conn.execute(
                    """
                    SELECT membership_id, organization_id, user_id, email, role, status,
                           invited_by_user_id, created_at, updated_at
                    FROM app.customer_memberships
                    WHERE organization_id = %s
                    ORDER BY created_at ASC;
                    """,
                    (organization_id,),
                ).fetchall()
                return [dict(r) for r in rows]

        self.ensure_tables()
        with self._lock:
            with db.db_session() as conn:
                rows = conn.execute(
                    """
                    SELECT membership_id, organization_id, user_id, email, role, status,
                           invited_by_user_id, created_at, updated_at
                    FROM customer_memberships
                    WHERE organization_id = ?
                    ORDER BY created_at ASC
                    """,
                    (organization_id,),
                ).fetchall()
        return [dict(r) for r in rows]


def _row_to_org_and_member(row: Any) -> tuple[OrganizationRecord, MembershipRecord]:
    org = OrganizationRecord(
        organization_id=str(row["organization_id"]),
        slug=str(row["slug"]),
        name=str(row["name"]),
        status=str(row["org_status"]),
        plan_tier=str(row["plan_tier"]),
        created_by_user_id=str(row["created_by_user_id"]),
        created_at=str(row["org_created_at"]),
        updated_at=str(row["org_updated_at"]),
    )
    member = MembershipRecord(
        membership_id=str(row["membership_id"]),
        organization_id=str(row["organization_id"]),
        user_id=str(row["user_id"]),
        email=str(row["email"]),
        role=CustomerOrgRole(str(row["role"]).upper()),
        status=str(row["member_status"]),
        invited_by_user_id=row["invited_by_user_id"],
        created_at=str(row["member_created_at"]),
        updated_at=str(row["member_updated_at"]),
    )
    return org, member


def _slugify(raw: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", raw.strip().lower()).strip("-")
    if not slug:
        slug = f"org-{uuid.uuid4().hex[:8]}"
    return slug[:64]


def _better_auth_sqlite_path() -> Path | None:
    raw = (os.getenv("BETTER_AUTH_SQLITE_PATH") or "").strip()
    if raw:
        path = Path(raw).expanduser().resolve()
    else:
        path = (
            Path(__file__).resolve().parents[2] / "data" / "mantle-better-auth.db"
        ).resolve()
    return path if path.is_file() else None


def _resolve_better_auth_sqlite_membership(
    *, user_id: str, organization_id: str
) -> tuple[OrganizationRecord, MembershipRecord] | None:
    db_path = _better_auth_sqlite_path()
    if db_path is None:
        return None
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
        conn.row_factory = sqlite3.Row
    except Exception:
        return None
    try:
        row = conn.execute(
            """
            SELECT
                m.id AS membership_id,
                m.organizationId AS organization_id,
                m.userId AS user_id,
                m.role AS org_role,
                m.createdAt AS member_created_at,
                o.name AS org_name,
                o.slug AS org_slug,
                o.createdAt AS org_created_at,
                u.email AS user_email
            FROM member m
            JOIN organization o ON o.id = m.organizationId
            JOIN user u ON u.id = m.userId
            WHERE m.userId = ? AND m.organizationId = ?
            LIMIT 1
            """,
            (user_id, organization_id),
        ).fetchone()
    except sqlite3.Error:
        return None
    finally:
        conn.close()

    if row is None:
        return None

    raw_role = str(row["org_role"]).strip().upper()
    if raw_role not in {r.value for r in CustomerOrgRole}:
        return None
    org = OrganizationRecord(
        organization_id=str(row["organization_id"]),
        slug=str(row["org_slug"]),
        name=str(row["org_name"]),
        status="ACTIVE",
        plan_tier="enterprise",
        created_by_user_id=str(row["user_id"]),
        created_at=str(row["org_created_at"]),
        updated_at=str(row["org_created_at"]),
    )
    member = MembershipRecord(
        membership_id=str(row["membership_id"]),
        organization_id=str(row["organization_id"]),
        user_id=str(row["user_id"]),
        email=str(row["user_email"]),
        role=CustomerOrgRole(raw_role),
        status="ACTIVE",
        created_at=str(row["member_created_at"]),
        updated_at=str(row["member_created_at"]),
    )
    return org, member


def _list_better_auth_sqlite_user_orgs(user_id: str) -> list[dict[str, Any]]:
    db_path = _better_auth_sqlite_path()
    if db_path is None:
        return []
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
        conn.row_factory = sqlite3.Row
    except Exception:
        return []
    try:
        rows = conn.execute(
            """
            SELECT o.id AS organization_id, o.name, o.slug, m.role,
                   'ACTIVE' AS status, o.createdAt AS created_at
            FROM member m
            JOIN organization o ON o.id = m.organizationId
            WHERE m.userId = ?
            ORDER BY o.createdAt ASC
            """,
            (user_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    except sqlite3.Error:
        return []
    finally:
        conn.close()


def require_customer_permissions(
    *required_permissions: str,
):
    """Enforce fine-grained 6-role RBAC using the caller's verified customer role."""
    req_perms = frozenset(required_permissions)

    def _dependency(
        request: Request,
        principal: SessionPrincipal = Depends(get_current_principal),
    ) -> SessionPrincipal:
        role = effective_customer_role(principal)
        granted = CUSTOMER_ROLE_PERMISSIONS[role]
        if not req_perms.issubset(granted):
            missing = sorted(req_perms - granted)
            raise HTTPException(
                status_code=403,
                detail=f"Role {role.value} lacks required permission(s): {', '.join(missing)}.",
            )
        header_org = (request.headers.get("X-MANTLE-ORG-ID") or "").strip()
        if header_org and principal.organization_id != header_org:
            raise HTTPException(
                status_code=403,
                detail="Cross-organization access rejected.",
            )
        return principal

    return _dependency
