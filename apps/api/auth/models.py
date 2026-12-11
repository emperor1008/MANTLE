from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class EnterpriseRole(str, Enum):
    OWNER = "OWNER"
    SECURITY_ANALYST = "SECURITY_ANALYST"
    APPROVER = "APPROVER"
    AUDITOR = "AUDITOR"


class UserRecord(BaseModel):
    """Secret-free user identity returned by session and admin endpoints."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    user_id: str
    username: str
    display_name: str
    role: EnterpriseRole
    is_active: bool
    must_change_password: bool = False
    failed_login_attempts: int = 0
    last_login_at: str | None = None
    created_by_user_id: str | None = None
    created_at: str
    updated_at: str


class SessionPrincipal(BaseModel):
    """Verified caller identity and RBAC role bound to the current request."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    user_id: str
    username: str
    display_name: str
    role: EnterpriseRole
    session_id: str
    csrf_token_sha256: str = ""
    is_dev_fallback: bool = False
    authenticated: bool = True
    organization_id: str = "default_local_org"
    customer_role: str | None = None
    auth_provider: Literal["legacy_session", "better_auth_jwt", "dev_fallback"] = "legacy_session"
    email: str | None = None
    email_verified: bool = False
    permissions: tuple[str, ...] = ()


class SessionStatusResponse(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    authenticated: bool
    auth_required: bool
    env: Literal["development", "production"]
    allow_self_approval: bool
    deployment_https: bool
    user: UserRecord | None = None
    csrf_token: str | None = None
    organization_id: str | None = None
    customer_role: str | None = None
    auth_provider: str | None = None


class LoginRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    username: str = Field(min_length=2, max_length=64)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("username")
    @classmethod
    def _clean_username(cls, v: str) -> str:
        return v.strip().lower()


class CreateUserRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")
    display_name: str = Field(min_length=2, max_length=100)
    role: EnterpriseRole
    password: str = Field(min_length=12, max_length=128)
    must_change_password: bool = False

    @field_validator("username")
    @classmethod
    def _clean_username(cls, v: str) -> str:
        return v.strip().lower()


class UpdateUserRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    display_name: str | None = Field(default=None, min_length=2, max_length=100)
    role: EnterpriseRole | None = None


class ResetPasswordRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    new_password: str = Field(min_length=12, max_length=128)
    must_change_password: bool = False


class PaginatedUsersResponse(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=100)
    offset: int = Field(ge=0)
    items: tuple[UserRecord, ...] = ()


class OrganizationSettingsRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    org_id: str = "default_org"
    organization_name: str
    require_separated_approval: bool = True
    evidence_retention_days: int = Field(default=365, ge=30, le=3650)
    updated_by_user_id: str | None = None
    updated_at: str


class OrganizationSettingsUpdateRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    organization_name: str | None = Field(default=None, min_length=2, max_length=120)
    evidence_retention_days: int | None = Field(default=None, ge=30, le=3650)


class UserAuditEventRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    audit_id: str
    actor_user_id: str | None = None
    actor_username: str | None = None
    actor_role: str | None = None
    action: str
    object_type: str
    object_id: str | None = None
    outcome: Literal["SUCCESS", "DENIED", "FAILURE"]
    timestamp: str
    metadata: dict[str, object] = Field(default_factory=dict)
    previous_event_hash: str
    event_hash: str


class PaginatedAuditEventsResponse(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)
    items: tuple[UserAuditEventRecord, ...] = ()
