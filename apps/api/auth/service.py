from __future__ import annotations

from typing import Any

from apps.api.config import MantleRuntimeSettings, load_runtime_settings

from .models import (
    CreateUserRequest,
    EnterpriseRole,
    OrganizationSettingsRecord,
    OrganizationSettingsUpdateRequest,
    PaginatedAuditEventsResponse,
    PaginatedUsersResponse,
    ResetPasswordRequest,
    SessionPrincipal,
    UpdateUserRequest,
    UserAuditEventRecord,
    UserRecord,
)
from .password import hash_password, verify_password
from .rate_limit import LOGIN_RATE_LIMITER, LoginRateLimiter
from .repository import AuthRepository
from .sessions import hash_session_token, mint_session_credentials


class AuthenticationFailedError(PermissionError):
    """Generic authentication failure hiding whether username or password failed."""


class RateLimitedError(PermissionError):
    """Raised when login rate limits are exceeded."""


class AuthService:
    """High-level orchestration for Argon2id login, hashed sessions, user admin, and audit logging."""

    def __init__(
        self,
        *,
        repository: AuthRepository | None = None,
        settings: MantleRuntimeSettings | None = None,
        rate_limiter: LoginRateLimiter | None = None,
    ) -> None:
        self._repo = repository or AuthRepository()
        self._settings = settings or load_runtime_settings()
        self._limiter = rate_limiter or LOGIN_RATE_LIMITER

    def bootstrap_first_owner(
        self,
        *,
        username: str,
        display_name: str,
        password: str,
    ) -> UserRecord:
        pw_hash = hash_password(password, username=username)
        owner = self._repo.create_user(
            username=username,
            display_name=display_name,
            role=EnterpriseRole.OWNER,
            password_hash=pw_hash,
            must_change_password=False,
            created_by_user_id=None,
            require_no_existing_owner=True,
        )
        self._repo.append_audit_event(
            actor_user_id=owner.user_id,
            actor_username=owner.username,
            actor_role=owner.role.value,
            action="OWNER_BOOTSTRAPPED",
            object_type="user",
            object_id=owner.user_id,
            outcome="SUCCESS",
            metadata={"username": owner.username},
        )
        return owner

    def reset_password_cli(
        self,
        *,
        username: str,
        new_password: str,
    ) -> UserRecord:
        existing = self._repo.get_user_by_username(username)
        if existing is None:
            from .repository import UserNotFoundError

            raise UserNotFoundError(f"User {username!r} does not exist.")
        pw_hash = hash_password(new_password, username=existing.username)
        updated = self._repo.reset_password(
            existing.user_id, password_hash=pw_hash, must_change_password=False
        )
        self._repo.append_audit_event(
            actor_user_id=None,
            actor_username="cli-administrator",
            actor_role="CLI",
            action="USER_PASSWORD_RESET_CLI",
            object_type="user",
            object_id=updated.user_id,
            outcome="SUCCESS",
            metadata={"target_username": updated.username},
        )
        return updated

    def authenticate(
        self,
        *,
        username: str,
        password: str,
        client_ip: str = "unknown",
        user_agent: str = "",
        prior_raw_session_token: str | None = None,
    ) -> tuple[UserRecord, str, str]:
        """Verify credentials, enforce rate limit, rotate prior session, return (user, raw_token, raw_csrf)."""
        norm_user = username.strip().lower()
        if self._limiter.is_limited(
            client_ip=client_ip,
            username=norm_user,
            max_attempts=self._settings.login_max_attempts,
            window_seconds=self._settings.login_window_seconds,
        ):
            self._repo.append_audit_event(
                actor_user_id=None,
                actor_username=norm_user,
                actor_role=None,
                action="LOGIN",
                object_type="session",
                object_id=None,
                outcome="DENIED",
                metadata={"reason": "rate_limited", "client_ip": client_ip},
            )
            raise RateLimitedError("Too many failed authentication attempts. Wait and retry.")

        found = self._repo.get_user_with_hash_by_username(norm_user)
        if found is None:
            # Perform dummy Argon2 verify work or reject identically without enumeration.
            verify_password("DummyTimingProtection!1234", "")
            self._limiter.record_failure(client_ip=client_ip, username=norm_user)
            self._repo.append_audit_event(
                actor_user_id=None,
                actor_username=norm_user,
                actor_role=None,
                action="LOGIN",
                object_type="session",
                object_id=None,
                outcome="FAILURE",
                metadata={"reason": "invalid_credentials", "client_ip": client_ip},
            )
            raise AuthenticationFailedError("Invalid username or password.")

        user, pw_hash = found
        if not user.is_active or not verify_password(password, pw_hash):
            self._repo.record_login_attempt(user.user_id, success=False)
            self._limiter.record_failure(client_ip=client_ip, username=norm_user)
            self._repo.append_audit_event(
                actor_user_id=user.user_id,
                actor_username=user.username,
                actor_role=user.role.value,
                action="LOGIN",
                object_type="session",
                object_id=user.user_id,
                outcome="FAILURE",
                metadata={
                    "reason": "inactive_or_bad_password",
                    "client_ip": client_ip,
                },
            )
            raise AuthenticationFailedError("Invalid username or password.")

        self._limiter.reset_for_user(client_ip=client_ip, username=norm_user)
        self._repo.record_login_attempt(user.user_id, success=True)

        prior_sha = (
            hash_session_token(
                prior_raw_session_token,
                secret=self._settings.session_secret or "",
            )
            if prior_raw_session_token
            else None
        )
        sess_id, raw_tok, tok_sha, raw_csrf, csrf_sha, expires_at = mint_session_credentials(
            session_secret=self._settings.session_secret or "",
            csrf_secret=self._settings.csrf_secret or "",
            ttl_minutes=self._settings.session_ttl_minutes,
        )
        self._repo.create_session(
            session_id=sess_id,
            user_id=user.user_id,
            token_sha256=tok_sha,
            csrf_token_sha256=csrf_sha,
            expires_at=expires_at,
            client_ip=client_ip,
            user_agent_summary=user_agent,
            revoke_existing_session_sha256=prior_sha,
        )
        fresh_user = self._repo.get_user_by_id(user.user_id) or user
        self._repo.append_audit_event(
            actor_user_id=fresh_user.user_id,
            actor_username=fresh_user.username,
            actor_role=fresh_user.role.value,
            action="LOGIN",
            object_type="session",
            object_id=sess_id,
            outcome="SUCCESS",
            metadata={"client_ip": client_ip},
        )
        return fresh_user, raw_tok, raw_csrf

    def validate_session_token(self, raw_token: str) -> tuple[SessionPrincipal, UserRecord] | None:
        if not raw_token or not self._settings.session_secret:
            return None
        tok_sha = hash_session_token(raw_token, secret=self._settings.session_secret)
        looked = self._repo.lookup_active_session(tok_sha)
        if looked is None:
            return None
        sess_id, csrf_sha, user = looked
        self._repo.touch_session(sess_id)
        principal = SessionPrincipal(
            user_id=user.user_id,
            username=user.username,
            display_name=user.display_name,
            role=user.role,
            session_id=sess_id,
            csrf_token_sha256=csrf_sha,
            is_dev_fallback=False,
            authenticated=True,
        )
        return principal, user

    def logout(self, *, raw_token: str | None, principal: SessionPrincipal | None) -> None:
        if raw_token and self._settings.session_secret:
            tok_sha = hash_session_token(raw_token, secret=self._settings.session_secret)
            self._repo.revoke_session(tok_sha)
        if principal and principal.authenticated and not principal.is_dev_fallback:
            self._repo.append_audit_event(
                actor_user_id=principal.user_id,
                actor_username=principal.username,
                actor_role=principal.role.value,
                action="LOGOUT",
                object_type="session",
                object_id=principal.session_id,
                outcome="SUCCESS",
                metadata={},
            )

    def create_user(
        self, req: CreateUserRequest, *, actor: SessionPrincipal
    ) -> UserRecord:
        pw_hash = hash_password(req.password, username=req.username)
        created = self._repo.create_user(
            username=req.username,
            display_name=req.display_name,
            role=req.role,
            password_hash=pw_hash,
            must_change_password=req.must_change_password,
            created_by_user_id=actor.user_id,
            require_no_existing_owner=False,
        )
        self._repo.append_audit_event(
            actor_user_id=actor.user_id,
            actor_username=actor.username,
            actor_role=actor.role.value,
            action="USER_CREATED",
            object_type="user",
            object_id=created.user_id,
            outcome="SUCCESS",
            metadata={"username": created.username, "role": created.role.value},
        )
        return created

    def list_users(self, *, limit: int = 50, offset: int = 0) -> PaginatedUsersResponse:
        total, items = self._repo.list_users(limit=limit, offset=offset)
        return PaginatedUsersResponse(
            total=total,
            limit=max(1, min(limit, 100)),
            offset=max(0, offset),
            items=items,
        )

    def update_user(
        self,
        user_id: str,
        req: UpdateUserRequest,
        *,
        actor: SessionPrincipal,
    ) -> UserRecord:
        before = self._repo.get_user_by_id(user_id)
        updated = self._repo.update_user(
            user_id,
            display_name=req.display_name,
            role=req.role,
        )
        action = (
            "USER_ROLE_CHANGED"
            if before is not None and req.role is not None and before.role != updated.role
            else "USER_UPDATED"
        )
        self._repo.append_audit_event(
            actor_user_id=actor.user_id,
            actor_username=actor.username,
            actor_role=actor.role.value,
            action=action,
            object_type="user",
            object_id=updated.user_id,
            outcome="SUCCESS",
            metadata={
                "username": updated.username,
                "previous_role": before.role.value if before else None,
                "new_role": updated.role.value,
            },
        )
        return updated

    def deactivate_user(self, user_id: str, *, actor: SessionPrincipal) -> UserRecord:
        deactivated = self._repo.deactivate_user(user_id)
        self._repo.append_audit_event(
            actor_user_id=actor.user_id,
            actor_username=actor.username,
            actor_role=actor.role.value,
            action="USER_DEACTIVATED",
            object_type="user",
            object_id=deactivated.user_id,
            outcome="SUCCESS",
            metadata={"username": deactivated.username},
        )
        return deactivated

    def reset_password(
        self,
        user_id: str,
        req: ResetPasswordRequest,
        *,
        actor: SessionPrincipal,
    ) -> UserRecord:
        target = self._repo.get_user_by_id(user_id)
        if target is None:
            from .repository import UserNotFoundError

            raise UserNotFoundError(f"User {user_id!r} not found.")
        pw_hash = hash_password(req.new_password, username=target.username)
        updated = self._repo.reset_password(
            user_id,
            password_hash=pw_hash,
            must_change_password=req.must_change_password,
        )
        self._repo.append_audit_event(
            actor_user_id=actor.user_id,
            actor_username=actor.username,
            actor_role=actor.role.value,
            action="USER_PASSWORD_RESET",
            object_type="user",
            object_id=updated.user_id,
            outcome="SUCCESS",
            metadata={"target_username": updated.username},
        )
        return updated

    def get_organization_settings(self) -> OrganizationSettingsRecord:
        return self._repo.get_organization_settings()

    def update_organization_settings(
        self,
        req: OrganizationSettingsUpdateRequest,
        *,
        actor: SessionPrincipal,
    ) -> OrganizationSettingsRecord:
        updated = self._repo.update_organization_settings(
            organization_name=req.organization_name,
            evidence_retention_days=req.evidence_retention_days,
            updated_by_user_id=actor.user_id,
        )
        self._repo.append_audit_event(
            actor_user_id=actor.user_id,
            actor_username=actor.username,
            actor_role=actor.role.value,
            action="ORG_SETTINGS_UPDATED",
            object_type="organization_settings",
            object_id="default_org",
            outcome="SUCCESS",
            metadata={
                "organization_name": updated.organization_name,
                "evidence_retention_days": updated.evidence_retention_days,
            },
        )
        return updated

    def list_audit_events(
        self, *, limit: int = 50, offset: int = 0
    ) -> PaginatedAuditEventsResponse:
        total, items = self._repo.list_audit_events(limit=limit, offset=offset)
        return PaginatedAuditEventsResponse(
            total=total,
            limit=max(1, min(limit, 200)),
            offset=max(0, offset),
            items=items,
        )

    def record_action(
        self,
        *,
        actor: SessionPrincipal | None,
        action: str,
        object_type: str,
        object_id: str | None = None,
        outcome: str = "SUCCESS",
        metadata: dict[str, Any] | None = None,
    ) -> UserAuditEventRecord:
        return self._repo.append_audit_event(
            actor_user_id=actor.user_id if actor else None,
            actor_username=actor.username if actor else None,
            actor_role=actor.role.value if actor else None,
            action=action,
            object_type=object_type,
            object_id=object_id,
            outcome=outcome,
            metadata=metadata,
        )
