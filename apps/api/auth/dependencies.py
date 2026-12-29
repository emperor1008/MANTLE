from __future__ import annotations

from typing import Callable

from fastapi import Depends, HTTPException, Request

from apps.api.config import load_runtime_settings

from .csrf import verify_csrf_protection
from .jwt_verifier import JWTVerificationError, VerifiedCustomerClaims, verify_better_auth_jwt
from .models import EnterpriseRole, SessionPrincipal
from .service import AuthService

_VALID_ROLE_VALUES = frozenset(role.value for role in EnterpriseRole)

_DEV_FALLBACK_PRINCIPAL = SessionPrincipal(
    user_id="dev_local_operator",
    username="local-dev-operator",
    display_name="Local Dev Operator",
    role=EnterpriseRole.OWNER,
    session_id="dev_local_session",
    csrf_token_sha256="",
    is_dev_fallback=True,
    authenticated=True,
    organization_id="default_local_org",
    customer_role="OWNER",
    auth_provider="dev_fallback",
    email_verified=True,
)


def _extract_bearer_token(request: Request) -> str | None:
    auth_header = (request.headers.get("authorization") or "").strip()
    if not auth_header:
        return None
    parts = auth_header.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise HTTPException(
            status_code=401,
            detail="Malformed Authorization Bearer header.",
        )
    return parts[1].strip()


def _resolve_jwt_claims(request: Request) -> VerifiedCustomerClaims | None:
    token = _extract_bearer_token(request)
    if token is None:
        return None
    settings = load_runtime_settings()
    try:
        return verify_better_auth_jwt(token, settings=settings)
    except JWTVerificationError as exc:
        raise HTTPException(
            status_code=401,
            detail=f"Bearer token rejected ({exc.code}).",
        ) from exc


def get_authenticated_identity(request: Request) -> VerifiedCustomerClaims:
    """Authenticate a Better Auth JWT caller (used before an active organization is selected)."""
    claims = _resolve_jwt_claims(request)
    if claims is None:
        raise HTTPException(status_code=401, detail="Bearer authentication required.")
    return claims


def _principal_from_bearer_jwt(
    request: Request,
    claims: VerifiedCustomerClaims,
) -> SessionPrincipal:
    from .customer_rbac import (
        CustomerOrganizationRepository,
        map_customer_to_enterprise_role,
        permissions_for_customer_role,
    )

    if not claims.email_verified:
        raise HTTPException(
            status_code=403,
            detail="Email verification is required before accessing customer organizations.",
        )

    header_org = (request.headers.get("x-mantle-org-id") or "").strip()
    target_org_id = header_org or (claims.active_organization_id or "").strip()
    if not target_org_id:
        raise HTTPException(
            status_code=403,
            detail="Active organization context required (create or select an organization).",
        )

    resolved = CustomerOrganizationRepository().resolve_active_membership(
        user_id=claims.user_id,
        organization_id=target_org_id,
    )
    if resolved is None:
        raise HTTPException(
            status_code=403,
            detail="Active organization membership required.",
        )

    _org, member = resolved
    return SessionPrincipal(
        user_id=claims.user_id,
        username=claims.email or claims.user_id,
        display_name=claims.name or claims.email or claims.user_id,
        role=map_customer_to_enterprise_role(member.role),
        session_id=claims.session_id or f"jwt_{claims.kid}",
        csrf_token_sha256="",
        is_dev_fallback=False,
        authenticated=True,
        organization_id=member.organization_id,
        customer_role=member.role.value,
        auth_provider="better_auth_jwt",
        email=claims.email,
        email_verified=claims.email_verified,
        permissions=permissions_for_customer_role(member.role),
    )


def get_optional_principal(request: Request) -> SessionPrincipal | None:
    """Resolve authenticated user session if present, or local-dev operator in explicit dev mode."""
    settings = load_runtime_settings()

    if _extract_bearer_token_optional(request) is not None:
        claims = _resolve_jwt_claims(request)
        if claims is None:
            raise HTTPException(status_code=401, detail="Authentication required or session expired.")
        return _principal_from_bearer_jwt(request, claims)

    raw_token = (request.cookies.get(settings.session_cookie_name) or "").strip()
    if raw_token:
        resolved = AuthService(settings=settings).validate_session_token(raw_token)
        if resolved is None:
            return None
        principal, _user = resolved
        if principal.role.value not in _VALID_ROLE_VALUES:
            return None
        return principal

    if (
        not settings.auth_required
        and not settings.customer_auth_enabled
        and settings.env == "development"
    ):
        return _DEV_FALLBACK_PRINCIPAL
    return None


def _extract_bearer_token_optional(request: Request) -> str | None:
    auth_header = (request.headers.get("authorization") or "").strip()
    return auth_header or None


def get_current_principal(request: Request) -> SessionPrincipal:
    """Fail-closed dependency enforcing an active session whenever auth is enabled."""
    settings = load_runtime_settings()

    if (request.headers.get("authorization") or "").strip():
        claims = _resolve_jwt_claims(request)
        if claims is None:
            raise HTTPException(status_code=401, detail="Authentication required or session expired.")
        return _principal_from_bearer_jwt(request, claims)

    raw_token = (request.cookies.get(settings.session_cookie_name) or "").strip()
    if raw_token:
        resolved = AuthService(settings=settings).validate_session_token(raw_token)
        if resolved is None:
            raise HTTPException(
                status_code=401,
                detail="Authentication required or session expired.",
            )
        principal, _user = resolved
        if principal.role.value not in _VALID_ROLE_VALUES:
            raise HTTPException(status_code=403, detail="Invalid user role.")
        verify_csrf_protection(request, principal=principal, settings=settings)
        return principal

    if (
        not settings.auth_required
        and not settings.customer_auth_enabled
        and settings.env == "development"
    ):
        return _DEV_FALLBACK_PRINCIPAL

    raise HTTPException(status_code=401, detail="Authentication required.")


def require_roles(
    *allowed_roles: EnterpriseRole,
) -> Callable[[SessionPrincipal], SessionPrincipal]:
    """Build a strict FastAPI dependency permitting only the listed roles."""
    allowed = frozenset(allowed_roles)

    def _dependency(
        principal: SessionPrincipal = Depends(get_current_principal),
    ) -> SessionPrincipal:
        if principal.role.value not in _VALID_ROLE_VALUES or principal.role not in allowed:
            raise HTTPException(
                status_code=403,
                detail=f"Role {principal.role.value} is not authorized for this operation.",
            )
        return principal

    return _dependency
