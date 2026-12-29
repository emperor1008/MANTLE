"""Hermetic Better Auth JWT + organization-authorization tests (Phase 2.11.1B).

Covers the exact list required by the milestone, without network or subprocess
spawn (no WinError 50/6 under Python 3.14 in-suite load):

  Verifier-level (verify_better_auth_jwt, offline via static_jwks):
    valid JWT, invalid signature, unknown signing key, expired, wrong issuer,
    wrong audience, missing required claim, missing sub, unsupported algorithm,
    malformed static JWKS.

  Organization-authorization (FastAPI, in-process TestClient):
    unverified email, missing org membership, missing org context, cross-org
    access, unauthorized investigation/approval endpoints, role mapping, and
    the closed role enum.

Keys are generated offline with `cryptography`; tokens are signed locally. No
JWKS URL is fetched and no DB/Postgres is touched — membership resolution is
monkeypatched to a canned in-memory map.
"""

from __future__ import annotations

import base64
import time
from typing import Any

import jwt as pyjwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, FastAPI, HTTPException
from starlette.requests import Request
from starlette.testclient import TestClient

from apps.api.auth.customer_rbac import (
    CustomerOrgRole,
    CustomerOrganizationRepository,
    MembershipRecord,
    OrganizationRecord,
    effective_customer_role,
    permissions_for_customer_role,
    require_customer_permissions,
)
from apps.api.auth.dependencies import get_current_principal
from apps.api.auth.jwt_verifier import (
    JWTVerificationError,
    verify_better_auth_jwt,
)
from apps.api.auth.models import EnterpriseRole, SessionPrincipal
from apps.api.config import load_runtime_settings

ISS = "http://127.0.0.1:3000"
AUD = "mantle-api"
ORG_A = "org_alpha"
ORG_B = "org_beta"
USER = "cust_user_1"


def _b64url_int(n: int) -> str:
    return base64.urlsafe_b64encode(n.to_bytes((n.bit_length() + 7) // 8, "big")).rstrip(b"=").decode()


def _key_material() -> dict[str, Any]:
    """Generate two RS256 keypairs offline. A is the trusted (JWKS) key, B is not."""
    pair_a = _gen_pair("kid_trusted")
    pair_b = _gen_pair("kid_untrusted")
    nums = pair_a["private_key"].public_key().public_numbers()
    jwk_a = {
        "kty": "RSA",
        "n": _b64url_int(nums.n),
        "e": _b64url_int(nums.e),
        "kid": "kid_trusted",
        "alg": "RS256",
    }
    return {
        "kid_trusted": "kid_trusted",
        "public_pem_a": pair_a["public_pem"],
        "private_key_a": pair_a["private_key"],
        "private_key_b": pair_b["private_key"],
        "static_jwks": {"keys": [jwk_a]},
        "settings": load_runtime_settings(
            {
                "MANTLE_ENV": "development",
                "MANTLE_AUTH_REQUIRED": "false",
                "MANTLE_JWT_ISSUER": ISS,
                "MANTLE_JWT_AUDIENCE": AUD,
            }
        ),
    }


def _gen_pair(kid: str) -> dict[str, Any]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return {"kid": kid, "public_pem": public_pem, "private_key": private_key}


def _sign(payload: dict[str, Any], key: Any, kid: str, alg: str = "RS256") -> str:
    return pyjwt.encode(payload, key, algorithm=alg, headers={"kid": kid, "alg": alg})


def _valid_payload(**overrides: Any) -> dict[str, Any]:
    now = int(time.time())
    payload: dict[str, Any] = {
        "sub": USER,
        "email": "Cust.User@Example.com",
        "email_verified": True,
        "name": "Cust User",
        "active_organization_id": ORG_A,
        "session_id": "sess_1",
        "iss": ISS,
        "aud": AUD,
        "exp": now + 3600,
        "nbf": now - 60,
    }
    payload.update(overrides)
    return payload


# ---------------------------------------------------------------------------
# Verifier-level tests (offline, no JWKS fetch)
# ---------------------------------------------------------------------------


def test_valid_jwt_returns_claims() -> None:
    km = _key_material()
    token = _sign(_valid_payload(), km["private_key_a"], km["kid_trusted"])
    claims = verify_better_auth_jwt(
        token, settings=km["settings"], static_jwks=km["static_jwks"]
    )
    assert claims.user_id == USER
    assert claims.email == "cust.user@example.com"  # lowercased
    assert claims.email_verified is True
    assert claims.active_organization_id == ORG_A
    assert claims.kid == "kid_trusted"


def test_invalid_signature_rejected() -> None:
    km = _key_material()
    # Token signed with untrusted key B but presented under trusted kid A.
    token = _sign(_valid_payload(), km["private_key_b"], km["kid_trusted"])
    try:
        verify_better_auth_jwt(token, settings=km["settings"], static_jwks=km["static_jwks"])
    except JWTVerificationError as exc:
        assert exc.code == "INVALID_TOKEN"
    else:
        raise AssertionError("invalid signature must be rejected fail-closed")


def test_unknown_signing_key_rejected() -> None:
    km = _key_material()
    # kid not present in the trusted JWKS.
    token = _sign(_valid_payload(), km["private_key_b"], "kid_rotated_out")
    try:
        verify_better_auth_jwt(token, settings=km["settings"], static_jwks=km["static_jwks"])
    except JWTVerificationError as exc:
        assert exc.code == "UNKNOWN_KID"
    else:
        raise AssertionError("unknown kid must be rejected fail-closed")


def test_expired_token_rejected() -> None:
    km = _key_material()
    token = _sign(_valid_payload(exp=int(time.time()) - 400), km["private_key_a"], km["kid_trusted"])
    try:
        verify_better_auth_jwt(token, settings=km["settings"], static_jwks=km["static_jwks"])
    except JWTVerificationError as exc:
        assert exc.code == "INVALID_TOKEN"
    else:
        raise AssertionError("expired token must be rejected fail-closed")


def test_wrong_issuer_rejected() -> None:
    km = _key_material()
    token = _sign(_valid_payload(iss="https://evil.example"), km["private_key_a"], km["kid_trusted"])
    try:
        verify_better_auth_jwt(token, settings=km["settings"], static_jwks=km["static_jwks"])
    except JWTVerificationError as exc:
        assert exc.code == "INVALID_TOKEN"
    else:
        raise AssertionError("wrong issuer must be rejected fail-closed")


def test_wrong_audience_rejected() -> None:
    km = _key_material()
    token = _sign(_valid_payload(aud="other-service"), km["private_key_a"], km["kid_trusted"])
    try:
        verify_better_auth_jwt(token, settings=km["settings"], static_jwks=km["static_jwks"])
    except JWTVerificationError as exc:
        assert exc.code == "INVALID_TOKEN"
    else:
        raise AssertionError("wrong audience must be rejected fail-closed")


def test_missing_required_claim_rejected() -> None:
    km = _key_material()
    payload = _valid_payload()
    payload.pop("exp")  # 'exp' is a required claim
    token = _sign(payload, km["private_key_a"], km["kid_trusted"])
    try:
        verify_better_auth_jwt(token, settings=km["settings"], static_jwks=km["static_jwks"])
    except JWTVerificationError as exc:
        assert exc.code == "INVALID_TOKEN"
    else:
        raise AssertionError("token missing required claim must be rejected")


def test_missing_sub_rejected() -> None:
    km = _key_material()
    token = _sign(_valid_payload(sub=""), km["private_key_a"], km["kid_trusted"])
    try:
        verify_better_auth_jwt(token, settings=km["settings"], static_jwks=km["static_jwks"])
    except JWTVerificationError as exc:
        assert exc.code == "MISSING_SUB"
    else:
        raise AssertionError("empty sub must be rejected fail-closed")


def test_unsupported_algorithm_rejected() -> None:
    km = _key_material()
    # Symmetric HS256 token must be rejected even though it carries a trusted kid.
    token = _sign(_valid_payload(), "symmetric-secret-0123456789", km["kid_trusted"], alg="HS256")
    try:
        verify_better_auth_jwt(token, settings=km["settings"], static_jwks=km["static_jwks"])
    except JWTVerificationError as exc:
        assert exc.code == "UNSUPPORTED_ALGORITHM"
    else:
        raise AssertionError("symmetric algorithm must be rejected")


def test_malformed_static_jwks_rejected() -> None:
    km = _key_material()
    token = _sign(_valid_payload(), km["private_key_a"], km["kid_trusted"])
    try:
        verify_better_auth_jwt(token, settings=km["settings"], static_jwks={"keys": "not-a-list"})
    except JWTVerificationError as exc:
        assert exc.code == "JWKS_MALFORMED"
    else:
        raise AssertionError("malformed static JWKS must be rejected fail-closed")


# ---------------------------------------------------------------------------
# Organization-authorization tests (in-process FastAPI TestClient)
# ---------------------------------------------------------------------------


def _member(org_id: str, role: CustomerOrgRole, user: str = USER, email: str = "cust.user@example.com") -> tuple[OrganizationRecord, MembershipRecord]:
    now = "2026-01-01T00:00:00Z"
    org = OrganizationRecord(
        organization_id=org_id,
        slug=org_id.replace("org_", "s-"),
        name=org_id,
        status="ACTIVE",
        plan_tier="enterprise",
        created_by_user_id="bootstrap",
        created_at=now,
        updated_at=now,
    )
    member = MembershipRecord(
        membership_id=f"mem_{user}_{org_id}",
        organization_id=org_id,
        user_id=user,
        email=email,
        role=role,
        status="ACTIVE",
        created_at=now,
        updated_at=now,
    )
    return org, member


def _install_membership(monkeypatch, resolution: dict[tuple[str, str], Any]) -> None:
    """Route resolve_active_membership to a canned in-memory map (no DB/PG/subprocess)."""

    def _fake_resolve(self: CustomerOrganizationRepository, *, user_id: str, organization_id: str):
        return resolution.get((user_id, organization_id))

    monkeypatch.setattr(
        CustomerOrganizationRepository,
        "resolve_active_membership",
        _fake_resolve,
    )


def _org_auth_app() -> FastAPI:
    app = FastAPI()

    @app.get("/principal")
    def principal(principal: SessionPrincipal = Depends(get_current_principal)) -> dict[str, Any]:
        return {
            "role": principal.role.value,
            "customer_role": principal.customer_role,
            "org": principal.organization_id,
            "perms": list(principal.permissions),
        }

    @app.post("/investigation/execute")
    def run_investigation(principal: SessionPrincipal = Depends(require_customer_permissions("investigation:execute"))) -> dict[str, Any]:
        return {"ok": True}

    @app.post("/approvals/decide")
    def decide(principal: SessionPrincipal = Depends(require_customer_permissions("approvals:decide"))) -> dict[str, Any]:
        return {"ok": True}

    return app


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _token_for(org_a: bool, email_verified: bool, monkeypatch, resolution: dict) -> str:
    km = _key_material()
    # Route the in-app JWT path through the offline static JWKS (no network fetch).
    import apps.api.auth.dependencies as deps

    real = deps.verify_better_auth_jwt
    km_ref = km

    def _offline(token: str, **kwargs: Any) -> Any:
        kwargs["static_jwks"] = km_ref["static_jwks"]
        return real(token, **kwargs)

    monkeypatch.setattr(deps, "verify_better_auth_jwt", _offline)
    monkeypatch.setenv("MANTLE_JWT_ISSUER", ISS)
    monkeypatch.setenv("MANTLE_JWT_AUDIENCE", AUD)
    monkeypatch.setenv("MANTLE_ENV", "development")
    monkeypatch.setenv("MANTLE_AUTH_REQUIRED", "true")
    _install_membership(monkeypatch, resolution)
    payload = _valid_payload(active_organization_id=ORG_A, email_verified=email_verified)
    return _sign(payload, km["private_key_a"], km["kid_trusted"])


def test_unverified_email_denied(monkeypatch) -> None:
    resolution = {(USER, ORG_A): _member(ORG_A, CustomerOrgRole.VIEWER)}
    token = _token_for(True, False, monkeypatch, resolution)
    client = TestClient(_org_auth_app())
    resp = client.get("/principal", headers={**_bearer(token), "X-MANTLE-ORG-ID": ORG_A})
    assert resp.status_code == 403
    assert "Email verification" in resp.json()["detail"]


def test_missing_org_membership_denied(monkeypatch) -> None:
    # Attacker points the header at org_beta, but only holds a membership in org_alpha.
    resolution = {(USER, ORG_A): _member(ORG_A, CustomerOrgRole.VIEWER)}
    token = _token_for(True, True, monkeypatch, resolution)
    client = TestClient(_org_auth_app())
    resp = client.get("/principal", headers={**_bearer(token), "X-MANTLE-ORG-ID": ORG_B})
    assert resp.status_code == 403
    assert "membership" in resp.json()["detail"].lower()


def test_missing_org_context_denied(monkeypatch) -> None:
    resolution = {(USER, ORG_A): _member(ORG_A, CustomerOrgRole.VIEWER)}
    km = _key_material()
    import apps.api.auth.dependencies as deps

    real = deps.verify_better_auth_jwt

    def _offline(token: str, **kwargs: Any) -> Any:
        kwargs["static_jwks"] = km["static_jwks"]
        return real(token, **kwargs)

    monkeypatch.setattr(deps, "verify_better_auth_jwt", _offline)
    monkeypatch.setenv("MANTLE_JWT_ISSUER", ISS)
    monkeypatch.setenv("MANTLE_JWT_AUDIENCE", AUD)
    monkeypatch.setenv("MANTLE_ENV", "development")
    monkeypatch.setenv("MANTLE_AUTH_REQUIRED", "true")
    _install_membership(monkeypatch, resolution)
    # No active_organization_id claim and no header -> no org context.
    payload = _valid_payload(active_organization_id="")
    token = _sign(payload, km["private_key_a"], km["kid_trusted"])
    client = TestClient(_org_auth_app())
    resp = client.get("/principal", headers=_bearer(token))
    assert resp.status_code == 403
    assert "organization context" in resp.json()["detail"].lower()


def test_valid_viewer_role_mapping_and_read_only(monkeypatch) -> None:
    resolution = {(USER, ORG_A): _member(ORG_A, CustomerOrgRole.VIEWER)}
    token = _token_for(True, True, monkeypatch, resolution)
    client = TestClient(_org_auth_app())
    resp = client.get("/principal", headers={**_bearer(token), "X-MANTLE-ORG-ID": ORG_A})
    assert resp.status_code == 200
    body = resp.json()
    # VIEWER maps to AUDITOR and carries read-only permissions.
    assert body["customer_role"] == "VIEWER"
    assert body["role"] == "AUDITOR"
    assert "investigation:execute" not in body["perms"]
    assert "investigation:read" in body["perms"]


def test_approver_cannot_execute_investigation(monkeypatch) -> None:
    resolution = {(USER, ORG_A): _member(ORG_A, CustomerOrgRole.APPROVER)}
    token = _token_for(True, True, monkeypatch, resolution)
    client = TestClient(_org_auth_app())
    resp = client.post("/investigation/execute", headers={**_bearer(token), "X-MANTLE-ORG-ID": ORG_A})
    assert resp.status_code == 403
    assert "investigation:execute" in resp.json()["detail"]
    # Approver retains approvals:decide.
    ok = client.post("/approvals/decide", headers={**_bearer(token), "X-MANTLE-ORG-ID": ORG_A})
    assert ok.status_code == 200


def test_role_enum_is_closed() -> None:
    # An unknown role string cannot become a customer role.
    try:
        CustomerOrgRole("BOGUS")
    except ValueError:
        pass
    else:
        raise AssertionError("unknown role string must not be accepted")
    # effective_customer_role raises on a principal carrying an unknown role.
    principal = SessionPrincipal(
        user_id=USER,
        username=USER,
        display_name=USER,
        role=EnterpriseRole.OWNER,
        session_id="s",
        customer_role="BOGUS",
        auth_provider="better_auth_jwt",
        email_verified=True,
        permissions=permissions_for_customer_role(CustomerOrgRole.OWNER),
    )
    try:
        effective_customer_role(principal)
    except ValueError:
        pass
    else:
        raise AssertionError("unknown customer_role must not be accepted")


def test_require_customer_permissions_cross_org_guard() -> None:
    # Isolate the explicit cross-organization guard: principal bound to org_alpha,
    # request claims org_beta -> rejected regardless of permissions.
    principal = SessionPrincipal(
        user_id=USER,
        username=USER,
        display_name=USER,
        role=EnterpriseRole.OWNER,
        session_id="s",
        organization_id=ORG_A,
        customer_role="OWNER",
        auth_provider="better_auth_jwt",
        email_verified=True,
        permissions=permissions_for_customer_role(CustomerOrgRole.OWNER),
    )
    headers = [(b"x-mantle-org-id", ORG_B.encode())]
    scope = {"type": "http", "headers": headers, "method": "GET", "path": "/", "query_string": b""}
    request = Request(scope)
    dependency = require_customer_permissions("investigation:execute")
    try:
        dependency(request, principal)
    except HTTPException as exc:
        assert exc.status_code == 403
        assert "Cross-organization" in exc.detail
    else:
        raise AssertionError("cross-organization access must be rejected")
