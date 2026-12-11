from __future__ import annotations

import threading
import time
from typing import Any

import httpx
import jwt
from jwt import PyJWK
from jwt.exceptions import InvalidTokenError
from pydantic import BaseModel, ConfigDict

from apps.api.config import MantleRuntimeSettings, load_runtime_settings

ALLOWED_JWT_ALGORITHMS: tuple[str, ...] = ("RS256", "ES256", "EdDSA")


class JWTVerificationError(ValueError):
    """Raised fail-closed on malformed, expired, untrusted, or unverified JWTs."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class VerifiedCustomerClaims(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    user_id: str
    email: str | None = None
    email_verified: bool = False
    name: str | None = None
    active_organization_id: str | None = None
    session_id: str | None = None
    issuer: str
    audience: str
    kid: str
    expires_at: int


class JWKSProvider:
    """Thread-safe caching JWKS client supporting key rotation."""

    def __init__(self, ttl_seconds: int = 300, min_refresh_gap_seconds: int = 10) -> None:
        self._lock = threading.Lock()
        self._ttl_seconds = ttl_seconds
        self._min_refresh_gap_seconds = min_refresh_gap_seconds
        self._cached_url: str | None = None
        self._keys_by_kid: dict[str, dict[str, Any]] = {}
        self._fetched_at: float = 0.0

    def reset(self) -> None:
        with self._lock:
            self._cached_url = None
            self._keys_by_kid = {}
            self._fetched_at = 0.0

    def get_key_jwk(
        self,
        *,
        jwks_url: str,
        kid: str,
        force_refresh: bool = False,
        http_client: httpx.Client | None = None,
    ) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            cache_valid = (
                self._cached_url == jwks_url
                and bool(self._keys_by_kid)
                and (now - self._fetched_at) < self._ttl_seconds
            )
            if cache_valid and not force_refresh and kid in self._keys_by_kid:
                return self._keys_by_kid[kid]

            if (
                force_refresh
                and self._cached_url == jwks_url
                and (now - self._fetched_at) < self._min_refresh_gap_seconds
                and kid in self._keys_by_kid
            ):
                return self._keys_by_kid[kid]

        keys_by_kid = self._fetch_jwks(jwks_url, http_client=http_client)
        with self._lock:
            self._cached_url = jwks_url
            self._keys_by_kid = keys_by_kid
            self._fetched_at = time.monotonic()
            if kid in self._keys_by_kid:
                return self._keys_by_kid[kid]

        raise JWTVerificationError(
            "UNKNOWN_KID",
            f"JWT key id {kid!r} is not present in trusted JWKS.",
        )

    @staticmethod
    def _fetch_jwks(
        jwks_url: str,
        *,
        http_client: httpx.Client | None = None,
    ) -> dict[str, dict[str, Any]]:
        if not jwks_url or not (
            jwks_url.startswith("https://") or jwks_url.startswith("http://")
        ):
            raise JWTVerificationError(
                "JWKS_UNCONFIGURED",
                "BETTER_AUTH_JWKS_URL must be an http(s) URL.",
            )

        try:
            if http_client is not None:
                resp = http_client.get(jwks_url, timeout=5.0)
            else:
                with httpx.Client(timeout=5.0) as client:
                    resp = client.get(jwks_url)
        except Exception as exc:
            raise JWTVerificationError(
                "JWKS_UNAVAILABLE",
                f"Failed to fetch Better Auth JWKS: {exc.__class__.__name__}",
            ) from exc

        if resp.status_code != 200:
            raise JWTVerificationError(
                "JWKS_HTTP_ERROR",
                f"Better Auth JWKS endpoint returned HTTP {resp.status_code}.",
            )

        try:
            data = resp.json()
        except Exception as exc:
            raise JWTVerificationError(
                "JWKS_MALFORMED", "JWKS endpoint returned invalid JSON."
            ) from exc

        keys = data.get("keys") if isinstance(data, dict) else None
        if not isinstance(keys, list):
            raise JWTVerificationError(
                "JWKS_MALFORMED", "JWKS payload is missing a 'keys' list."
            )

        mapped: dict[str, dict[str, Any]] = {}
        for item in keys:
            if isinstance(item, dict):
                kid = str(item.get("kid") or "").strip()
                if kid:
                    mapped[kid] = item
        if not mapped:
            raise JWTVerificationError(
                "JWKS_EMPTY", "Trusted JWKS contains no usable signing keys."
            )
        return mapped


_DEFAULT_JWKS_PROVIDER = JWKSProvider()


def get_default_jwks_provider() -> JWKSProvider:
    return _DEFAULT_JWKS_PROVIDER


def verify_better_auth_jwt(
    token: str,
    *,
    settings: MantleRuntimeSettings | None = None,
    jwks_provider: JWKSProvider | None = None,
    static_jwks: dict[str, Any] | None = None,
    http_client: httpx.Client | None = None,
) -> VerifiedCustomerClaims:
    """Verify a Better Auth JWT fail-closed using asymmetric JWKS public keys."""
    cfg = settings or load_runtime_settings()
    raw = token.strip()
    if not raw or raw.count(".") != 2:
        raise JWTVerificationError("MALFORMED_TOKEN", "Malformed bearer JWT.")

    try:
        header = jwt.get_unverified_header(raw)
    except InvalidTokenError as exc:
        raise JWTVerificationError("MALFORMED_HEADER", "Invalid JWT header.") from exc

    alg = str(header.get("alg") or "").strip()
    if not alg or alg.lower() == "none" or alg not in ALLOWED_JWT_ALGORITHMS:
        raise JWTVerificationError(
            "UNSUPPORTED_ALGORITHM",
            f"Rejected JWT signing algorithm {alg!r}; asymmetric RS256/ES256/EdDSA required.",
        )

    kid = str(header.get("kid") or "").strip()
    if not kid:
        raise JWTVerificationError("MISSING_KID", "JWT header is missing 'kid'.")

    issuer = (cfg.jwt_issuer or "http://127.0.0.1:3000").strip()
    audience = (cfg.jwt_audience or "mantle-api").strip()
    jwks_url = (cfg.better_auth_jwks_url or "").strip()

    if static_jwks is not None:
        jwk_dict = _select_static_jwk(static_jwks, kid)
    else:
        if not jwks_url:
            raise JWTVerificationError(
                "JWKS_UNCONFIGURED",
                "BETTER_AUTH_JWKS_URL is not configured for JWT verification.",
            )
        provider = jwks_provider or _DEFAULT_JWKS_PROVIDER
        try:
            jwk_dict = provider.get_key_jwk(
                jwks_url=jwks_url,
                kid=kid,
                force_refresh=False,
                http_client=http_client,
            )
        except JWTVerificationError as exc:
            if exc.code == "UNKNOWN_KID":
                # Retry once on unknown kid to support zero-downtime key rotation.
                jwk_dict = provider.get_key_jwk(
                    jwks_url=jwks_url,
                    kid=kid,
                    force_refresh=True,
                    http_client=http_client,
                )
            else:
                raise

    try:
        signing_key = PyJWK.from_dict(jwk_dict).key
        decoded = jwt.decode(
            raw,
            key=signing_key,
            algorithms=list(ALLOWED_JWT_ALGORITHMS),
            issuer=issuer,
            audience=audience,
            leeway=30,
            options={
                "require": ["sub", "exp", "iss", "aud"],
                "verify_signature": True,
                "verify_exp": True,
                "verify_nbf": True,
                "verify_iss": True,
                "verify_aud": True,
            },
        )
    except InvalidTokenError as exc:
        raise JWTVerificationError(
            "INVALID_TOKEN", f"JWT verification failed: {exc.__class__.__name__}"
        ) from exc

    sub = str(decoded.get("sub") or "").strip()
    if not sub:
        raise JWTVerificationError("MISSING_SUB", "Verified JWT lacks a valid 'sub'.")

    raw_email = decoded.get("email")
    email = str(raw_email).strip().lower() if isinstance(raw_email, str) and raw_email.strip() else None

    raw_org = decoded.get("active_organization_id")
    active_org = str(raw_org).strip() if isinstance(raw_org, str) and raw_org.strip() else None

    raw_sid = decoded.get("session_id")
    session_id = str(raw_sid).strip() if isinstance(raw_sid, str) and raw_sid.strip() else None

    raw_name = decoded.get("name")
    name = str(raw_name).strip() if isinstance(raw_name, str) and raw_name.strip() else None

    return VerifiedCustomerClaims(
        user_id=sub,
        email=email,
        email_verified=bool(decoded.get("email_verified", False)),
        name=name,
        active_organization_id=active_org,
        session_id=session_id,
        issuer=str(decoded["iss"]),
        audience=audience,
        kid=kid,
        expires_at=int(decoded["exp"]),
    )


def _select_static_jwk(static_jwks: dict[str, Any], kid: str) -> dict[str, Any]:
    keys = static_jwks.get("keys")
    if not isinstance(keys, list):
        raise JWTVerificationError("JWKS_MALFORMED", "Static JWKS must contain 'keys'.")
    for entry in keys:
        if isinstance(entry, dict) and str(entry.get("kid") or "").strip() == kid:
            return entry
    raise JWTVerificationError("UNKNOWN_KID", f"Unknown JWT kid {kid!r}.")
