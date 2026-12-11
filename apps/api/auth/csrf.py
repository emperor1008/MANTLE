from __future__ import annotations

import hmac
from urllib.parse import urlparse

from fastapi import HTTPException, Request

from apps.api.config import MantleRuntimeSettings

from .models import SessionPrincipal
from .sessions import hash_csrf_token

_UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def validate_request_origin(request: Request, settings: MantleRuntimeSettings) -> None:
    """Enforce same-origin check on Origin/Referer when headers are supplied by a browser."""
    origin = request.headers.get("origin")
    referer = request.headers.get("referer")
    allowed = {o.rstrip("/").lower() for o in settings.trusted_origins}
    host = request.headers.get("host")
    if host:
        allowed.add(f"http://{host.lower()}")
        allowed.add(f"https://{host.lower()}")

    if origin:
        cleaned = origin.strip().rstrip("/").lower()
        if cleaned not in allowed:
            raise HTTPException(status_code=403, detail="CSRF origin check failed.")
    elif referer:
        parsed = urlparse(referer.strip())
        ref_origin = f"{parsed.scheme}://{parsed.netloc}".lower() if parsed.netloc else ""
        if ref_origin and ref_origin not in allowed:
            raise HTTPException(status_code=403, detail="CSRF referer check failed.")


def verify_csrf_protection(
    request: Request,
    *,
    principal: SessionPrincipal,
    settings: MantleRuntimeSettings,
) -> None:
    """Verify same-origin and double-submit + HMAC-bound CSRF token on state changes."""
    if request.method.upper() not in _UNSAFE_METHODS:
        return
    validate_request_origin(request, settings)

    # Local developer unauthenticated fixture mode has no browser session cookie to CSRF.
    if principal.is_dev_fallback:
        return

    header_token = (request.headers.get("x-mantle-csrf") or "").strip()
    cookie_token = (request.cookies.get(settings.csrf_cookie_name) or "").strip()
    if not header_token or not cookie_token:
        raise HTTPException(status_code=403, detail="Missing CSRF token.")
    if not hmac.compare_digest(header_token, cookie_token):
        raise HTTPException(status_code=403, detail="CSRF token mismatch.")

    expected_hash = principal.csrf_token_sha256
    presented_hash = hash_csrf_token(header_token, secret=settings.csrf_secret or "")
    if not expected_hash or not hmac.compare_digest(expected_hash, presented_hash):
        raise HTTPException(status_code=403, detail="Invalid CSRF session binding.")
