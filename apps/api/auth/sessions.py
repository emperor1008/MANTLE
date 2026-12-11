from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_iso(dt: datetime | None = None) -> str:
    resolved = dt or utc_now()
    return resolved.isoformat().replace("+00:00", "Z")


def parse_utc_iso(raw_iso: str) -> datetime:
    return datetime.fromisoformat(raw_iso.replace("Z", "+00:00"))


def hash_session_token(raw_token: str, *, secret: str) -> str:
    """Derive non-reversible keyed SHA-256 digest stored instead of raw opaque tokens."""
    mac = hmac.new(
        secret.encode("utf-8"),
        raw_token.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"sha256:{mac}"


def hash_csrf_token(raw_csrf: str, *, secret: str) -> str:
    mac = hmac.new(
        secret.encode("utf-8"),
        raw_csrf.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"sha256:{mac}"


def mint_session_credentials(
    *, session_secret: str, csrf_secret: str, ttl_minutes: int
) -> tuple[str, str, str, str, str, str]:
    """Return (session_id, raw_token, token_sha256, raw_csrf, csrf_sha256, expires_at)."""
    session_id = f"sess_{secrets.token_hex(12)}"
    raw_token = secrets.token_urlsafe(32)
    raw_csrf = secrets.token_urlsafe(24)
    token_hash = hash_session_token(raw_token, secret=session_secret)
    csrf_hash = hash_csrf_token(raw_csrf, secret=csrf_secret)
    expires_at = utc_iso(utc_now() + timedelta(minutes=ttl_minutes))
    return session_id, raw_token, token_hash, raw_csrf, csrf_hash, expires_at
