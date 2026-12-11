import hashlib
import json
import math
from decimal import Decimal
from typing import Any, Mapping

from pydantic import BaseModel

SENSITIVE_KEY_EXACT = frozenset(
    {
        "api_key",
        "apikey",
        "authorization",
        "bank_account",
        "credential",
        "iban",
        "password",
        "passwd",
        "private_key",
        "routing_number",
        "secret",
        "ssn",
        "token",
    }
)

SENSITIVE_KEY_SUBSTRINGS = (
    "secret",
    "token",
    "password",
    "passwd",
    "credential",
    "api_key",
    "apikey",
    "private_key",
    "authorization",
    "bank_account",
)

PARTIAL_MASK_KEYS = frozenset({"account_ref"})


def _is_sensitive_key(key: str) -> bool:
    key_lower = key.lower()
    if key_lower in SENSITIVE_KEY_EXACT:
        return True
    return any(sub in key_lower for sub in SENSITIVE_KEY_SUBSTRINGS)


def _normalize_for_json(value: Any) -> Any:
    if isinstance(value, BaseModel):
        return _normalize_for_json(value.model_dump())
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError("Non-finite Decimal values are not allowed in canonical JSON")
        return format(value.normalize(), "f")
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float values are not allowed in canonical JSON")
        return value
    if isinstance(value, Mapping):
        return {str(k): _normalize_for_json(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalize_for_json(item) for item in value]
    if isinstance(value, (set, frozenset)):
        normalized_items = [_normalize_for_json(item) for item in value]
        return sorted(normalized_items, key=lambda item: json.dumps(item, sort_keys=True))
    if value is None or isinstance(value, (str, int, bool)):
        return value
    raise TypeError(f"Unsupported value type in canonical JSON: {type(value).__name__}")


def canonical_json(value: Any) -> str:
    """Serialize data deterministically for hashing and approval binding."""
    normalized = _normalize_for_json(value)
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def digest_arguments(arguments: Mapping[str, Any]) -> str:
    """Return a deterministic SHA-256 digest of canonicalized tool arguments."""
    payload = canonical_json(dict(arguments)).encode("utf-8")
    return f"sha256:{hashlib.sha256(payload).hexdigest()}"


def safe_digest_arguments(arguments: Any) -> tuple[str, bool]:
    """Safely compute an argument digest for untrusted payloads.

    Returns ``(digest, is_valid_canonical_json)``. Unserializable or non-finite
    payloads never raise and never serialize raw object representations.
    """
    if not isinstance(arguments, Mapping):
        marker = f"invalid-type:{type(arguments).__name__}".encode("utf-8")
        return f"sha256:{hashlib.sha256(marker).hexdigest()}", False
    try:
        return digest_arguments(arguments), True
    except (ValueError, TypeError):
        keys_signature = ",".join(sorted(str(k) for k in arguments.keys())).encode("utf-8")
        return f"sha256:{hashlib.sha256(b'malformed:' + keys_signature).hexdigest()}", False


def _mask_account_ref(value: str) -> str:
    if len(value) < 8:
        return "[REDACTED]"
    return f"{value[:2]}***{value[-2:]}"


def redact_payload(value: Any) -> Any:
    """Return a JSON-safe copy of value with sensitive keys and unsafe objects redacted."""
    if isinstance(value, BaseModel):
        return redact_payload(value.model_dump())
    if isinstance(value, Mapping):
        redacted: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            key_lower = key_str.lower()
            if _is_sensitive_key(key_lower):
                redacted[key_str] = "[REDACTED]"
            elif (
                key_lower in PARTIAL_MASK_KEYS or key_lower.endswith("_account_ref")
            ) and isinstance(item, str):
                redacted[key_str] = _mask_account_ref(item)
            else:
                redacted[key_str] = redact_payload(item)
        return redacted
    if isinstance(value, (list, tuple)):
        return [redact_payload(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted(
            (redact_payload(item) for item in value),
            key=lambda item: json.dumps(item, sort_keys=True),
        )
    if isinstance(value, Decimal):
        if not value.is_finite():
            return "[NON_FINITE_DECIMAL]"
        return format(value.normalize(), "f")
    if isinstance(value, float):
        if not math.isfinite(value):
            return "[NON_FINITE_FLOAT]"
        return value
    if value is None or isinstance(value, (str, int, bool)):
        return value
    return f"[UNSUPPORTED:{type(value).__name__}]"
