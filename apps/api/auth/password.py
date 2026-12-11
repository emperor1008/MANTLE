from __future__ import annotations

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

_FORBIDDEN_PASSWORDS = frozenset(
    {
        "admin",
        "admin123",
        "administrator",
        "password",
        "password123",
        "password1234",
        "changeme1234",
        "mantle123456",
        "123456789012",
        "qwerty123456",
    }
)


class PasswordPolicyError(ValueError):
    """Raised when a password violates minimum length or entropy policy."""


def validate_password_policy(password: str, *, username: str | None = None) -> None:
    if len(password) < 12 or len(password) > 128:
        raise PasswordPolicyError("Password must be between 12 and 128 characters.")
    lowered = password.strip().lower()
    if lowered in _FORBIDDEN_PASSWORDS:
        raise PasswordPolicyError("Common or default placeholder passwords are not allowed.")
    if username and username.strip().lower() == lowered:
        raise PasswordPolicyError("Password cannot match the username.")
    if password.isdigit() or len(set(password)) < 4:
        raise PasswordPolicyError(
            "Password must include varied characters rather than repeated or numeric-only digits."
        )


def hash_password(password: str, *, username: str | None = None) -> str:
    validate_password_policy(password, username=username)
    return _HASHER.hash(password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    if not plain_password or not password_hash:
        return False
    try:
        return bool(_HASHER.verify(password_hash, plain_password))
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False
