from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .hashing import (
    CREDENTIAL_FORMAT_VERSION,
    compute_credential_hash,
    credential_signing_message,
)
from .models import DelegatedCredential, TrustedIssuerKey


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(raw: str) -> bytes:
    cleaned = raw.strip()
    padding = "=" * ((4 - (len(cleaned) % 4)) % 4)
    try:
        return base64.urlsafe_b64decode(cleaned + padding)
    except Exception as exc:
        raise ValueError("Invalid base64url encoding.") from exc


@dataclass(frozen=True)
class Ed25519KeyPair:
    """In-memory Ed25519 issuer keypair; private_key_bytes never enters audit logs or browser responses."""

    issuer_id: str
    issuer_key_id: str
    private_key: Ed25519PrivateKey
    public_key_b64: str

    def to_trusted_issuer(self) -> TrustedIssuerKey:
        return TrustedIssuerKey(
            issuer_id=self.issuer_id,
            issuer_key_id=self.issuer_key_id,
            algorithm="Ed25519",
            public_key_b64=self.public_key_b64,
            active=True,
        )

    def private_key_pem(self) -> str:
        return self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("utf-8")


def generate_ed25519_keypair(*, issuer_id: str, issuer_key_id: str) -> Ed25519KeyPair:
    """Generate a fresh Ed25519 issuer keypair."""
    private_key = Ed25519PrivateKey.generate()
    raw_public = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return Ed25519KeyPair(
        issuer_id=issuer_id.strip(),
        issuer_key_id=issuer_key_id.strip(),
        private_key=private_key,
        public_key_b64=_b64url_encode(raw_public),
    )


def load_private_key_from_pem(path: Path) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from a local key file outside Git/source tree."""
    loaded = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise ValueError(f"Expected Ed25519 private key in {path}, got {type(loaded).__name__}.")
    return loaded


def load_trusted_issuers_from_file(path: Path) -> dict[tuple[str, str], TrustedIssuerKey]:
    """Load explicitly configured trusted issuer public keys from a JSON registry file."""
    data = json.loads(path.read_text(encoding="utf-8"))
    entries = data.get("issuers", data) if isinstance(data, dict) else data
    if not isinstance(entries, list):
        raise ValueError(f"Trusted issuers file {path} must contain a list or {{'issuers': [...]}}.")
    issuers: dict[tuple[str, str], TrustedIssuerKey] = {}
    for raw_entry in entries:
        entry = TrustedIssuerKey.model_validate(raw_entry)
        issuers[(entry.issuer_id, entry.issuer_key_id)] = entry
    return issuers


def build_trusted_issuer_map(
    issuers: Iterable[TrustedIssuerKey],
) -> dict[tuple[str, str], TrustedIssuerKey]:
    """Index trusted issuer public keys by (issuer_id, issuer_key_id)."""
    mapping: dict[tuple[str, str], TrustedIssuerKey] = {}
    for entry in issuers:
        mapping[(entry.issuer_id, entry.issuer_key_id)] = entry
    return mapping


def issue_delegated_credential(
    *,
    credential_id: str,
    issuer_id: str,
    issuer_key_id: str,
    private_key: Ed25519PrivateKey,
    subject_agent_id: str,
    mcp_server_id: str,
    allowed_tools: Iterable[str],
    allowed_operations: Iterable[str],
    ttl_seconds: int = 3600,
    policy_version: str = "1.0.0",
    issued_at: int | None = None,
) -> DelegatedCredential:
    """Create and Ed25519-sign a canonical delegated agent credential."""
    if ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be positive.")
    now_ts = int(time.time()) if issued_at is None else int(issued_at)
    expires_at = now_ts + int(ttl_seconds)

    sorted_tools = tuple(sorted({str(t).strip() for t in allowed_tools if str(t).strip()}))
    sorted_ops = tuple(sorted({str(op).strip() for op in allowed_operations if str(op).strip()}))

    payload_args = {
        "credential_id": credential_id,
        "issuer_id": issuer_id,
        "issuer_key_id": issuer_key_id,
        "subject_agent_id": subject_agent_id,
        "mcp_server_id": mcp_server_id,
        "allowed_tools": sorted_tools,
        "allowed_operations": sorted_ops,
        "issued_at": now_ts,
        "expires_at": expires_at,
        "policy_version": policy_version,
        "format_version": CREDENTIAL_FORMAT_VERSION,
    }
    credential_hash = compute_credential_hash(**payload_args)
    sig_bytes = private_key.sign(credential_signing_message(**payload_args))

    return DelegatedCredential(
        format_version=CREDENTIAL_FORMAT_VERSION,
        credential_id=credential_id.strip(),
        credential_hash=credential_hash,
        issuer_id=issuer_id.strip(),
        issuer_key_id=issuer_key_id.strip(),
        subject_agent_id=subject_agent_id.strip(),
        mcp_server_id=mcp_server_id.strip(),
        allowed_tools=sorted_tools,
        allowed_operations=sorted_ops,
        issued_at=now_ts,
        expires_at=expires_at,
        policy_version=policy_version.strip(),
        signature=_b64url_encode(sig_bytes),
    )


def verify_credential_signature(
    credential: DelegatedCredential,
    trusted_issuers: Mapping[tuple[str, str], TrustedIssuerKey],
) -> tuple[bool, str]:
    """
    Verify credential integrity and Ed25519 signature strictly against explicit trusted issuer keys.
    Returns (valid, reason_code). Never trusts any public key embedded in the credential itself.
    """
    issuer_entry = trusted_issuers.get((credential.issuer_id, credential.issuer_key_id))
    if issuer_entry is None or not issuer_entry.active:
        return False, "WEB3_UNTRUSTED_ISSUER"

    payload_args = {
        "credential_id": credential.credential_id,
        "issuer_id": credential.issuer_id,
        "issuer_key_id": credential.issuer_key_id,
        "subject_agent_id": credential.subject_agent_id,
        "mcp_server_id": credential.mcp_server_id,
        "allowed_tools": credential.allowed_tools,
        "allowed_operations": credential.allowed_operations,
        "issued_at": credential.issued_at,
        "expires_at": credential.expires_at,
        "policy_version": credential.policy_version,
        "format_version": credential.format_version,
    }
    expected_hash = compute_credential_hash(**payload_args)
    if expected_hash != credential.credential_hash:
        return False, "WEB3_CREDENTIAL_HASH_MISMATCH"

    try:
        raw_pub = _b64url_decode(issuer_entry.public_key_b64)
        pub_key = Ed25519PublicKey.from_public_bytes(raw_pub)
        sig_bytes = _b64url_decode(credential.signature)
        pub_key.verify(sig_bytes, credential_signing_message(**payload_args))
    except (ValueError, InvalidSignature):
        return False, "WEB3_INVALID_SIGNATURE"

    return True, "WEB3_SIGNATURE_VALID"
