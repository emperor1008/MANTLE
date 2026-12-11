from __future__ import annotations

import json
import re
from typing import Any, Iterable, Literal

try:
    from Crypto.Hash import keccak
except ImportError:  # pragma: no cover - supports either pycryptodome or pycryptodomex
    from Cryptodome.Hash import keccak  # type: ignore[import-not-found,no-redef]

CREDENTIAL_FORMAT_VERSION: Literal["mantle.web3.credential/v1"] = "mantle.web3.credential/v1"
CREDENTIAL_HASH_DOMAIN = "MANTLE_WEB3_CREDENTIAL_V1"
CREDENTIAL_SIGNATURE_DOMAIN = "MANTLE_WEB3_CREDENTIAL_SIG_V1"

_BYTES32_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_SHA256_PREFIXED_RE = re.compile(r"^sha256:([0-9a-fA-F]{64})$")
_ZERO_BYTES32 = "0x" + ("0" * 64)


def keccak256_bytes(data: bytes) -> str:
    """Compute lowercase Ethereum 0x-prefixed Keccak-256 digest of raw bytes."""
    digest = keccak.new(digest_bits=256)
    digest.update(data)
    return "0x" + digest.hexdigest()


def keccak256_utf8(text: str) -> str:
    """Compute Keccak-256 digest matching ethers.keccak256(ethers.toUtf8Bytes(text))."""
    return keccak256_bytes(text.encode("utf-8"))


def normalize_bytes32_hex(value: str) -> str:
    """Validate and normalize a 0x-prefixed 32-byte hex string."""
    cleaned = value.strip()
    if not _BYTES32_RE.fullmatch(cleaned):
        raise ValueError(f"Expected 0x-prefixed 32-byte hex digest, got {value!r}.")
    return "0x" + cleaned[2:].lower()


def _clean_nonempty(value: str, label: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{label} must be non-empty.")
    return cleaned


def canonical_agent_label(agent_id: str) -> str:
    """Produce deterministic label for an AI agent identity."""
    cleaned = _clean_nonempty(agent_id, "agent_id")
    return cleaned if cleaned.startswith("agent:") else f"agent:{cleaned}"


def canonical_issuer_label(issuer_id: str) -> str:
    """Produce deterministic label for a credential issuer identity."""
    cleaned = _clean_nonempty(issuer_id, "issuer_id")
    return cleaned if cleaned.startswith("issuer:") else f"issuer:{cleaned}"


def canonical_policy_label(policy_version: str) -> str:
    """Produce deterministic label for a policy version."""
    cleaned = _clean_nonempty(policy_version, "policy_version")
    return cleaned if cleaned.startswith("policy:") else f"policy:{cleaned}"


def _normalize_sorted_tokens(values: Iterable[str], label: str) -> tuple[str, ...]:
    cleaned = sorted({str(v).strip() for v in values if str(v).strip()})
    if not cleaned:
        raise ValueError(f"{label} must contain at least one non-empty entry.")
    return tuple(cleaned)


def canonical_permission_scope_label(
    *,
    mcp_server_id: str,
    allowed_tools: Iterable[str],
    allowed_operations: Iterable[str],
) -> str:
    """Produce deterministic canonical string for an MCP server + tool + operation scope."""
    server = _clean_nonempty(mcp_server_id, "mcp_server_id")
    tools = _normalize_sorted_tokens(allowed_tools, "allowed_tools")
    ops = _normalize_sorted_tokens(allowed_operations, "allowed_operations")
    return f"scope:server={server}|tools={','.join(tools)}|ops={','.join(ops)}"


def hash_credential_id(credential_id: str) -> str:
    """Compute Keccak-256 bytes32 credentialId matching Day 1 registry_helpers.hashUtf8."""
    return keccak256_utf8(_clean_nonempty(credential_id, "credential_id"))


def hash_execution_id(execution_id: str) -> str:
    """Compute Keccak-256 bytes32 executionIdHash matching Day 1 attest_evidence.ts."""
    return keccak256_utf8(_clean_nonempty(execution_id, "execution_id"))


def sha256_digest_to_bytes32(digest: str) -> str:
    """Losslessly encode a canonical 'sha256:<64hex>' digest into EVM '0x<64hex>' bytes32."""
    cleaned = digest.strip()
    match = _SHA256_PREFIXED_RE.fullmatch(cleaned)
    if not match:
        raise ValueError(f"Expected canonical 'sha256:<64hex>' digest, got {digest!r}.")
    out = "0x" + match.group(1).lower()
    if out == _ZERO_BYTES32:
        raise ValueError("Evidence digest cannot be all-zero bytes32.")
    return out


def bytes32_to_sha256_digest(value: str) -> str:
    """Format an EVM '0x<64hex>' SHA-256 commitment back to 'sha256:<64hex>'."""
    normalized = normalize_bytes32_hex(value)
    return "sha256:" + normalized[2:]


def hash_agent_identity(agent_id: str) -> str:
    """Compute Keccak-256 bytes32 agentIdentityHash."""
    return keccak256_utf8(canonical_agent_label(agent_id))


def hash_issuer_identity(issuer_id: str) -> str:
    """Compute Keccak-256 bytes32 issuerIdentityHash."""
    return keccak256_utf8(canonical_issuer_label(issuer_id))


def hash_policy_version(policy_version: str) -> str:
    """Compute Keccak-256 bytes32 policyVersionHash."""
    return keccak256_utf8(canonical_policy_label(policy_version))


def hash_permission_scope(
    *,
    mcp_server_id: str,
    allowed_tools: Iterable[str],
    allowed_operations: Iterable[str],
) -> str:
    """Compute Keccak-256 bytes32 permissionScopeHash."""
    return keccak256_utf8(
        canonical_permission_scope_label(
            mcp_server_id=mcp_server_id,
            allowed_tools=allowed_tools,
            allowed_operations=allowed_operations,
        )
    )


def canonical_credential_payload_dict(
    *,
    credential_id: str,
    issuer_id: str,
    issuer_key_id: str,
    subject_agent_id: str,
    mcp_server_id: str,
    allowed_tools: Iterable[str],
    allowed_operations: Iterable[str],
    issued_at: int,
    expires_at: int,
    policy_version: str,
    format_version: str = CREDENTIAL_FORMAT_VERSION,
) -> dict[str, Any]:
    """Return exact sorted-key canonical credential payload dict (parity with TypeScript)."""
    return {
        "allowed_operations": list(_normalize_sorted_tokens(allowed_operations, "allowed_operations")),
        "allowed_tools": list(_normalize_sorted_tokens(allowed_tools, "allowed_tools")),
        "credential_id": _clean_nonempty(credential_id, "credential_id"),
        "domain": CREDENTIAL_HASH_DOMAIN,
        "expires_at": int(expires_at),
        "format_version": _clean_nonempty(format_version, "format_version"),
        "issued_at": int(issued_at),
        "issuer_id": _clean_nonempty(issuer_id, "issuer_id"),
        "issuer_key_id": _clean_nonempty(issuer_key_id, "issuer_key_id"),
        "mcp_server_id": _clean_nonempty(mcp_server_id, "mcp_server_id"),
        "policy_version": _clean_nonempty(policy_version, "policy_version"),
        "subject_agent_id": _clean_nonempty(subject_agent_id, "subject_agent_id"),
    }


def canonical_credential_payload_json(**kwargs: Any) -> str:
    """Serialize canonical credential payload in deterministic compact UTF-8 JSON."""
    payload = canonical_credential_payload_dict(**kwargs)
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def credential_signing_message(**kwargs: Any) -> bytes:
    """Domain-separated Ed25519 signing input for a canonical delegated credential."""
    canonical_json_str = canonical_credential_payload_json(**kwargs)
    return f"{CREDENTIAL_SIGNATURE_DOMAIN}:{canonical_json_str}".encode("utf-8")


def compute_credential_hash(**kwargs: Any) -> str:
    """Compute deterministic Keccak-256 credentialHash commitment over the canonical payload."""
    return keccak256_utf8(canonical_credential_payload_json(**kwargs))


def compute_credential_hashes(
    *,
    credential_id: str,
    issuer_id: str,
    issuer_key_id: str,
    subject_agent_id: str,
    mcp_server_id: str,
    allowed_tools: Iterable[str],
    allowed_operations: Iterable[str],
    issued_at: int,
    expires_at: int,
    policy_version: str,
    format_version: str = CREDENTIAL_FORMAT_VERSION,
) -> dict[str, str]:
    """Compute all 6 deterministic Keccak-256 hashes used by on-chain registry and verifier."""
    return {
        "credentialId": hash_credential_id(credential_id),
        "credentialHash": compute_credential_hash(
            credential_id=credential_id,
            issuer_id=issuer_id,
            issuer_key_id=issuer_key_id,
            subject_agent_id=subject_agent_id,
            mcp_server_id=mcp_server_id,
            allowed_tools=allowed_tools,
            allowed_operations=allowed_operations,
            issued_at=issued_at,
            expires_at=expires_at,
            policy_version=policy_version,
            format_version=format_version,
        ),
        "agentIdentityHash": hash_agent_identity(subject_agent_id),
        "issuerIdentityHash": hash_issuer_identity(issuer_id),
        "permissionScopeHash": hash_permission_scope(
            mcp_server_id=mcp_server_id,
            allowed_tools=allowed_tools,
            allowed_operations=allowed_operations,
        ),
        "policyVersionHash": hash_policy_version(policy_version),
    }
