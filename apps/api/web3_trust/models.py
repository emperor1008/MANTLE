from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .hashing import CREDENTIAL_FORMAT_VERSION

_BYTES32_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


class DelegatedCredential(BaseModel):
    """Versioned, Ed25519-signed delegated agent credential."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    format_version: Literal["mantle.web3.credential/v1"] = CREDENTIAL_FORMAT_VERSION
    credential_id: str = Field(min_length=1, max_length=128)
    credential_hash: str = Field(min_length=66, max_length=66)
    issuer_id: str = Field(min_length=1, max_length=128)
    issuer_key_id: str = Field(min_length=1, max_length=128)
    subject_agent_id: str = Field(min_length=1, max_length=128)
    mcp_server_id: str = Field(min_length=1, max_length=128)
    allowed_tools: tuple[str, ...] = Field(min_length=1)
    allowed_operations: tuple[str, ...] = Field(min_length=1)
    issued_at: int = Field(gt=0)
    expires_at: int = Field(gt=0)
    policy_version: str = Field(min_length=1, max_length=64)
    signature: str = Field(min_length=16, max_length=512, repr=False)

    @field_validator("credential_hash")
    @classmethod
    def _validate_hash(cls, value: str) -> str:
        cleaned = value.strip()
        if not _BYTES32_RE.fullmatch(cleaned):
            raise ValueError("credential_hash must be a 0x-prefixed 32-byte hex digest.")
        return "0x" + cleaned[2:].lower()

    @field_validator("allowed_tools", "allowed_operations")
    @classmethod
    def _validate_scope_items(cls, items: tuple[str, ...]) -> tuple[str, ...]:
        cleaned = tuple(sorted({item.strip() for item in items if item and item.strip()}))
        if not cleaned:
            raise ValueError("Scope list must include at least one non-empty identifier.")
        return cleaned


class TrustedIssuerKey(BaseModel):
    """Explicitly trusted Ed25519 public key entry (never supplied inline by credentials)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    issuer_id: str = Field(min_length=1, max_length=128)
    issuer_key_id: str = Field(min_length=1, max_length=128)
    algorithm: Literal["Ed25519"] = "Ed25519"
    public_key_b64: str = Field(min_length=32, max_length=128)
    active: bool = True


class OnChainValidationResult(BaseModel):
    """Structured response from the read-only local EVM verifier service."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    chain_id: int
    registry_address: str
    valid: bool
    status_code: int
    status_name: str
    reason_code_hex: str
    reason_text: str
    revoked: bool
    exists: bool
    credential_hash: str | None = None
    agent_identity_hash: str | None = None
    issuer_identity_hash: str | None = None
    permission_scope_hash: str | None = None
    policy_version_hash: str | None = None
    issued_at: int = 0
    expires_at: int = 0

    @field_validator("registry_address")
    @classmethod
    def _validate_address(cls, value: str) -> str:
        cleaned = value.strip()
        if not _ADDRESS_RE.fullmatch(cleaned):
            raise ValueError(f"Invalid Ethereum contract address: {value!r}")
        return cleaned


class Web3VerificationRequest(BaseModel):
    """Context passed from ToolGateway to CredentialVerifier."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    execution_id: str = Field(min_length=1, max_length=64)
    agent_id: str = Field(min_length=1, max_length=128)
    tool_name: str = Field(min_length=1, max_length=128)
    mcp_server_id: str | None = None
    operation_scope: str | None = None
    expected_policy_version: str = "1.0.0"
    delegated_credential: DelegatedCredential | dict[str, Any] | None = Field(default=None, repr=False)
    now: int | None = None


class Web3VerificationResult(BaseModel):
    """Outcome and sanitized non-secret audit telemetry of Web3 credential verification."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    allowed: bool
    reason_code: str = Field(min_length=1, max_length=64)
    detail: str = Field(min_length=1)
    credential_id: str | None = None
    credential_id_hash: str | None = None
    credential_hash: str | None = None
    issuer_id: str | None = None
    issuer_identity_hash: str | None = None
    subject_agent_id: str | None = None
    agent_identity_hash: str | None = None
    requested_scope: str | None = None
    permission_scope_hash: str | None = None
    policy_version: str | None = None
    policy_version_hash: str | None = None
    chain_id: int | None = None
    registry_address: str | None = None
    revoked: bool | None = None
    onchain_status: str | None = None
    signature_valid: bool = False

    def to_audit_dict(self) -> dict[str, Any]:
        """Return strictly non-secret Web3 assurance metadata for AuditTrail logging."""
        return {
            "web3_assurance_enabled": True,
            "credential_id": self.credential_id,
            "credential_id_hash": self.credential_id_hash,
            "credential_hash": self.credential_hash,
            "issuer_id": self.issuer_id,
            "issuer_identity_hash": self.issuer_identity_hash,
            "subject_agent_id": self.subject_agent_id,
            "agent_identity_hash": self.agent_identity_hash,
            "requested_scope": self.requested_scope,
            "permission_scope_hash": self.permission_scope_hash,
            "policy_version": self.policy_version,
            "policy_version_hash": self.policy_version_hash,
            "chain_id": self.chain_id,
            "registry_address": self.registry_address,
            "credential_validation_result": "VALID" if self.allowed else "INVALID",
            "revocation_status": self.revoked,
            "onchain_status": self.onchain_status,
            "signature_valid": self.signature_valid,
            "web3_reason_code": self.reason_code,
        }


AttestationVerificationStatus = Literal[
    "VERIFIED",
    "MISMATCH",
    "NOT_ANCHORED",
    "CHAIN_UNAVAILABLE",
    "INVALID_ATTESTATION",
]


class EvidenceAttestationRecord(BaseModel):
    """On-chain EvidenceAttestation struct + confirmation metadata read from MantleTrustRegistry."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    chain_id: int
    registry_address: str
    execution_id: str | None = None
    execution_id_hash: str
    evidence_bundle_hash: str
    credential_id_hash: str
    policy_version_hash: str
    verification_outcome: int
    verification_outcome_name: str
    attested_at: int
    attestor: str
    exists: bool
    tx_hash: str | None = None
    block_number: int | None = None


class AttestationAnchorResult(BaseModel):
    """Backend response returned after idempotent evidence anchoring and chain read-back confirmation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    status: Literal["ATTESTED", "ALREADY_EXISTS", "RECOVERED_FROM_CHAIN", "RECOVERED_AFTER_TIMEOUT"]
    idempotent: bool
    target_type: Literal["research_execution", "redteam_run"]
    execution_id: str
    evidence_digest_sha256: str
    credential_id: str
    policy_version: str
    verification_outcome: int
    verification_outcome_name: str
    message: str
    attestation: EvidenceAttestationRecord
    limitation_note: str


class AttestationVerificationResponse(BaseModel):
    """Independent comparison between an exported MANTLE evidence bundle and the local blockchain commitment."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    status: AttestationVerificationStatus
    verified: bool
    message: str
    execution_id: str | None = None
    execution_id_hash: str | None = None
    computed_evidence_digest: str | None = None
    computed_evidence_bytes32: str | None = None
    onchain_evidence_bytes32: str | None = None
    computed_policy_version_hash: str | None = None
    onchain_policy_version_hash: str | None = None
    computed_credential_id_hash: str | None = None
    onchain_credential_id_hash: str | None = None
    expected_outcome_name: str | None = None
    onchain_outcome_name: str | None = None
    attestation: EvidenceAttestationRecord | None = None
    errors: tuple[str, ...] = ()
    limitation_note: str


class AgentCredentialTrustSummary(BaseModel):
    """Real credential & revocation telemetry for an agent derived from backend + local chain."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    agent_id: str
    agent_identity_hash: str
    has_credential_record: bool
    credential_id: str | None = None
    credential_id_hash: str | None = None
    credential_hash: str | None = None
    issuer_id: str | None = None
    issuer_identity_hash: str | None = None
    requested_scope: str | None = None
    permission_scope_hash: str | None = None
    policy_version: str | None = None
    validation_result: str | None = None
    revoked: bool | None = None
    issued_at: int | None = None
    expires_at: int | None = None
    onchain_exists: bool | None = None
    chain_available: bool = False
    error: str | None = None


class Web3StatusSummary(BaseModel):
    """Overview of local development EVM trust status, verifier availability, and recent chain attestations."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    label: Literal["LOCAL DEVELOPMENT CHAIN"] = "LOCAL DEVELOPMENT CHAIN"
    web3_assurance_enabled: bool
    chain_available: bool
    chain_id: int | None = None
    registry_address: str | None = None
    contract_deployed: bool = False
    abi_verified: bool = False
    block_number: int | None = None
    credential_verifier_available: bool = False
    attestation_writer_available: bool = False
    attestation_count: int = 0
    recent_attestations: tuple[EvidenceAttestationRecord, ...] = ()
    error: str | None = None
    limitation_note: str = (
        "Local development EVM only (chainId 31337). Does not claim public chain deployment, "
        "decentralized consensus, or official Soulverse integration."
    )
