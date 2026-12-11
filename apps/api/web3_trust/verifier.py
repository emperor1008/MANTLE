from __future__ import annotations

import time
from typing import Mapping, Protocol, runtime_checkable

from pydantic import ValidationError

from .credentials import verify_credential_signature
from .hashing import (
    canonical_permission_scope_label,
    hash_agent_identity,
    hash_credential_id,
    hash_issuer_identity,
    hash_permission_scope,
    hash_policy_version,
)
from .models import (
    DelegatedCredential,
    TrustedIssuerKey,
    Web3VerificationRequest,
    Web3VerificationResult,
)
from .registry_client import BlockchainRegistryClient, RegistryClientError


@runtime_checkable
class CredentialVerifier(Protocol):
    """Provider-neutral interface for live AI agent credential verification."""

    def verify_for_execution(self, request: Web3VerificationRequest) -> Web3VerificationResult:
        """Verify credential signature, agent identity, scope, policy version, and on-chain status."""
        ...


_ONCHAIN_STATUS_REASON_CODES = {
    "NOT_FOUND": "WEB3_CREDENTIAL_NOT_FOUND",
    "REVOKED": "WEB3_CREDENTIAL_REVOKED",
    "EXPIRED": "WEB3_CREDENTIAL_EXPIRED",
    "NOT_YET_VALID": "WEB3_CREDENTIAL_NOT_YET_VALID",
    "AGENT_MISMATCH": "WEB3_ONCHAIN_AGENT_MISMATCH",
    "SCOPE_MISMATCH": "WEB3_ONCHAIN_SCOPE_MISMATCH",
}


class LocalWeb3CredentialVerifier:
    """
    Fail-closed verifier combining Ed25519 signature checks with read-only local EVM registry checks.
    """

    def __init__(
        self,
        *,
        registry_client: BlockchainRegistryClient,
        trusted_issuers: Mapping[tuple[str, str], TrustedIssuerKey],
    ) -> None:
        self._registry_client = registry_client
        self._trusted_issuers = dict(trusted_issuers)

    def verify_for_execution(self, request: Web3VerificationRequest) -> Web3VerificationResult:
        requested_scope = (
            f"server={request.mcp_server_id or '*'}|tool={request.tool_name}|op={request.operation_scope or '*'}"
        )

        if request.delegated_credential is None:
            return Web3VerificationResult(
                allowed=False,
                reason_code="WEB3_MISSING_CREDENTIAL",
                detail="Web3 Assurance Mode requires a signed delegated credential for tool execution.",
                subject_agent_id=request.agent_id,
                agent_identity_hash=hash_agent_identity(request.agent_id),
                requested_scope=requested_scope,
            )

        try:
            credential = (
                request.delegated_credential
                if isinstance(request.delegated_credential, DelegatedCredential)
                else DelegatedCredential.model_validate(request.delegated_credential)
            )
        except ValidationError as exc:
            return Web3VerificationResult(
                allowed=False,
                reason_code="WEB3_INVALID_CREDENTIAL_SCHEMA",
                detail=f"Delegated credential failed schema validation: {exc.error_count()} error(s).",
                subject_agent_id=request.agent_id,
                agent_identity_hash=hash_agent_identity(request.agent_id),
                requested_scope=requested_scope,
            )

        cred_id_hash = hash_credential_id(credential.credential_id)
        agent_hash = hash_agent_identity(request.agent_id)
        issuer_hash = hash_issuer_identity(credential.issuer_id)
        scope_hash = hash_permission_scope(
            mcp_server_id=credential.mcp_server_id,
            allowed_tools=credential.allowed_tools,
            allowed_operations=credential.allowed_operations,
        )
        policy_hash = hash_policy_version(credential.policy_version)

        def _deny(
            reason_code: str,
            detail: str,
            *,
            chain_id: int | None = None,
            registry_address: str | None = None,
            revoked: bool | None = None,
            onchain_status: str | None = None,
            signature_valid: bool = False,
        ) -> Web3VerificationResult:
            return Web3VerificationResult(
                allowed=False,
                reason_code=reason_code,
                detail=detail,
                credential_id=credential.credential_id,
                credential_id_hash=cred_id_hash,
                credential_hash=credential.credential_hash,
                issuer_id=credential.issuer_id,
                issuer_identity_hash=issuer_hash,
                subject_agent_id=credential.subject_agent_id,
                agent_identity_hash=agent_hash,
                requested_scope=requested_scope,
                permission_scope_hash=scope_hash,
                policy_version=credential.policy_version,
                policy_version_hash=policy_hash,
                chain_id=chain_id,
                registry_address=registry_address,
                revoked=revoked,
                onchain_status=onchain_status,
                signature_valid=signature_valid,
            )

        sig_ok, sig_reason = verify_credential_signature(credential, self._trusted_issuers)
        if not sig_ok:
            return _deny(
                sig_reason,
                f"Credential Ed25519 verification failed with {sig_reason}.",
                signature_valid=False,
            )

        if credential.subject_agent_id != request.agent_id:
            return _deny(
                "WEB3_AGENT_IDENTITY_MISMATCH",
                (
                    f"Credential subject '{credential.subject_agent_id}' does not match "
                    f"authenticated actor '{request.agent_id}'."
                ),
                signature_valid=True,
            )

        now_ts = int(time.time()) if request.now is None else int(request.now)
        if now_ts < credential.issued_at:
            return _deny(
                "WEB3_CREDENTIAL_NOT_YET_VALID",
                "Delegated credential issued_at timestamp is in the future.",
                signature_valid=True,
            )
        if now_ts >= credential.expires_at:
            return _deny(
                "WEB3_CREDENTIAL_EXPIRED",
                f"Delegated credential expired at epoch {credential.expires_at} (now={now_ts}).",
                signature_valid=True,
            )

        if request.mcp_server_id is not None and request.mcp_server_id != credential.mcp_server_id:
            return _deny(
                "WEB3_SCOPE_MISMATCH",
                (
                    f"Credential MCP server '{credential.mcp_server_id}' does not authorize "
                    f"target server '{request.mcp_server_id}'."
                ),
                signature_valid=True,
            )

        if request.tool_name not in credential.allowed_tools:
            return _deny(
                "WEB3_SCOPE_MISMATCH",
                (
                    f"Credential scope ({canonical_permission_scope_label(mcp_server_id=credential.mcp_server_id, allowed_tools=credential.allowed_tools, allowed_operations=credential.allowed_operations)}) "
                    f"does not permit tool '{request.tool_name}'."
                ),
                signature_valid=True,
            )

        if (
            request.operation_scope is not None
            and request.operation_scope not in credential.allowed_operations
        ):
            return _deny(
                "WEB3_SCOPE_MISMATCH",
                f"Credential scope does not permit operation '{request.operation_scope}'.",
                signature_valid=True,
            )

        if credential.policy_version != request.expected_policy_version:
            return _deny(
                "WEB3_POLICY_VERSION_MISMATCH",
                (
                    f"Credential policy_version '{credential.policy_version}' does not match "
                    f"active policy '{request.expected_policy_version}'."
                ),
                signature_valid=True,
            )

        try:
            onchain = self._registry_client.validate_credential(
                credential_id_hash=cred_id_hash,
                agent_identity_hash=agent_hash,
                permission_scope_hash=scope_hash,
            )
        except RegistryClientError as exc:
            return _deny(
                exc.reason_code,
                exc.detail,
                signature_valid=True,
            )

        if not onchain.exists:
            return _deny(
                "WEB3_CREDENTIAL_NOT_FOUND",
                "Credential ID is not registered in MantleTrustRegistry.",
                chain_id=onchain.chain_id,
                registry_address=onchain.registry_address,
                revoked=onchain.revoked,
                onchain_status=onchain.status_name,
                signature_valid=True,
            )

        if onchain.revoked:
            return _deny(
                "WEB3_CREDENTIAL_REVOKED",
                "Delegated credential is revoked on MantleTrustRegistry.",
                chain_id=onchain.chain_id,
                registry_address=onchain.registry_address,
                revoked=True,
                onchain_status=onchain.status_name,
                signature_valid=True,
            )

        if not onchain.valid:
            mapped_code = _ONCHAIN_STATUS_REASON_CODES.get(
                onchain.status_name, "WEB3_ONCHAIN_VALIDATION_FAILED"
            )
            return _deny(
                mapped_code,
                f"On-chain credential validation failed ({onchain.status_name}): {onchain.reason_text}",
                chain_id=onchain.chain_id,
                registry_address=onchain.registry_address,
                revoked=onchain.revoked,
                onchain_status=onchain.status_name,
                signature_valid=True,
            )

        if (
            not onchain.credential_hash
            or onchain.credential_hash.lower() != credential.credential_hash.lower()
        ):
            return _deny(
                "WEB3_ONCHAIN_HASH_MISMATCH",
                "On-chain credentialHash commitment does not match off-chain signed credential.",
                chain_id=onchain.chain_id,
                registry_address=onchain.registry_address,
                revoked=onchain.revoked,
                onchain_status=onchain.status_name,
                signature_valid=True,
            )

        if (
            not onchain.issuer_identity_hash
            or onchain.issuer_identity_hash.lower() != issuer_hash.lower()
        ):
            return _deny(
                "WEB3_ISSUER_MISMATCH",
                "On-chain issuerIdentityHash does not match signed credential issuer.",
                chain_id=onchain.chain_id,
                registry_address=onchain.registry_address,
                revoked=onchain.revoked,
                onchain_status=onchain.status_name,
                signature_valid=True,
            )

        if (
            not onchain.policy_version_hash
            or onchain.policy_version_hash.lower() != policy_hash.lower()
        ):
            return _deny(
                "WEB3_POLICY_VERSION_MISMATCH",
                "On-chain policyVersionHash does not match credential policy version.",
                chain_id=onchain.chain_id,
                registry_address=onchain.registry_address,
                revoked=onchain.revoked,
                onchain_status=onchain.status_name,
                signature_valid=True,
            )

        return Web3VerificationResult(
            allowed=True,
            reason_code="WEB3_CREDENTIAL_VALID",
            detail="Ed25519 signature, identity, scope, policy version, and on-chain registry validation passed.",
            credential_id=credential.credential_id,
            credential_id_hash=cred_id_hash,
            credential_hash=credential.credential_hash,
            issuer_id=credential.issuer_id,
            issuer_identity_hash=issuer_hash,
            subject_agent_id=credential.subject_agent_id,
            agent_identity_hash=agent_hash,
            requested_scope=requested_scope,
            permission_scope_hash=scope_hash,
            policy_version=credential.policy_version,
            policy_version_hash=policy_hash,
            chain_id=onchain.chain_id,
            registry_address=onchain.registry_address,
            revoked=False,
            onchain_status=onchain.status_name,
            signature_valid=True,
        )
